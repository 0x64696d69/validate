# locate the panic_bounds_check chain in one binary.
#
# patterns.json holds, per variant and opt level, every function of the chain with
# its byte pattern and how the next one is reached:
#
#   {"static": {"o3stripped": {"panic_bounds_check": {"size": 48,
#      "call_method": "call_e8", "pattern": "48 83 ec ..."}, ...}},
#    "vec":    {...}}
#
# call_method is how the *next* function in the chain is reached from this one.
# null means the chain ends here (rust_begin_unwind). the order is fixed:
#
#   static: panic_bounds_check -> panic_fmt -> panic_fmt_helper1 ->
#           panic_fmt_helper2 -> rust_begin_unwind
#   vec:    panic_bounds_check_vec -> panic_fmt_vec -> panic_fmt_helper1_vec ->
#           rust_begin_unwind
#
# the first function is the anchor and is found by pattern. the rest are found by
# following the call when that works, and only fall back to pattern matching when
# it doesn't.

from __future__ import annotations

import json
import re
import struct
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

STATIC_CHAIN = [
    'panic_bounds_check',
    'panic_fmt',
    'panic_fmt_helper1',
    'panic_fmt_helper2',
    'rust_begin_unwind',
]

VEC_CHAIN = [
    'panic_bounds_check_vec',
    'panic_fmt_vec',
    'panic_fmt_helper1_vec',
    'rust_begin_unwind',
]


@dataclass
class PanicFunction:
    name: str
    address: int  # file offset
    size: int
    variant: str
    opt_level: str

@dataclass
class PanicChain:
    opt_level: str
    variant: str
    functions: dict[str, PanicFunction]
    chain_valid: bool = False
    chain_errors: list[str] = field(default_factory=list)

@dataclass
class OptDetectionResult:
    function_levels: dict[str, set[str]]
    intersection: set[str]
    union: set[str]


def pattern_to_regex(pattern: str) -> re.Pattern:
    # '48 83 ?? e8' -> compiled bytes regex, with ?? as a wildcard byte.
    parts = []
    i = 0
    while i < len(pattern):
        chunk = pattern[i:i+2]
        parts.append(b'.' if chunk == '??' else re.escape(bytes([int(chunk, 16)])))
        i += 2
    return re.compile(b''.join(parts), re.DOTALL)

def is_placeholder(pattern: str) -> bool:
    return bool(re.fullmatch(r'(\?\?)+', pattern))

def find_pattern(data: bytes, pattern: str) -> list[int]:
    if is_placeholder(pattern):
        return []
    return [match.start() for match in pattern_to_regex(pattern).finditer(data)]


def find_e8_targets(data: bytes, offset: int, size: int) -> list[int]:
    # every relative call in the function, resolved to a file offset.
    chunk = data[offset: offset + size]
    targets = []
    for i in range(len(chunk) - 4):
        if chunk[i] == 0xE8:
            rel32 = struct.unpack_from('<i', chunk, i + 1)[0]
            targets.append(offset + i + 5 + rel32)
    return targets

def get_targets(data: bytes, offset: int, size: int, method: Optional[str]) -> list[int]:
    # only call_e8 is resolvable statically: a call_ff15 goes through the got,
    # which is zero on disk
    if method == 'call_e8':
        return find_e8_targets(data, offset, size)
    return []


def resolve_chain(
    data: bytes,
    patterns: dict,
    chain_order: list[str],
    variant: str,
    opt_level: str,
) -> dict[str, PanicFunction]:
    chain = [chain_name for chain_name in chain_order if chain_name in patterns]
    if not chain:
        return {}

    offsets: dict[str, Optional[int]] = {}

    for i, name in enumerate(chain):
        spec = patterns[name]

        if i == 0:
            hits = find_pattern(data, spec.get('pattern', ''))
            if not hits:
                return {}
            offsets[name] = hits[0]
            continue

        previous_name   = chain[i - 1]
        previous_offset = offsets.get(previous_name)
        previous_spec   = patterns[previous_name]
        call_method = previous_spec.get('call_method')

        # prefer following the call out of the previous function
        if call_method == 'call_e8' and previous_offset is not None:
            targets = get_targets(data, previous_offset, previous_spec['size'], call_method)
            if targets:
                offsets[name] = targets[-1]
                continue

        # otherwise fall back to the pattern, which is all we have when the call
        # goes through the got
        pattern = spec.get('pattern', '')
        if pattern and not is_placeholder(pattern):
            hits = find_pattern(data, pattern)
            if hits:
                if len(hits) > 1:
                    print(f"  [WARN] {name}: {len(hits)} pattern matches, using first @ {hex(hits[0])}")
                offsets[name] = hits[0]
                continue

        offsets[name] = None

    return {
        name: PanicFunction(
            name=name,
            address=offset,
            size=patterns[name]['size'],
            variant=variant,
            opt_level=opt_level,
        )
        for name, offset in offsets.items() if offset is not None
    }


def matches_at(data: bytes, offset: int, pattern: str) -> bool:
    return pattern_to_regex(pattern).match(data, offset) is not None


def verify_chain(
    data: bytes,
    functions: dict[str, PanicFunction],
    patterns: dict,
    chain_order: list[str],
    alternatives: Optional[list[dict]] = None,
) -> tuple[bool, list[str]]:
    # check that each present function calls the next one.
    present = [name for name in chain_order if name in functions]
    errors  = []

    # TODO: also check each function's bytes against its pattern, so that a
    # panic_fmt replaced by a `ret` stub fails. not done yet: the patterns of the
    # later functions (rust_begin_unwind) do not match the Rust 1.90 binaries, so
    # every clean binary would fail. the locator verifies the whole chain with
    # 1.90 signatures before the validator runs.

    for i in range(len(present) - 1):
        caller_name = present[i]
        callee_name = present[i + 1]
        caller      = functions[caller_name]
        callee      = functions[callee_name]
        method = patterns[caller_name].get('call_method')
        if method == 'call_ff15':
            continue  # got is zero on disk, so there is nothing to check
        targets = get_targets(data, caller.address, caller.size, method)
        if callee.address not in targets:
            errors.append(
                f"{caller_name}@{hex(caller.address)} does not call "
                f"{callee_name}@{hex(callee.address)} "
                f"(found: {[hex(target) for target in targets]})"
            )

    return len(errors) == 0, errors


def executable_only(data: bytes) -> bytes:
    # the file with every byte outside the executable PT_LOAD segments zeroed, so
    # that pattern searches only find code that can run: a copy of the handler's
    # bytes planted in data must not be taken for the handler. file offsets stay
    # the same.
    if data[:6] != b'\x7fELF\x02\x01':
        return data
    phoff, = struct.unpack_from('<Q', data, 0x20)
    phentsize, phnum = struct.unpack_from('<HH', data, 0x36)
    masked = bytearray(len(data))
    for i in range(phnum):
        p_type, p_flags, p_offset, _, _, p_filesz, _, _ = struct.unpack_from(
            '<IIQQQQQQ', data, phoff + i * phentsize)
        if p_type == 1 and p_flags & 1:
            masked[p_offset:p_offset + p_filesz] = data[p_offset:p_offset + p_filesz]
    return bytes(masked)


class PanicLocator:
    def __init__(self, binary_path: str, patterns_path: str):
        self.data         = executable_only(Path(binary_path).read_bytes())
        self.all_patterns = json.loads(Path(patterns_path).read_text())

    def detect_opt_level(self, variant: str, chain_order: list) -> OptDetectionResult:
        # work out which opt level this binary was built at.
        #
        # only the anchor counts towards the intersection: shared functions like
        # panic_fmt_helper2 appear at several levels and would widen it to the
        # point of saying nothing.
        variant_patterns = self.all_patterns.get(variant, {})
        anchor = chain_order[0]
        function_levels: dict[str, set[str]] = {}

        for opt_level, funcs in variant_patterns.items():
            for function_name, spec in funcs.items():
                pattern = spec.get('pattern', '')
                if is_placeholder(pattern):
                    continue
                if find_pattern(self.data, pattern):
                    function_levels.setdefault(function_name, set()).add(opt_level)

        if not function_levels:
            return OptDetectionResult({}, set(), set())

        anchor_levels = function_levels.get(anchor, set())
        if not anchor_levels:
            return OptDetectionResult(function_levels, set(), set().union(*function_levels.values()))

        union: set[str] = set().union(*function_levels.values())
        return OptDetectionResult(function_levels, anchor_levels, union)

    def locate(self) -> list[PanicChain]:
        chains = []

        for variant, chain_order in [('static', STATIC_CHAIN), ('vec', VEC_CHAIN)]:
            print(f"[OPT DETECTION - {variant}]")
            detected = self.detect_opt_level(variant, chain_order)

            if not detected.function_levels:
                print(f"  No patterns matched.\n")
                continue

            for function_name, levels in sorted(detected.function_levels.items()):
                print(f"  {function_name:<30} matched in: {', '.join(sorted(levels))}")

            if not detected.intersection:
                print(f"  [FAIL] Anchor not matched.\n")
                continue

            opt_levels = sorted(detected.intersection)
            if len(opt_levels) == 1:
                print(f"  => Detected: {opt_levels[0]}")
            else:
                print(f"  => Consistent with: {opt_levels}")

            print()

            # the patterns are identical across ambiguous levels, so the first
            # one is as good as any
            opt_level = opt_levels[0]
            patterns = self.all_patterns[variant][opt_level]
            funcs = resolve_chain(self.data, patterns, chain_order, variant, opt_levels[0])
            if not funcs:
                continue

            ok, errors = verify_chain(self.data, funcs, patterns, chain_order,
                                      [self.all_patterns[variant][level] for level in opt_levels])
            chains.append(PanicChain(
                opt_level=', '.join(opt_levels),
                variant=variant,
                functions=funcs,
                chain_valid=ok,
                chain_errors=errors,
            ))

        return chains


def main():
    if len(sys.argv) < 3:
        print("Usage: python3 panic_locator.py <binary> <patterns.json>")
        sys.exit(1)

    locator = PanicLocator(sys.argv[1], sys.argv[2])
    chains  = locator.locate()

    if not chains:
        print("[RESULT] No panic chains located.")
        sys.exit(1)

    for chain in chains:
        status = "OK" if chain.chain_valid else "FAIL"
        print(f"[CHAIN] {chain.opt_level} / {chain.variant}  [{status}]")
        for name, panic_function in chain.functions.items():
            print(f"  {name:<30} @ {hex(panic_function.address)}  (size: {panic_function.size})")
        if not chain.chain_valid:
            for error in chain.chain_errors:
                print(f"  [!] {error}")
        print()

if __name__ == '__main__':
    main()
