#!/usr/bin/env python3
# confirm_checks.py - which of the logged hits are real bounds checks?
#
# dr_script.sh's client logs a hit whenever the register pair matched the
# index/bound you asked for, and that can match more than one cmp in a program (a
# loop's own range test, say). this reads the log and asks, hit by hit, whether the
# jump actually reaches panic_bounds_check.
#
# the answer comes from axis_checker's own axis_panic_target and its helpers,
# imported rather than reimplemented, since that logic is already proven on real
# binaries.
#
#     python3 confirm_checks.py <binary> <reg77_hits.log> <patterns.json>

from __future__ import annotations

import re
import sys
from collections import defaultdict
from pathlib import Path

import r2pipe

sys.path.insert(0, str(Path(__file__).resolve().parent))

from axis_checker import (   # noqa: E402  (path insert must come first)
    r2_disassemble,
    _follow_jumps,
    _find_jump,
    axis_panic_target,
    resolve_indirect_call,
    parse_got_from_dr_log,
    build_elf_segments,
    file_to_va,
    AxisResult,
)
from panic_locator import PanicLocator, STATIC_CHAIN, VEC_CHAIN   # noqa: E402


def resolve_one_jump_hop(r2, target):
    # one hop: if target is itself a jmp, return its destination.
    #
    # matches the shape actually observed - jcc taken -> safe path, fallthrough ->
    # a single jmp -> the real panic call.
    instructions = r2_disassemble(r2, target, 1)
    if instructions and instructions[0]['mnem'] == 'jmp' and instructions[0]['jump'] is not None:
        return instructions[0]['jump']
    return target


def axis_panic_target_with_jump_follow(r2, instructions_forward, panic_va,
                                       got_resolutions=None, access_va=None):
    # a local copy of axis_panic_target that resolves jmp targets once, up front,
    # used only to try a candidate fix before it goes near the real one.
    #
    # it prints its own [dbgpatch] trace, because the original's [dbg] lines only
    # ever describe its own attempt.
    if panic_va is None:
        return AxisResult('PANIC_TARGET', None, 'skipped - panic VA unavailable')
    jump_instruction = _find_jump(instructions_forward)
    if jump_instruction is None:
        return AxisResult('PANIC_TARGET', None, 'skipped - no conditional jump found')

    raw_targets = set()
    if jump_instruction['jump'] is not None:
        raw_targets.add(jump_instruction['jump'])
    raw_targets.add(jump_instruction['va'] + jump_instruction['length'])

    all_targets = {resolve_one_jump_hop(r2, target) for target in raw_targets}
    print(f"[DBGPATCH] raw_targets={[hex(target) for target in raw_targets]} "
          f"resolved_targets={[hex(target) for target in all_targets]}")

    if panic_va in all_targets:
        return AxisResult('PANIC_TARGET', True,
                          f"jump -> panic_bounds_check @ {hex(panic_va)}")

    for target in all_targets:
        if access_va is not None and target >= access_va:
            continue
        deeper = r2_disassemble(r2, target, 5)
        print(f"[DBGPATCH] direct-call scan of {hex(target)} (5 insns): "
              f"{[(hex(i['va']), i['mnem'], i['operands']) for i in deeper]}")
        for instruction in deeper:
            if access_va is not None and instruction['va'] >= access_va:
                break
            if instruction['mnem'] == 'call' and instruction['jump'] == panic_va:
                print(f"[DBGPATCH] *** MATCH: call @ {hex(instruction['va'])} "
                      f"'{instruction['mnem']} {instruction['operands']}' -> panic directly ***")
                return AxisResult('PANIC_TARGET', True,
                                  f"jump -> {hex(target)} -> call @ {hex(instruction['va'])} "
                                  f"-> panic @ {hex(panic_va)} [resolved-targets patch]")

    if got_resolutions and panic_va is not None:
        for target in all_targets:
            if access_va is not None and target >= access_va:
                continue
            deeper = r2_disassemble(r2, target, 16)
            print(f"[DBGPATCH] indirect-call scan of {hex(target)} (16 insns): "
                  f"{[(hex(i['va']), i['mnem'], i['operands']) for i in deeper]}")
            for index, instruction in enumerate(deeper):
                if access_va is not None and instruction['va'] >= access_va:
                    break
                is_direct = instruction.get('jump') is not None and '[' not in instruction['operands']
                if instruction['mnem'] != 'call' or is_direct:
                    continue
                # resolve this call's own slot (or the register it calls
                # through), rather than accepting any indirect call as long
                # as some GOT slot somewhere points at panic
                resolved, how = resolve_indirect_call(instruction, deeper[:index], got_resolutions)
                print(f"[DBGPATCH] indirect call @ {hex(instruction['va'])} "
                      f"'{instruction['operands']}' via {how} -> "
                      f"{hex(resolved) if resolved else None}")
                if resolved == panic_va:
                    return AxisResult('PANIC_TARGET', True,
                        f"jump -> call @ {hex(instruction['va'])} via {how} "
                        f"resolved to panic @ {hex(panic_va)} [resolved-targets patch]")

    return AxisResult('PANIC_TARGET', False,
        f"neither branch leads to panic @ {hex(panic_va)} "
        f"(raw targets: {[hex(target) for target in raw_targets]}, "
        f"resolved targets: {[hex(target) for target in all_targets]}) "
        f"[resolved-targets patch also failed]")


def parse_relative_relocations(binary_path: str) -> dict[int, int]:
    # R_X86_64_RELATIVE relocations read straight out of the ELF ->
    # {got_slot_va: resolved_va}.
    #
    # a pie fills its internal function pointers from these, at a fixed addend,
    # before main() runs - so the answer is in the file whether or not that path
    # ever executes. on a real o0stripped binary the slot the panic call reads
    # resolves to exactly the address panic_locator finds by pattern.
    import struct

    with open(binary_path, 'rb') as handle:
        data = handle.read()

    if data[:4] != b'\x7fELF':
        raise ValueError("Not ELF")
    endian = '<' if data[5] == 1 else '>'

    e_shoff     = struct.unpack_from(endian + 'Q', data, 40)[0]
    e_shentsize = struct.unpack_from(endian + 'H', data, 58)[0]
    e_shnum     = struct.unpack_from(endian + 'H', data, 60)[0]

    SHT_RELA = 4
    R_X86_64_RELATIVE = 8
    RELA_ENTSIZE = 24  # Elf64_Rela: r_offset(8) + r_info(8) + r_addend(8)

    relocations: dict[int, int] = {}

    for i in range(e_shnum):
        section_offset = e_shoff + i * e_shentsize
        sh_type = struct.unpack_from(endian + 'I', data, section_offset + 4)[0]
        if sh_type != SHT_RELA:
            continue
        sh_offset = struct.unpack_from(endian + 'Q', data, section_offset + 24)[0]
        sh_size   = struct.unpack_from(endian + 'Q', data, section_offset + 32)[0]

        for j in range(sh_size // RELA_ENTSIZE):
            entry_offset = sh_offset + j * RELA_ENTSIZE
            r_offset = struct.unpack_from(endian + 'Q', data, entry_offset)[0]
            r_info   = struct.unpack_from(endian + 'Q', data, entry_offset + 8)[0]
            r_addend = struct.unpack_from(endian + 'q', data, entry_offset + 16)[0]
            if (r_info & 0xffffffff) == R_X86_64_RELATIVE:
                relocations[r_offset] = r_addend

    return relocations


def get_panic_vas(binary_path: str, patterns_path: str) -> dict[str, int]:
    # {variant: static_elf_va} for every valid chain.
    #
    # PanicFunction.address is a file offset, not a va, so it has to go through the
    # segments first. skipping that gave a constant ~0x1000 error - one page, the
    # gap between the two for the first loadable segment.
    with open(binary_path, 'rb') as handle:
        data = handle.read()
    segments = build_elf_segments(data)

    locator = PanicLocator(binary_path, patterns_path)
    chains = locator.locate()
    out: dict[str, int] = {}
    for chain in chains:
        if not chain.chain_valid:
            continue
        entry_name = STATIC_CHAIN[0] if chain.variant == 'static' else VEC_CHAIN[0]
        panic_function = chain.functions.get(entry_name)
        if panic_function is None:
            continue
        va = file_to_va(segments, panic_function.address)
        if va is None:
            print(f"[WARN] {entry_name}: file_to_va failed for file offset "
                  f"{hex(panic_function.address)} - no matching segment", file=sys.stderr)
            continue
        out[chain.variant] = va
    return out


def parse_hits(log_path: str) -> tuple[int, list[tuple[int, int]]]:
    # returns (load_base, [(hit_index, cmp_static_va), ...]).
    # cmp_static_va is already load_base-adjusted - same units as panic_va.
    load_base = 0
    raw_hits: list[tuple[int, int]] = []
    with open(log_path) as handle:
        for line in handle:
            match = re.match(r'load_base=(0x[0-9a-fA-F]+)', line)
            if match:
                load_base = int(match.group(1), 16)
                continue
            match = re.search(r'\[#(\d+)\] hit at (0x[0-9a-fA-F]+)', line)
            if match:
                raw_hits.append((int(match.group(1)), int(match.group(2), 16)))

    if load_base == 0:
        print("[WARN] no load_base= line found - assuming addresses in the "
              "log are already static (unlikely unless you edited it)",
              file=sys.stderr)

    hits = [(index, va - load_base) for index, va in raw_hits]
    return load_base, hits


def main():
    if len(sys.argv) < 4:
        print(f"Usage: {sys.argv[0]} <binary> <reg77_hits.log> <patterns.json>",
              file=sys.stderr)
        sys.exit(1)

    binary, log_path, patterns_path = sys.argv[1], sys.argv[2], sys.argv[3]

    panic_vas = get_panic_vas(binary, patterns_path)
    if not panic_vas:
        print("[ERROR] no [OK] panic chain found for this binary/opt-level "
              "in patterns.json - nothing to confirm against.", file=sys.stderr)
        sys.exit(1)
    print(f"[INFO] panic targets: "
          f"{', '.join(f'{name}={hex(address)}' for name, address in panic_vas.items())}")

    load_base, hits = parse_hits(log_path)
    if not hits:
        print(f"[ERROR] no '[#N] hit at 0x...' lines found in {log_path}.",
              file=sys.stderr)
        sys.exit(1)
    print(f"[INFO] load_base={hex(load_base)}  {len(hits)} hit(s) in log")

    static_relocations = parse_relative_relocations(binary)
    print(f"[INFO] {len(static_relocations)} R_X86_64_RELATIVE relocations "
          f"parsed statically from the ELF file (no execution needed)")

    MAX_SHOWN_PER_CMP = 5

    r2 = r2pipe.open(binary, flags=['-2'])
    results = []
    verdict_cache: dict[int, tuple[bool, str]] = {}
    hit_count_per_cmp: dict[int, int] = defaultdict(int)
    suppressed_count_per_cmp: dict[int, int] = defaultdict(int)
    try:
        for hit_index, cmp_va in hits:
            hit_count_per_cmp[cmp_va] += 1
            show_this_row = hit_count_per_cmp[cmp_va] <= MAX_SHOWN_PER_CMP

            if cmp_va in verdict_cache:
                confirmed, best_detail = verdict_cache[cmp_va]
                if show_this_row:
                    results.append((hit_index, cmp_va, confirmed,
                                    f"{best_detail} [cached, same cmp_va as an earlier hit]"))
                else:
                    suppressed_count_per_cmp[cmp_va] += 1
                continue

            instructions_forward = _follow_jumps(r2, cmp_va)
            got_dynamic = parse_got_from_dr_log(log_path, hit_index)
            got = {**static_relocations, **got_dynamic}

            print(f"[DEBUG] hit #{hit_index} cmp_va={hex(cmp_va)}")
            print(f"[DEBUG]   insns_fwd: "
                  f"{[(hex(i['va']), i['mnem']) for i in instructions_forward]}")
            print(f"[DEBUG]   got_dynamic (from log): "
                  f"{ {hex(key): hex(name) for key, name in got_dynamic.items()} if got_dynamic else '(empty)'}")
            print(f"[DEBUG]   got total (static + dynamic): {len(got)} entries")

            confirmed = False
            best_detail = None
            for variant, panic_va in panic_vas.items():
                result = axis_panic_target(r2, instructions_forward, panic_va,
                                        got_resolutions=got)
                if result.passed:
                    confirmed = True
                    best_detail = f"[{variant}] ORIGINAL: {result.detail}"
                    break

                result_patched = axis_panic_target_with_jump_follow(
                    r2, instructions_forward, panic_va, got_resolutions=got)
                if result_patched.passed:
                    confirmed = True
                    best_detail = (f"[{variant}] original FAILED ({result.detail}) "
                                   f"-- PATCHED CONFIRMED: {result_patched.detail}")
                    break

                if best_detail is None:
                    best_detail = (f"[{variant}] original: {result.detail} | "
                                   f"patched: {result_patched.detail}")

            verdict_cache[cmp_va] = (confirmed, best_detail)
            if show_this_row:
                results.append((hit_index, cmp_va, confirmed, best_detail))
            else:
                suppressed_count_per_cmp[cmp_va] += 1
    finally:
        r2.quit()

    print()
    header = f"{'HIT':<6} {'CMP_VA':<12} {'CONFIRMED':<10} DETAIL"
    print(header)
    print('-' * len(header) if len(header) > 80 else '-' * 90)
    for hit_index, cmp_va, confirmed, detail in results:
        print(f"#{hit_index:<5} {hex(cmp_va):<12} "
              f"{'YES' if confirmed else 'no':<10} {detail}")

    if suppressed_count_per_cmp:
        print()
        print(f"=== additional hits beyond the first {MAX_SHOWN_PER_CMP} per "
              f"cmp_va (suppressed above, totals only) ===")
        for cmp_va, n_suppressed in suppressed_count_per_cmp.items():
            confirmed, _ = verdict_cache[cmp_va]
            total = hit_count_per_cmp[cmp_va]
            print(f"  cmp_va={hex(cmp_va)}: {total} total hits "
                  f"({MAX_SHOWN_PER_CMP} shown above, {n_suppressed} more "
                  f"suppressed) - verdict: {'YES' if confirmed else 'no'}")

    total_hits = len(hits)
    total_confirmed = sum(hit_count_per_cmp[cmp_va]
                          for cmp_va, (confirmed, _) in verdict_cache.items()
                          if confirmed)
    print()
    print(f"{total_confirmed}/{total_hits} hit(s) confirmed as real bounds checks.")
    if total_confirmed < total_hits:
        print(f"{total_hits - total_confirmed} hit(s) filtered out - these "
              f"matched your target_index/target_bound by value but their "
              f"jump doesn't lead to panic_bounds_check (e.g. a loop's own "
              f"range comparison).")
    print("Use the CONFIRMED rows' cmp_va + hit_index directly as your "
          "checks-file input - access_va still needs the heuristic from "
          "test_access_heuristic.py / patcher.py, this script only answers "
          "'is this really a bounds check'.")


if __name__ == '__main__':
    main()