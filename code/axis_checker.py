"""axis_checker.py - run the seven axes over one cmp address and decide a
verdict.

axes, in evaluation order:
    0 SINK_INTEGRITY        panic_bounds_check bytes still match the pattern
    1 PANIC_TARGET          a branch of the jump still reaches panic_bounds_check
    2 BRANCH_COUPLED        the cmp is still followed by a conditional jump
    3 FLAG_INTEGRITY        nothing between them corrupts the flags
    4 UNSIGNED_CONDITION    the jump is still an unsigned comparison
    5 REGISTER_CONSISTENCY  the cmp register still indexes the memory access
    6 STRIDE_CONTAINED      scale * bound still fits the allocation or frame

verdicts, highest priority first:
    SINK_CORRUPTED, TARGET_HIJACKED, JUMP_MODIFIED, FLAG_CORRUPTED,
    WRONG_CONDITION, WRONG_REGISTER, STRIDE_VIOLATED
and VALID when every axis passes. UNRESOLVABLE when nothing can be determined.
"""

from __future__ import annotations

import json
import re
import struct
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

import r2pipe

from panic_locator import PanicLocator


DISASM_LOG_PATH = Path(__file__).resolve().parent / 'disasm_log.txt'

_CURRENT_BINARY_PATH = ''  # set once in main(), read by log_disasm calls in check_address


def log_disasm(source: str, binary: str, label: str, addr, mnem: str, ops: str):
    """Append one line recording what an instruction was decoded as, so
    separate invocations (patcher vs. axis_checker) can be diffed later
    to confirm they agree on what's at a given offset/address. Same log
    file and line format as patcher.py's log_disasm."""
    with open(DISASM_LOG_PATH, 'a') as f:
        f.write(f"{source}\t{binary}\t{label}\t{hex(addr)}\t{mnem}\t{ops}\n")



def parse_dr_regs(log_path: str, hit_index: int) -> dict[str, int]:
    regs = {}
    in_hit = False
    with open(log_path) as f:
        for line in f:
            line = line.rstrip()
            m = re.search(r'\[#(\d+)\]', line)
            if m:
                in_hit = (int(m.group(1)) == hit_index)
                if in_hit:
                    regs = {}
                continue
            if in_hit:
                m = re.match(r'\s+(\w+)\s*=\s*(\d+)', line)
                if m:
                    regs[m.group(1)] = int(m.group(2))
                if line.strip() == '---':
                    break
    return regs


def parse_heap_from_dr_log(log_path: str, hit_index: int) -> dict[int, int]:
    live = {}
    with open(log_path) as f:
        for line in f:
            if re.search(rf'\[#{hit_index}\]', line):
                break
            line = line.strip()
            m = re.search(r'\[heap\] ALLOC \S+ ptr=(0x[0-9a-f]+) bytes=(\d+)', line)
            if m:
                live[int(m.group(1), 16)] = int(m.group(2))
                continue
            m = re.search(r'\[heap\] REALLOC old=(0x[0-9a-f]+) new=(0x[0-9a-f]+) bytes=(\d+)', line)
            if m:
                live.pop(int(m.group(1), 16), None)
                live[int(m.group(2), 16)] = int(m.group(3))
                continue
            m = re.search(r'\[heap\] FREE ptr=(0x[0-9a-f]+)', line)
            if m:
                live.pop(int(m.group(1), 16), None)
    return live


def parse_got_from_dr_log(log_path: str, hit_index: int) -> dict[int, int]:
    """[got] lines for hit #N -> {got_slot_va: resolved_file_off}.

    format: [got] slot=0x<slot> -> 0x<resolved> (+0x<offset>)
    """
    got = {}
    in_hit = False
    with open(log_path) as f:
        for line in f:
            m = re.search(r'\[#(\d+)\]', line)
            if m:
                in_hit = (int(m.group(1)) == hit_index)
                continue
            if in_hit:
                m = re.search(
                    r'\[got\] slot=(0x[0-9a-f]+) -> 0x[0-9a-f]+ \(\+(0x[0-9a-f]+)\)',
                    line)
                if m:
                    slot = int(m.group(1), 16)
                    off  = int(m.group(2), 16)
                    got[slot] = off
    return got



UNSIGNED_JUMPS = {'jb', 'jnae', 'jc', 'jae', 'jnb', 'jnc', 'jbe', 'jna', 'ja', 'jnbe'}
SIGNED_JUMPS   = {'jl', 'jnge', 'jge', 'jnl', 'jle', 'jng', 'jg', 'jnle'}
EQUALITY_JUMPS = {'je', 'jz', 'jne', 'jnz'}
COND_JUMPS     = UNSIGNED_JUMPS | SIGNED_JUMPS | EQUALITY_JUMPS

FLAG_CORRUPTING = {
    'stc', 'clc', 'cmc',
    'add', 'sub', 'imul', 'mul', 'div', 'idiv',
    'and', 'or', 'xor', 'not', 'neg',
    'inc', 'dec',
    'shl', 'shr', 'sar', 'sal', 'rol', 'ror', 'rcl', 'rcr',
    'bsf', 'bsr', 'popcnt',
    'adc', 'sbb',
    'bt', 'bts', 'btr', 'btc',
}

VERDICT_PRIORITY = [
    'SINK_CORRUPTED',
    'TARGET_HIJACKED',
    'JUMP_MODIFIED',
    'FLAG_CORRUPTED',
    'WRONG_CONDITION',
    'WRONG_REGISTER',
    'STRIDE_VIOLATED',
]

AXIS_TO_VERDICT = {
    'SINK_INTEGRITY':       'SINK_CORRUPTED',
    'PANIC_TARGET':         'TARGET_HIJACKED',
    'BRANCH_COUPLED':       'JUMP_MODIFIED',
    'FLAG_INTEGRITY':       'FLAG_CORRUPTED',
    'UNSIGNED_CONDITION':   'WRONG_CONDITION',
    'REGISTER_CONSISTENCY': 'WRONG_REGISTER',
    'STRIDE_CONTAINED':     'STRIDE_VIOLATED',
}


@dataclass
class AxisResult:
    axis: str
    passed: Optional[bool]   # None = skipped
    detail: str = ''

    def status_str(self) -> str:
        if self.passed is True:
            return 'OK  '
        if self.passed is False:
            return 'FAIL'
        return 'SKIP'


@dataclass
class CheckResult:
    addr: int
    verdict: str
    axes: list[AxisResult] = field(default_factory=list)
    disasm_context: list[str] = field(default_factory=list)
    redirect_followup: Optional['CheckResult'] = None

    def summary(self) -> str:
        lines = [f"CHECK @ {hex(self.addr)}  [{self.verdict}]"]
        for ax in self.axes:
            lines.append(f"  [{ax.status_str()}] {ax.axis}: {ax.detail}")
        if self.disasm_context:
            lines.append("  --- context ---")
            for line in self.disasm_context:
                lines.append(f"  {line}")
        if self.redirect_followup is not None:
            lines.append(f"  --- redirect followup: cmp_va was a plain jmp, "
                         f"also analyzed where it leads ---")
            for line in self.redirect_followup.summary().splitlines():
                lines.append(f"  {line}")
        return '\n'.join(lines)

    def to_dict(self) -> dict:
        d = {
            'addr': hex(self.addr),
            'verdict': self.verdict,
            'axes': [{'axis': ax.axis, 'passed': ax.passed, 'detail': ax.detail}
                     for ax in self.axes],
            'disasm_context': self.disasm_context,
        }
        if self.redirect_followup is not None:
            d['redirect_followup'] = self.redirect_followup.to_dict()
        return d


def compute_verdict(axes: list[AxisResult]) -> str:
    """Return highest-priority failure verdict, or VALID if all pass/skip."""
    for verdict in VERDICT_PRIORITY:
        axis_name = next(k for k, v in AXIS_TO_VERDICT.items() if v == verdict)
        ax = next((a for a in axes if a.axis == axis_name), None)
        if ax and ax.passed is False:
            return verdict
    return 'VALID'


# ---------------------------------------------------------------------------
# Address conversion
# ---------------------------------------------------------------------------

def build_elf_segments(data: bytes) -> list[tuple[int,int,int]]:
    if data[:4] != b'\x7fELF':
        raise ValueError("Not ELF")
    endian = '<' if data[5] == 1 else '>'
    e_phoff     = struct.unpack_from(endian+'Q', data, 32)[0]
    e_phentsize = struct.unpack_from(endian+'H', data, 54)[0]
    e_phnum     = struct.unpack_from(endian+'H', data, 56)[0]
    segs = []
    for i in range(e_phnum):
        ph = struct.unpack_from(endian+'IIQQQQQQ', data, e_phoff + i*e_phentsize)
        p_type, _, p_offset, p_vaddr, _, p_filesz, _, _ = ph
        if p_type == 1 and p_filesz > 0:
            segs.append((p_offset, p_vaddr, p_filesz))
    return segs

def runtime_va_to_file(segs, load_base: int, runtime_va: int) -> Optional[int]:
    file_va = runtime_va - load_base
    for seg_off, seg_va, seg_size in segs:
        if seg_va <= file_va < seg_va + seg_size:
            return seg_off + (file_va - seg_va)
    return None

def file_to_va(segs, file_off: int) -> Optional[int]:
    for seg_off, seg_va, seg_size in segs:
        if seg_off <= file_off < seg_off + seg_size:
            return seg_va + (file_off - seg_off)
    return None

def va_to_file(segs, va: int) -> Optional[int]:
    for seg_off, seg_va, seg_size in segs:
        if seg_va <= va < seg_va + seg_size:
            return seg_off + (va - seg_va)
    return None


def parse_relative_relocations(data: bytes) -> dict[int, int]:
    """statically resolve R_X86_64_RELATIVE relocations -> {got_slot_va: resolved_va}.

    read straight from the ELF bytes, so PANIC_TARGET's got fallback works with
    no --dr-log at all - otherwise that path could only ever be filled from
    runtime data, and a purely static run could never reach it.
    """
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
        sh_off = e_shoff + i * e_shentsize
        sh_type = struct.unpack_from(endian + 'I', data, sh_off + 4)[0]
        if sh_type != SHT_RELA:
            continue
        sh_offset = struct.unpack_from(endian + 'Q', data, sh_off + 24)[0]
        sh_size   = struct.unpack_from(endian + 'Q', data, sh_off + 32)[0]

        for j in range(sh_size // RELA_ENTSIZE):
            entry_off = sh_offset + j * RELA_ENTSIZE
            r_offset = struct.unpack_from(endian + 'Q', data, entry_off)[0]
            r_info   = struct.unpack_from(endian + 'Q', data, entry_off + 8)[0]
            r_addend = struct.unpack_from(endian + 'q', data, entry_off + 16)[0]
            if (r_info & 0xffffffff) == R_X86_64_RELATIVE:
                relocations[r_offset] = r_addend

    return relocations



def r2_disasm(r2, va: int, n_insns: int) -> list[dict]:
    raw = r2.cmdj(f'pdj {n_insns} @ {hex(va)}')
    if not raw:
        return []
    result = []
    for i in raw:
        if i.get('type') == 'ill' or i.get('disasm') == 'invalid':
            continue
        addr = i.get('addr', i.get('offset'))
        if addr is None:
            print(f"[FATAL] r2_disasm: instruction has neither 'addr' nor 'offset' key @ query va={hex(va)}")
            print(f"[FATAL] full raw instruction dict: {i!r}")
            print(f"[FATAL] full raw response for this query: {raw!r}")
            sys.exit(1)
        disasm = i.get('disasm', '')
        parts  = disasm.split(None, 1)
        mnem   = parts[0].lower() if parts else ''
        ops    = parts[1] if len(parts) > 1 else ''
        result.append({
            'va':       addr,
            'mnem':     mnem,
            'operands': ops,
            'length':   i.get('size', 1),
            'jump':     i.get('jump'),
            # r2's resolved memory operand address, e.g. the GOT slot of
            # `mov rax, qword [rip + X]`. needed because r2 sometimes prints a
            # reloc name in place of the address in the disasm text.
            'ptr':      i.get('ptr'),
        })
    return result

def r2_disasm_back(r2, va: int, n_insns: int) -> list[dict]:
    raw = r2.cmdj(f'pdj -{n_insns} @ {hex(va)}')
    if not raw:
        return []
    result = []
    for i in raw:
        if i.get('type') == 'ill' or i.get('disasm') == 'invalid':
            continue
        addr = i.get('addr', i.get('offset'))
        if addr is None:
            print(f"[FATAL] r2_disasm_back: instruction has neither 'addr' nor 'offset' key @ query va={hex(va)}")
            print(f"[FATAL] full raw instruction dict: {i!r}")
            print(f"[FATAL] full raw response for this query: {raw!r}")
            sys.exit(1)
        disasm = i.get('disasm', '')
        parts  = disasm.split(None, 1)
        mnem   = parts[0].lower() if parts else ''
        ops    = parts[1] if len(parts) > 1 else ''
        result.append({
            'va':       addr,
            'mnem':     mnem,
            'operands': ops,
            'length':   i.get('size', 1),
            'jump':     i.get('jump'),
        })
    return result


def _follow_jumps(r2, start_va: int, max_hops: int = 5, max_insns: int = 20) -> list[dict]:
    result  = []
    current = start_va
    hops    = 0
    visited = set()
    while hops <= max_hops:
        if current in visited:
            break
        visited.add(current)
        insns = r2_disasm(r2, current, max_insns)
        if not insns:
            break
        for insn in insns:
            result.append(insn)
            mnem = insn['mnem']
            if mnem in COND_JUMPS:
                return result
            # A new cmp/test/sub would overwrite flags - stop here
            if mnem in ('cmp', 'test', 'sub') and len(result) > 1:
                return result
            if mnem == 'jmp':
                target = insn['jump']
                if target is None:
                    return result
                fall_through = insn['va'] + insn['length']
                if abs(target - fall_through) <= 6:
                    return result
                current = target
                hops += 1
                break
            if mnem in ('ret', 'call', 'int3'):
                return result
        else:
            break
    return result


def _find_jump(insns: list[dict]) -> Optional[dict]:
    """Find first conditional jump in instruction list."""
    for insn in insns[1:]:
        if insn['mnem'] in COND_JUMPS:
            return insn
    return None



def verify_panic_pattern(data: bytes, panic_file_off: int, pattern_hex: str) -> bool:
    i, off = 0, panic_file_off
    while i < len(pattern_hex):
        if pattern_hex[i:i+2] == '??':
            i += 2; off += 1; continue
        if off >= len(data) or data[off] != int(pattern_hex[i:i+2], 16):
            return False
        i += 2; off += 1
    return True


def axis_sink_integrity(binary_data: Optional[bytes],
                        panic_file_off: Optional[int],
                        panic_pattern: Optional[str]) -> AxisResult:
    """Axis 0: panic_bounds_check bytes match the known pattern."""
    if binary_data is None or panic_file_off is None or panic_pattern is None:
        return AxisResult('SINK_INTEGRITY', None, 'skipped - pattern or offset unavailable')
    ok = verify_panic_pattern(binary_data, panic_file_off, panic_pattern)
    return AxisResult('SINK_INTEGRITY', ok,
        'panic_bounds_check pattern matches' if ok
        else 'panic_bounds_check bytes mismatch - sink may be corrupted')


def _resolve_one_jmp_hop(r2, t: int) -> int:
    """if t is itself a bare jmp, return its destination, else t. one hop only.

    purely additive: a target whose first instruction is a jmp could never have
    matched the call-based scans in axis_panic_target anyway (a jmp is not a
    call), so nothing that passes today can change.
    """
    insn = r2_disasm(r2, t, 1)
    if insn and insn[0]['mnem'] == 'jmp' and insn[0]['jump'] is not None:
        return insn[0]['jump']
    return t


def axis_panic_target(r2, insns_fwd: list[dict],
                      panic_va: Optional[int],
                      panic_file_off: int = None,
                      got_resolutions: dict = None,
                      access_va: Optional[int] = None) -> AxisResult:
    """Axis 1: one branch of the conditional jump leads to panic_bounds_check."""
    if panic_va is None:
        return AxisResult('PANIC_TARGET', None, 'skipped - panic VA unavailable')
    jump_insn = _find_jump(insns_fwd)
    if jump_insn is None:
        return AxisResult('PANIC_TARGET', None, 'skipped - no conditional jump found')

    raw_targets = set()
    if jump_insn['jump'] is not None:
        raw_targets.add(jump_insn['jump'])
    raw_targets.add(jump_insn['va'] + jump_insn['length'])

    # follow bare jmp hops only when the destination is before access_va. a cave
    # that jumps back into the normal path must not be followed - scanning it
    # would find the real panic and falsely pass the no_sink variants.
    all_targets = set()
    for t in raw_targets:
        resolved = _resolve_one_jmp_hop(r2, t)
        if access_va is not None and resolved >= access_va:
            all_targets.add(t)  # keep original, don't follow the hop
        else:
            all_targets.add(resolved)

    fall_through_va = jump_insn['va'] + jump_insn['length']

    print(f"[DBG] PANIC_TARGET: panic_va={hex(panic_va)} access_va={hex(access_va) if access_va else None}")
    print(f"[DBG] PANIC_TARGET: jump={jump_insn['mnem']} @ {hex(jump_insn['va'])} "
          f"raw_targets={[hex(t) for t in raw_targets]} resolved_targets={[hex(t) for t in all_targets]}")

    if panic_va in all_targets:
        return AxisResult('PANIC_TARGET', True,
                          f"jump -> panic_bounds_check @ {hex(panic_va)}")

    for t in all_targets:
        is_fallthrough = (t == fall_through_va)
        # the fall-through is the normal path, not the panic path
        if is_fallthrough and access_va is not None and t >= access_va:
            print(f"[DBG] PANIC_TARGET: skipping fall-through {hex(t)} >= access_va {hex(access_va)}")
            continue
        deeper = r2_disasm(r2, t, 5)
        print(f"[DBG] PANIC_TARGET: scanning target {hex(t)}: {[(hex(i['va']), i['mnem']) for i in deeper]}")
        for insn in deeper:
            # Only sentinel-gate fall-through scans. The taken branch leads
            # to panic (or a cave) and can be anywhere in the binary.
            if is_fallthrough and access_va is not None and insn['va'] >= access_va:
                print(f"[DBG] PANIC_TARGET: stopping fall-through scan at {hex(insn['va'])} >= access_va {hex(access_va)}")
                break
            if insn['mnem'] == 'call' and insn['jump'] == panic_va:
                return AxisResult('PANIC_TARGET', True,
                                  f"jump -> {hex(t)} -> call panic @ {hex(panic_va)}")

    if got_resolutions and panic_va is not None:
        for t in all_targets:
            is_fallthrough = (t == fall_through_va)
            print(f"[DBG] PANIC_TARGET: GOT fallback - target={hex(t)}")
            # Same sentinel: skip fall-through on or past access, never skip taken branch
            if is_fallthrough and access_va is not None and t >= access_va:
                print(f"[DBG] PANIC_TARGET: GOT scan skipped - fall-through {hex(t)} >= access_va {hex(access_va)}")
                continue
            deeper = r2_disasm(r2, t, 16)
            print(f"[DBG] PANIC_TARGET: GOT scan of target {hex(t)}: "
                  f"{[(hex(i['va']), i['mnem'], i['operands'][:30]) for i in deeper]}")
            for idx, insn in enumerate(deeper):
                # Only sentinel-gate fall-through mid-scan
                if is_fallthrough and access_va is not None and insn['va'] >= access_va:
                    print(f"[DBG] PANIC_TARGET: GOT scan stopped at {hex(insn['va'])} >= access_va")
                    break
                # direct calls were handled by the scan above
                is_direct = insn.get('jump') is not None and '[' not in insn['operands']
                if insn['mnem'] != 'call' or is_direct:
                    continue
                resolved, how = resolve_indirect_call(insn, deeper[:idx], got_resolutions)
                print(f"[DBG] PANIC_TARGET: indirect call @ {hex(insn['va'])} "
                      f"'{insn['operands']}' via {how} -> "
                      f"{hex(resolved) if resolved else None} panic={hex(panic_va)}")
                if resolved == panic_va:
                    return AxisResult('PANIC_TARGET', True,
                        f"jump -> {hex(t)} -> call @ {hex(insn['va'])} via {how} "
                        f"resolved to panic @ {hex(panic_va)}")
                # last resort: r2's own resolved jump field
                if insn.get('jump') == panic_va:
                    return AxisResult('PANIC_TARGET', True,
                        f"jump -> {hex(t)} -> indirect call @ "
                        f"{hex(insn['va'])} resolved via r2 to panic @ {hex(panic_va)}")

    return AxisResult('PANIC_TARGET', False,
        f"neither branch leads to panic @ {hex(panic_va)} "
        f"(targets: {[hex(t) for t in all_targets]})")
def axis_branch_coupled(insns_fwd: list[dict]) -> AxisResult:
    """Axis 2: cmp is followed by a conditional jump."""
    jump_insn = _find_jump(insns_fwd)
    if jump_insn:
        return AxisResult('BRANCH_COUPLED', True,
                          f"found {jump_insn['mnem']} @ {hex(jump_insn['va'])}")
    return AxisResult('BRANCH_COUPLED', False, "no conditional jump found after cmp")


def axis_flag_integrity(insns_fwd: list[dict]) -> tuple[AxisResult, Optional[dict]]:
    """Axis 3: no flag-corrupting instruction between cmp and conditional jump."""
    WINDOW = 4
    for insn in insns_fwd[1:WINDOW+1]:
        if insn['mnem'] in COND_JUMPS:
            return AxisResult('FLAG_INTEGRITY', True,
                              f"no corruption before {insn['mnem']}"), insn
        if insn['mnem'] in FLAG_CORRUPTING:
            detail = f"flag-corrupting '{insn['mnem']}' @ {hex(insn['va'])} before jump"
            idx = insns_fwd.index(insn)
            for j in insns_fwd[idx+1:WINDOW+1]:
                if j['mnem'] in COND_JUMPS:
                    return AxisResult('FLAG_INTEGRITY', False, detail), j
            return AxisResult('FLAG_INTEGRITY', False, detail), None
    jump_insn = _find_jump(insns_fwd)
    if jump_insn is None:
        return AxisResult('FLAG_INTEGRITY', None, 'skipped - no conditional jump found'), None
    return AxisResult('FLAG_INTEGRITY', True,
                      f"no corruption before {jump_insn['mnem']}"), jump_insn


def axis_unsigned_condition(jump_insn: Optional[dict]) -> AxisResult:
    """Axis 4: conditional jump must be unsigned."""
    if jump_insn is None:
        return AxisResult('UNSIGNED_CONDITION', None, 'skipped - no jump instruction available')
    mnem = jump_insn['mnem']
    if mnem in UNSIGNED_JUMPS:
        return AxisResult('UNSIGNED_CONDITION', True, f"{mnem} is unsigned")
    if mnem in SIGNED_JUMPS:
        return AxisResult('UNSIGNED_CONDITION', False,
                          f"{mnem} is signed - should be unsigned")
    return AxisResult('UNSIGNED_CONDITION', None, f"unknown jump type: {mnem}")


# every gpr spelling mapped to one canonical name, so edi/di/dil and rdi count
# as the same register for def-use tracking.
_REG_ALIASES = {}
for canon, variants in [
    ('rax', ['rax', 'eax', 'ax', 'al', 'ah']),
    ('rbx', ['rbx', 'ebx', 'bx', 'bl', 'bh']),
    ('rcx', ['rcx', 'ecx', 'cx', 'cl', 'ch']),
    ('rdx', ['rdx', 'edx', 'dx', 'dl', 'dh']),
    ('rsi', ['rsi', 'esi', 'si', 'sil']),
    ('rdi', ['rdi', 'edi', 'di', 'dil']),
    ('rbp', ['rbp', 'ebp', 'bp', 'bpl']),
    ('rsp', ['rsp', 'esp', 'sp', 'spl']),
] + [(f'r{n}', [f'r{n}', f'r{n}d', f'r{n}w', f'r{n}b']) for n in range(8, 16)]:
    for v in variants:
        _REG_ALIASES[v] = canon

_REG_PATTERN = re.compile(r'\b(' + '|'.join(sorted(_REG_ALIASES, key=len, reverse=True)) + r')\b')


def extract_registers(op_str: str) -> set[str]:
    """Every register mentioned in an operand string, normalized to canonical 64-bit names."""
    return {_REG_ALIASES[m.group(1)] for m in _REG_PATTERN.finditer(op_str.lower())}


# ---------------------------------------------------------------------------
# Indirect call resolution (shared with confirm_checks.py)
# ---------------------------------------------------------------------------

# instructions whose first operand is read, not written
_NON_WRITING = {'cmp', 'test', 'push', 'bt'}
# instructions that write registers they don't name as the first operand
_IMPLICIT_CLOBBERS = {
    'mul', 'imul', 'div', 'idiv', 'cqo', 'cdq', 'cwd', 'cdqe', 'cpuid',
    'rdtsc', 'rdtscp', 'syscall', 'xchg', 'cmpxchg', 'xadd',
    'lodsb', 'lodsw', 'lodsd', 'lodsq', 'pop', 'leave',
}


def _mem_operand_va(insn: dict) -> Optional[int]:
    """Address of an instruction's [memory] operand: rip-relative, absolute,
    or r2's own resolved `ptr` when the text shows a reloc name instead."""
    ops = insn['operands'].lower()
    m = re.search(r'\[rip\s*([+-])\s*(0x[0-9a-f]+)\]', ops)
    if m:
        off = int(m.group(2), 16)
        return insn['va'] + insn['length'] + (off if m.group(1) == '+' else -off)
    m = re.search(r'\[(0x[0-9a-f]+)\]', ops)
    if m:
        return int(m.group(1), 16)
    return insn.get('ptr')


def resolve_indirect_call(call_insn: dict, prior_insns: list[dict],
                          got_resolutions: dict) -> tuple[Optional[int], str]:
    """Where an indirect call goes, or (None, reason) if it can't be pinned down.

    call qword [slot]  -> the slot's GOT resolution.
    call reg           -> the most recent write to reg in prior_insns (the
                          straight-line code before the call, oldest first)
                          must be `mov reg, [slot]` (GOT resolution) or
                          `lea reg, [addr]` (addr itself). anything else that
                          writes reg first, or a jmp/call/ret/conditional jump
                          in between, leaves it unresolved.
    """
    ops = call_insn['operands'].strip().lower()
    if '[' in ops:
        slot = _mem_operand_va(call_insn)
        if slot is None:
            return None, f"cannot read slot of '{ops}'"
        return got_resolutions.get(slot), f"GOT[{hex(slot)}]"

    reg = _REG_ALIASES.get(ops)
    if reg is None:
        return None, f"unsupported call operand '{ops}'"

    for prev in reversed(prior_insns):
        mnem = prev['mnem']
        if mnem in ('jmp', 'call', 'ret') or mnem in COND_JUMPS:
            return None, f"left straight-line code at {mnem} @ {hex(prev['va'])}"
        if mnem in _IMPLICIT_CLOBBERS:
            return None, f"{reg} possibly clobbered by {mnem} @ {hex(prev['va'])}"
        dst = prev['operands'].split(',', 1)[0]
        if mnem in _NON_WRITING or '[' in dst or reg not in extract_registers(dst):
            continue
        # prev is the last write to reg
        if mnem == 'mov' and ',' in prev['operands'] and '[' in prev['operands'].split(',', 1)[1]:
            slot = _mem_operand_va(prev)
            if slot is None:
                return None, f"cannot read slot of '{prev['operands']}'"
            return got_resolutions.get(slot), \
                f"{reg} <- GOT[{hex(slot)}] @ {hex(prev['va'])}"
        if mnem == 'lea':
            addr = _mem_operand_va(prev)
            return addr, f"{reg} <- lea {hex(addr) if addr else '?'} @ {hex(prev['va'])}"
        return None, f"{reg} last written by '{mnem} {prev['operands']}' @ {hex(prev['va'])}"
    return None, f"no load of {reg} before the call in the scanned code"


def extract_bracket_operand(op_str: str) -> Optional[str]:
    """Return the substring inside [...] (the memory operand), or None if there isn't one."""
    start = op_str.find('[')
    if start == -1:
        return None
    end = op_str.find(']', start)
    if end == -1:
        return None
    return op_str[start:end + 1]


PROPAGATING_MNEMS = ('mov', 'lea', 'add', 'sub', 'movzx', 'movsx')


def _stack_slot(mem_operand: Optional[str]) -> Optional[str]:
    """A canonical key for a plain stack slot like [rsp + 0x28] or [rbp - 8],
    or None if the operand is anything else (indexed, non-stack base, ...)."""
    if mem_operand is None:
        return None
    regs = extract_registers(mem_operand)
    if len(regs) != 1 or not regs <= {'rsp', 'rbp'}:
        return None
    return re.sub(r'\s+', '', mem_operand.lower())


# instructions that move rsp, after which rsp-relative slot keys no longer
# name the same memory
_RSP_MOVERS = ('push', 'pop', 'call', 'ret', 'enter', 'leave')


def trace_index_access(checked_regs: set[str], cmp_va: int,
                       insns_after: list[dict],
                       insns_before: Optional[list[dict]] = None,
                       skip_vas: Optional[set[int]] = None
                       ) -> tuple[Optional[dict], set[str]]:
    """
    find the first memory access, in insns_after (the straight-line code after
    the cmp), indexed by a register holding the checked value. returns
    (access_insn, the registers that matched), or (None, set()).

    shared by Register Consistency and the access finder in
    test_access_heuristic.py, so both follow the value the same way.

    what counts as holding the checked value:
      - width aliases (edi vs rdi are the same register)
      - a register written from a related one: `mov rax, rdi; shl rax, 4;
        mov rbx, [rcx + rax + 8]` accesses through rax, which still counts
      - a stack slot holding the checked value, and any register later loaded
        from it. at o0 rustc keeps the index in a slot and reloads it: `mov rax,
        [rsp+0x28]; cmp rax, 0xa; ...; mov rsi, [rsp+0x28]; lea rax, [rsp +
        rsi*8]`. the slot is related if the checked register was loaded from it
        right before the cmp (insns_before, oldest first, trusted only if it
        ends exactly at cmp_va) or stored to it after.

    and what stops counting:
      - a related register overwritten by mov/lea/movzx/movsx from unrelated
        sources
      - a related slot overwritten by an unrelated store; all rsp-relative
        slots once rsp moves (push/pop/call/...)

    a store to memory is not a register write: `mov [rsp + 8], rax` must not
    make rsp related.

    skip_vas: accesses already attributed to another check, passed over.
    """
    skip_vas = skip_vas or set()
    related = set(checked_regs)
    related_slots: set[str] = set()

    if insns_before and 'length' in insns_before[-1] \
            and insns_before[-1]['va'] + insns_before[-1]['length'] == cmp_va:
        for prev in reversed(insns_before):
            if prev['mnem'] in _RSP_MOVERS or prev['mnem'] in COND_JUMPS or prev['mnem'] == 'jmp':
                break
            parts = prev['operands'].split(',', 1)
            if len(parts) != 2 or '[' in parts[0]:
                continue
            if not extract_registers(parts[0]) & checked_regs:
                continue
            # last write to the checked register before the cmp
            if prev['mnem'] in ('mov', 'movzx', 'movsx'):
                slot = _stack_slot(extract_bracket_operand(parts[1]))
                if slot:
                    related_slots.add(slot)
            break

    for insn in insns_after:
        mnem = insn['mnem']
        ops = insn['operands']

        if mnem in ('ret', 'ret_far', 'retn'):
            break
        # a memory operand in a cmp/test is a second comparison, not the guarded
        # access. counting it would let an unrelated later cmp pass.
        if mnem in ('cmp', 'test'):
            continue

        mem_operand = extract_bracket_operand(ops)
        if mem_operand is not None and insn['va'] not in skip_vas:
            mem_regs = extract_registers(mem_operand)
            # a bare stack slot is a variable, not an indexed access
            if _stack_slot(mem_operand) is None and mem_regs & related:
                return insn, mem_regs & related

        if mnem in _RSP_MOVERS:
            related_slots = {sl for sl in related_slots if 'rsp' not in sl}

        parts = ops.split(',', 1)
        if len(parts) != 2:
            continue
        dst_text, src_text = parts

        # store: mov [slot], reg
        if '[' in dst_text:
            slot = _stack_slot(extract_bracket_operand(dst_text))
            if slot and mnem == 'mov':
                if extract_registers(src_text) & related:
                    related_slots.add(slot)
                else:
                    related_slots.discard(slot)
            continue

        dest_regs = extract_registers(dst_text)
        src_slot = _stack_slot(extract_bracket_operand(src_text))
        if src_slot is not None:
            src_related = src_slot in related_slots
        else:
            src_related = bool(extract_registers(src_text) & related)

        if mnem in PROPAGATING_MNEMS:
            if src_related:
                related |= dest_regs
            elif mnem in ('mov', 'lea', 'movzx', 'movsx'):
                # dest fully overwritten from unrelated sources
                related -= dest_regs

    return None, set()


def axis_register_consistency(cmp_insn: Optional[dict],
                               insns_linear: list[dict],
                               insns_before: Optional[list[dict]] = None) -> AxisResult:
    """
    axis 5: the register used in the cmp, or a value derived from it, indexes a
    memory access after the cmp. see trace_index_access for what "derived"
    covers.
    """
    if cmp_insn is None:
        return AxisResult('REGISTER_CONSISTENCY', None,
                          'skipped - cmp instruction not identified')

    checked_regs = extract_registers(cmp_insn['operands'])
    if not checked_regs:
        return AxisResult('REGISTER_CONSISTENCY', False,
                          f"cannot parse register from: {cmp_insn['operands']}")

    insn, hit = trace_index_access(checked_regs, cmp_insn['va'],
                                   insns_linear[1:], insns_before)
    if insn is not None:
        return AxisResult('REGISTER_CONSISTENCY', True,
            f"{'/'.join(sorted(hit))} (checked: {'/'.join(sorted(checked_regs))}) "
            f"used in '{insn['mnem']} {insn['operands']}' @ {hex(insn['va'])}")

    checked_str = '/'.join(sorted(checked_regs))
    return AxisResult('REGISTER_CONSISTENCY', False,
                      f"{checked_str} not found (directly or via propagation) "
                      f"in nearby memory accesses after cmp")


def find_frame_setup_backward(data: bytes, file_off: int, seg_off: int,
                               cs, window: int = 4096):
    """
    find the function's `sub rsp, N` by scanning back a bounded window from
    file_off, instead of forward from the start of the segment.

    segment-start scanning misaligns anywhere in a long stretch of unrelated
    code, and one early bad byte cascades - including a stray 0xc3 that looks
    like a ret and resets frame tracking before the real function starts.

    instead every candidate start in the window is disassembled forward, and only
    one whose stream lands exactly on file_off is trusted (the self-alignment
    check real disassemblers use without symbols). among those, prefer one
    preceded by a ret, else the earliest.
    """
    search_start = max(seg_off, file_off - window)

    aligned_candidates = []  # (start, trimmed_insns)
    for start in range(search_start, file_off):
        chunk = data[start: file_off + 16]
        insns = list(cs.disasm(chunk, start))
        if any(insn.address + insn.size == file_off for insn in insns):
            trimmed = [i for i in insns if i.address < file_off]
            aligned_candidates.append((start, trimmed))

    if not aligned_candidates:
        return None, None

    # prefer a candidate sitting just after a ret - a real function boundary
    def has_leading_ret(start, trimmed):
        pre_chunk = data[max(seg_off, start - 16): start]
        pre_insns = list(cs.disasm(pre_chunk, max(seg_off, start - 16)))
        return bool(pre_insns) and pre_insns[-1].mnemonic == 'ret'

    boundary_candidates = [c for c in aligned_candidates if has_leading_ret(*c)]
    chosen = min(boundary_candidates or aligned_candidates, key=lambda c: c[0])
    _, trimmed_insns = chosen

    last_sub_rsp = None
    last_sub_rsp_va = None
    for insn in trimmed_insns:
        if insn.mnemonic == 'sub' and insn.op_str.startswith('rsp,'):
            last_sub_rsp = insn.op_str
            last_sub_rsp_va = insn.address
        if insn.mnemonic == 'lea' and insn.op_str.startswith('rsp,') and '-' in insn.op_str:
            last_sub_rsp = insn.op_str
            last_sub_rsp_va = insn.address

    return last_sub_rsp, last_sub_rsp_va


def precompute_frame_sizes(binary_path: str, file_offsets: list[int],
                           segs: list) -> dict[int, Optional[int]]:
    import capstone
    CS = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    CS.detail = False
    data = Path(binary_path).read_bytes()
    result = {}
    for file_off in file_offsets:
        seg = next(((so, sv, ss) for so, sv, ss in segs
                    if so <= file_off < so + ss), None)
        if seg is None:
            result[file_off] = None
            continue
        seg_off, seg_va, seg_size = seg

        last_sub_rsp, last_sub_rsp_off = find_frame_setup_backward(
            data, file_off, seg_off, CS)
        # this returns a file offset; convert to va, since everything below
        # (including va_to_file) works in va units
        last_sub_rsp_va = file_to_va(segs, last_sub_rsp_off) if last_sub_rsp_off is not None else None

        frame_size = None
        if last_sub_rsp:
            imm = last_sub_rsp.split(',', 1)[1].strip()
            try:
                frame_size = int(imm, 16) if imm.startswith('0x') else int(imm)
            except ValueError:
                pass
        if last_sub_rsp_va:
            print(f"    frame @ {hex(last_sub_rsp_va)}: {last_sub_rsp} -> {frame_size}")
            # Scan forward from sub rsp to find matching add rsp and collect all insns
            scan_va = last_sub_rsp_va + 7  # sub rsp is 7 bytes
            add_found = None
            add_va = None
            frame_insns = []
            for insn in CS.disasm(data[va_to_file(segs, scan_va) or 0:
                                       va_to_file(segs, scan_va) + 8000], scan_va):
                frame_insns.append(insn)
                if insn.mnemonic == 'ret':
                    break
                if insn.mnemonic == 'add' and insn.op_str.startswith('rsp,'):
                    add_found = insn.op_str
                    add_va = insn.address
                    break
            
            # Print full frame disassembly if frame was successfully found
            if frame_size is not None:
                print(f"    --- Full frame disassembly [0x{frame_size:x} bytes] ---")
                print(f"    {hex(last_sub_rsp_va)}  sub rsp, {hex(frame_size)}")
                for insn in frame_insns[:200]:  # Limit to first 200 instructions (print only)
                    print(f"    {hex(insn.address)}  {insn.mnemonic} {insn.op_str}")
                    if insn.mnemonic == 'add' and insn.op_str.startswith('rsp,'):
                        break
                print(f"    --- end of frame ---")
            
            if add_found:
                add_imm = add_found.split(',', 1)[1].strip()
                try:
                    add_val = int(add_imm, 16) if add_imm.startswith('0x') else int(add_imm)
                    match = add_val == frame_size
                    print(f"    epilogue @ {hex(add_va)}: {add_found} -> "
                          f"{'MATCH' if match else f'MISMATCH (sub={frame_size} add={add_val})'}")
                except ValueError:
                    print(f"    epilogue: could not parse {add_found}")
            else:
                print(f"    epilogue: no add rsp found before ret")
        result[file_off] = frame_size
    return result


def axis_stride_contained(cmp_insn: Optional[dict], cmp_va: int,
                           insns_fwd: list[dict],
                           frame_size: Optional[int] = None,
                           dr_regs: dict = None,
                           jump_mnem: str = '',
                           alloc_table: dict = None) -> AxisResult:
    """Axis 6: scale * bound fits within the allocation or stack frame."""
    if cmp_insn is None:
        return AxisResult('STRIDE_CONTAINED', None,
                          'skipped - cmp instruction not identified')

    ops = cmp_insn['operands'].lower()
    m = re.search(r'0x([0-9a-f]+)', ops)
    bound = int(m.group(1), 16) if m else None
    if bound is None:
        m = re.search(r',\s*(\d+)$', ops)
        bound = int(m.group(1)) if m else None
    if bound is None and dr_regs:
        m = re.search(r',\s*([a-z0-9]+)$', ops)
        if m:
            bound = dr_regs.get(m.group(1))
    if bound is None:
        return AxisResult('STRIDE_CONTAINED', None,
                          'skipped - no bound available (cmp reg,reg without DR log)')
    if jump_mnem in ('ja', 'jnbe'):
        bound += 1

    scale = None
    access_va = None
    ops_lower = ''
    
    # Find scale first: look for explicit scaling (scale*...)
    for insn in insns_fwd[1:]:
        m = re.search(r'\*(0x[0-9a-fA-F]+|\d+)', insn['operands'])
        if m:
            raw = m.group(1)
            s = int(raw, 16) if raw.startswith('0x') else int(raw)
            if s > 0:
                scale = s
                access_va = insn['va']
                break
    
    # If no explicit scale found, look for unscaled (scale=1) indexed access
    # Must have: cmp register in a memory index position (between [ and ])
    if scale is None:
        reg_match = re.search(r'\b(r[a-z0-9]+|e[a-z]+)\b', cmp_insn['operands'].lower())
        if reg_match:
            reg = reg_match.group(1)
            for insn in insns_fwd[1:]:
                # Look for the cmp register used as an index within [...] 
                ops_lower = insn['operands'].lower()
                if '[' in ops_lower and '*' not in ops_lower:
                    # Check if cmp_reg appears inside brackets as an index (e.g., [base + reg] or [reg + ...])
                    # This matches [rax + rcx] or [rcx + ...] patterns
                    if re.search(rf'\[\s*[a-z0-9]+\s*\+\s*{reg}\b', ops_lower) or \
                       re.search(rf'\[\s*{reg}\s*\+', ops_lower):
                        # Found: cmp register is used as an index in memory access
                        scale = 1
                        access_va = insn['va']
                        break

    if scale is None:
        return AxisResult('STRIDE_CONTAINED', None,
                          'skipped - no indexed access found after cmp')

    total = scale * bound
    access_insn = next((i for i in insns_fwd[1:] if i['va'] == access_va), None)
    
    # is the base of [...] rsp or rbp? only the base counts - [rax + rcx] with
    # rcx loaded from the stack is not a stack access
    is_stack = False
    if access_insn:
        ops_lower = access_insn['operands'].lower()
        # Look for [rsp...] or [rbp...] patterns - the base must be rsp or rbp
        base_m = re.search(r'\[([a-z0-9]+)', ops_lower)
        if base_m:
            base_reg = base_m.group(1)
            is_stack = base_reg in ('rsp', 'rbp')
            print(f"[DBG] STRIDE: access_insn @ {hex(access_insn['va'])}: {access_insn['operands']}")
            print(f"[DBG] STRIDE: base_reg={base_reg}, is_stack={is_stack}")
        else:
            print(f"[DBG] STRIDE: access_insn @ {hex(access_insn['va'])}: {access_insn['operands']} - NO BASE REG FOUND")
    else:
        print(f"[DBG] STRIDE: no access_insn found at va={hex(access_va) if access_va else 'None'}")

    if not is_stack:
        valid_scales = {1, 2, 4, 8}
        if scale not in valid_scales:
            return AxisResult('STRIDE_CONTAINED', False,
                              f"scale={scale} not a valid element size")
        if total > 1 << 20:
            return AxisResult('STRIDE_CONTAINED', False,
                              f"scale={scale} * bound={bound} = {total} exceeds 1MB")
        if alloc_table and dr_regs and access_insn:
            base_m = re.search(r'\[([a-z0-9]+)', access_insn['operands'].lower())
            if base_m:
                base_reg = base_m.group(1)
                base_ptr = dr_regs.get(base_reg)
                if base_ptr and base_ptr in alloc_table:
                    alloc_size = alloc_table[base_ptr]
                    cmp_regs = re.findall(r'\b(r[a-z0-9]+|e[a-z]+)\b',
                                          cmp_insn['operands'].lower())
                    cmp_vals = [dr_regs[r] for r in cmp_regs if r in dr_regs]
                    if cmp_vals:
                        real_bound = min(cmp_vals)
                        max_reach  = real_bound * scale
                        passed     = max_reach <= alloc_size
                        return AxisResult('STRIDE_CONTAINED', passed,
                            f"min_cmp={real_bound} * scale={scale} = {max_reach} "
                            f"{'<=' if passed else '>'} alloc_size={alloc_size} @ {hex(access_va)}")
        return AxisResult('STRIDE_CONTAINED', True,
                          f"scale={scale} * bound={bound} = {total} bytes (heap, scale sane)")

    if frame_size is None:
        return AxisResult('STRIDE_CONTAINED', None,
                          f"skipped - scale={scale}*bound={bound}={total} but frame size unknown")

    base_offset = 0
    if access_insn:
        ops_a = access_insn['operands'].lower()
        if scale == 1:
            disp_m = re.search(r'\+\s*(0x[0-9a-f]+|\d+)\s*\]', ops_a)
            if disp_m:
                raw = disp_m.group(1)
                base_offset = int(raw, 16) if raw.startswith('0x') else int(raw)
        else:
            m = re.search(r'\*(?:0x[0-9a-f]+|\d+)\s*([+-])\s*(0x[0-9a-f]+|\d+)', ops_a)
            if m:
                raw = m.group(2)
                disp = int(raw, 16) if raw.startswith('0x') else int(raw)
                base_offset = disp if m.group(1) == '+' else -disp
            dst_m = re.match(r'([a-z0-9]+),', ops_a)
            if dst_m:
                dst_reg = dst_m.group(1)
                acc_idx = next((j for j, i in enumerate(insns_fwd)
                                if i['va'] == access_va), None)
                if acc_idx is not None:
                    for follow in insns_fwd[acc_idx+1: acc_idx+4]:
                        fops = follow['operands'].lower()
                        if follow['mnem'] == 'add' and fops.startswith(dst_reg + ','):
                            imm = fops.split(',', 1)[1].strip()
                            try:
                                base_offset += int(imm, 16) if imm.startswith('0x') else int(imm)
                            except ValueError:
                                pass
                            break
                        elif follow['mnem'] == 'sub' and fops.startswith(dst_reg + ','):
                            imm = fops.split(',', 1)[1].strip()
                            try:
                                base_offset -= int(imm, 16) if imm.startswith('0x') else int(imm)
                            except ValueError:
                                pass
                            break
                        elif follow['mnem'] != 'nop':
                            break

    end_offset = base_offset + total
    # only the upper reach is checked against the frame boundary. the lower one
    # is a fixed constant that the bound doesn't move. an inflated bound pushes
    # the upper reach past the top of the locals, which is the tamper this axis
    # exists to catch.
    #
    # where the top of the locals sits depends on the base register:
    #   rbp: rbp points at the top of the locals, which live at negative
    #        offsets, so the limit is 0.
    #   rsp: after `sub rsp, frame_size`, rsp points at the bottom of the
    #        locals, which run from rsp+0 to rsp+frame_size, so the limit is
    #        frame_size. above that are the saved registers and return address.
    # (a push after the prologue moves rsp down and loosens this slightly.)
    limit = frame_size if base_reg == 'rsp' else 0
    limit_desc = f"frame_size={frame_size} (rsp-based)" if base_reg == 'rsp' else "0 (rbp-based)"
    reach_high = max(base_offset, end_offset)
    passed = reach_high <= limit
    if passed:
        return AxisResult('STRIDE_CONTAINED', True,
            f"base={base_offset} + scale={scale}*bound={bound}={total} = {end_offset}, "
            f"max_reach={reach_high} <= {limit_desc} @ {hex(access_va)}")
    return AxisResult('STRIDE_CONTAINED', False,
        f"base={base_offset} + scale={scale}*bound={bound}={total} = {end_offset}, "
        f"max_reach={reach_high} EXCEEDS {limit_desc} (crosses into saved regs/caller frame) @ {hex(access_va)}")



def check_address(r2, file_off: int, segs: list,
                  panic_va: Optional[int],
                  frame_size: Optional[int] = None,
                  dr_regs: dict = None,
                  alloc_table: dict = None,
                  panic_file_off: int = None,
                  panic_pattern: str = None,
                  binary_data: bytes = None,
                  got_resolutions: dict = None,
                  _redirect_depth: int = 0) -> CheckResult:
    """Run all axes for a single cmp address (file offset)."""
    cmp_va = file_to_va(segs, file_off)
    if cmp_va is None:
        return CheckResult(file_off, 'UNRESOLVABLE',
            [AxisResult('ALL', False, "cannot convert file offset to VA")])

    insns_fwd   = _follow_jumps(r2, cmp_va)
    insns_linear = r2_disasm(r2, cmp_va, 15)
    insns_bwd   = r2_disasm_back(r2, cmp_va, 10)

    if not insns_fwd:
        return CheckResult(cmp_va, 'UNRESOLVABLE',
            [AxisResult('ALL', False, "disassembly failed")])

    # Build disasm context
    context = []
    for insn in insns_bwd[-5:]:
        context.append(f"  {hex(insn['va'])}  {insn['mnem']} {insn['operands']}")
    for i, insn in enumerate(r2_disasm(r2, cmp_va, 12)[:11]):
        marker = ">>>" if i == 0 else "   "
        context.append(f"{marker} {hex(insn['va'])}  {insn['mnem']} {insn['operands']}")

    cmp_insn = insns_fwd[0] if insns_fwd[0]['mnem'] in ('cmp', 'test', 'sub') else None
    if cmp_insn is not None:
        log_disasm('axis_checker', _CURRENT_BINARY_PATH, 'cmp',
                   cmp_insn['va'], cmp_insn['mnem'], cmp_insn['operands'])

    # first instruction after the cmp that indexes memory with the cmp register;
    # axis_panic_target uses it to stop following paths back into normal code
    access_va = None
    cmp_insn_tmp = insns_fwd[0] if insns_fwd and insns_fwd[0]['mnem'] in ('cmp','test','sub') else None
    if cmp_insn_tmp:
        reg_m = re.search(r'\b(r[a-z0-9]+|e[a-z]+)\b', cmp_insn_tmp['operands'].lower())
        cmp_reg = reg_m.group(1) if reg_m else None
        for insn in insns_fwd[1:]:
            if '[' in insn['operands']:
                ops_l = insn['operands'].lower()
                if cmp_reg and (re.search(rf'{cmp_reg}\s*\*', ops_l) or
                                re.search(rf'\+\s*{cmp_reg}\b', ops_l)):
                    access_va = insn['va']
                    break
            if insn['mnem'] in COND_JUMPS:
                break
        # not found before the jump, so look on the fall-through path just after
        # it - the usual place for the guarded access
        if access_va is None and cmp_reg:
            jump_candidate = _find_jump(insns_fwd)
            if jump_candidate:
                fall_through_va = jump_candidate['va'] + jump_candidate['length']
                for insn in r2_disasm(r2, fall_through_va, 5):
                    if '[' in insn['operands']:
                        ops_l = insn['operands'].lower()
                        if (re.search(rf'{cmp_reg}\s*\*', ops_l) or
                                re.search(rf'\+\s*{cmp_reg}\b', ops_l)):
                            access_va = insn['va']
                            break    # Run axes in order - each is self-sufficient

    if access_va is not None:
        _access_insn = next((i for i in insns_fwd if i['va'] == access_va), None)
        if _access_insn is None:
            _access_insn = next(iter(r2_disasm(r2, access_va, 1)), None)
        if _access_insn is not None:
            log_disasm('axis_checker', _CURRENT_BINARY_PATH, 'access',
                       access_va, _access_insn['mnem'], _access_insn['operands'])

    ax0 = axis_sink_integrity(binary_data, panic_file_off, panic_pattern)
    ax1 = axis_panic_target(r2, insns_fwd, panic_va,
                            panic_file_off=panic_file_off,
                            got_resolutions=got_resolutions,
                            access_va=access_va)
    ax2 = axis_branch_coupled(insns_fwd)

    # flag_integrity also hands back the jump, for axis 4
    ax3, jump_insn = axis_flag_integrity(insns_fwd)
    ax4 = axis_unsigned_condition(jump_insn)

    ax5 = axis_register_consistency(cmp_insn, insns_linear, insns_bwd)

    # ja/jnbe accept the bound itself, so stride needs to know which
    jump_mnem = jump_insn['mnem'] if jump_insn else ''
    ax6 = axis_stride_contained(cmp_insn, cmp_va, insns_linear,
                                frame_size=frame_size,
                                dr_regs=dr_regs,
                                jump_mnem=jump_mnem,
                                alloc_table=alloc_table)

    axes = [ax0, ax1, ax2, ax3, ax4, ax5, ax6]
    verdict = compute_verdict(axes)

    result = CheckResult(cmp_va, verdict, axes, context)

    # secondary action: everything above is unchanged, and for every variant but
    # a redirect this block never runs.
    #
    # when insns_fwd[0] is a plain jmp, _follow_jumps follows it but then stops at
    # the first cmp it meets, so this call never sees that cmp's own jump. a fresh
    # check rooted at the jmp's target has no leading jmp to trip the guard and
    # sees the redirect's real structure. one hop only; the verdict is attached as
    # extra information, not merged into the primary axes.
    if (_redirect_depth == 0 and insns_fwd[0]['mnem'] == 'jmp'
            and insns_fwd[0].get('jump') is not None):
        target_va = insns_fwd[0]['jump']
        target_file_off = va_to_file(segs, target_va)
        if target_file_off is not None and target_file_off != file_off:
            result.redirect_followup = check_address(
                r2, target_file_off, segs, panic_va, frame_size,
                dr_regs, alloc_table, panic_file_off, panic_pattern,
                binary_data, got_resolutions, _redirect_depth=_redirect_depth + 1)

            # promote only on TARGET_HIJACKED. any other followup verdict leaves
            # the primary verdict alone, and the primary axes stay untouched --
            # redirect_followup itself is the explanation, already in the output.
            if result.redirect_followup.verdict == 'TARGET_HIJACKED':
                result.verdict = 'TARGET_HIJACKED'

    return result



def load_addresses(path: str) -> list[int]:
    addrs = []
    for line in Path(path).read_text().splitlines():
        line = line.strip()
        if not line or line.startswith('#'):
            continue
        try:
            addrs.append(int(line, 16) if line.startswith('0x') else int(line))
        except ValueError:
            print(f"  [WARN] skipping unparseable address: {line}")
    return addrs


def main():
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument('binary')
    parser.add_argument('cmp_addrs_file')
    parser.add_argument('patterns_json')
    parser.add_argument('load_base', nargs='?', default=None)
    parser.add_argument('--dr-log',         default=None)
    parser.add_argument('--hit-index',      default=None, type=int)
    parser.add_argument('--panic-file-off', default=None, type=lambda x: int(x, 16),
                        help='Override panic_bounds_check file offset (hex)')
    parser.add_argument('--json',           action='store_true')
    parser.add_argument('--out',            default=None)
    args = parser.parse_args()

    binary_path   = args.binary
    global _CURRENT_BINARY_PATH
    _CURRENT_BINARY_PATH = binary_path
    addrs_path    = args.cmp_addrs_file
    patterns_path = args.patterns_json
    load_base_arg = int(args.load_base, 16) if args.load_base else None

    data = Path(binary_path).read_bytes()
    segs = build_elf_segments(data)

    # Load addresses before panic locator so they exist in all code paths
    raw_addrs = load_addresses(addrs_path)
    file_offsets = []
    for addr in raw_addrs:
        if load_base_arg is not None:
            fo = runtime_va_to_file(segs, load_base_arg, addr)
            if fo is None:
                print(f"  [WARN] {hex(addr)} could not be converted to file offset")
                continue
            file_offsets.append(fo)
        else:
            file_offsets.append(addr)

    print(f"[INFO] Checking {len(file_offsets)} address(es)\n")

    locator = PanicLocator(binary_path, patterns_path)
    chains  = locator.locate()
    panic_chain = next((c for c in chains if 'panic_bounds_check' in c.functions), None)

    if panic_chain is None:
        if args.panic_file_off:
            print(f"[WARN] Could not locate panic_bounds_check - using override @ {hex(args.panic_file_off)}")
            panic_file_off = args.panic_file_off
            panic_va       = file_to_va(segs, panic_file_off)
            panic_pattern  = None
        else:
            print("[WARN] Could not locate panic_bounds_check - sink corrupted or absent")
            results_out = [
                {'addr': hex(fo), 'verdict': 'SINK_CORRUPTED',
                 'axes': [{'axis': 'SINK_INTEGRITY', 'passed': False,
                            'detail': 'panic_bounds_check could not be located'}],
                 'disasm_context': []}
                for fo in file_offsets
            ]
            output = {
                'binary': binary_path,
                'panic_bounds_check': 'not found',
                'checks': results_out,
                'summary': {'SINK_CORRUPTED': len(file_offsets)}
            }
            if args.out:
                Path(args.out).write_text(json.dumps(output, indent=2))
                print(f"[INFO] Results written to {args.out}")
            if not args.json and not args.out:
                for fo in file_offsets:
                    print(f"CHECK @ {hex(fo)}  [SINK_CORRUPTED]")
                    print("  [FAIL] SINK_INTEGRITY: panic_bounds_check could not be located")
            sys.exit(0)
    else:
        panic_file_off = panic_chain.functions['panic_bounds_check'].addr
        panic_va       = file_to_va(segs, panic_file_off)
        panic_pattern  = None
        try:
            patterns_data = json.loads(Path(patterns_path).read_text())
            for profile in ['o3stripped', 'o2stripped', 'o1stripped', 'o0stripped']:
                pat = patterns_data.get('static', {}).get(profile, {}).get(
                    'panic_bounds_check', {}).get('pattern')
                if pat and verify_panic_pattern(data, panic_file_off, pat):
                    panic_pattern = pat
                    break
        except Exception:
            pass

    print(f"[INFO] panic_bounds_check @ file={hex(panic_file_off)} "
          f"va={hex(panic_va) if panic_va else 'None'}")

    dr_regs = {}
    if args.dr_log and args.hit_index:
        dr_regs = parse_dr_regs(args.dr_log, args.hit_index)
        if dr_regs:
            print(f"[INFO] DR regs loaded from hit #{args.hit_index}")
        else:
            print(f"[WARN] No hit #{args.hit_index} found in DR log")

    alloc_table = {}
    got_resolutions = parse_relative_relocations(data)
    if got_resolutions:
        print(f"[INFO] {len(got_resolutions)} R_X86_64_RELATIVE relocations "
              f"parsed statically from the ELF file (no execution needed)")
    if args.dr_log and args.hit_index:
        alloc_table = parse_heap_from_dr_log(args.dr_log, args.hit_index)
        if alloc_table:
            print(f"[INFO] Heap alloc table: {len(alloc_table)} live allocations "
                  f"at hit #{args.hit_index}")
        dynamic_got = parse_got_from_dr_log(args.dr_log, args.hit_index)
        if dynamic_got:
            got_resolutions = {**got_resolutions, **dynamic_got}
            print(f"[INFO] GOT resolutions: {len(dynamic_got)} dynamic entries "
                  f"at hit #{args.hit_index} merged with static relocations "
                  f"({len(got_resolutions)} total)")

    print("[INFO] Precomputing frame sizes...")
    frame_sizes = precompute_frame_sizes(binary_path, file_offsets, segs)
    for fo, fs in frame_sizes.items():
        print(f"  {hex(fo)} -> frame_size={fs}")

    r2 = r2pipe.open(binary_path, flags=['-2'])
    r2.cmd('aaa')

    results = []
    for fo in file_offsets:
        result = check_address(r2, fo, segs, panic_va,
                               frame_size=frame_sizes.get(fo),
                               dr_regs=dr_regs,
                               alloc_table=alloc_table,
                               panic_file_off=panic_file_off,
                               panic_pattern=panic_pattern,
                               binary_data=data,
                               got_resolutions=got_resolutions)
        results.append(result)
        if not args.json:
            print(result.summary())
            print()

    r2.quit()

    if args.json or args.out:
        output = {
            'binary': binary_path,
            'panic_bounds_check': hex(panic_file_off),
            'checks': [r.to_dict() for r in results],
            'summary': {
                v: sum(1 for r in results if r.verdict == v)
                for v in ('VALID', 'JUMP_MODIFIED', 'TARGET_HIJACKED',
                          'FLAG_CORRUPTED', 'WRONG_CONDITION',
                          'WRONG_REGISTER', 'STRIDE_VIOLATED',
                          'SINK_CORRUPTED', 'UNRESOLVABLE')
            }
        }
        json_str = json.dumps(output, indent=2)
        if args.out:
            Path(args.out).write_text(json_str)
            print(f"[INFO] Results written to {args.out}")
        else:
            print(json_str)


if __name__ == '__main__':
    main()