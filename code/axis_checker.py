# axis_checker.py - run the seven axes over one cmp address and decide a
# verdict.
#
# axes, in evaluation order:
#     0 SINK_INTEGRITY        panic_bounds_check bytes still match the pattern
#     1 PANIC_TARGET          a branch of the jump still reaches panic_bounds_check
#     2 BRANCH_COUPLED        the cmp is still followed by a conditional jump
#     3 FLAG_INTEGRITY        nothing between them corrupts the flags
#     4 UNSIGNED_CONDITION    the jump is still an unsigned comparison
#     5 REGISTER_CONSISTENCY  the cmp register still indexes the memory access
#     6 STRIDE_CONTAINED      scale * bound still fits the allocation or frame
#
# verdicts, highest priority first:
#     SINK_CORRUPTED, TARGET_HIJACKED, JUMP_MODIFIED, FLAG_CORRUPTED,
#     WRONG_CONDITION, WRONG_REGISTER, STRIDE_VIOLATED
# and PASSED when every evaluated axis passes. UNRESOLVABLE when nothing can be determined.

from __future__ import annotations

import bisect
import json
import re
import struct
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

import r2pipe

from panic_locator import PanicLocator
from element_follow import follow as follow_element_access


DISASM_LOG_PATH = Path(__file__).resolve().parent / 'disasm_log.txt'

_CURRENT_BINARY_PATH = ''  # set once in main(), read by log_disassembly calls in check_address


def log_disassembly(source: str, binary: str, label: str, address, mnemonic: str, operands: str):
    # append one line recording what an instruction was decoded as, so
    # separate invocations (patcher vs. axis_checker) can be diffed later
    # to confirm they agree on what's at a given offset/address. same log
    # file and line format as patcher.py's log_disassembly.
    with open(DISASM_LOG_PATH, 'a') as handle:
        handle.write(f"{source}\t{binary}\t{label}\t{hex(address)}\t{mnemonic}\t{operands}\n")



def parse_dr_registers(log_path: str, hit_index: int) -> dict[str, int]:
    registers = {}
    in_hit = False
    with open(log_path) as handle:
        for line in handle:
            line = line.rstrip()
            match = re.search(r'\[#(\d+)\]', line)
            if match:
                in_hit = (int(match.group(1)) == hit_index)
                if in_hit:
                    registers = {}
                continue
            if in_hit:
                match = re.match(r'\s+(\w+)\s*=\s*(\d+)', line)
                if match:
                    registers[match.group(1)] = int(match.group(2))
                if line.strip() == '---':
                    break
    return registers


def parse_heap_from_dr_log(log_path: str, hit_index: int) -> dict[int, int]:
    live = {}
    with open(log_path) as handle:
        for line in handle:
            if re.search(rf'\[#{hit_index}\]', line):
                break
            line = line.strip()
            match = re.search(r'\[heap\] ALLOC \S+ ptr=(0x[0-9a-f]+) bytes=(\d+)', line)
            if match:
                live[int(match.group(1), 16)] = int(match.group(2))
                continue
            match = re.search(r'\[heap\] REALLOC old=(0x[0-9a-f]+) new=(0x[0-9a-f]+) bytes=(\d+)', line)
            if match:
                live.pop(int(match.group(1), 16), None)
                live[int(match.group(2), 16)] = int(match.group(3))
                continue
            match = re.search(r'\[heap\] FREE ptr=(0x[0-9a-f]+)', line)
            if match:
                live.pop(int(match.group(1), 16), None)
    return live


class DrTrace:
    # one dynamorio log for a whole run of the program: every firing of every
    # watched address in order, with the allocations made in between. each check
    # picks its own entries, so one run serves all the checks of a binary.
    def __init__(self, log_path: str):
        self.load_base = 0
        self.events = []  # ('alloc', ptr, size) / ('free', ptr) / ('hit', static_va, registers)
        registers = None
        with open(log_path, errors='replace') as handle:
            for line in handle:
                match = re.match(r'load_base=(0x[0-9a-fA-F]+)', line)
                if match:
                    self.load_base = int(match.group(1), 16)
                    continue
                match = re.search(r'\[#\d+\] hit at (0x[0-9a-fA-F]+)', line)
                if match:
                    registers = {}
                    self.events.append(('hit', int(match.group(1), 16) - self.load_base, registers))
                    continue
                if registers is not None:
                    match = re.match(r'\s+(\w+)\s*=\s*(\d+)', line)
                    if match:
                        registers[match.group(1)] = int(match.group(2))
                        continue
                    if line.strip() == '---':
                        registers = None
                        continue
                match = re.search(r'\[heap\] ALLOC \S+ ptr=(0x[0-9a-f]+) bytes=(\d+)', line)
                if match:
                    self.events.append(('alloc', int(match.group(1), 16), int(match.group(2))))
                    continue
                match = re.search(r'\[heap\] REALLOC old=(0x[0-9a-f]+) new=(0x[0-9a-f]+) bytes=(\d+)', line)
                if match:
                    self.events.append(('free', int(match.group(1), 16)))
                    self.events.append(('alloc', int(match.group(2), 16), int(match.group(3))))
                    continue
                match = re.search(r'\[heap\] FREE ptr=(0x[0-9a-f]+)', line)
                if match:
                    self.events.append(('free', int(match.group(1), 16)))

    def pairs(self, cmp_va: int, access_va: int, limit: int = 500):
        # every firing of the cmp followed by the access before the cmp fires again,
        # in order: (cmp registers, access registers, allocations live at the access
        # as {start: size}). the dict is the live one: use it before the next pair.
        blocks, open_cmp, count = {}, None, 0
        for event in self.events:
            if event[0] == 'alloc':
                blocks[event[1]] = event[2]
            elif event[0] == 'free':
                blocks.pop(event[1], None)
            elif event[1] == cmp_va:
                open_cmp = event[2]
            elif event[1] == access_va and open_cmp is not None:
                yield open_cmp, event[2], blocks
                open_cmp = None
                count += 1
                if count >= limit:
                    return

    def hits(self, static_va: int) -> int:
        return sum(1 for event in self.events if event[0] == 'hit' and event[1] == static_va)

    def lookup(self, cmp_va: int, access_va: Optional[int] = None) -> Optional[dict]:
        # the last firing of the cmp that was followed by the access (before the cmp
        # fired again), else the last firing of the cmp. the last one: in a loop it
        # has the largest index, and by then the array has its final size.
        last_cmp, last_pair, open_cmp = None, None, None
        for position, event in enumerate(self.events):
            if event[0] != 'hit':
                continue
            if event[1] == cmp_va:
                last_cmp = open_cmp = position
            elif access_va is not None and event[1] == access_va and open_cmp is not None:
                last_pair = (open_cmp, position)
                open_cmp = None
        if last_cmp is None:
            return None
        cmp_position, access_position = last_pair if last_pair else (last_cmp, None)
        blocks = {}
        for event in self.events[:access_position if access_position is not None else cmp_position]:
            if event[0] == 'alloc':
                blocks[event[1]] = event[2]
            elif event[0] == 'free':
                blocks.pop(event[1], None)
        return {'cmp_registers': self.events[cmp_position][2],
                'access_registers': self.events[access_position][2] if access_position is not None else None,
                'blocks': blocks, 'cmp_hits': self.hits(cmp_va)}


def parse_got_from_dr_log(log_path: str, hit_index: int) -> dict[int, int]:
    # [got] lines for hit #N -> {got_slot_va: resolved_file_off}.
    #
    # format: [got] slot=0x<slot> -> 0x<resolved> (+0x<offset>)
    got = {}
    in_hit = False
    with open(log_path) as handle:
        for line in handle:
            match = re.search(r'\[#(\d+)\]', line)
            if match:
                in_hit = (int(match.group(1)) == hit_index)
                continue
            if in_hit:
                match = re.search(
                    r'\[got\] slot=(0x[0-9a-f]+) -> 0x[0-9a-f]+ \(\+(0x[0-9a-f]+)\)',
                    line)
                if match:
                    slot = int(match.group(1), 16)
                    offset  = int(match.group(2), 16)
                    got[slot] = offset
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
    # BMI/ABM and other flag writers: an adversary who knows the list above can use
    # any instruction that is not on it
    'andn', 'bextr', 'blsi', 'blsmsk', 'blsr', 'bzhi', 'lzcnt', 'tzcnt',
    'adcx', 'adox', 'shld', 'shrd', 'cmpxchg', 'xadd', 'popf', 'popfq', 'sahf',
    'comisd', 'comiss', 'ucomisd', 'ucomiss', 'vcomisd', 'vcomiss', 'vucomisd', 'vucomiss',
    'ptest', 'vptest', 'aaa', 'aas', 'daa', 'das',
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
    passed: Optional[bool]   # none = skipped
    detail: str = ''
    # Register Consistency only: the access it found, the registers that matched,
    # and the instructions it searched (cmp first). Stride Containment reuses them.
    access: Optional[dict] = field(default=None, repr=False)
    access_hit: Optional[set] = field(default=None, repr=False)
    access_path: Optional[list] = field(default=None, repr=False)

    def status_str(self) -> str:
        if self.passed is True:
            return 'OK  '
        if self.passed is False:
            return 'FAIL'
        return 'SKIP'


@dataclass
class CheckResult:
    address: int
    verdict: str
    axes: list[AxisResult] = field(default_factory=list)
    disassembly_context: list[str] = field(default_factory=list)
    redirect_followup: Optional['CheckResult'] = None

    def summary(self) -> str:
        lines = [f"CHECK @ {hex(self.address)}  [{self.verdict}]"]
        for axis in self.axes:
            lines.append(f"  [{axis.status_str()}] {axis.axis}: {axis.detail}")
        if self.disassembly_context:
            lines.append("  --- context ---")
            for line in self.disassembly_context:
                lines.append(f"  {line}")
        if self.redirect_followup is not None:
            lines.append(f"  --- redirect followup: cmp_va was a plain jmp, "
                         f"also analyzed where it leads ---")
            for line in self.redirect_followup.summary().splitlines():
                lines.append(f"  {line}")
        return '\n'.join(lines)

    def to_dict(self) -> dict:
        result = {
            'addr': hex(self.address),
            'verdict': self.verdict,
            'axes': [{'axis': axis.axis, 'passed': axis.passed, 'detail': axis.detail}
                     for axis in self.axes],
            'disasm_context': self.disassembly_context,
        }
        if self.redirect_followup is not None:
            result['redirect_followup'] = self.redirect_followup.to_dict()
        return result


def compute_verdict(axes: list[AxisResult]) -> str:
    # return highest-priority failure verdict, or PASSED if all pass/skip.
    for verdict in VERDICT_PRIORITY:
        axis_name = next(axis_key for axis_key, verdict_value in AXIS_TO_VERDICT.items() if verdict_value == verdict)
        axis_result = next((candidate for candidate in axes if candidate.axis == axis_name), None)
        if axis_result and axis_result.passed is False:
            return verdict
    return 'PASSED'


# ---------------------------------------------------------------------------
# address conversion
# ---------------------------------------------------------------------------

def build_elf_segments(data: bytes) -> list[tuple[int,int,int]]:
    if data[:4] != b'\x7fELF':
        raise ValueError("Not ELF")
    endian = '<' if data[5] == 1 else '>'
    e_phoff     = struct.unpack_from(endian+'Q', data, 32)[0]
    e_phentsize = struct.unpack_from(endian+'H', data, 54)[0]
    e_phnum     = struct.unpack_from(endian+'H', data, 56)[0]
    segments = []
    for i in range(e_phnum):
        program_header = struct.unpack_from(endian+'IIQQQQQQ', data, e_phoff + i*e_phentsize)
        p_type, _, p_offset, p_vaddr, _, p_filesz, _, _ = program_header
        if p_type == 1 and p_filesz > 0:
            segments.append((p_offset, p_vaddr, p_filesz))
    return segments

def runtime_va_to_file(segments, load_base: int, runtime_va: int) -> Optional[int]:
    file_va = runtime_va - load_base
    for segment_offset, segment_va, segment_size in segments:
        if segment_va <= file_va < segment_va + segment_size:
            return segment_offset + (file_va - segment_va)
    return None

def file_to_va(segments, file_offset: int) -> Optional[int]:
    for segment_offset, segment_va, segment_size in segments:
        if segment_offset <= file_offset < segment_offset + segment_size:
            return segment_va + (file_offset - segment_offset)
    return None

def va_to_file(segments, va: int) -> Optional[int]:
    for segment_offset, segment_va, segment_size in segments:
        if segment_va <= va < segment_va + segment_size:
            return segment_offset + (va - segment_va)
    return None


def parse_relative_relocations(data: bytes) -> dict[int, int]:
    # {slot va: address the loader writes there}, read the way the loader reads it:
    # from the dynamic table (PT_DYNAMIC), never from the section headers. section
    # headers are not used to run a program, so they can be forged without changing
    # what it does. when a tag repeats, glibc keeps the last one, so last wins here.
    # same logic as the locator's utils/loader_view.py.
    if data[:6] != b'\x7fELF\x02\x01':
        raise ValueError("not a 64-bit little-endian ELF")
    PT_LOAD, PT_DYNAMIC = 1, 2
    DT_NULL, DT_PLTRELSZ, DT_SYMTAB, DT_RELA, DT_RELASZ = 0, 2, 6, 7, 8
    DT_JMPREL, DT_RELRSZ, DT_RELR = 23, 35, 36
    R_64, R_GLOB_DAT, R_JUMP_SLOT, R_RELATIVE = 1, 6, 7, 8

    phoff, = struct.unpack_from('<Q', data, 0x20)
    phentsize, phnum = struct.unpack_from('<HH', data, 0x36)
    headers = [struct.unpack_from('<IIQQQQQQ', data, phoff + i * phentsize) for i in range(phnum)]

    def offset(va):
        for p_type, _, p_offset, p_vaddr, _, p_filesz, _, _ in headers:
            if p_type == PT_LOAD and p_vaddr <= va < p_vaddr + p_filesz:
                return va - p_vaddr + p_offset
        return None

    dynamic = {}
    for p_type, _, p_offset, _, _, p_filesz, _, _ in headers:
        if p_type == PT_DYNAMIC:
            for entry in range(p_offset, p_offset + p_filesz - 15, 16):
                tag, value = struct.unpack_from('<qQ', data, entry)
                if tag == DT_NULL:
                    break
                dynamic[tag] = value

    resolved: dict[int, int] = {}
    # DT_RELR: the value is stored in place in the slot
    start = offset(dynamic[DT_RELR]) if DT_RELR in dynamic and DT_RELRSZ in dynamic else None
    where = 0
    for entry in range(start, start + dynamic[DT_RELRSZ] - 7, 8) if start is not None else ():
        word, = struct.unpack_from('<Q', data, entry)
        slots = [word] if word & 1 == 0 else [where + 8 * k for k in range(63) if word >> (k + 1) & 1]
        where = word + 8 if word & 1 == 0 else where + 8 * 63
        for slot in slots:
            slot_offset = offset(slot)
            if slot_offset is not None:
                resolved[slot], = struct.unpack_from('<Q', data, slot_offset)
    symtab = offset(dynamic.get(DT_SYMTAB, 0))
    for table, size in ((DT_RELA, DT_RELASZ), (DT_JMPREL, DT_PLTRELSZ)):
        start = offset(dynamic[table]) if table in dynamic and size in dynamic else None
        if start is None:
            continue
        for entry in range(start, min(start + dynamic[size], len(data)) - 23, 24):
            slot, info, addend = struct.unpack_from('<QQq', data, entry)
            kind, index = info & 0xffffffff, info >> 32
            if kind == R_RELATIVE:
                resolved[slot] = addend
            elif kind in (R_64, R_GLOB_DAT, R_JUMP_SLOT) and index and symtab is not None:
                _, _, _, shndx, value, _ = struct.unpack_from('<IBBHQQ', data, symtab + 24 * index)
                if shndx:  # defined in this binary
                    resolved[slot] = value + (addend if kind == R_64 else 0)
    return resolved



def r2_disassemble(r2, va: int, instruction_count: int) -> list[dict]:
    # the session is opened without analysis (`aaa`): on stripped rust binaries the
    # analysis sometimes misreads a jump table and starts a code block in the middle
    # of a real instruction, and pdj then restarts decoding there and turns real code
    # into garbage (`mov rdx, [rbp-0x60]; call panic` read as `push rbp; movabs al,
    # ...`). without analysis, pdj decodes straight from the given address.
    raw = r2.cmdj(f'pdj {instruction_count} @ {hex(va)}')
    if not raw:
        return []
    result = []
    for i in raw:
        if i.get('type') == 'ill' or i.get('disasm') == 'invalid':
            continue
        address = i.get('addr', i.get('offset'))
        if address is None:
            print(f"[FATAL] r2_disasm: instruction has neither 'addr' nor 'offset' key @ query va={hex(va)}")
            print(f"[FATAL] full raw instruction dict: {i!r}")
            print(f"[FATAL] full raw response for this query: {raw!r}")
            sys.exit(1)
        disassembly = i.get('disasm', '')
        parts  = disassembly.split(None, 1)
        mnemonic   = parts[0].lower() if parts else ''
        operands    = parts[1] if len(parts) > 1 else ''
        result.append({
            'va':       address,
            'mnem':     mnemonic,
            'operands': operands,
            'length':   i.get('size', 1),
            'jump':     i.get('jump'),
            # r2's resolved memory operand address, e.g. the GOT slot of
            # `mov rax, qword [rip + X]`. needed because r2 sometimes prints a
            # reloc name in place of the address in the disassembly text.
            'ptr':      i.get('ptr'),
        })
    return result

def r2_disassemble_back(r2, va: int, instruction_count: int,
                        max_instruction_length: int = 15) -> list[dict]:
    # the instruction_count instructions that end exactly at va, without r2's
    # analysis. x86 instructions vary in length, so the code cannot be decoded
    # backward; instead decode forward from a few bytes earlier and keep a start
    # whose instructions land exactly on va. decoding from slightly different starts
    # falls into step after a few instructions, so the earliest start that lands on
    # va gives the real instructions closest to it. returns [] if no start lands.
    window = instruction_count * max_instruction_length
    for back in range(window, 0, -1):
        start = va - back
        if start < 0:
            continue
        decoded = r2_disassemble(r2, start, back)
        before = []
        for instruction in decoded:
            if instruction['va'] >= va:
                break
            before.append(instruction)
        else:
            continue
        if not before or instruction['va'] != va \
                or before[-1]['va'] + before[-1]['length'] != va \
                or any(b['va'] + b['length'] != a['va'] for b, a in zip(before, before[1:])):
            continue
        if len(before) >= instruction_count:
            return before[-instruction_count:]
    return []


def _jump_target(instruction: dict) -> Optional[int]:
    # the target of a direct jmp/jcc, or None
    try:
        return int(instruction['operands'].strip(), 16)
    except (ValueError, KeyError, AttributeError):
        return None


def _splice_detour_before(r2, cmp_va: int, before: list[dict], max_instructions: int = 12,
                          max_hops: int = 6) -> list[dict]:
    # code that runs right before the cmp but was moved elsewhere: the instructions before the
    # cmp end in `jmp X` (then only padding), and the code at X runs straight through, possibly
    # over further jmps (the moved code may be split over several gaps), and jumps back to the
    # cmp. what executes before the cmp is then that code, not the bytes in front of it, so it
    # takes the jmp's place (marked `detour`: it runs right before the cmp although it does not
    # end at it). genuine code jumps to the cmp from elsewhere, but does not detour
    # out of the straight-line path and back. returns `before` unchanged when there is no such
    # detour.
    k = len(before)
    while k and before[k - 1]['mnem'] in ('nop', 'int3'):
        k -= 1
    if not k or before[k - 1]['mnem'] != 'jmp':
        return before
    target = _jump_target(before[k - 1])
    if target is None or target == cmp_va:
        return before
    detour = []
    for _ in range(max_hops):
        for instruction in r2_disassemble(r2, target, max_instructions):
            mnemonic = instruction['mnem']
            if mnemonic == 'jmp':
                target = _jump_target(instruction)
                if target == cmp_va:
                    return before[:k - 1] + detour
                if target is None:
                    return before
                break
            if mnemonic.startswith('j') or mnemonic in ('call', 'ret', 'retn', 'int3', 'ud2', 'hlt'):
                return before
            detour.append(dict(instruction, detour=True))
        else:
            return before
    return before


def _follow_jumps(r2, start_va: int, max_hops: int = 5, max_instructions: int = 20) -> list[dict]:
    result  = []
    current = start_va
    hops    = 0
    visited = set()
    while hops <= max_hops:
        if current in visited:
            break
        visited.add(current)
        instructions = r2_disassemble(r2, current, max_instructions)
        if not instructions:
            break
        for instruction in instructions:
            result.append(instruction)
            mnemonic = instruction['mnem']
            if mnemonic in COND_JUMPS:
                return result
            # a new cmp/test/sub would overwrite flags - stop here
            if mnemonic in ('cmp', 'test', 'sub') and len(result) > 1:
                return result
            if mnemonic == 'jmp':
                target = instruction['jump']
                if target is None:
                    return result
                fall_through = instruction['va'] + instruction['length']
                if abs(target - fall_through) <= 6:
                    return result
                current = target
                hops += 1
                break
            if mnemonic in ('ret', 'call', 'int3'):
                return result
        else:
            break
    return result


def _find_jump(instructions: list[dict]) -> Optional[dict]:
    # find first conditional jump in instruction list.
    for instruction in instructions[1:]:
        if instruction['mnem'] in COND_JUMPS:
            return instruction
    return None



def verify_panic_pattern(data: bytes, panic_file_offset: int, pattern_hex: str) -> bool:
    i, offset = 0, panic_file_offset
    while i < len(pattern_hex):
        if pattern_hex[i:i+2] == '??':
            i += 2; offset += 1; continue
        if offset >= len(data) or data[offset] != int(pattern_hex[i:i+2], 16):
            return False
        i += 2; offset += 1
    return True


def axis_sink_integrity(binary_data: Optional[bytes],
                        panic_file_offset: Optional[int],
                        panic_pattern: Optional[str],
                        chain_errors: Optional[list[str]] = None) -> AxisResult:
    # axis 0: panic_bounds_check bytes match the known pattern, and so does every
    # function of the chain after it (see panic_locator.verify_chain).
    if chain_errors:
        return AxisResult('SINK_INTEGRITY', False, 'panic chain broken: ' + '; '.join(chain_errors))
    if binary_data is None or panic_file_offset is None or panic_pattern is None:
        return AxisResult('SINK_INTEGRITY', None, 'skipped - pattern or offset unavailable')
    ok = verify_panic_pattern(binary_data, panic_file_offset, panic_pattern)
    return AxisResult('SINK_INTEGRITY', ok,
        'panic_bounds_check pattern matches' if ok
        else 'panic_bounds_check bytes mismatch - sink may be corrupted')


def _resolve_one_jump_hop(r2, target: int) -> int:
    # if target is itself a bare jmp, return its destination, else target. one hop only.
    #
    # purely additive: a target whose first instruction is a jmp could never have
    # matched the call-based scans in axis_panic_target anyway (a jmp is not a
    # call), so nothing that passes today can change.
    instructions = r2_disassemble(r2, target, 1)
    if instructions and instructions[0]['mnem'] == 'jmp' and instructions[0]['jump'] is not None:
        return instructions[0]['jump']
    return target


# instructions allowed on the way from the branch to the panic call: rustc sets up
# the panic arguments (index, length, location) and jumps to a call shared by
# several checks. movabs loads a 64-bit constant argument. anything else
# (arithmetic, a cmp, a branch, a store outside the stack frame) means the path is
# not a plain panic path, so the walk stops.
_PANIC_PATH_SETUP = {'lea', 'mov', 'movzx', 'movsx', 'xor', 'movabs'}
# register arithmetic a panic path may do to compute an argument: slice-range panics
# report `max(start, end)`, as in `add rax, rdi; cmp rcx, rax; cmova rax, rcx`. it is
# accepted only when a cmov follows before the call, so the inc/dec of a no_sink cave
# still stops the walk.
_PANIC_PATH_ARITHMETIC = {'add', 'sub', 'inc', 'dec', 'cmp'}

# where a straight-line scan for the panic call must stop: nothing after these runs
# on the same path
_SCAN_STOP = {'jmp', 'ret', 'retn', 'int3', 'ud2', 'hlt'}


def _walk_to_panic(r2, start_va: int, panic_va: int, got_resolutions: Optional[dict],
                   max_hops: int = 4, max_instructions: int = 16) -> Optional[str]:
    # follow start_va through argument setup and unconditional jmps to a call to
    # panic_va. returns a description of the path, or None if it does not get there.
    #
    # a no_sink cave starts with inc/dec and jumps back into normal code, so the
    # walk stops in the cave or at the first store or cmp of the normal path.
    current = start_va
    path = [hex(start_va)]
    walked: list[dict] = []
    hops = 0
    arithmetic = False
    while len(walked) < max_instructions:
        instructions = r2_disassemble(r2, current, max_instructions - len(walked))
        if not instructions:
            return None
        for instruction in instructions:
            walked.append(instruction)
            mnemonic, operands = instruction['mnem'], instruction['operands']
            if mnemonic == 'call':
                if arithmetic and not any(step['mnem'].startswith('cmov') for step in walked):
                    return None
                if instruction.get('jump') == panic_va and '[' not in operands:
                    return ' -> '.join(path) + f" -> call panic @ {hex(instruction['va'])}"
                if got_resolutions:
                    resolved, how = resolve_indirect_call(instruction, walked[:-1], got_resolutions)
                    if resolved == panic_va:
                        return ' -> '.join(path) + f" -> call @ {hex(instruction['va'])} via {how}"
                return None
            if mnemonic == 'jmp':
                if instruction.get('jump') is None or '[' in operands or hops >= max_hops:
                    return None
                hops += 1
                current = instruction['jump']
                path.append(hex(current))
                break
            destination = operands.split(',', 1)[0]
            if (mnemonic in _PANIC_PATH_ARITHMETIC or mnemonic.startswith('cmov')) and '[' not in operands:
                arithmetic = True
                continue
            if mnemonic not in _PANIC_PATH_SETUP:
                return None
            # a panic argument parked in a stack slot until the shared call loads it:
            # `lea rax, [loc]; mov [rbp-0x60], rax; jmp a` -> `a: mov rdx, [rbp-0x60];
            # call panic`. any other store stops the walk.
            if '[' in destination and not (mnemonic == 'mov'
                                           and _stack_slot(extract_bracket_operand(destination))):
                return None
        else:
            # ran out of instructions in this block without a call or a jmp
            return None
    return None


def _loop_path(r2, cmp_va: int, instructions_safe_path: Optional[list[dict]],
               panic_va: int, got_resolutions: Optional[dict],
               max_instructions: int = 40, loop_reach: int = 0x400,
               top_instructions: int = 25, max_body: int = 400
               ) -> Optional[tuple[list[dict], set[str], set[str], list[dict]]]:
    # the code from the cmp along the safe path to the first jump back to the cmp or
    # up to loop_reach bytes before it, followed by top_instructions at the jump
    # target. None if there is no such jump before a ret, or the jump back leads to
    # the panic call.
    path = instructions_safe_path or r2_disassemble(r2, cmp_va, max_instructions)
    for position, instruction in enumerate(path[:max_instructions]):
        if instruction['mnem'] in ('ret', 'retn', 'int3', 'ud2'):
            return None
        target = instruction.get('jump')
        if instruction['mnem'] not in COND_JUMPS and instruction['mnem'] != 'jmp':
            continue
        if target is None or not (cmp_va - loop_reach <= target <= cmp_va):
            continue
        if _walk_to_panic(r2, target, panic_va, got_resolutions):
            continue
        # registers written anywhere in the loop body, top to the jump back. a real
        # index changes from one round to the next; a register that never changes in
        # the loop is a base pointer or a constant, not the index.
        body = [i for i in r2_disassemble(r2, target, max_body) if i['va'] <= instruction['va']]
        varying = set()
        # registers that may go up in the loop: every write but a decrease (`dec rax`,
        # `sub rax, 1`, `add rax, -1`, `lea r15, [rdi - 1]; mov rdi, r15`)
        rising = set()
        one_less: dict[str, str] = {}   # r15 -> rdi after `lea r15, [rdi - 1]`
        for body_instruction in body:
            mnemonic = body_instruction['mnem']
            parts = [part.strip() for part in body_instruction['operands'].split(',', 1)]
            destination = parts[0]
            if mnemonic in _NON_WRITING or '[' in destination or mnemonic.startswith('j'):
                continue
            written = extract_registers(destination)
            varying |= written
            if mnemonic in _IMPLICIT_CLOBBERS or mnemonic == 'call':
                clobbered = {'rax', 'rcx', 'rdx', 'rsi', 'rdi', 'r8', 'r9', 'r10', 'r11'}
                varying |= clobbered
                rising |= clobbered
            source = parts[1] if len(parts) == 2 else ''
            lowered = re.fullmatch(r'\[\s*(\w+)\s*-\s*(0x[0-9a-f]+|\d+)\s*\]', source)
            negative = re.fullmatch(r'0xffffffffffffff[0-9a-f]{2}', source)
            decreasing = mnemonic == 'dec' \
                or (mnemonic == 'sub' and re.fullmatch(r'(0x[0-9a-f]+|\d+)', source)) \
                or (mnemonic == 'add' and negative) \
                or (mnemonic == 'lea' and lowered and extract_registers(lowered.group(1)) == written) \
                or (mnemonic == 'mov' and len(written) == 1
                    and one_less.get(next(iter(extract_registers(source)), '')) == next(iter(written)))
            if mnemonic == 'lea' and lowered and len(written) == 1:
                one_less[next(iter(written))] = next(iter(extract_registers(lowered.group(1))), '')
            if not decreasing:
                rising |= written
        return path[:position + 1] + r2_disassemble(r2, target, top_instructions), varying, rising, body
    return None


_ACCESS_SIZES = {'byte': 1, 'word': 2, 'dword': 4, 'qword': 8, 'xmmword': 16}


def _paired_counter_access(body: list[dict], cmp_va: int, jump_va: int,
                           index_registers: set[str]) -> Optional[tuple[dict, set[str], str]]:
    """A loop that keeps the index and the byte offset of its element in two registers,
    each stepped once per round: `top: cmp rax, 0x28; jae panic; mov r13d, dword [rbx + r9];
    ...; add r9, 4; inc rax; cmp r10, r9; jne top`. The access through r9 is the access at
    index rax. Strict: a straight loop body (no other jump, no call), the index written once
    as +1, the offset written once as +k with k the size of the access, and the access after
    the check and before either step. Returns (access, {index}, offset register) or None."""
    if len(index_registers) != 1:
        return None
    index = next(iter(index_registers))
    back = body[-1] if body else None
    if back is None or back.get('jump') is None or not (back['jump'] <= cmp_va <= back['va']):
        return None
    for instruction in body[:-1]:
        mnemonic = instruction['mnem']
        if (mnemonic.startswith('j') and instruction['va'] != jump_va) or mnemonic in ('call', 'ret', 'retn'):
            return None
    writes: dict[str, list[tuple[dict, Optional[int]]]] = {}
    for instruction in body:
        mnemonic = instruction['mnem']
        parts = [part.strip() for part in instruction['operands'].split(',', 1)]
        if mnemonic in _NON_WRITING or mnemonic.startswith('j') or '[' in parts[0]:
            continue
        written = extract_registers(parts[0])
        # one-operand mul/imul/div and the sign extensions write rax/rdx; `imul r13, r8` only r13
        if mnemonic in _IMPLICIT_CLOBBERS and not (mnemonic == 'imul' and ',' in instruction['operands']):
            written |= {'rax', 'rdx'}
        step = None
        source = parts[1] if len(parts) == 2 else ''
        if mnemonic == 'inc':
            step = 1
        elif mnemonic == 'add' and re.fullmatch(r'(0x[0-9a-f]+|\d+)', source):
            step = int(source, 0)
        elif mnemonic == 'lea':
            m = re.fullmatch(r'\[\s*(\w+)\s*\+\s*(0x[0-9a-f]+|\d+)\s*\]', source)
            if m and extract_registers(m.group(1)) == written:
                step = int(m.group(2), 0)
        for register in written:
            writes.setdefault(register, []).append((instruction, step))
    index_writes = writes.get(index, [])
    if len(index_writes) != 1 or index_writes[0][1] != 1:
        return None
    index_step_va = index_writes[0][0]['va']
    after_jump = [i for i in body if i['va'] > jump_va]
    for instruction in after_jump:
        if instruction['va'] >= index_step_va:
            break
        operand = extract_bracket_operand(instruction['operands'])
        size = re.search(r'\b(byte|word|dword|qword|xmmword)\b', instruction['operands'])
        if not operand or not size or '*' in operand or 'rip' in operand:
            continue
        registers = extract_registers(operand)
        if len(registers) != 2 or index in registers:
            continue
        for offset in registers:
            offset_writes = writes.get(offset, [])
            if len(offset_writes) != 1 or offset_writes[0][1] != _ACCESS_SIZES[size.group(1)]:
                continue
            if offset_writes[0][0]['va'] < instruction['va']:
                continue
            base = next(iter(registers - {offset}))
            if base in writes:              # the base must stay put in the loop
                continue
            return instruction, {index}, offset
    return None


def axis_panic_target(r2, instructions_forward: list[dict],
                      panic_va: Optional[int],
                      panic_file_offset: int = None,
                      got_resolutions: dict = None,
                      access_va: Optional[int] = None) -> AxisResult:
    # axis 1: one branch of the conditional jump leads to panic_bounds_check.
    if panic_va is None:
        return AxisResult('PANIC_TARGET', None, 'skipped - panic VA unavailable')
    jump_instruction = _find_jump(instructions_forward)
    if jump_instruction is None:
        return AxisResult('PANIC_TARGET', None, 'skipped - no conditional jump found')

    raw_targets = set()
    if jump_instruction['jump'] is not None:
        raw_targets.add(jump_instruction['jump'])
    fall_through_va = jump_instruction['va'] + jump_instruction['length']
    # two jumps on one compare: `cmp r13, r10; je grow; jbe panic` (a push that may
    # grow the buffer first). the second jump reads the same flags, so its targets
    # are this check's branches too, and the code after it is the fall-through.
    second_jump = next(iter(r2_disassemble(r2, fall_through_va, 1)), None)
    if second_jump is not None and second_jump['mnem'] in COND_JUMPS \
            and second_jump.get('jump') is not None:
        raw_targets.add(second_jump['jump'])
        fall_through_va = second_jump['va'] + second_jump['length']
    raw_targets.add(fall_through_va)

    # follow bare jmp hops only when the destination is before access_va. a cave
    # that jumps back into the normal path must not be followed - scanning it
    # would find the real panic and falsely pass the no_sink variants.
    all_targets = set()
    for target in raw_targets:
        resolved = _resolve_one_jump_hop(r2, target)
        if access_va is not None and resolved >= access_va:
            all_targets.add(target)  # keep original, don't follow the hop
        else:
            all_targets.add(resolved)

    print(f"[DBG] PANIC_TARGET: panic_va={hex(panic_va)} access_va={hex(access_va) if access_va else None}")
    print(f"[DBG] PANIC_TARGET: jump={jump_instruction['mnem']} @ {hex(jump_instruction['va'])} "
          f"raw_targets={[hex(target) for target in raw_targets]} resolved_targets={[hex(target) for target in all_targets]}")

    if panic_va in all_targets:
        return AxisResult('PANIC_TARGET', True,
                          f"jump -> panic_bounds_check @ {hex(panic_va)}")

    for target in all_targets:
        is_fallthrough = (target == fall_through_va)
        # the fall-through is the normal path, not the panic path
        if is_fallthrough and access_va is not None and target >= access_va:
            print(f"[DBG] PANIC_TARGET: skipping fall-through {hex(target)} >= access_va {hex(access_va)}")
            continue
        deeper = r2_disassemble(r2, target, 5)
        print(f"[DBG] PANIC_TARGET: scanning target {hex(target)}: {[(hex(i['va']), i['mnem']) for i in deeper]}")
        for instruction in deeper:
            # only sentinel-gate fall-through scans. the taken branch leads
            # to panic (or a cave) and can be anywhere in the binary.
            if is_fallthrough and access_va is not None and instruction['va'] >= access_va:
                print(f"[DBG] PANIC_TARGET: stopping fall-through scan at {hex(instruction['va'])} >= access_va {hex(access_va)}")
                break
            if instruction['mnem'] == 'call' and instruction['jump'] == panic_va:
                return AxisResult('PANIC_TARGET', True,
                                  f"jump -> {hex(target)} -> call panic @ {hex(panic_va)}")
            # a call after a jump or return never runs: `jmp safe; call panic` in a
            # cave must not count. paths through jmps are walked by _walk_to_panic.
            if instruction['mnem'] in _SCAN_STOP or instruction['mnem'] in COND_JUMPS:
                break

    if got_resolutions and panic_va is not None:
        for target in all_targets:
            is_fallthrough = (target == fall_through_va)
            print(f"[DBG] PANIC_TARGET: GOT fallback - target={hex(target)}")
            # same sentinel: skip fall-through on or past access, never skip taken branch
            if is_fallthrough and access_va is not None and target >= access_va:
                print(f"[DBG] PANIC_TARGET: GOT scan skipped - fall-through {hex(target)} >= access_va {hex(access_va)}")
                continue
            deeper = r2_disassemble(r2, target, 16)
            print(f"[DBG] PANIC_TARGET: GOT scan of target {hex(target)}: "
                  f"{[(hex(i['va']), i['mnem'], i['operands'][:30]) for i in deeper]}")
            for index, instruction in enumerate(deeper):
                # only sentinel-gate fall-through mid-scan
                if is_fallthrough and access_va is not None and instruction['va'] >= access_va:
                    print(f"[DBG] PANIC_TARGET: GOT scan stopped at {hex(instruction['va'])} >= access_va")
                    break
                if instruction['mnem'] in _SCAN_STOP or instruction['mnem'] in COND_JUMPS:
                    break
                # direct calls were handled by the scan above
                is_direct = instruction.get('jump') is not None and '[' not in instruction['operands']
                if instruction['mnem'] != 'call' or is_direct:
                    continue
                resolved, how = resolve_indirect_call(instruction, deeper[:index], got_resolutions)
                print(f"[DBG] PANIC_TARGET: indirect call @ {hex(instruction['va'])} "
                      f"'{instruction['operands']}' via {how} -> "
                      f"{hex(resolved) if resolved else None} panic={hex(panic_va)}")
                if resolved == panic_va:
                    return AxisResult('PANIC_TARGET', True,
                        f"jump -> {hex(target)} -> call @ {hex(instruction['va'])} via {how} "
                        f"resolved to panic @ {hex(panic_va)}")
                # last resort: r2's own resolved jump field
                if instruction.get('jump') == panic_va:
                    return AxisResult('PANIC_TARGET', True,
                        f"jump -> {hex(target)} -> indirect call @ "
                        f"{hex(instruction['va'])} resolved via r2 to panic @ {hex(panic_va)}")

    # last resort: a panic block shared by several checks, reached through argument
    # setup and more than one jmp (`lea rdx, [loc]; jmp a` -> `a: mov rdi, r12; jmp b`
    # -> `b: call panic`). same fall-through gate as above.
    for target in sorted(raw_targets):
        if target == fall_through_va and access_va is not None and target >= access_va:
            continue
        path = _walk_to_panic(r2, target, panic_va, got_resolutions)
        if path:
            return AxisResult('PANIC_TARGET', True, f"jump -> {path}")

    return AxisResult('PANIC_TARGET', False,
        f"neither branch leads to panic @ {hex(panic_va)} "
        f"(targets: {[hex(target) for target in all_targets]})")
def axis_branch_coupled(instructions_forward: list[dict]) -> AxisResult:
    # axis 2: cmp is followed by a conditional jump.
    jump_instruction = _find_jump(instructions_forward)
    if jump_instruction:
        return AxisResult('BRANCH_COUPLED', True,
                          f"found {jump_instruction['mnem']} @ {hex(jump_instruction['va'])}")
    return AxisResult('BRANCH_COUPLED', False, "no conditional jump found after cmp")


def axis_flag_integrity(instructions_forward: list[dict]) -> tuple[AxisResult, Optional[dict]]:
    # axis 3: no flag-corrupting instruction between cmp and conditional jump.
    #
    # every instruction up to the jump is checked, not a fixed window: with a window,
    # `cmp; nop x4; stc; jae` would put the flag write just past it.
    jump_instruction = _find_jump(instructions_forward)
    if jump_instruction is None:
        return AxisResult('FLAG_INTEGRITY', None, 'skipped - no conditional jump found'), None
    for instruction in instructions_forward[1:]:
        if instruction is jump_instruction:
            break
        if instruction['mnem'] in FLAG_CORRUPTING:
            return AxisResult('FLAG_INTEGRITY', False,
                f"flag-corrupting '{instruction['mnem']}' @ {hex(instruction['va'])} before jump"), \
                jump_instruction
    return AxisResult('FLAG_INTEGRITY', True,
                      f"no corruption before {jump_instruction['mnem']}"), jump_instruction


def axis_unsigned_condition(jump_instruction: Optional[dict]) -> AxisResult:
    # axis 4: conditional jump must be unsigned.
    if jump_instruction is None:
        return AxisResult('UNSIGNED_CONDITION', None, 'skipped - no jump instruction available')
    mnemonic = jump_instruction['mnem']
    if mnemonic in UNSIGNED_JUMPS:
        return AxisResult('UNSIGNED_CONDITION', True, f"{mnemonic} is unsigned")
    if mnemonic in SIGNED_JUMPS:
        return AxisResult('UNSIGNED_CONDITION', False,
                          f"{mnemonic} is signed - should be unsigned")
    return AxisResult('UNSIGNED_CONDITION', None, f"unknown jump type: {mnemonic}")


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
] + [(f'r{register_number}', [f'r{register_number}', f'r{register_number}d', f'r{register_number}w', f'r{register_number}b']) for register_number in range(8, 16)]:
    for alias in variants:
        _REG_ALIASES[alias] = canon

_REG_PATTERN = re.compile(r'\b(' + '|'.join(sorted(_REG_ALIASES, key=len, reverse=True)) + r')\b')


def extract_registers(operand_string: str) -> set[str]:
    # every register mentioned in an operand string, normalized to canonical 64-bit names.
    return {_REG_ALIASES[match.group(1)] for match in _REG_PATTERN.finditer(operand_string.lower())}


# ---------------------------------------------------------------------------
# indirect call resolution (shared with confirm_checks.py)
# ---------------------------------------------------------------------------

# instructions whose first operand is read, not written
_NON_WRITING = {'cmp', 'test', 'push', 'bt'}
# instructions that write registers they don't name as the first operand
_IMPLICIT_CLOBBERS = {
    'mul', 'imul', 'div', 'idiv', 'cqo', 'cdq', 'cwd', 'cdqe', 'cpuid',
    'rdtsc', 'rdtscp', 'syscall', 'xchg', 'cmpxchg', 'xadd',
    'lodsb', 'lodsw', 'lodsd', 'lodsq', 'pop', 'leave',
}


def _memory_operand_va(instruction: dict) -> Optional[int]:
    # address of an instruction's [memory] operand: rip-relative, absolute,
    # or r2's own resolved `ptr` when the text shows a reloc name instead.
    operands = instruction['operands'].lower()
    match = re.search(r'\[rip\s*([+-])\s*(0x[0-9a-f]+)\]', operands)
    if match:
        offset = int(match.group(2), 16)
        return instruction['va'] + instruction['length'] + (offset if match.group(1) == '+' else -offset)
    match = re.search(r'\[(0x[0-9a-f]+)\]', operands)
    if match:
        return int(match.group(1), 16)
    return instruction.get('ptr')


def resolve_indirect_call(call_instruction: dict, prior_instructions: list[dict],
                          got_resolutions: dict) -> tuple[Optional[int], str]:
    # where an indirect call goes, or (None, reason) if it can't be pinned down.
    #
    # call qword [slot]  -> the slot's GOT resolution.
    # call reg           -> the most recent write to reg in prior_instructions (the
    #                       straight-line code before the call, oldest first)
    #                       must be `mov reg, [slot]` (GOT resolution) or
    #                       `lea reg, [address]` (address itself). anything else that
    #                       writes reg first, or a jmp/call/ret/conditional jump
    #                       in between, leaves it unresolved.
    operands = call_instruction['operands'].strip().lower()
    if '[' in operands:
        slot = _memory_operand_va(call_instruction)
        if slot is None:
            return None, f"cannot read slot of '{operands}'"
        return got_resolutions.get(slot), f"GOT[{hex(slot)}]"

    register = _REG_ALIASES.get(operands)
    if register is None:
        return None, f"unsupported call operand '{operands}'"

    for previous in reversed(prior_instructions):
        mnemonic = previous['mnem']
        if mnemonic in ('jmp', 'call', 'ret') or mnemonic in COND_JUMPS:
            return None, f"left straight-line code at {mnemonic} @ {hex(previous['va'])}"
        if mnemonic in _IMPLICIT_CLOBBERS:
            return None, f"{register} possibly clobbered by {mnemonic} @ {hex(previous['va'])}"
        destination = previous['operands'].split(',', 1)[0]
        if mnemonic in _NON_WRITING or '[' in destination or register not in extract_registers(destination):
            continue
        # previous is the last write to the register
        if mnemonic == 'mov' and ',' in previous['operands'] and '[' in previous['operands'].split(',', 1)[1]:
            slot = _memory_operand_va(previous)
            if slot is None:
                return None, f"cannot read slot of '{previous['operands']}'"
            return got_resolutions.get(slot), \
                f"{register} <- GOT[{hex(slot)}] @ {hex(previous['va'])}"
        if mnemonic == 'lea':
            address = _memory_operand_va(previous)
            return address, f"{register} <- lea {hex(address) if address else '?'} @ {hex(previous['va'])}"
        return None, f"{register} last written by '{mnemonic} {previous['operands']}' @ {hex(previous['va'])}"
    return None, f"no load of {register} before the call in the scanned code"


def extract_bracket_operand(operand_string: str) -> Optional[str]:
    # return the substring inside [...] (the memory operand), or None if there isn't one.
    start = operand_string.find('[')
    if start == -1:
        return None
    end = operand_string.find(']', start)
    if end == -1:
        return None
    return operand_string[start:end + 1]


# instructions whose destination carries a related source value on. imul covers the
# three-operand form rustc uses for the element offset: `imul rax, r12, 0x68`.
PROPAGATING_MNEMS = ('mov', 'lea', 'add', 'sub', 'movzx', 'movsx', 'movsxd', 'imul')


def _stack_slot(memory_operand: Optional[str]) -> Optional[str]:
    # a canonical key for a plain stack slot like [rsp + 0x28] or [rbp - 8],
    # or None if the operand is anything else (indexed, non-stack base, ...).
    if memory_operand is None:
        return None
    registers = extract_registers(memory_operand)
    if len(registers) != 1 or not registers <= {'rsp', 'rbp'}:
        return None
    return re.sub(r'\s+', '', memory_operand.lower())


# instructions that move rsp, after which rsp-relative slot keys no longer
# name the same memory
_RSP_MOVERS = ('push', 'pop', 'call', 'ret', 'enter', 'leave')
# instructions that copy the index, or start a counter from it, before the check
_BEFORE_CHECK_COPIES = ('mov', 'lea', 'shl', 'imul', 'movzx', 'movsx', 'movsxd')


def _in_index_position(memory_operand: str, register: str) -> bool:
    # is register the index of memory_operand, not a pointer being dereferenced?
    # index: scaled (`[rdi + rsi*4]`), or one of two unscaled registers (`[rdx + rsi]`).
    # pointer: alone (`[rsi]`, `[rax + 0x160]`), or the base next to a scaled index
    # (`[rax + r15*8]`).
    scaled, unscaled = set(), set()
    for term in re.split(r'[+-]', memory_operand.strip('[] ')):
        registers = extract_registers(term)
        if not registers:
            continue
        (scaled if '*' in term else unscaled).update(registers)
    if register in scaled:
        return True
    return register in unscaled and not scaled and len(unscaled) >= 2


def trace_index_access(checked_registers: set[str], cmp_va: int,
                       instructions_after: list[dict],
                       instructions_before: Optional[list[dict]] = None,
                       skip_vas: Optional[set[int]] = None,
                       loop_varying: Optional[set[str]] = None,
                       loop_rising: Optional[set[str]] = None,
                       cmp_operands: Optional[list[str]] = None,
                       count_element_address: bool = False
                       ) -> tuple[Optional[dict], set[str]]:
    # find the first memory access, in instructions_after (the straight-line code after
    # the cmp), indexed by a register holding the checked value. returns
    # (access_instruction, the registers that matched), or (None, set()).
    #
    # shared by Register Consistency and the access finder in
    # test_access_heuristic.py, so both follow the value the same way.
    #
    # what counts as holding the checked value:
    #   - width aliases (edi vs rdi are the same register)
    #   - a register written from a related one: `mov rax, rdi; shl rax, 4;
    #     mov rbx, [rcx + rax + 8]` accesses through rax, which still counts
    #   - a stack slot holding the checked value, and any register later loaded
    #     from it. at o0 rustc keeps the index in a slot and reloads it: `mov rax,
    #     [rsp+0x28]; cmp rax, 0xa; ...; mov rsi, [rsp+0x28]; lea rax, [rsp +
    #     rsi*8]`. the slot is related if the checked register was loaded from it
    #     right before the cmp (instructions_before, oldest first, trusted only if it
    #     ends exactly at cmp_va) or stored to it after.
    #
    # and what stops counting:
    #   - a related register overwritten by mov/lea/movzx/movsx from unrelated
    #     sources
    #   - a related slot overwritten by an unrelated store; all rsp-relative
    #     slots once rsp moves (push/pop/call/...)
    #
    # a store to memory is not a register write: `mov [rsp + 8], rax` must not
    # make rsp related.
    #
    # skip_vas: accesses already attributed to another check, passed over.
    skip_vas = skip_vas or set()
    related = set(checked_registers)
    related_slots: set[str] = set()
    # related registers and slots holding a value computed from the checked one
    # (add, shl, imul, ...), not a plain copy of it. a plain copy only counts as the
    # access in index position (_in_index_position): a tampered cmp often names a
    # pointer register, and `cmp byte [rax + 0x160], 1` is that pointer in use, not
    # an index.
    derived: set[str] = set()
    derived_slots: set[str] = set()
    # registers holding the checked value times a constant, maybe plus a pointer: an
    # element address built by arithmetic, `imul rdx, rdx, 0xc; add rdx, [rax];
    # mov [rdx + 4], esi` or `shl rcx, 4; add rcx, [rdx + 0x20]; cmp rax, [rcx + 8]`.
    # dereferenced, they are the access even as the base, in a cmp/test too.
    multiplied: set[str] = set()
    multiplied_slots: set[str] = set()
    # multiplied registers with a pointer added: a whole element address. with
    # count_element_address, storing it, passing it to a call or returning it is
    # taking a reference to the element (`&v[i]`), which rust bounds-checks too:
    # `imul rcx, rdi, 0x230; add rcx, [rip + X]; mov [rbp - 0x10d0], rcx`
    element_address: set[str] = set()
    ARGUMENT_REGISTERS = {'rdi', 'rsi', 'rdx', 'rcx', 'r8', 'r9'}

    def counts_as_access(instruction: dict, memory_operand: str, hit: set[str]) -> bool:
        # which registers of the operand are scaled, which are plain
        scaled, unscaled = set(), set()
        for term in re.split(r'[+-]', memory_operand.strip('[] ')):
            (scaled if '*' in term else unscaled).update(extract_registers(term))
        # lea only does arithmetic; it is an element address only with an index part:
        # `lea rax, [rdx + rsi*8]` or `[rdx + rsi]`, not `lea rdi, [rax + 1]`
        if instruction['mnem'] == 'lea' and not scaled and len(unscaled) < 2:
            return False
        # inside a loop, a plain copy that never changes in the loop is a base pointer
        # or a constant: `cmp cl, byte [rdx + r8]` with rdx fixed and r8 counting up
        plain = hit - derived
        if loop_varying is not None:
            plain = {register for register in plain if register in loop_varying}
        # a value compared inside a cmp/test, with no loop to tell base from index,
        # counts only as a scaled index
        if hit & multiplied:
            return True
        if instruction['mnem'] in ('cmp', 'test') and loop_varying is None:
            if bool(hit & derived & scaled) or bool(plain & scaled):
                return True
            # an element compared in place, `cmp byte [rcx + rdi], 0x2e`: the checked
            # register next to a separate base register is the index, as in any other
            # access (_in_index_position). alone, `cmp byte [rax + 0x160], 1`, it is
            # a pointer in use, not an index.
            return not scaled and bool(unscaled - hit) \
                and any(_in_index_position(memory_operand, register) for register in plain)
        return bool(hit & derived) or any(_in_index_position(memory_operand, register)
                                          for register in plain)

    # set when the checked register's last write before the cmp is a constant:
    # `mov eax, 0x10; cmp rax, rcx` checks index 16 (see the access rule below)
    constant_index: Optional[int] = None

    if instructions_before and 'length' in instructions_before[-1] \
            and (instructions_before[-1]['va'] + instructions_before[-1]['length'] == cmp_va
                 or instructions_before[-1].get('detour')):
        # copies of the index made before the check and still alive at the cmp:
        # `mov rdi, r13; ...; cmp r13, rax; jae panic; mov r8b, [r10 + rdi]`, or a
        # counter started from it: `lea rax, [r8 - 1]`, `mov rax, r12; shl rax, 4`.
        # the access often uses the copy. followed forward from the index's last
        # write before the cmp, also past conditional branches (loops often branch
        # between the copy and the check).
        #
        # only copies of the index itself: of the first compared operand (never the
        # length), made from a register (never a load: `mov rcx, [rax + 0x20]` is not
        # a copy of rax), and a lea only with that one register (`lea rdi, [r9 + rax]`
        # is a sum, not a copy). an index compared from memory has no copies.
        index_operand = cmp_operands[0].lower() if cmp_operands else ''
        index_registers = extract_registers(index_operand) if '[' not in index_operand else set()
        start = 0
        for position in range(len(instructions_before) - 1, -1, -1):
            previous = instructions_before[position]
            if previous['mnem'] in _RSP_MOVERS or previous['mnem'] == 'jmp':
                start = position + 1
                break
            destination = previous['operands'].split(',', 1)[0]
            if previous['mnem'] not in COND_JUMPS and previous['mnem'] not in _NON_WRITING \
                    and '[' not in destination and extract_registers(destination) & index_registers:
                start = position + 1
                break
        copies: set[str] = set()
        for previous in instructions_before[start:] if index_registers else []:
            parts = previous['operands'].split(',', 1)
            if previous['mnem'] in COND_JUMPS or previous['mnem'] in _NON_WRITING or '[' in parts[0]:
                continue
            destination_registers = extract_registers(parts[0]) - checked_registers
            if not destination_registers:
                continue
            source = parts[1].strip() if len(parts) == 2 else ''
            source_registers = extract_registers(source)
            if previous['mnem'] == 'lea':
                is_copy = len(source_registers) == 1 and source_registers & (index_registers | copies) \
                    and _stack_slot(source) is None
            elif previous['mnem'] in ('mov', 'movzx', 'movsx', 'movsxd'):
                is_copy = '[' not in source and len(source_registers) == 1 \
                    and bool(source_registers & (index_registers | copies))
            elif previous['mnem'] in ('shl', 'imul'):
                # `imul rcx, rdi, 0x230`, `shl rax, 4` on a fresh register
                is_copy = '[' not in source and source_registers <= (index_registers | copies | destination_registers) \
                    and bool(source_registers & (index_registers | copies))
            else:
                is_copy = False
            if is_copy:
                copies |= destination_registers
                if previous['mnem'] != 'mov' or source_registers & derived:
                    derived |= destination_registers
                else:
                    derived -= destination_registers
            elif destination_registers & copies and previous['mnem'] in ('shl', 'imul', 'inc', 'dec') \
                    and '[' not in source and not (previous['mnem'] == 'imul' and source.count(',') == 1):
                # computed in place from the copy: `shl rax, 4`
                derived |= destination_registers & copies
            elif destination_registers & copies and previous['mnem'] in ('add', 'sub') \
                    and re.fullmatch(r'(0x[0-9a-f]+|\d+)', source):
                # the copy plus a constant: `add rax, 8`
                derived |= destination_registers & copies
            elif destination_registers & copies:
                # overwritten, or mixed with another value
                copies -= destination_registers
                derived -= destination_registers
        # in a loop, a copy that can go up from round to round while the index does
        # not change is a counter of its own: `mov r13, rax; top: ...; lea r14, [r13 + 1];
        # mov r13, r14`. one that only counts down from the checked index stays below
        # it: `lea rax, [r8 - 1]; top: ...; dec rax`.
        if loop_varying is not None:
            copies = {copy for copy in copies
                      if copy not in (loop_rising or set()) or index_registers & loop_varying}
        related |= copies

        # the register whose earlier value is followed through `add rdi, 2` (see below)
        followed: Optional[str] = None
        for previous in reversed(instructions_before):
            # code after a conditional jump is reached by falling through it, so the
            # scan goes on past one; not past a jmp, whose next instruction is only
            # reached from somewhere else
            if previous['mnem'] in _RSP_MOVERS or previous['mnem'] == 'jmp':
                break
            if previous['mnem'] in COND_JUMPS:
                continue
            parts = previous['operands'].split(',', 1)
            if previous['mnem'] in ('inc', 'dec') and '[' not in parts[0]:
                if followed is not None and extract_registers(parts[0]) == {followed}:
                    continue
                if followed is None and extract_registers(parts[0]) & checked_registers:
                    # `lea rdi, [rdx + rsi]; inc rdi; cmp rdi, rbx`
                    followed = next(iter(extract_registers(parts[0])))
                    continue
            if len(parts) != 2:
                continue
            if followed is not None:
                if '[' in parts[0] or extract_registers(parts[0]) != {followed}:
                    continue
                # the earlier write of the followed register: its ingredients count,
                # or the stack slot it was loaded from
                if previous['mnem'] in ('mov', 'movzx', 'movsx'):
                    slot = _stack_slot(extract_bracket_operand(parts[1]))
                    if slot:
                        related_slots.add(slot)
                if previous['mnem'] in ('lea', 'add') and _stack_slot(extract_bracket_operand(parts[1])) is None:
                    related |= extract_registers(parts[1]) - {'rsp', 'rbp', 'rip'}
                if previous['mnem'] == 'add' and _stack_slot(extract_bracket_operand(parts[1])) is None:
                    continue
                break
            if '[' in parts[0]:
                # a store of the checked register between its last write and the
                # cmp: `mov [rsp+0x10], rax; cmp rax, rcx` - the index is reloaded
                # from that slot after the check, so the slot is related too
                slot = _stack_slot(extract_bracket_operand(parts[0]))
                if slot and previous['mnem'] == 'mov' and extract_registers(parts[1]) & checked_registers:
                    related_slots.add(slot)
                continue
            if not extract_registers(parts[0]) & checked_registers:
                continue
            # last write to the checked register before the cmp
            if previous['mnem'] in ('mov', 'movzx', 'movsx'):
                slot = _stack_slot(extract_bracket_operand(parts[1]))
                if slot:
                    related_slots.add(slot)
            if previous['mnem'] == 'mov' and re.fullmatch(r'\s*(0x[0-9a-f]+|\d+)\s*', parts[1]):
                constant_index = int(parts[1], 0)
            # the compared value built from other registers: `lea r15, [r11 + rcx];
            # cmp r15, rsi` checks r11 + rcx, and the access often indexes with one
            # part (`[r12 + rcx]`). the stack and frame pointers are never parts.
            if previous['mnem'] in ('lea', 'add', 'sub') and _stack_slot(extract_bracket_operand(parts[1])) is None:
                if previous['mnem'] != 'sub':
                    related |= extract_registers(parts[1]) - {'rsp', 'rbp', 'rip'}
                # `lea rdi, [rdx + rsi]; add rdi, 2; cmp rdi, rbx` checks rdx + rsi + 2:
                # the value before the add is an ingredient too, so its write is
                # followed further back
                if previous['mnem'] in ('add', 'sub'):
                    followed = next(iter(extract_registers(parts[0])))
                    continue
            break

        # every other compared register's last write, for the stack-slot rule only:
        # at o0 both values are loaded, `mov rax, [rsp + 0x40]; ...; mov rcx, [rcx + 8];
        # cmp rax, rcx`, and the scan above stops at rcx. the index is reloaded from
        # its slot after the check.
        remaining = set(checked_registers)
        for previous in reversed(instructions_before):
            if previous['mnem'] in _RSP_MOVERS or previous['mnem'] == 'jmp' or not remaining:
                break
            parts = previous['operands'].split(',', 1)
            if previous['mnem'] in COND_JUMPS or len(parts) != 2:
                continue
            if '[' in parts[0]:
                # a compared register stored after its last write, so the slot holds
                # the compared value at the cmp: `mov eax, eax; mov [rsp + 0x20], rax;
                # mov rcx, [rcx + 8]; cmp rax, rcx; jb ok` ... `ok: mov rdx, [rsp + 0x20]`
                slot = _stack_slot(extract_bracket_operand(parts[0]))
                if slot and previous['mnem'] == 'mov' and extract_registers(parts[1]) & remaining:
                    related_slots.add(slot)
                continue
            written = extract_registers(parts[0]) & remaining
            if not written:
                continue
            remaining -= written
            if previous['mnem'] in ('mov', 'movzx', 'movsx'):
                slot = _stack_slot(extract_bracket_operand(parts[1]))
                if slot:
                    related_slots.add(slot)

    for instruction in instructions_after:
        mnemonic = instruction['mnem']
        operands = instruction['operands']

        if mnemonic in ('ret', 'ret_far', 'retn'):
            if count_element_address and 'rax' in element_address:
                return instruction, {'element address returned in rax'}
            break
        if count_element_address and mnemonic == 'call' and element_address & ARGUMENT_REGISTERS:
            return instruction, {f"element address passed in {'/'.join(sorted(element_address & ARGUMENT_REGISTERS))}"}
        # padding: `nop word cs:[rax + rax]` reads nothing
        if mnemonic == 'nop':
            continue
        constant_operand = extract_bracket_operand(operands)
        if constant_index and constant_operand is not None and instruction['va'] not in skip_vas \
                and _stack_slot(constant_operand) is None and 'rip' not in constant_operand \
                and mnemonic != 'lea':
            # a constant index is written into the address: `mov eax, 0x10; cmp rax,
            # rcx; jae panic; mov rax, [rsp + 0xa8]; cmp byte [rax + 0x10], 0x20`.
            # only the first element read after the check is considered, and only a
            # plain `[base + offset]` with offset = index x element size.
            match = re.fullmatch(r'\[\s*(\w+)\s*\+\s*(0x[0-9a-f]+|\d+)\s*\]', constant_operand.strip())
            if match and len(extract_registers(constant_operand)) == 1 \
                    and int(match.group(2), 0) in {constant_index * size for size in (1, 2, 4, 8)}:
                return instruction, {f'constant index {hex(constant_index)}'}
            constant_index = None
        # a cmp/test reads memory too: `cmp bl, byte [rdx + r8]` compares the
        # element itself, so an indexed operand with a related register is the
        # access. anything else in a cmp/test is a second comparison and is skipped.
        if mnemonic in ('cmp', 'test'):
            memory_operand = extract_bracket_operand(operands)
            if memory_operand is not None and instruction['va'] not in skip_vas \
                    and _stack_slot(memory_operand) is None \
                    and extract_registers(memory_operand) & related \
                    and counts_as_access(instruction, memory_operand, extract_registers(memory_operand) & related):
                return instruction, extract_registers(memory_operand) & related
            continue

        memory_operand = extract_bracket_operand(operands)
        if memory_operand is not None and instruction['va'] not in skip_vas:
            memory_registers = extract_registers(memory_operand)
            # a bare stack slot is a variable, not an indexed access; but at o1+ rbp can
            # hold data: `shl rbp, 4; add rbp, [rsp + 0xb8]; mov rcx, [rbp]`
            is_slot = _stack_slot(memory_operand) is not None and not memory_registers & multiplied
            if not is_slot and memory_registers & related \
                    and counts_as_access(instruction, memory_operand, memory_registers & related):
                return instruction, memory_registers & related

        if mnemonic in _RSP_MOVERS:
            related_slots = {related_slot for related_slot in related_slots if 'rsp' not in related_slot}

        parts = operands.split(',', 1)
        if len(parts) != 2:
            continue
        destination_text, source_text = parts

        if count_element_address and '[' in destination_text and mnemonic == 'mov' \
                and extract_registers(source_text) & element_address:
            return instruction, extract_registers(source_text) & element_address
        # store: mov [slot], reg
        if '[' in destination_text:
            slot = _stack_slot(extract_bracket_operand(destination_text))
            if slot and mnemonic == 'mov':
                if extract_registers(source_text) & related:
                    related_slots.add(slot)
                    if extract_registers(source_text) & derived:
                        derived_slots.add(slot)
                    else:
                        derived_slots.discard(slot)
                    if extract_registers(source_text) & multiplied:
                        multiplied_slots.add(slot)
                    else:
                        multiplied_slots.discard(slot)
                else:
                    related_slots.discard(slot)
                    derived_slots.discard(slot)
                    multiplied_slots.discard(slot)
            continue

        destination_registers = extract_registers(destination_text)
        source_slot = _stack_slot(extract_bracket_operand(source_text))
        if source_slot is not None:
            source_related = source_slot in related_slots
        else:
            source_related = bool(extract_registers(source_text) & related)

        if source_slot is not None:
            source_derived = source_slot in derived_slots
        else:
            source_derived = bool(extract_registers(source_text) & derived)
        destination_related = bool(destination_registers & related)

        source_multiplied = (source_slot in multiplied_slots) if source_slot is not None \
            else bool(extract_registers(source_text) & multiplied)
        # the checked value times a constant: `imul rdx, rdi, 0x230`, `lea rax, [rbp*2]`,
        # `lea rax, [rdx + rdx*4]` (a related register in a scaled term, nothing unrelated)
        scaled_lea = mnemonic == 'lea' and source_slot is None and re.search(r'\*\s*\d', source_text) \
            and extract_registers(source_text) and extract_registers(source_text) <= related
        multiplies = (mnemonic == 'imul' and source_text.count(',') == 1 and source_related
                      and re.search(r',\s*(0x[0-9a-f]+|\d+)\s*$', source_text)) or scaled_lea
        if mnemonic in PROPAGATING_MNEMS:
            if source_related:
                related |= destination_registers
                # a plain copy keeps the source's kind; anything else computes a new value
                if mnemonic in ('mov', 'movzx', 'movsx', 'movsxd') and not source_derived:
                    derived -= destination_registers
                else:
                    derived |= destination_registers
                source_element = source_slot is None and bool(extract_registers(source_text) & element_address)
                if multiplies or (mnemonic in ('mov', 'add', 'lea') and source_multiplied):
                    multiplied |= destination_registers
                elif mnemonic in ('mov', 'lea', 'movzx', 'movsx', 'movsxd', 'imul'):
                    multiplied -= destination_registers
                if mnemonic == 'mov' and source_element:
                    element_address |= destination_registers
                elif mnemonic == 'add' and source_multiplied and not destination_related:
                    # a pointer plus the element offset: `shl rdx, 4; add rax, rdx`
                    element_address |= destination_registers
                elif mnemonic != 'add':
                    element_address -= destination_registers
            elif mnemonic in ('mov', 'lea', 'movzx', 'movsx', 'movsxd') \
                    or (mnemonic == 'imul' and source_text.count(',') == 1):
                # dest fully overwritten from unrelated sources. the three-operand
                # `imul rax, rdx, 0x38` writes rdx * 0x38 into rax and never reads rax
                related -= destination_registers
                derived -= destination_registers
                multiplied -= destination_registers
                element_address -= destination_registers
            elif destination_related:
                # add/sub/imul of something else into a related register. adding a
                # pointer to an element offset keeps it an element address
                derived |= destination_registers
                if mnemonic not in ('add',):
                    multiplied -= destination_registers
                    element_address -= destination_registers
                elif destination_registers & multiplied \
                        and not re.fullmatch(r'\s*-?(0x[0-9a-f]+|\d+)\s*', source_text):
                    # a pointer (register or memory), not a constant, added in
                    element_address |= destination_registers & multiplied
        elif destination_related and mnemonic in ('shl', 'sal', 'shr', 'sar', 'imul', 'and', 'or', 'neg', 'not', 'inc', 'dec'):
            # computed in place from the related value
            derived |= destination_registers
            element_address -= destination_registers
            if mnemonic in ('shl', 'sal') and re.fullmatch(r'\s*(0x[0-9a-f]+|\d+)\s*', source_text):
                multiplied |= destination_registers
            elif mnemonic == 'imul' and re.fullmatch(r'\s*(0x[0-9a-f]+|\d+)\s*', source_text):
                multiplied |= destination_registers
            else:
                multiplied -= destination_registers

    return None, set()


def axis_register_consistency(cmp_instruction: Optional[dict],
                               instructions_linear: list[dict],
                               instructions_before: Optional[list[dict]] = None,
                               instructions_safe_path: Optional[list[dict]] = None,
                               instructions_loop_path: Optional[list[dict]] = None,
                               loop_varying: Optional[set[str]] = None,
                               loop_rising: Optional[set[str]] = None,
                               instructions_chained_path: Optional[list[dict]] = None,
                               chained_check_registers: Optional[set[str]] = None,
                               index_registers: Optional[set[str]] = None,
                               paired_access: Optional[tuple] = None) -> AxisResult:
    # axis 5: the register used in the cmp, or a value derived from it, indexes a
    # memory access after the cmp. see trace_index_access for what "derived"
    # covers.
    if cmp_instruction is None:
        return AxisResult('REGISTER_CONSISTENCY', None,
                          'skipped - cmp instruction not identified')

    checked_registers = extract_registers(cmp_instruction['operands'])
    if not checked_registers:
        return AxisResult('REGISTER_CONSISTENCY', False,
                          f"cannot parse register from: {cmp_instruction['operands']}")

    operand_parts = [part.strip() for part in cmp_instruction['operands'].split(',')]

    # a length read from memory comes from the stack frame: `cmp rdx, qword [rbp - 0x58]`.
    # read through any other register, `cmp rdx, qword [rax - 0x58]`, it is a value at an
    # unrelated address, and the check no longer bounds the index. in all 20,739 real
    # checks of the rust 1.90 ground truth a memory length is `[rsp + c]` or `[rbp - c]`.
    if len(operand_parts) == 2 and '[' in operand_parts[1]:
        length_registers = extract_registers(extract_bracket_operand(operand_parts[1]) or '')
        if length_registers - {'rsp', 'rbp'}:
            return AxisResult('REGISTER_CONSISTENCY', False,
                f"length read through {'/'.join(sorted(length_registers - {'rsp', 'rbp'}))}, "
                f"not the stack frame: {cmp_instruction['operands']}")

    instruction, hit = trace_index_access(checked_registers, cmp_instruction['va'],
                                   instructions_linear[1:], instructions_before,
                                   loop_varying=loop_varying, loop_rising=loop_rising, cmp_operands=operand_parts)
    found_path = instructions_linear
    # `cmp; jb .safe; jmp .panic`: the straight-line code after the cmp is the panic
    # path, and the access is at the jump target. instructions_safe_path is the code
    # up to the jump followed by the code at its target, set only when the
    # fall-through is the panic side (see check_address).
    if instruction is None and instructions_safe_path:
        instruction, hit = trace_index_access(checked_registers, cmp_instruction['va'],
                                       instructions_safe_path[1:], instructions_before,
                                       loop_varying=loop_varying, loop_rising=loop_rising, cmp_operands=operand_parts)
        found_path = instructions_safe_path
    # two checks before the accesses (`a[i] = a[j]`): the access is on the safe side
    # of the second check. see check_address.
    if instruction is None and instructions_chained_path:
        # the accesses there that use the second check's own registers are that
        # check's, not this one's
        instruction, hit = trace_index_access(checked_registers, cmp_instruction['va'],
                                       instructions_chained_path[1:], instructions_before,
                                       loop_varying=loop_varying, loop_rising=loop_rising, cmp_operands=operand_parts)
        found_path = instructions_chained_path
        if instruction is not None and hit & (chained_check_registers or set()):
            instruction, hit = None, set()
    # check at the bottom of a loop, use at the top: `top: lea rcx, [r12 + r12*2]
    # ...; cmp r12, len; jae panic; ...; jne top`. instructions_loop_path is the code
    # from the cmp to the jump back, followed by the code at the top of the loop.
    # only when the checked value changes inside the loop: an index checked every
    # round without changing would have been moved out of the loop by the compiler
    if instruction is None and instructions_loop_path and checked_registers & (loop_varying or set()):
        instruction, hit = trace_index_access(checked_registers, cmp_instruction['va'],
                                       instructions_loop_path[1:], instructions_before,
                                       loop_varying=loop_varying, loop_rising=loop_rising, cmp_operands=operand_parts)
        found_path = instructions_loop_path
    # a reference to the element taken, not read here: `imul rcx, rdi, 0x230; add rcx,
    # [rip + X]; mov [rbp - 0x10d0], rcx`. from the index alone, never the length: an
    # end pointer `ptr + len * size` has the same shape. index_registers is set only
    # when the index side is certain (see check_address).
    if instruction is None and index_registers:
        for path in (instructions_linear, instructions_safe_path):
            if not path:
                continue
            instruction, hit = trace_index_access(index_registers, cmp_instruction['va'],
                                                  path[1:], instructions_before,
                                                  loop_varying=loop_varying, loop_rising=loop_rising,
                                                  cmp_operands=operand_parts, count_element_address=True)
            if instruction is not None:
                found_path = path
                break
    # the index and the element's byte offset kept in two registers that step together
    # (see _paired_counter_access). the access does not use the index register itself,
    # so it is not handed on to Stride Containment.
    if instruction is None and paired_access is not None:
        access, counter, offset = paired_access
        return AxisResult('REGISTER_CONSISTENCY', True,
            f"{'/'.join(sorted(counter))} counts the loop with {offset}, which steps by the element "
            f"size; {offset} used in '{access['mnem']} {access['operands']}' @ {hex(access['va'])}")
    if instruction is not None:
        return AxisResult('REGISTER_CONSISTENCY', True,
            f"{'/'.join(sorted(hit))} (checked: {'/'.join(sorted(checked_registers))}) "
            f"used in '{instruction['mnem']} {instruction['operands']}' @ {hex(instruction['va'])}",
            access=instruction, access_hit=set(hit), access_path=found_path)

    checked_str = '/'.join(sorted(checked_registers))
    return AxisResult('REGISTER_CONSISTENCY', False,
                      f"{checked_str} not found (directly or via propagation) "
                      f"in nearby memory accesses after cmp")


def find_frame_setup_backward(data: bytes, file_offset: int, segment_offset: int,
                               disassembler, window: int = 4096):
    # find the function's `sub rsp, N` by scanning back a bounded window from
    # file_offset, instead of forward from the start of the segment.
    #
    # segment-start scanning misaligns anywhere in a long stretch of unrelated
    # code, and one early bad byte cascades - including a stray 0xc3 that looks
    # like a ret and resets frame tracking before the real function starts.
    #
    # instead every candidate start in the window is disassembled forward, and only
    # one whose stream lands exactly on file_offset is trusted (the self-alignment
    # check real disassemblers use without symbols). among those, prefer one
    # preceded by a ret, else the earliest.
    search_start = max(segment_offset, file_offset - window)

    aligned_candidates = []  # (start, trimmed_instructions)
    for start in range(search_start, file_offset):
        chunk = data[start: file_offset + 16]
        instructions = list(disassembler.disasm(chunk, start))
        if any(instruction.address + instruction.size == file_offset for instruction in instructions):
            trimmed = [i for i in instructions if i.address < file_offset]
            aligned_candidates.append((start, trimmed))

    if not aligned_candidates:
        return None, None

    # prefer a candidate sitting just after a ret - a real function boundary
    def has_leading_return(start, trimmed):
        pre_chunk = data[max(segment_offset, start - 16): start]
        pre_instructions = list(disassembler.disasm(pre_chunk, max(segment_offset, start - 16)))
        return bool(pre_instructions) and pre_instructions[-1].mnemonic == 'ret'

    boundary_candidates = [candidate for candidate in aligned_candidates if has_leading_return(*candidate)]
    chosen = min(boundary_candidates or aligned_candidates, key=lambda candidate: candidate[0])
    _, trimmed_instructions = chosen

    # each candidate: [op_str, address, pushes since, bytes probed just before it].
    # two things look like the frame's `sub rsp, N` but are not all of it:
    #   - a large frame is allocated in 4 KiB steps, each probed (`sub rsp, 0x1000;
    #     mov qword ptr [rsp], 0`), then the rest; the frame is all of them together.
    #   - a call's stack arguments: `sub rsp, N; push ...; call; add rsp, N + 8*pushes`.
    #     once undone it is dropped, and the frame before it applies again (or none).
    candidates = []
    probed = 0
    for position, instruction in enumerate(trimmed_instructions):
        mnemonic, operands = instruction.mnemonic, instruction.op_str
        if mnemonic == 'sub' and operands == 'rsp, 0x1000' and position + 1 < len(trimmed_instructions) \
                and trimmed_instructions[position + 1].mnemonic in ('mov', 'or') \
                and trimmed_instructions[position + 1].op_str.startswith('qword ptr [rsp], 0'):
            probed += 0x1000
            continue
        if mnemonic == 'mov' and operands.startswith('qword ptr [rsp], 0') and probed:
            continue
        if (mnemonic == 'sub' and operands.startswith('rsp,')) or \
                (mnemonic == 'lea' and operands.startswith('rsp,') and '-' in operands):
            candidates.append([operands, instruction.address, 0, probed])
        elif mnemonic == 'push' and candidates:
            candidates[-1][2] += 1
        elif mnemonic == 'add' and operands.startswith('rsp,') and candidates and candidates[-1][2]:
            try:
                amount = int(operands.split(',', 1)[1].strip(), 0)
            except ValueError:
                amount = None
            top = candidates[-1]
            try:
                allocated = int(top[0].split(',', 1)[1].strip(), 0)
            except ValueError:
                allocated = None
            if amount is not None and allocated is not None and amount == allocated + 8 * top[2]:
                candidates.pop()
        probed = 0
    if not candidates:
        return None, None
    operands, address, _, probed = candidates[-1]
    if probed:
        try:
            operands = f"rsp, {hex(int(operands.split(',', 1)[1].strip(), 0) + probed)}"
        except ValueError:
            pass
    return operands, address


_EH_FRAME_CACHE: dict = {}


def _eh_frame_size(binary_path: str, va: int) -> Optional[int]:
    # the frame from the binary's unwind table (.eh_frame), which a stripped rust binary
    # keeps for unwinding panics. at va, CFA = rsp + N: the return address is at CFA - 8
    # and each saved register below it, so the locals run from rsp to
    # N - 8 - 8 * saved registers. None where the CFA is not rsp-based (frame pointer,
    # realigned stack) or no FDE covers va.
    if binary_path not in _EH_FRAME_CACHE:
        try:
            out = subprocess.run(['readelf', '--debug-dump=frames-interp', binary_path],
                                 capture_output=True, text=True, timeout=120).stdout
        except (OSError, subprocess.SubprocessError):
            out = ''
        fdes = []
        for block in out.split('\n\n'):
            match = re.search(r'FDE cie=\w+ pc=([0-9a-f]+)\.\.([0-9a-f]+)', block)
            lines = block.splitlines()
            header = next((line for line in lines if line.strip().startswith('LOC')), None)
            if not match or header is None:
                continue
            columns = header.split()
            rows = []
            for line in lines:
                parts = line.split()
                if len(parts) == len(columns) and re.fullmatch(r'[0-9a-f]{8,16}', parts[0]):
                    rows.append((int(parts[0], 16), dict(zip(columns, parts))))
            fdes.append((int(match.group(1), 16), int(match.group(2), 16), rows))
        fdes.sort(key=lambda fde: fde[0])
        _EH_FRAME_CACHE[binary_path] = (fdes, [fde[0] for fde in fdes])
    fdes, starts = _EH_FRAME_CACHE[binary_path]
    index = bisect.bisect_right(starts, va) - 1
    if index < 0 or not (fdes[index][0] <= va < fdes[index][1]):
        return None
    rows = [row for pc, row in fdes[index][2] if pc <= va]
    if not rows:
        return None
    match = re.fullmatch(r'rsp\+(\d+)', rows[-1].get('CFA', ''))
    if not match:
        return None
    saved = sum(1 for column, rule in rows[-1].items()
                if column not in ('LOC', 'CFA', 'ra') and re.fullmatch(r'c-\d+', rule))
    size = int(match.group(1)) - 8 - 8 * saved
    return size if size > 0 else None


_EXTENT_CACHE: dict = {}
_OPERAND_WIDTH = {'byte': 1, 'word': 2, 'dword': 4, 'qword': 8, 'xmmword': 16, 'ymmword': 32, 'zmmword': 64}


def _memory_terms(operand_string: str) -> Optional[tuple]:
    # capstone memory operand -> (width, base, index, displacement); width 0 if unsized
    match = re.search(r'(?:(\w+) ptr )?\[([^\]]+)\]', operand_string)
    if not match:
        return None
    width = _OPERAND_WIDTH.get(match.group(1), 0) if match.group(1) else 0
    base = index = None
    displacement = 0
    for term in re.findall(r'[+-]?[^+-]+', match.group(2).replace(' ', '')):
        sign = -1 if term.startswith('-') else 1
        term = term.lstrip('+-')
        if '*' in term:
            index = term.split('*')[0]
        elif re.fullmatch(r'0x[0-9a-f]+|\d+', term):
            displacement += sign * int(term, 0)
        elif base is None:
            base = term
        else:
            index = term
    return width, base, index, displacement


def _array_extent(binary_path: str, access_va: int, base_register: str, base_offset: int):
    # the size of the stack object the array lives in, where the function fills or copies
    # it as one block: memset/memcpy/memmove(dest = lea [base + off], size = constant), or
    # rep stos with a constant count. rust zero-initialises [0; N] and copies arrays this
    # way. returns (start, size, how) for the largest such block that contains base_offset,
    # or None. stripped binary only: the function from .eh_frame, the libc names from the
    # dynamic relocations of the GOT.
    import capstone
    if binary_path not in _EXTENT_CACHE:
        data = Path(binary_path).read_bytes()
        try:
            relocations = subprocess.run(['readelf', '-rW', binary_path], capture_output=True,
                                         text=True, timeout=120).stdout
        except (OSError, subprocess.SubprocessError):
            relocations = ''
        got = {}
        for line in relocations.splitlines():
            match = re.match(r'\s*([0-9a-f]+)\s+[0-9a-f]+\s+R_X86_64_(?:GLOB_DAT|JUMP_SLOT)\s+[0-9a-f]+\s+(\w+)', line)
            if match:
                got[int(match.group(1), 16)] = match.group(2)
        _eh_frame_size(binary_path, 0)                 # fills _EH_FRAME_CACHE
        _EXTENT_CACHE[binary_path] = (data, build_elf_segments(data), got)
    data, segments, got = _EXTENT_CACHE[binary_path]
    fdes, starts = _EH_FRAME_CACHE.get(binary_path, ([], []))
    position = bisect.bisect_right(starts, access_va) - 1
    if position < 0 or not (fdes[position][0] <= access_va < fdes[position][1]):
        return None
    low, high = fdes[position][0], fdes[position][1]
    offset = va_to_file(segments, low)
    if offset is None:
        return None
    disassembler = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)

    def callee(instruction):
        operands = instruction.op_str
        match = re.fullmatch(r'qword ptr \[rip \+ (0x[0-9a-f]+)\]', operands)
        if match:
            return got.get(instruction.address + instruction.size + int(match.group(1), 16))
        if re.fullmatch(r'0x[0-9a-f]+', operands):
            target_offset = va_to_file(segments, int(operands, 16))
            if target_offset is None:
                return None
            for stub in disassembler.disasm(data[target_offset:target_offset + 16], int(operands, 16)):
                match = re.fullmatch(r'qword ptr \[rip \+ (0x[0-9a-f]+)\]', stub.op_str)
                if stub.mnemonic == 'jmp' and match:
                    return got.get(stub.address + stub.size + int(match.group(1), 16))
                break
        return None

    def stack_lea(instruction):
        if instruction is None or instruction.mnemonic != 'lea':
            return None
        terms = _memory_terms(instruction.op_str)
        if terms and terms[1] == base_register and not terms[2]:
            return terms[3]
        return None

    def constant(instruction, names):
        if instruction is None or instruction.mnemonic != 'mov':
            return None
        match = re.fullmatch(rf'(?:{names}), (0x[0-9a-f]+|\d+)', instruction.op_str)
        return int(match.group(1), 0) if match else None

    blocks = []
    last = {}       # argument register -> its last writer since the previous call
    for instruction in disassembler.disasm(data[offset:offset + (high - low)], low):
        mnemonic = instruction.mnemonic
        if mnemonic == 'call':
            name = callee(instruction)
            if name in ('memset', 'memcpy', 'memmove', 'bzero'):
                size = constant(last.get('rsi' if name == 'bzero' else 'rdx'),
                                'rsi|esi' if name == 'bzero' else 'rdx|edx')
                for register in (('rdi', 'rsi') if name in ('memcpy', 'memmove') else ('rdi',)):
                    start = stack_lea(last.get(register))
                    if start is not None and size:
                        blocks.append((start, size, name))
            last.clear()
            continue
        if mnemonic.startswith('rep stos'):
            unit = {'q': 8, 'd': 4, 'w': 2, 'b': 1}.get(mnemonic[-1], 1)
            start = stack_lea(last.get('rdi'))
            count = constant(last.get('rcx'), 'rcx|ecx')
            if start is not None and count:
                blocks.append((start, count * unit, mnemonic))
        destination = instruction.op_str.split(',')[0].strip()
        for register, aliases in (('rdi', ('rdi', 'edi')), ('rsi', ('rsi', 'esi')),
                                  ('rdx', ('rdx', 'edx')), ('rcx', ('rcx', 'ecx'))):
            if destination in aliases:
                last[register] = instruction
    containing = [block for block in blocks if block[0] <= base_offset < block[0] + block[1]]
    return max(containing, key=lambda block: block[1]) if containing else None


def _access_width_at(binary_path: str, access_va: int) -> Optional[int]:
    # bytes the access instruction reads or writes; None for lea or unsized operands
    import capstone
    data = _EXTENT_CACHE[binary_path][0] if binary_path in _EXTENT_CACHE else Path(binary_path).read_bytes()
    offset = va_to_file(build_elf_segments(data), access_va)
    if offset is None:
        return None
    for instruction in capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64).disasm(data[offset:offset + 16], access_va):
        if instruction.mnemonic == 'lea':
            return None
        terms = _memory_terms(instruction.op_str)
        return terms[0] if terms and terms[0] else None
    return None


def precompute_frame_sizes(binary_path: str, file_offsets: list[int],
                           segments: list) -> dict[int, Optional[int]]:
    import capstone
    DISASSEMBLER = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    DISASSEMBLER.detail = False
    data = Path(binary_path).read_bytes()
    result = {}
    for file_offset in file_offsets:
        segment = next(((candidate_offset, candidate_va, candidate_size) for candidate_offset, candidate_va, candidate_size in segments
                    if candidate_offset <= file_offset < candidate_offset + candidate_size), None)
        if segment is None:
            result[file_offset] = None
            continue
        segment_offset, segment_va, segment_size = segment

        last_sub_rsp, last_sub_rsp_offset = find_frame_setup_backward(
            data, file_offset, segment_offset, DISASSEMBLER)
        # this returns a file offset; convert to va, since everything below
        # (including va_to_file) works in va units
        last_sub_rsp_va = file_to_va(segments, last_sub_rsp_offset) if last_sub_rsp_offset is not None else None

        frame_size = None
        if last_sub_rsp:
            immediate = last_sub_rsp.split(',', 1)[1].strip()
            try:
                frame_size = int(immediate, 16) if immediate.startswith('0x') else int(immediate)
            except ValueError:
                pass
        if last_sub_rsp_va:
            print(f"    frame @ {hex(last_sub_rsp_va)}: {last_sub_rsp} -> {frame_size}")
            # scan forward from sub rsp to find matching add rsp and collect all instructions
            scan_va = last_sub_rsp_va + 7  # sub rsp is 7 bytes
            add_found = None
            add_va = None
            frame_instructions = []
            for instruction in DISASSEMBLER.disasm(data[va_to_file(segments, scan_va) or 0:
                                       va_to_file(segments, scan_va) + 8000], scan_va):
                frame_instructions.append(instruction)
                if instruction.mnemonic == 'ret':
                    break
                if instruction.mnemonic == 'add' and instruction.op_str.startswith('rsp,'):
                    add_found = instruction.op_str
                    add_va = instruction.address
                    break
            
            # print full frame disassembly if frame was successfully found
            if frame_size is not None:
                print(f"    --- Full frame disassembly [0x{frame_size:x} bytes] ---")
                print(f"    {hex(last_sub_rsp_va)}  sub rsp, {hex(frame_size)}")
                for instruction in frame_instructions[:200]:  # limit to first 200 instructions (print only)
                    print(f"    {hex(instruction.address)}  {instruction.mnemonic} {instruction.op_str}")
                    if instruction.mnemonic == 'add' and instruction.op_str.startswith('rsp,'):
                        break
                print(f"    --- end of frame ---")
            
            if add_found:
                add_immediate = add_found.split(',', 1)[1].strip()
                try:
                    add_value = int(add_immediate, 16) if add_immediate.startswith('0x') else int(add_immediate)
                    match = add_value == frame_size
                    print(f"    epilogue @ {hex(add_va)}: {add_found} -> "
                          f"{'MATCH' if match else f'MISMATCH (sub={frame_size} add={add_value})'}")
                except ValueError:
                    print(f"    epilogue: could not parse {add_found}")
            else:
                print(f"    epilogue: no add rsp found before ret")
        if frame_size is None:
            # only where the search finds no frame: every frame it finds stays as it was
            frame_size = _eh_frame_size(binary_path, segment_va + file_offset - segment_offset)
            if frame_size is not None:
                print(f"    frame from .eh_frame: {frame_size}")
        result[file_offset] = frame_size
    return result


_ACCESS_WIDTHS = {'byte': 1, 'word': 2, 'dword': 4, 'qword': 8, 'xmmword': 16, 'ymmword': 32}


def _sibling_field_access(nearby: list[dict], scale: int, displacement: int) -> bool:
    # another access of the same element size at a field inside the element the
    # narrow load reads (displacement+1 .. displacement+scale-1): the element is a
    # struct and the load reads its first field, e.g. brotli's 4-byte huffman entry
    # {bits: u8, value: u16}, read as word [rsp + i*4 + 0x614] and byte [... + 0x616].
    for instruction in nearby or []:
        content = (extract_bracket_operand(instruction['operands'].lower()) or '').strip('[]')
        match = re.search(r'\*\s*' + str(scale) + r'\s*\+\s*(0x[0-9a-f]+|\d+)\s*$', content)
        if match and 0 < int(match.group(1), 0) - displacement < scale:
            return True
    return False


def _element_size_mismatch(access_instruction: Optional[dict], scale: Optional[int],
                           nearby: Optional[list[dict]] = None) -> Optional[str]:
    # see axis_stride_contained: a reason when the access does not move one element
    if access_instruction is None or not scale or scale < 2 or access_instruction['mnem'] == 'lea':
        return None
    operands = access_instruction['operands'].lower()
    content = (extract_bracket_operand(operands) or '').strip('[]')
    if not re.search(r'\*\s*' + str(scale) + r'\b', content):
        return None
    width_match = re.search(r'\b(byte|word|dword|qword|xmmword|ymmword)\b', operands)
    if not width_match:
        return None
    width = _ACCESS_WIDTHS[width_match.group(1)]
    if width > scale:
        return (f"access moves {width} bytes per {scale}-byte element (overlaps the next one): "
                f"{access_instruction['mnem']} {access_instruction['operands']} @ {hex(access_instruction['va'])}")
    displacement_match = re.search(r'\*\s*\d+\s*([+-])\s*(0x[0-9a-f]+|\d+)\s*$', content)
    displacement = int(displacement_match.group(2), 0) if displacement_match else 0
    is_store = '[' in operands.split(',', 1)[0] and access_instruction['mnem'] not in ('cmp', 'test', 'bt')
    if width < scale and displacement % scale == 0 and not is_store \
            and not _sibling_field_access(nearby, scale, displacement):
        return (f"load of {width} bytes per {scale}-byte element, not at a field offset: "
                f"{access_instruction['mnem']} {access_instruction['operands']} @ {hex(access_instruction['va'])}")
    return None


def _saved_register_bytes(r2, va: int) -> Optional[int]:
    # bytes of registers the function pushes right after `push rbp; mov rbp, rsp`.
    # they sit just below rbp, so rbp-based locals end below them.
    raw = bytes.fromhex(r2.cmd(f'p8 8192 @ {max(va - 8192, 0)}').strip() or '00')
    start = raw.rfind(bytes.fromhex('554889e5'))
    if start < 0:
        return None
    pushes = 0
    for instruction in r2_disassemble(r2, max(va - 8192, 0) + start + 4, 8):
        if instruction['mnem'] != 'push':
            break
        pushes += 1
    return 8 * pushes


def _rbp_is_frame_pointer(r2, va: int, window: int = 4096) -> Optional[bool]:
    # optimized rust code keeps no frame pointer by default: rbp is then an ordinary
    # register, often holding a heap pointer (`mov rbp, qword [rsp + 0x8]`). rbp is the
    # frame base only when the function set it from rsp. the last instruction before va
    # that writes rbp decides: `mov rbp, rsp` -> True, any other write -> False, none
    # found -> None. `pop rbp` is skipped: early-return epilogues lie before the access
    # in the code but not on its path.
    import capstone
    start = max(va - window, 0)
    raw = bytes.fromhex(r2.cmd(f'p8 {va - start} @ {start}').strip() or '00')
    disassembler = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    instructions = None
    for skip in range(min(64, len(raw))):           # self-alignment: a stream that lands on va
        candidate = list(disassembler.disasm(raw[skip:], start + skip))
        if candidate and candidate[-1].address + candidate[-1].size == va:
            instructions = candidate
            break
    if instructions is None:
        return None
    for instruction in reversed(instructions):
        if instruction.mnemonic == 'pop':
            continue
        destination = instruction.op_str.split(',', 1)[0].strip()
        if destination in ('rbp', 'ebp') and ',' in instruction.op_str:
            return instruction.mnemonic == 'mov' and instruction.op_str.replace(' ', '') == 'rbp,rsp'
        if instruction.mnemonic == 'xchg' and 'rbp' in instruction.op_str:
            return False
    return None


def _compared_index_shift(cmp_instruction: dict, index_register: str,
                          instructions_backward: Optional[list[dict]]) -> Optional[int]:
    # the compared value as the access index minus a constant: `lea rdi, [r15 - 0x31];
    # cmp rdi, 0x19` before `[rbp + r15*4 - 0x204]`. returns that constant (0 when the
    # index itself is compared), or None when the relation is not that simple.
    compared = next(iter(extract_registers(cmp_instruction['operands'].split(',', 1)[0])), None)
    if compared == index_register:
        return 0
    for instruction in reversed((instructions_backward or [])[-6:]):
        destination = instruction['operands'].split(',', 1)[0]
        if compared in extract_registers(destination) and '[' not in destination:
            match = re.fullmatch(r'\[([a-z0-9]+) ([+-]) (0x[0-9a-f]+|\d+)\]',
                                 (extract_bracket_operand(instruction['operands']) or '').lower())
            if instruction['mnem'] == 'lea' and match and index_register in extract_registers(match.group(1)):
                return int(match.group(3), 0) * (1 if match.group(2) == '-' else -1)
            return None
    return None


# sibling checks: other checks in the same function guarding the same array. the
# compiler uses one element size and one bound for an array, so a check that differs
# from its siblings was changed. in the rust 1.90 ground truth, 1,020 real checks have
# siblings (540 by element size, 480 by constant bound) and none differs.
_SIBLING_CACHE: dict = {}


def _sibling_destinations(instruction: dict) -> set:
    destination = instruction['operands'].split(',', 1)[0]
    return set() if '[' in destination else extract_registers(destination)


def _sibling_describe(forward: list[dict], backward: list[dict]) -> Optional[dict]:
    # the check at forward[0]: what it compares, where the array pointer comes from,
    # the access displacement and the element size (multiplications included)
    cmp_instruction = forward[0]
    if cmp_instruction['mnem'] != 'cmp' or len(forward) < 3 or not forward[1]['mnem'].startswith('j'):
        return None
    parts = [part.strip() for part in cmp_instruction['operands'].lower().split(',')]
    if len(parts) != 2:
        return None
    index = next(iter(extract_registers(parts[0])), None)
    if index is None or '[' in parts[0]:
        return None
    constant = re.fullmatch(r'(0x[0-9a-f]+|\d+)', parts[1])
    if constant:
        length, bound = None, int(constant.group(1), 0)
    elif '[' in parts[1]:
        length, bound = extract_bracket_operand(parts[1]), None
    else:
        return None
    multiplier, tracked = 1, {index}
    pointer_source = {}
    for instruction in backward[-6:]:
        slot = re.fullmatch(r'(qword ptr |qword )?\[(rbp|rsp) [+-] (0x[0-9a-f]+|\d+)\]',
                            instruction['operands'].split(',', 1)[-1].strip().lower())
        if instruction['mnem'] == 'mov' and slot:
            for register in _sibling_destinations(instruction):
                pointer_source[register] = instruction['operands'].split(',', 1)[1].strip()
        else:
            for register in _sibling_destinations(instruction):
                pointer_source.pop(register, None)
    for instruction in forward[2:14]:
        operands = instruction['operands'].lower()
        content = (extract_bracket_operand(operands) or '').strip('[]')
        scaled = re.fullmatch(r'([a-z0-9]+) \+ ([a-z0-9]+)\*(\d+)(?: ([+-]) (0x[0-9a-f]+|\d+))?', content)
        if instruction['mnem'] == 'lea' and scaled and scaled.group(1) == scaled.group(2) \
                and extract_registers(scaled.group(1)) & tracked and not scaled.group(4):
            tracked = _sibling_destinations(instruction)
            multiplier *= int(scaled.group(3)) + 1
            continue
        if instruction['mnem'] == 'shl' and _sibling_destinations(instruction) & tracked:
            shift = re.search(r',\s*(\d+|0x[0-9a-f]+)$', operands)
            if shift:
                multiplier *= 1 << int(shift.group(1), 0)
                continue
        if instruction['mnem'] == 'imul' and operands.count(',') == 2 \
                and extract_registers(operands.split(',')[1]) & tracked:
            tracked = _sibling_destinations(instruction)
            multiplier *= int(operands.split(',')[2].strip(), 0)
            continue
        if scaled and extract_registers(scaled.group(2)) & tracked:
            base = next(iter(extract_registers(scaled.group(1))), None)
            displacement = int(scaled.group(5), 0) * (1 if scaled.group(4) == '+' else -1) if scaled.group(5) else 0
            return {'length': length, 'bound': bound,
                    'source': pointer_source.get(base, 'reg:' + str(base)),
                    'displacement': displacement, 'element': multiplier * int(scaled.group(3))}
        if instruction['mnem'] == 'mov' and re.fullmatch(
                r'[a-z0-9]+, qword \[(rbp|rsp) [+-] (0x[0-9a-f]+|\d+)\]', operands):
            for register in _sibling_destinations(instruction):
                pointer_source[register] = operands.split(',', 1)[1].strip()
            continue
        if _sibling_destinations(instruction) & tracked or instruction['mnem'] in ('call', 'ret') \
                or instruction['mnem'].startswith('jmp'):
            return None
    return None


def _sibling_checks(r2, va: int) -> Optional[dict]:
    # every describable cmp of the function holding va (rbp frames: from `push rbp;
    # mov rbp, rsp` to the next one), keyed by address
    raw = bytes.fromhex(r2.cmd(f'p8 8192 @ {max(va - 8192, 0)}').strip() or '00')
    found = raw.rfind(bytes.fromhex('554889e5'))
    if found < 0:
        return None
    start = max(va - 8192, 0) + found
    key = (_CURRENT_BINARY_PATH, start)
    if key in _SIBLING_CACHE:
        return _SIBLING_CACHE[key]
    code = []
    for instruction in r2_disassemble(r2, start, 6000):
        if instruction['va'] > start and instruction['mnem'] == 'push' and instruction['operands'] == 'rbp':
            break
        code.append(instruction)
        if instruction['va'] > va and instruction['mnem'].startswith('ret') and len(code) > 50 \
                and instruction['va'] > va + 4096:
            break
    checks = {}
    for position, instruction in enumerate(code):
        if instruction['mnem'] == 'cmp':
            description = _sibling_describe(code[position:position + 16], code[max(0, position - 6):position])
            if description:
                checks[instruction['va']] = description
    _SIBLING_CACHE[key] = checks
    return checks


def _sibling_disagreement(r2, va: int) -> Optional[str]:
    # a reason when this check's element size or bound differs from every sibling's
    checks = _sibling_checks(r2, va)
    me = checks.get(va) if checks else None
    if not me or me['source'].startswith('reg:'):
        return None
    siblings = [description for other, description in checks.items()
                if other != va and description['source'] == me['source']]
    if me['length'] is not None:
        siblings = [description for description in siblings if description['length'] == me['length']]
        if siblings and me['element'] not in {description['element'] for description in siblings}:
            return (f"element size {me['element']} differs from {len(siblings)} other check(s) of the same "
                    f"array (length {me['length']}, pointer {me['source']}): "
                    f"{sorted({description['element'] for description in siblings})}")
        return None
    siblings = [description for description in siblings if description['bound'] is not None
                and description['displacement'] == me['displacement'] and description['element'] == me['element']]
    if siblings and me['bound'] not in {description['bound'] for description in siblings}:
        return (f"bound {hex(me['bound'])} differs from {len(siblings)} other check(s) of the same array "
                f"(pointer {me['source']}, offset {me['displacement']}, element {me['element']}): "
                f"{sorted(hex(description['bound']) for description in siblings)}")
    return None


def _stride_access(cmp_instruction: dict, instructions_forward: list[dict]) -> tuple[Optional[int], Optional[int]]:
    # the indexed access after the cmp, and its element size: (scale, access_va)
    scale = None
    access_va = None
    
    # find scale first: look for explicit scaling (scale*...)
    for instruction in instructions_forward[1:]:
        match = re.search(r'\*(0x[0-9a-fA-F]+|\d+)', instruction['operands'])
        if match:
            raw = match.group(1)
            scale_value = int(raw, 16) if raw.startswith('0x') else int(raw)
            if scale_value > 0:
                scale = scale_value
                access_va = instruction['va']
                break
    
    # if no explicit scale found, look for unscaled (scale=1) indexed access
    # must have: cmp register in a memory index position (between [ and ])
    if scale is None:
        register_match = re.search(r'\b(r[a-z0-9]+|e[a-z]+)\b', cmp_instruction['operands'].lower())
        if register_match:
            register = register_match.group(1)
            for instruction in instructions_forward[1:]:
                # look for the cmp register used as an index within [...] 
                operands_lower = instruction['operands'].lower()
                if '[' in operands_lower and '*' not in operands_lower:
                    # check if cmp_register appears inside brackets as an index (e.g., [base + reg] or [reg + ...])
                    # this matches [rax + rcx] or [rcx + ...] patterns
                    if re.search(rf'\[\s*[a-z0-9]+\s*\+\s*{register}\b', operands_lower) or \
                       re.search(rf'\[\s*{register}\s*\+', operands_lower):
                        # found: cmp register is used as an index in memory access
                        scale = 1
                        access_va = instruction['va']
                        break

    return scale, access_va


def _traced_access_layout(access_instruction: dict, hit: set, path: list[dict],
                          instructions_before: Optional[list[dict]]) -> Optional[tuple]:
    # the access found by Register Consistency (trace_index_access), as
    # (element size, base register or None, hardware scale): the index's
    # multiplications on the way, `lea r13, [rdi + rdi*4]` then `[rdx + r13*4]` is
    # 20 bytes, `shl r8, 4` then `[rdi + r8]` is 16. None when the index's way to the
    # access is not a plain chain of copies and multiplications.
    # a lea that only multiplies the index (`lea rcx, [r14 + r14*4]`) is not the access:
    # the access is the next instruction that indexes memory with its result
    for _ in range(3):
        if access_instruction['mnem'] != 'lea':
            break
        inner = (extract_bracket_operand(access_instruction['operands'].lower()) or '').strip('[]')
        if len({frozenset(extract_registers(term)) for term in re.split(r'[+-]', inner)
                if extract_registers(term)}) != 1:
            break
        destination = extract_registers(access_instruction['operands'].split(',', 1)[0])
        start = next((i for i, instruction in enumerate(path) if instruction['va'] == access_instruction['va']), None)
        if start is None:
            return None
        following = None
        for instruction in path[start + 1:start + 9]:
            if instruction['mnem'] in _RSP_MOVERS or instruction['mnem'].startswith('jmp'):
                break
            if destination & extract_registers(extract_bracket_operand(instruction['operands']) or ''):
                following = instruction
                break
            if '[' not in instruction['operands'].split(',', 1)[0] \
                    and destination & extract_registers(instruction['operands'].split(',', 1)[0]):
                break
        if following is None:
            return None
        access_instruction, hit = following, destination
    content = (extract_bracket_operand(access_instruction['operands'].lower()) or '').strip('[]')
    terms = [term.strip() for term in re.split(r'[+-]', content) if extract_registers(term)]
    index_term = next((t for t in terms if '*' in t and extract_registers(t) & hit), None) \
        or next((t for t in terms if extract_registers(t) & hit), None)
    if index_term is None:
        return None
    index_register = next(iter(extract_registers(index_term)))
    hardware_scale = int(index_term.split('*')[1], 0) if '*' in index_term else 1
    bases = [next(iter(extract_registers(t))) for t in terms if t != index_term and '*' not in t]
    base_register = bases[0] if len(bases) == 1 else None

    # the instructions before the access, cmp included, then the ones before the cmp
    position = next((i for i, instruction in enumerate(path) if instruction['va'] == access_instruction['va']), None)
    if position is None:
        return None
    # the access must be reachable from the check along this path: a jmp (or ret)
    # in between that does not go to the next instruction of the path sends
    # execution elsewhere, and the access belongs to other code (a neighbouring check)
    for i in range(1, position):
        instruction = path[i]
        if instruction['mnem'] in ('ret', 'retn', 'ud2', 'hlt', 'int3'):
            return 'unreachable'
        if instruction['mnem'] == 'jmp' and instruction.get('jump') != path[i + 1]['va']:
            return 'unreachable'
    code = list(instructions_before or []) + path[:position]
    cmp_position = len(instructions_before or [])
    compared = set().union(*[extract_registers(part) for part in path[0]['operands'].split(',')
                             if '[' not in part]) if path else set()

    def factor(register: str, end: int, depth: int = 0) -> Optional[int]:
        if depth > 12:
            return None
        for i in range(end - 1, -1, -1):
            instruction = code[i]
            if i == cmp_position:
                if register in compared:
                    return 1
                continue
            if instruction['mnem'] in COND_JUMPS or instruction['mnem'] in _NON_WRITING:
                continue
            if instruction['mnem'] in _RSP_MOVERS or instruction['mnem'].startswith('jmp'):
                return 1 if i < cmp_position else None
            parts = [part.strip() for part in instruction['operands'].lower().split(',')]
            if '[' in parts[0] or register not in extract_registers(parts[0]):
                continue
            mnem = instruction['mnem']
            if mnem == 'lea' and len(parts) == 2:
                inner = (extract_bracket_operand(parts[1]) or '').strip('[]')
                lea_terms = [t.strip() for t in re.split(r'[+-]', inner) if extract_registers(t)]
                scaled = [t for t in lea_terms if '*' in t]
                plain = [t for t in lea_terms if '*' not in t]
                if scaled:
                    source = next(iter(extract_registers(scaled[0])))
                    multiplier = int(scaled[0].split('*')[1], 0)
                    if plain and extract_registers(plain[0]) == {source}:
                        multiplier += 1          # [a + a*k]
                    inner_factor = factor(source, i, depth + 1)
                    return None if inner_factor is None else inner_factor * multiplier
                if len(plain) == 1:               # [a + c]
                    return factor(next(iter(extract_registers(plain[0]))), i, depth + 1)
                return None
            if mnem in ('mov', 'movzx', 'movsx', 'movsxd') and len(parts) == 2:
                if '[' in parts[1]:
                    return 1                      # reloaded from a stack slot
                sources = extract_registers(parts[1])
                return factor(next(iter(sources)), i, depth + 1) if len(sources) == 1 else None
            if mnem == 'shl' and len(parts) == 2 and re.fullmatch(r'0x[0-9a-f]+|\d+', parts[1]):
                inner_factor = factor(register, i, depth + 1)
                return None if inner_factor is None else inner_factor << int(parts[1], 0)
            if mnem == 'imul' and len(parts) == 3 and re.fullmatch(r'0x[0-9a-f]+|\d+', parts[2]):
                sources = extract_registers(parts[1])
                if len(sources) != 1 or '[' in parts[1]:
                    return None
                inner_factor = factor(next(iter(sources)), i, depth + 1)
                return None if inner_factor is None else inner_factor * int(parts[2], 0)
            if mnem == 'imul' and len(parts) == 2 and re.fullmatch(r'0x[0-9a-f]+|\d+', parts[1]):
                inner_factor = factor(register, i, depth + 1)
                return None if inner_factor is None else inner_factor * int(parts[1], 0)
            if mnem in ('add', 'sub', 'inc', 'dec'):
                return factor(register, i, depth + 1)   # a pointer or an offset added
            return None
        return 1

    index_factor = factor(index_register, len(code))
    if index_factor is None:
        return None
    return index_factor * hardware_scale, base_register, hardware_scale, access_instruction


_ACCESS_WIDTHS = {'byte': 1, 'word': 2, 'dword': 4, 'qword': 8, 'tbyte': 10,
                  'xmmword': 16, 'oword': 16, 'ymmword': 32, 'zmmword': 64}


def _access_width(instruction: dict) -> Optional[int]:
    # bytes the access reads or writes: the size keyword of its memory operand
    # (`dword [rbp + rcx*4 + 8]`), else the size of its register operand
    operands = instruction['operands'].lower()
    match = re.search(r'\b(byte|word|dword|qword|tbyte|xmmword|oword|ymmword|zmmword)\b', operands)
    if match:
        return _ACCESS_WIDTHS[match.group(1)]
    for part in operands.split(','):
        part = part.strip()
        if '[' in part:
            continue
        if re.fullmatch(r'r[a-ds][xip]|r[sd]i|r[sb]p|r\d+', part):
            return 8
        if re.fullmatch(r'e[a-ds][xip]|e[sd]i|e[sb]p|r\d+d', part):
            return 4
        if re.fullmatch(r'[a-ds][xip]|[sd]i|[sb]p|r\d+w', part):
            return 2
        if re.fullmatch(r'[a-d][lh]|[sd]il|[sb]pl|r\d+b', part):
            return 1
        if re.fullmatch(r'xmm\d+', part):
            return 16
        if re.fullmatch(r'ymm\d+', part):
            return 32
    return None


_UNSIGNED_JUMPS = {
    'jae': lambda a, b: a >= b, 'jnb': lambda a, b: a >= b, 'jnc': lambda a, b: a >= b,
    'jb': lambda a, b: a < b, 'jc': lambda a, b: a < b, 'jnae': lambda a, b: a < b,
    'ja': lambda a, b: a > b, 'jnbe': lambda a, b: a > b,
    'jbe': lambda a, b: a <= b, 'jna': lambda a, b: a <= b,
}


def _admitted_range(mnemonic: str, a: int, b: int) -> Optional[tuple]:
    # the access ran, so the check let these values through: the relation that held
    # is the one it enforces. returns (which operand is the index, its largest
    # admitted value). an off-by-one condition (ja for jae) widens the range.
    condition = _UNSIGNED_JUMPS.get(mnemonic)
    if condition is None:
        return None
    held = condition(a, b)
    if mnemonic in ('jae', 'jnb', 'jnc', 'jb', 'jc', 'jnae'):
        strict_a_below_b = not held if mnemonic in ('jae', 'jnb', 'jnc') else held
        # a < b held, or a >= b held
        return (0, b - 1) if strict_a_below_b else (1, a)
    a_above_b = held if mnemonic in ('ja', 'jnbe') else not held
    # a > b held, or a <= b held
    return (1, a - 1) if a_above_b else (0, b)


def _operand_value(part: str, registers: dict) -> Optional[int]:
    # a memory operand of the cmp: the value the instrumentation read at that firing
    # (mem0, the instruction's first memory read), `cmp rax, qword [rsp + 0x20]`
    if '[' in part:
        return registers.get('mem0')
    constant = re.fullmatch(r'(0x[0-9a-f]+|\d+)', part)
    if constant:
        return int(constant.group(1), 0)
    family = extract_registers(part)
    if len(family) != 1 or next(iter(family)) not in registers:
        return None
    value = registers[next(iter(family))]
    if re.fullmatch(r'e[a-z]{2}|r\d+d', part):
        value &= 0xffffffff
    return value


def _accessed_address(access_instruction: dict, registers: dict) -> Optional[int]:
    content = (extract_bracket_operand(access_instruction['operands'].lower()) or '').strip('[]')
    if not content or 'rip' in content:
        return None
    address = 0
    for sign, term in re.findall(r'([+-]?)\s*([^+-]+)', content):
        term = term.strip()
        factor = -1 if sign == '-' else 1
        if '*' in term:
            register, multiplier = (x.strip() for x in term.split('*'))
            value = _operand_value(register, registers)
            if value is None:
                return None
            address += factor * value * int(multiplier, 0)
        elif re.fullmatch(r'0x[0-9a-f]+|\d+', term):
            address += factor * int(term, 0)
        else:
            value = _operand_value(term, registers)
            if value is None:
                return None
            address += factor * value
    return address & 0xffffffffffffffff


def _stride_runtime_pairs(cmp_instruction: dict, cmp_va: int, access_instruction: dict,
                          element: int, jump_mnemonic: str, dr_trace: 'DrTrace'):
    # each recorded run of the check followed by the access: from the address the
    # access really touched, the largest index the check admits reaches
    #   address + element * (largest - index) + width
    # which must stay inside the allocation holding that address. it uses only what
    # ran: the condition that held, the registers at the access, the live blocks.
    # None if no run of the pair was recorded (the caller then falls back).
    parts = [part.strip() for part in cmp_instruction['operands'].lower().split(',')]
    if len(parts) != 2 or sum('[' in part for part in parts) > 1:
        return None
    width = _access_width(access_instruction) or element
    checked, worst = 0, None
    for cmp_registers, access_registers, blocks in dr_trace.pairs(cmp_va, access_instruction['va']):
        a, b = (_operand_value(part, cmp_registers) for part in parts)
        address = _accessed_address(access_instruction, access_registers)
        if a is None or b is None or address is None:
            continue
        admitted = _admitted_range(jump_mnemonic, a, b)
        if admitted is None:
            return None
        index = a if admitted[0] == 0 else b
        largest = admitted[1]
        block = next(((start, size) for start, size in blocks.items()
                      if start <= address < start + size), None)
        if block is None:
            continue
        start, size = block
        end = address + element * (largest - index) + width
        checked += 1
        if worst is None or end - (start + size) > worst[0] - (worst[1] + worst[2]):
            worst = (end, start, size, index, largest, address)
    if not checked:
        return None
    end, start, size, index, largest, address = worst
    passed = end <= start + size
    return AxisResult('STRIDE_CONTAINED', passed,
        f"runtime ({checked} run(s)): index {index} -> largest admitted {largest}, element {element}, "
        f"width {width}: ends at block+{end - start} {'<=' if passed else '>'} {size}-byte block "
        f"@ {hex(access_instruction['va'])}")


def _stride_runtime(cmp_instruction: dict, cmp_va: int, access_instruction: Optional[dict],
                    instructions_forward: list[dict], scale: int, jump_mnemonic: str,
                    dr_trace: Optional['DrTrace'], dr_registers: Optional[dict],
                    alloc_table: Optional[dict], base_override: Optional[str] = None):
    # heap arrays, with a dynamorio log: does bound * scale fit in the block the
    # array's pointer points into? returns an AxisResult when it can decide, else
    # a short reason why not (or None without any log).
    if access_instruction is None:
        return None
    entry = None
    if dr_trace is not None:
        entry = dr_trace.lookup(cmp_va, access_instruction['va'])
        if entry is None:
            return 'the check never ran'
    elif dr_registers and alloc_table:
        entry = {'cmp_registers': dr_registers, 'access_registers': None,
                 'blocks': alloc_table, 'cmp_hits': None}
    if entry is None:
        return None
    cmp_registers = entry['cmp_registers']
    if dr_trace is not None:
        decided = _stride_runtime_pairs(cmp_instruction, cmp_va, access_instruction, scale,
                                        jump_mnemonic, dr_trace)
        if decided is not None:
            return decided

    # the bound: a constant, or the larger of the two compared registers. at a
    # firing that passed the check the length is the larger one, whichever side
    # of the cmp it is on.
    parts = [part.strip() for part in cmp_instruction['operands'].lower().split(',')]
    if len(parts) != 2 or '[' in cmp_instruction['operands']:
        return 'bound read from memory, not in the log'
    constant = re.fullmatch(r'(0x[0-9a-f]+|\d+)', parts[1])
    if constant:
        bound = int(constant.group(1), 0)
        if jump_mnemonic in ('ja', 'jnbe'):
            bound += 1
    else:
        values = []
        for part in parts:
            family = extract_registers(part)
            if len(family) != 1 or next(iter(family)) not in cmp_registers:
                return f'no runtime value for {part}'
            value = cmp_registers[next(iter(family))]
            if re.fullmatch(r'e[a-z]{2}|r\d+d', part):
                value &= 0xffffffff
            values.append(value)
        bound = max(values)

    # the array's pointer: the base register at the access; at the cmp only if
    # nothing in between writes it
    content = (extract_bracket_operand(access_instruction['operands']) or '').strip('[]').lower()
    base_match = re.match(r'\s*([a-z0-9]+)', content)
    if not base_match:
        return None
    base_register = base_override or next(iter(extract_registers(base_match.group(1))), None)
    registers = entry['access_registers']
    if registers is None:
        between = []
        for instruction in instructions_forward[1:]:
            if instruction['va'] == access_instruction['va']:
                break
            between.append(instruction)
        if any(instruction['mnem'] == 'call' or base_register in extract_registers(
                instruction['operands'].split(',', 1)[0]) for instruction in between):
            return f'the access never ran and {base_register} changes after the cmp'
        registers = cmp_registers
    pointer = registers.get(base_register)
    if pointer is None:
        return None
    displacement = 0
    displacement_match = re.search(r'([+-])\s*(0x[0-9a-f]+|\d+)\s*$', content)
    if displacement_match:
        displacement = int(displacement_match.group(2), 0) * (1 if displacement_match.group(1) == '+' else -1)

    block = next(((start, size) for start, size in entry['blocks'].items()
                  if start <= pointer < start + size), None)
    if block is None:
        return f'{base_register} is not in a tracked heap block'
    start, size = block
    room = start + size - pointer
    # the largest index the check admits is bound - 1, and the access then ends
    # `width` bytes past its element's offset: (bound - 1) * scale + offset + width
    width = _access_width(access_instruction) or scale
    reach = displacement + (bound - 1) * scale + width
    passed = reach <= room
    hits = f", cmp ran {entry['cmp_hits']}x" if entry['cmp_hits'] is not None else ''
    return AxisResult('STRIDE_CONTAINED', passed,
        f"runtime: (bound={bound} - 1) * scale={scale}" + (f" {displacement:+d}" if displacement else '')
        + f" + width={width} = {reach} {'<=' if passed else '>'} {room} bytes left in a {size}-byte block"
        + f" @ {hex(access_instruction['va'])}{hits}")


def axis_stride_contained(cmp_instruction: Optional[dict], cmp_va: int,
                           instructions_forward: list[dict],
                           frame_size: Optional[int] = None,
                           dr_registers: dict = None,
                           jump_mnemonic: str = '',
                           alloc_table: dict = None,
                           dr_trace: Optional['DrTrace'] = None,
                           instructions_backward: Optional[list[dict]] = None,
                           saved_register_bytes=None,
                           sibling_disagreement=None,
                           traced_access: Optional[AxisResult] = None,
                           rbp_is_frame_pointer=None,
                           access_paths: Optional[list] = None) -> AxisResult:
    # axis 6: scale * bound fits within the allocation or stack frame.
    if cmp_instruction is None:
        return AxisResult('STRIDE_CONTAINED', None,
                          'skipped - cmp instruction not identified')

    sibling = sibling_disagreement() if callable(sibling_disagreement) else None
    if sibling:
        return AxisResult('STRIDE_CONTAINED', False, sibling)

    operands = cmp_instruction['operands'].lower()
    # a constant bound is the second operand itself: `cmp rax, 0x110`. the offset of a
    # memory operand (`cmp qword [rsp + 0x20], rdi`) is where the length is stored,
    # not the length
    constant_match = re.search(r',\s*(0x[0-9a-f]+|\d+)\s*$', operands)
    bound = int(constant_match.group(1), 0) if constant_match else None
    if bound is None and dr_registers:
        match = re.search(r',\s*([a-z0-9]+)$', operands)
        if match:
            bound = dr_registers.get(match.group(1))
    # a missing bound is decided after the access is found: the element-size check
    # below does not need one
    if bound is not None and jump_mnemonic in ('ja', 'jnbe'):
        bound += 1

    # the access: the one Register Consistency followed the index to, with the
    # index's multiplications on the way; else the first scaled access after the cmp
    layout = None
    traced_path = None
    if traced_access is not None and traced_access.access is not None:
        traced_path = traced_access.access_path or instructions_forward
        layout = _traced_access_layout(traced_access.access, traced_access.access_hit or set(),
                                       traced_path, instructions_backward)
        # the straight-line code can run past `jmp panic` into a block that holds the same
        # access (o0: `cmp; jb .safe; jmp .panic; ...; .safe: mov cx, [rsp + rcx*2]`).
        # unreachable along that path, the access can still be reached along another path
        # Register Consistency searches (the safe side of the jump, a second check, the loop
        # top): use the first one on which it is reachable.
        if layout == 'unreachable':
            for path in access_paths or []:
                if not path or path is traced_path \
                        or traced_access.access['va'] not in [i['va'] for i in path[1:]]:
                    continue
                other = _traced_access_layout(traced_access.access, traced_access.access_hit or set(),
                                              path, instructions_backward)
                if other != 'unreachable':
                    layout, traced_path = other, path
                    break
    base_override = None
    if layout == 'unreachable':
        return AxisResult('STRIDE_CONTAINED', None,
                          'skipped - no access reachable from the check')
    if layout is not None:
        scale, base_override, hardware_scale, access_instruction = layout
        access_va = access_instruction['va']
        instructions_forward = traced_path
    else:
        scale, access_va = _stride_access(cmp_instruction, instructions_forward)
        hardware_scale = scale
    operands_lower = ''

    if scale is None:
        return AxisResult('STRIDE_CONTAINED', None,
                          'skipped - no indexed access found after cmp')

    if layout is None:
        access_instruction = next((i for i in instructions_forward[1:] if i['va'] == access_va), None)

    # a lea only computes an address: `lea rcx, [r15 + r15*2]; shl rcx, 4; cmp byte [rax + rcx], 0x1d`
    # moves 48-byte elements, not 2-byte ones. where Register Consistency gave no access to
    # use, follow the index from the check through that arithmetic to the instruction that
    # touches memory, and take its element size and field offset.
    element = None
    if layout is None and access_instruction is not None and access_instruction['mnem'] == 'lea':
        element = follow_element_access(instructions_forward[1:], cmp_instruction['operands'], jump_mnemonic)
        if element and not element.get('plain'):
            scale, access_va = element['E'], element['access_va']
            hardware_scale = scale
            access_instruction = next(i for i in instructions_forward[1:] if i['va'] == access_va)
        else:
            element = None
    followed = (f" (element of {scale} bytes: index followed to "
                f"{access_instruction['mnem']} {access_instruction['operands']})") if element else ''

    # the bytes the access moves against the element size. a compiled array access
    # moves exactly one element (5,239 of the 5,250 scaled accesses with a size in
    # the rust 1.90 ground truth). more than one element overlaps the next one; a
    # load of less than one element at an offset that is a whole number of elements
    # reads part of an element that is not a struct field, which no real check does
    # (the 6 such accesses there are all stores of a pair's first half).
    size_mismatch = None if element else _element_size_mismatch(
        access_instruction, hardware_scale, (instructions_backward or [])[-48:] + instructions_forward[:48])
    if size_mismatch:
        return AxisResult('STRIDE_CONTAINED', False, size_mismatch)

    if bound is None and dr_trace is None:
        return AxisResult('STRIDE_CONTAINED', None,
                          'skipped - no bound available (cmp reg,reg without DR log)')
    if bound is None:
        # a register bound: only the runtime values can say
        if element and element['form'] == 'derived':
            return AxisResult('STRIDE_CONTAINED', None,
                              f"skipped - no bound available (cmp reg,reg); runtime: pointer built from "
                              f"the array start{followed}")
        runtime = _stride_runtime(cmp_instruction, cmp_va, access_instruction, instructions_forward,
                                  scale, jump_mnemonic, dr_trace, dr_registers, alloc_table,
                                  base_override)
        if isinstance(runtime, AxisResult):
            return runtime
        return AxisResult('STRIDE_CONTAINED', None,
                          f"skipped - no bound available (cmp reg,reg); runtime: {runtime}")
    total = scale * bound
    
    # is the base of [...] rsp or rbp? only the base counts - [rax + rcx] with
    # rcx loaded from the stack is not a stack access
    is_stack = False
    access_for_rbp = None
    if element:
        base_register = element['array_base']
        is_stack = base_register in ('rsp', 'rbp')
        access_for_rbp = element.get('access_va')
    elif access_instruction:
        operands_lower = access_instruction['operands'].lower()
        # look for [rsp...] or [rbp...] patterns - the base must be rsp or rbp
        base_m = re.search(r'\[([a-z0-9]+)', operands_lower)
        if base_m:
            base_register = base_override or base_m.group(1)
            is_stack = base_register in ('rsp', 'rbp')
            access_for_rbp = access_instruction['va']
            print(f"[DBG] STRIDE: access_insn @ {hex(access_instruction['va'])}: {access_instruction['operands']}")
            print(f"[DBG] STRIDE: base_reg={base_register}, is_stack={is_stack}")
        else:
            print(f"[DBG] STRIDE: access_insn @ {hex(access_instruction['va'])}: {access_instruction['operands']} - NO BASE REG FOUND")
    else:
        print(f"[DBG] STRIDE: no access_insn found at va={hex(access_va) if access_va else 'None'}")

    # rbp is a frame base only if the function set it from rsp; otherwise it holds a
    # pointer like any other register and the array is not on the stack
    if is_stack and base_register == 'rbp' and callable(rbp_is_frame_pointer):
        if rbp_is_frame_pointer(access_for_rbp or cmp_va) is not True:
            is_stack = False
            print(f"[DBG] STRIDE: rbp is not set from rsp before the access - not a stack access")
    if not is_stack:
        valid_scales = {1, 2, 4, 8}
        # a followed element is a struct: any size is valid
        if hardware_scale not in valid_scales and not element:
            return AxisResult('STRIDE_CONTAINED', False,
                              f"scale={hardware_scale} not a valid element size")
        if total > 1 << 20:
            return AxisResult('STRIDE_CONTAINED', False,
                              f"scale={scale} * bound={bound} = {total} exceeds 1MB")
        runtime = None
        if not (element and element['form'] == 'derived'):
            runtime = _stride_runtime(cmp_instruction, cmp_va, access_instruction, instructions_forward,
                                      scale, jump_mnemonic, dr_trace, dr_registers, alloc_table,
                                      base_override)
        if isinstance(runtime, AxisResult):
            return runtime
        return AxisResult('STRIDE_CONTAINED', True,
                          f"scale={scale} * bound={bound} = {total} bytes (heap, scale sane)" + followed
                          + (f"; runtime: {runtime}" if runtime else ''))

    if frame_size is None:
        return AxisResult('STRIDE_CONTAINED', None,
                          f"skipped - scale={scale}*bound={bound}={total} but frame size unknown")

    base_offset = 0
    if element:
        # the array starts at the base register plus the lea's displacement; the field
        # offset inside an element is what the access adds
        base_offset = element['f']
    elif access_instruction:
        access_operands = access_instruction['operands'].lower()
        if hardware_scale == 1:
            # the offset can be negative: rbp-based buffers sit below rbp, as in
            # `[rbp + rdi - 0x88]`. reading only `+ 0x..` took that as offset 0 and
            # made a 128-byte buffer look like it reached past the frame.
            displacement_match = re.search(r'([+-])\s*(0x[0-9a-f]+|\d+)\s*\]', access_operands)
            if displacement_match:
                raw = displacement_match.group(2)
                displacement = int(raw, 16) if raw.startswith('0x') else int(raw)
                base_offset = displacement if displacement_match.group(1) == '+' else -displacement
        else:
            match = re.search(r'\*(?:0x[0-9a-f]+|\d+)\s*([+-])\s*(0x[0-9a-f]+|\d+)', access_operands)
            if match:
                raw = match.group(2)
                displacement = int(raw, 16) if raw.startswith('0x') else int(raw)
                base_offset = displacement if match.group(1) == '+' else -displacement
            destination_match = re.match(r'([a-z0-9]+),', access_operands)
            if destination_match:
                destination_register = destination_match.group(1)
                access_index = next((j for j, i in enumerate(instructions_forward)
                                if i['va'] == access_va), None)
                if access_index is not None:
                    for follow in instructions_forward[access_index+1: access_index+4]:
                        fops = follow['operands'].lower()
                        if follow['mnem'] == 'add' and fops.startswith(destination_register + ','):
                            immediate = fops.split(',', 1)[1].strip()
                            try:
                                base_offset += int(immediate, 16) if immediate.startswith('0x') else int(immediate)
                            except ValueError:
                                pass
                            break
                        elif follow['mnem'] == 'sub' and fops.startswith(destination_register + ','):
                            immediate = fops.split(',', 1)[1].strip()
                            try:
                                base_offset -= int(immediate, 16) if immediate.startswith('0x') else int(immediate)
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
    limit = frame_size if base_register == 'rsp' else 0
    limit_description = f"frame_size={frame_size} (rsp-based)" if base_register == 'rsp' else "0 (rbp-based)"

    # rbp arrays `[rbp + index*scale - c]`: the registers the function saved below rbp
    # are not locals, so the limit is below them; and a compared value that is the
    # index minus a constant moves the reach by that constant. in all 1,800 such
    # arrays after real checks of the rust 1.90 ground truth, both hold.
    rbp_array = re.fullmatch(r'\[rbp \+ ([a-z0-9]+)\*(\d+) - (0x[0-9a-f]+|\d+)\]',
                             (extract_bracket_operand(access_instruction['operands']) or '').lower()) \
        if access_instruction and base_register == 'rbp' and not element else None
    if rbp_array:
        index_register = next(iter(extract_registers(rbp_array.group(1))), None)
        shift = _compared_index_shift(cmp_instruction, index_register, instructions_backward)
        saved = saved_register_bytes() if (shift is not None and callable(saved_register_bytes)) else None
        if shift is not None and saved is not None:
            base_offset = -int(rbp_array.group(3), 0)
            end_offset = base_offset + (bound + shift) * scale
            total = (bound + shift) * scale
            if shift:
                bound = f"({bound}{shift:+d})"
            limit = -saved
            limit_description = (f"-{saved} (rbp-based, below {saved // 8} saved registers)"
                                 + (f", index = compared + {shift}" if shift else ''))
    reach_high = max(base_offset, end_offset)
    passed = reach_high <= limit
    if passed and access_va is not None and _CURRENT_BINARY_PATH:
        # within the frame, but the function may fill or copy the array's own object as
        # one block. the last byte the access can touch is (bound-1)*scale + its width
        # past the base (smallest reach, so a jbe-type bound only errs towards passing).
        try:
            block = _array_extent(_CURRENT_BINARY_PATH, access_va, base_register, base_offset)
        except Exception as error:          # never let the extra rule break the axis
            print(f"[DBG] STRIDE: array extent failed: {error}")
            block = None
        if block is not None:
            width = _access_width_at(_CURRENT_BINARY_PATH, access_va) or scale
            last_byte = reach_high - scale + width
            start, size, how = block
            if last_byte > start + size:
                return AxisResult('STRIDE_CONTAINED', False,
                    f"base={base_offset} + scale={scale}*bound={bound}={total} = {end_offset}, "
                    f"reach to {last_byte} EXCEEDS the {size}-byte object at {base_register}{start:+d} "
                    f"({how} of the block) within {limit_description} @ {hex(access_va)}" + followed)
    if passed:
        return AxisResult('STRIDE_CONTAINED', True,
            f"base={base_offset} + scale={scale}*bound={bound}={total} = {end_offset}, "
            f"max_reach={reach_high} <= {limit_description} @ {hex(access_va)}" + followed)
    return AxisResult('STRIDE_CONTAINED', False,
        f"base={base_offset} + scale={scale}*bound={bound}={total} = {end_offset}, "
        f"max_reach={reach_high} EXCEEDS {limit_description} (crosses into saved regs/caller frame) @ {hex(access_va)}" + followed)



def check_address(r2, file_offset: int, segments: list,
                  panic_va: Optional[int],
                  frame_size: Optional[int] = None,
                  dr_registers: dict = None,
                  alloc_table: dict = None,
                  panic_file_offset: int = None,
                  panic_pattern: str = None,
                  binary_data: bytes = None,
                  got_resolutions: dict = None,
                  _redirect_depth: int = 0,
                  dr_trace: Optional[DrTrace] = None,
                  chain_errors: Optional[list[str]] = None) -> CheckResult:
    # run all axes for a single cmp address (file offset).
    cmp_va = file_to_va(segments, file_offset)
    if cmp_va is None:
        return CheckResult(file_offset, 'UNRESOLVABLE',
            [AxisResult('ALL', False, "cannot convert file offset to VA")])

    instructions_forward   = _follow_jumps(r2, cmp_va)
    instructions_linear = r2_disassemble(r2, cmp_va, 15)
    instructions_backward   = _splice_detour_before(r2, cmp_va, r2_disassemble_back(r2, cmp_va, 20))

    if not instructions_forward:
        return CheckResult(cmp_va, 'UNRESOLVABLE',
            [AxisResult('ALL', False, "disassembly failed")])

    # build disassembly context
    context = []
    for instruction in instructions_backward[-5:]:
        context.append(f"  {hex(instruction['va'])}  {instruction['mnem']} {instruction['operands']}")
    for i, instruction in enumerate(r2_disassemble(r2, cmp_va, 12)[:11]):
        marker = ">>>" if i == 0 else "   "
        context.append(f"{marker} {hex(instruction['va'])}  {instruction['mnem']} {instruction['operands']}")

    cmp_instruction = instructions_forward[0] if instructions_forward[0]['mnem'] in ('cmp', 'test', 'sub') else None
    if cmp_instruction is not None:
        log_disassembly('axis_checker', _CURRENT_BINARY_PATH, 'cmp',
                   cmp_instruction['va'], cmp_instruction['mnem'], cmp_instruction['operands'])

    # first instruction after the cmp that indexes memory with the cmp register;
    # axis_panic_target uses it to stop following paths back into normal code
    access_va = None
    cmp_candidate = instructions_forward[0] if instructions_forward and instructions_forward[0]['mnem'] in ('cmp','test','sub') else None
    if cmp_candidate:
        register_match = re.search(r'\b(r[a-z0-9]+|e[a-z]+)\b', cmp_candidate['operands'].lower())
        cmp_register = register_match.group(1) if register_match else None
        for instruction in instructions_forward[1:]:
            if '[' in instruction['operands']:
                operands_lower = instruction['operands'].lower()
                if cmp_register and (re.search(rf'{cmp_register}\s*\*', operands_lower) or
                                re.search(rf'\+\s*{cmp_register}\b', operands_lower)):
                    access_va = instruction['va']
                    break
            if instruction['mnem'] in COND_JUMPS:
                break
        # not found before the jump, so look on the fall-through path just after
        # it - the usual place for the guarded access
        if access_va is None and cmp_register:
            jump_candidate = _find_jump(instructions_forward)
            if jump_candidate:
                fall_through_va = jump_candidate['va'] + jump_candidate['length']
                for instruction in r2_disassemble(r2, fall_through_va, 5):
                    if '[' in instruction['operands']:
                        operands_lower = instruction['operands'].lower()
                        if (re.search(rf'{cmp_register}\s*\*', operands_lower) or
                                re.search(rf'\+\s*{cmp_register}\b', operands_lower)):
                            access_va = instruction['va']
                            break    # run axes in order - each is self-sufficient

    if access_va is not None:
        _access_instruction = next((i for i in instructions_forward if i['va'] == access_va), None)
        if _access_instruction is None:
            _access_instruction = next(iter(r2_disassemble(r2, access_va, 1)), None)
        if _access_instruction is not None:
            log_disassembly('axis_checker', _CURRENT_BINARY_PATH, 'access',
                       access_va, _access_instruction['mnem'], _access_instruction['operands'])

    ax0 = axis_sink_integrity(binary_data, panic_file_offset, panic_pattern, chain_errors)
    ax1 = axis_panic_target(r2, instructions_forward, panic_va,
                            panic_file_offset=panic_file_offset,
                            got_resolutions=got_resolutions,
                            access_va=access_va)
    ax2 = axis_branch_coupled(instructions_forward)

    # flag_integrity also hands back the jump, for axis 4
    ax3, jump_instruction = axis_flag_integrity(instructions_forward)
    ax4 = axis_unsigned_condition(jump_instruction)

    # the safe path when the check jumps to it and falls through into the panic
    # path; the register and stride axes otherwise only see the panic side
    instructions_safe_path = None
    if cmp_instruction is not None and panic_va is not None:
        check_jump = next((instruction for instruction in instructions_linear[1:6]
                           if instruction['mnem'] in COND_JUMPS), None)
        if check_jump is not None and check_jump.get('jump') is not None:
            fall_through_va = check_jump['va'] + check_jump['length']
            if (_walk_to_panic(r2, fall_through_va, panic_va, got_resolutions)
                    and not _walk_to_panic(r2, check_jump['jump'], panic_va, got_resolutions)):
                up_to_jump = [instruction for instruction in instructions_linear
                              if instruction['va'] <= check_jump['va']]
                instructions_safe_path = up_to_jump + r2_disassemble(r2, check_jump['jump'], 20)

    # a second check right after this one, before the accesses: `cmp r12, rbx; jae
    # panic; cmp r15, rbx; jb ok; <panic>; ok: mov dl, [r14 + r12]`. the path then goes
    # on at the safe side of the second check.
    instructions_chained_path, chained_check_registers = None, None
    if cmp_instruction is not None and panic_va is not None:
        path = instructions_safe_path or instructions_linear
        first_jump = next((position for position, instruction in enumerate(path[1:6], 1)
                           if instruction['mnem'] in COND_JUMPS), None)
        if first_jump is not None:
            following = path[first_jump + 1: first_jump + 4]
            for position, instruction in enumerate(following[:-1]):
                second_jump = following[position + 1]
                if instruction['mnem'] in ('cmp', 'test') and second_jump['mnem'] in COND_JUMPS \
                        and second_jump.get('jump') is not None:
                    fall_through_va = second_jump['va'] + second_jump['length']
                    if (_walk_to_panic(r2, fall_through_va, panic_va, got_resolutions)
                            and not _walk_to_panic(r2, second_jump['jump'], panic_va, got_resolutions)):
                        instructions_chained_path = path[:first_jump + 1 + position + 2] \
                            + r2_disassemble(r2, second_jump['jump'], 20)
                        chained_check_registers = extract_registers(instruction['operands'])
                    break

    # the loop the check sits in, if the safe path jumps back to the cmp or a bit
    # before it: the use of the index can be at the top of the loop
    instructions_loop_path, loop_varying, loop_rising, loop_body = None, None, None, None
    if cmp_instruction is not None and panic_va is not None:
        loop = _loop_path(r2, cmp_instruction['va'], instructions_safe_path, panic_va, got_resolutions)
        if loop is not None:
            instructions_loop_path, loop_varying, loop_rising, loop_body = loop

    # the index side is certain for `cmp index, length` with jae/jb (and aliases): the
    # first operand, when it is a plain register
    index_registers = None
    if cmp_instruction is not None and cmp_instruction['mnem'] == 'cmp':
        first_jump = next((instruction for instruction in instructions_linear[1:6]
                           if instruction['mnem'] in COND_JUMPS), None)
        first_operand = cmp_instruction['operands'].split(',')[0].strip().lower()
        if first_jump is not None and first_jump['mnem'] in ('jae', 'jnb', 'jnc', 'jb', 'jnae', 'jc') \
                and '[' not in first_operand and extract_registers(first_operand):
            index_registers = extract_registers(first_operand)
    paired_access = None
    if index_registers and loop_body:
        check_jump = next((instruction for instruction in instructions_linear[1:6]
                           if instruction['mnem'] in COND_JUMPS), None)
        if check_jump is not None:
            paired_access = _paired_counter_access(loop_body, cmp_instruction['va'], check_jump['va'],
                                                   index_registers)
    ax5 = axis_register_consistency(cmp_instruction, instructions_linear, instructions_backward,
                                    instructions_safe_path, instructions_loop_path, loop_varying,
                                    instructions_chained_path=instructions_chained_path,
                                    chained_check_registers=chained_check_registers,
                                    loop_rising=loop_rising, index_registers=index_registers,
                                    paired_access=paired_access)

    # ja/jnbe accept the bound itself, so stride needs to know which
    jump_mnemonic = jump_instruction['mnem'] if jump_instruction else ''
    ax6 = axis_stride_contained(cmp_instruction, cmp_va, instructions_linear,
                                frame_size=frame_size,
                                dr_registers=dr_registers,
                                jump_mnemonic=jump_mnemonic,
                                alloc_table=alloc_table,
                                dr_trace=dr_trace,
                                instructions_backward=instructions_backward,
                                saved_register_bytes=lambda: _saved_register_bytes(r2, cmp_va),
                                sibling_disagreement=lambda: _sibling_disagreement(r2, cmp_va),
                                traced_access=ax5,
                                rbp_is_frame_pointer=lambda va: _rbp_is_frame_pointer(r2, va),
                                access_paths=[instructions_safe_path, instructions_chained_path,
                                              instructions_loop_path])

    axes = [ax0, ax1, ax2, ax3, ax4, ax5, ax6]
    verdict = compute_verdict(axes)

    result = CheckResult(cmp_va, verdict, axes, context)

    # secondary action: everything above is unchanged, and for every variant but
    # a redirect this block never runs.
    #
    # when instructions_forward[0] is a plain jmp, _follow_jumps follows it but then stops at
    # the first cmp it meets, so this call never sees that cmp's own jump. a fresh
    # check rooted at the jmp's target has no leading jmp to trip the guard and
    # sees the redirect's real structure. one hop only; the verdict is attached as
    # extra information, not merged into the primary axes.
    if (_redirect_depth == 0 and instructions_forward[0]['mnem'] == 'jmp'
            and instructions_forward[0].get('jump') is not None):
        target_va = instructions_forward[0]['jump']
        target_file_offset = va_to_file(segments, target_va)
        if target_file_offset is not None and target_file_offset != file_offset:
            result.redirect_followup = check_address(
                r2, target_file_offset, segments, panic_va, frame_size,
                dr_registers, alloc_table, panic_file_offset, panic_pattern,
                binary_data, got_resolutions, _redirect_depth=_redirect_depth + 1,
                dr_trace=dr_trace, chain_errors=chain_errors)

            # promote only on TARGET_HIJACKED. any other followup verdict leaves
            # the primary verdict alone, and the primary axes stay untouched --
            # redirect_followup itself is the explanation, already in the output.
            if result.redirect_followup.verdict == 'TARGET_HIJACKED':
                result.verdict = 'TARGET_HIJACKED'

    return result



def load_addresses(path: str) -> list[int]:
    addresses = []
    for line in Path(path).read_text().splitlines():
        line = line.strip()
        if not line or line.startswith('#'):
            continue
        try:
            addresses.append(int(line, 16) if line.startswith('0x') else int(line))
        except ValueError:
            print(f"  [WARN] skipping unparseable address: {line}")
    return addresses


def main():
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument('binary')
    parser.add_argument('cmp_addrs_file')
    parser.add_argument('patterns_json')
    parser.add_argument('load_base', nargs='?', default=None)
    parser.add_argument('--dr-log',         default=None)
    parser.add_argument('--hit-index',      default=None, type=int,
                        help='use this one firing for every check (old mode); without it '
                             'each check uses its own last firing in --dr-log')
    parser.add_argument('--watch-list',     default=None,
                        help='write the addresses dynamorio should watch (each cmp and its '
                             'indexed access, static vas) to this file, then stop')
    parser.add_argument('--panic-file-off', default=None, type=lambda text: int(text, 16),
                        help='Override panic_bounds_check file offset (hex)')
    parser.add_argument('--json',           action='store_true')
    parser.add_argument('--out',            default=None)
    args = parser.parse_args()

    binary_path   = args.binary
    global _CURRENT_BINARY_PATH
    _CURRENT_BINARY_PATH = binary_path
    addresses_path    = args.cmp_addrs_file
    patterns_path = args.patterns_json
    load_base_arg = int(args.load_base, 16) if args.load_base else None

    data = Path(binary_path).read_bytes()
    segments = build_elf_segments(data)

    # load addresses before panic locator so they exist in all code paths
    raw_addresses = load_addresses(addresses_path)
    file_offsets = []
    for address in raw_addresses:
        if load_base_arg is not None:
            file_offset = runtime_va_to_file(segments, load_base_arg, address)
            if file_offset is None:
                print(f"  [WARN] {hex(address)} could not be converted to file offset")
                continue
            file_offsets.append(file_offset)
        else:
            file_offsets.append(address)

    print(f"[INFO] Checking {len(file_offsets)} address(es)\n")

    if args.watch_list:
        r2 = r2pipe.open(binary_path, flags=['-2'])
        watch = []
        for file_offset in file_offsets:
            cmp_va = file_to_va(segments, file_offset)
            if cmp_va is None:
                continue
            instructions = r2_disassemble(r2, cmp_va, 15)
            watch.append(cmp_va)
            if instructions and instructions[0]['mnem'] in ('cmp', 'test', 'sub'):
                _, access_va = _stride_access(instructions[0], instructions)
                if access_va is not None:
                    watch.append(access_va)
                # Stride Containment takes the access that Register Consistency follows
                # the index to, which can be any indexed access after the cmp: watch
                # those too, so the run records the array pointer there
                for instruction in instructions[1:]:
                    if instruction['mnem'] in _RSP_MOVERS or instruction['mnem'].startswith('jmp'):
                        break
                    memory = extract_bracket_operand(instruction['operands'].lower()) or ''
                    if instruction['mnem'] != 'lea' and ('*' in memory or len(extract_registers(memory)) >= 2):
                        watch.append(instruction['va'])
        r2.quit()
        Path(args.watch_list).write_text(''.join(f'{hex(va)}\n' for va in dict.fromkeys(watch)))
        print(f"[INFO] {len(watch)} watch addresses written to {args.watch_list}")
        sys.exit(0)

    locator = PanicLocator(binary_path, patterns_path)
    chains  = locator.locate()
    panic_chain = next((chain for chain in chains if 'panic_bounds_check' in chain.functions), None)

    chain_errors = panic_chain.chain_errors if panic_chain is not None else None
    if chain_errors:
        print(f"[WARN] panic chain broken: {chain_errors}")
    if panic_chain is None:
        if args.panic_file_off:
            print(f"[WARN] Could not locate panic_bounds_check - using override @ {hex(args.panic_file_off)}")
            panic_file_offset = args.panic_file_off
            panic_va       = file_to_va(segments, panic_file_offset)
            panic_pattern  = None
        else:
            print("[WARN] Could not locate panic_bounds_check - sink corrupted or absent")
            results_out = [
                {'addr': hex(file_offset), 'verdict': 'SINK_CORRUPTED',
                 'axes': [{'axis': 'SINK_INTEGRITY', 'passed': False,
                            'detail': 'panic_bounds_check could not be located'}],
                 'disasm_context': []}
                for file_offset in file_offsets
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
                for file_offset in file_offsets:
                    print(f"CHECK @ {hex(file_offset)}  [SINK_CORRUPTED]")
                    print("  [FAIL] SINK_INTEGRITY: panic_bounds_check could not be located")
            sys.exit(0)
    else:
        panic_file_offset = panic_chain.functions['panic_bounds_check'].address
        panic_va       = file_to_va(segments, panic_file_offset)
        panic_pattern  = None
        try:
            patterns_data = json.loads(Path(patterns_path).read_text())
            for profile in ['o3stripped', 'o2stripped', 'o1stripped', 'o0stripped']:
                pattern = patterns_data.get('static', {}).get(profile, {}).get(
                    'panic_bounds_check', {}).get('pattern')
                if pattern and verify_panic_pattern(data, panic_file_offset, pattern):
                    panic_pattern = pattern
                    break
        except Exception:
            pass

    print(f"[INFO] panic_bounds_check @ file={hex(panic_file_offset)} "
          f"va={hex(panic_va) if panic_va else 'None'}")

    dr_trace = None
    if args.dr_log and not args.hit_index:
        dr_trace = DrTrace(args.dr_log)
        print(f"[INFO] DR log: {sum(1 for event in dr_trace.events if event[0] == 'hit')} firings, "
              f"{sum(1 for event in dr_trace.events if event[0] == 'alloc')} allocations")

    dr_registers = {}
    if args.dr_log and args.hit_index:
        dr_registers = parse_dr_registers(args.dr_log, args.hit_index)
        if dr_registers:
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
    frame_sizes = precompute_frame_sizes(binary_path, file_offsets, segments)
    for file_offset, frame_size in frame_sizes.items():
        print(f"  {hex(file_offset)} -> frame_size={frame_size}")

    # no `aaa`: the validator only disassembles, and the analysis misdecodes some
    # code (see r2_disassemble)
    r2 = r2pipe.open(binary_path, flags=['-2'])

    results = []
    for file_offset in file_offsets:
        result = check_address(r2, file_offset, segments, panic_va,
                               frame_size=frame_sizes.get(file_offset),
                               dr_registers=dr_registers,
                               alloc_table=alloc_table,
                               panic_file_offset=panic_file_offset,
                               panic_pattern=panic_pattern,
                               binary_data=data,
                               got_resolutions=got_resolutions,
                               dr_trace=dr_trace,
                               chain_errors=chain_errors)
        results.append(result)
        if not args.json:
            print(result.summary())
            print()

    r2.quit()

    if args.json or args.out:
        output = {
            'binary': binary_path,
            'panic_bounds_check': hex(panic_file_offset),
            'checks': [check_result.to_dict() for check_result in results],
            'summary': {
                verdict: sum(1 for check_result in results if check_result.verdict == verdict)
                for verdict in ('PASSED', 'JUMP_MODIFIED', 'TARGET_HIJACKED',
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