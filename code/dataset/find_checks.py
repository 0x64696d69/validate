"""
find_checks.py — Locate bounds-check call sites in a binary using
patterns.json, and for each xref back to the cmp/access instructions that
patcher.py expects.

Usage:
    python3 find_checks.py <binary> <patterns.json> <category> <profile> [target_name]

    category      "static" or "vec" (top-level key in patterns.json)
    profile       o0stripped / o1stripped / o2stripped / o3stripped
    target_name   which pattern to locate xrefs to (default: the first
                   name containing "panic_bounds_check")

NOTE ON ADDRESSING (same convention as patcher.py):
    File offsets are used everywhere UNLESS explicitly converted to a
    virtual address via offset_to_vaddr(). Relative call/jmp/Jcc targets
    are computed purely in file-offset units (translation-invariant, same
    reasoning as patcher.py). The one place we genuinely need a real VA is
    reading a GOT slot's stored pointer value, since that's an absolute
    address baked into the file by the static linker -- so we convert
    panic_bounds_check's file offset to its VA via the ELF program headers
    (p_vaddr - p_offset per PT_LOAD segment) and compare against that.
"""

from __future__ import annotations

import json
import re
import struct
import sys
from pathlib import Path
from typing import Optional

try:
    import capstone
    CS = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    CS.detail = True
except ImportError:
    print("[ERROR] capstone not installed: pip install capstone --break-system-packages")
    sys.exit(1)


COND_JUMPS = {
    'ja', 'jae', 'jb', 'jbe', 'jg', 'jge', 'jl', 'jle',
    'je', 'jne', 'jz', 'jnz', 'jc', 'jnc', 'jo', 'jno',
    'js', 'jns', 'jp', 'jnp',
}


# ---------------------------------------------------------------------------
# Pattern matching
# ---------------------------------------------------------------------------

def hexpattern_to_regex(hex_pattern: str) -> re.Pattern:
    """
    Convert a hex string with '??' wildcard byte-pairs into a compiled
    bytes regex. Literal bytes are matched exactly; '??' matches any byte.
    """
    parts = []
    i = 0
    while i < len(hex_pattern):
        pair = hex_pattern[i:i + 2]
        if pair == "??":
            parts.append(b'.')
        else:
            parts.append(re.escape(bytes.fromhex(pair)))
        i += 2
    return re.compile(b''.join(parts), re.DOTALL)


def find_pattern_offsets(data: bytes, hex_pattern: str) -> list[int]:
    """Return every file offset where hex_pattern matches (wildcards included)."""
    regex = hexpattern_to_regex(hex_pattern)
    return [m.start() for m in regex.finditer(data)]


# ---------------------------------------------------------------------------
# ELF helpers: file offset <-> virtual address, executable segments
# ---------------------------------------------------------------------------

def get_load_segments(data: bytes) -> list[tuple[int, int, int, int]]:
    """Return (p_offset, p_vaddr, p_filesz, p_flags) for each PT_LOAD segment."""
    e_phoff = struct.unpack_from('<Q', data, 32)[0]
    e_phentsize = struct.unpack_from('<H', data, 54)[0]
    e_phnum = struct.unpack_from('<H', data, 56)[0]
    segs = []
    for i in range(e_phnum):
        ph = struct.unpack_from('<IIQQQQQQ', data, e_phoff + i * e_phentsize)
        p_type, p_flags, p_offset, p_vaddr, _, p_filesz, _, _ = ph
        if p_type == 1:  # PT_LOAD
            segs.append((p_offset, p_vaddr, p_filesz, p_flags))
    return segs


def offset_to_vaddr(load_segs: list[tuple[int, int, int, int]], offset: int) -> Optional[int]:
    """Translate a file offset to its runtime virtual address, or None if unmapped."""
    for p_offset, p_vaddr, p_filesz, _ in load_segs:
        if p_offset <= offset < p_offset + p_filesz:
            return p_vaddr + (offset - p_offset)
    return None


def vaddr_to_offset(load_segs: list[tuple[int, int, int, int]], vaddr: int) -> Optional[int]:
    """Translate a runtime virtual address to its file offset, or None if unmapped."""
    for p_offset, p_vaddr, p_filesz, _ in load_segs:
        if p_vaddr <= vaddr < p_vaddr + p_filesz:
            return p_offset + (vaddr - p_vaddr)
    return None


def get_exec_segments(load_segs: list[tuple[int, int, int, int]]) -> list[tuple[int, int]]:
    """(file_start, file_end) for each executable (PF_X) PT_LOAD segment."""
    return [(off, off + filesz) for off, _, filesz, flags in load_segs if flags & 1]


def get_exec_sections(data: bytes) -> list[tuple[int, int]]:
    """
    (file_start, file_end) for each SHF_EXECINSTR section, via the ELF
    section header table. Unlike get_exec_segments (which returns the
    whole PF_X PT_LOAD program-header range), this excludes any read-only
    data merged into the same LOAD segment as code -- e.g. modern linkers
    like lld often combine .text with GOT/vtable/jump-table data into one
    R-X segment for hardening. Linearly disassembling that combined range
    walks straight through the embedded data and desyncs, silently
    corrupting everything decoded afterward. Scoping to SHF_EXECINSTR
    sections avoids that.

    Returns an empty list if the section header table is stripped/absent
    (e_shoff == 0 or e_shnum == 0) -- callers should fall back to
    get_exec_segments in that case.
    """
    e_shoff = struct.unpack_from('<Q', data, 40)[0]
    e_shentsize = struct.unpack_from('<H', data, 58)[0]
    e_shnum = struct.unpack_from('<H', data, 60)[0]
    if e_shoff == 0 or e_shnum == 0:
        return []

    SHF_EXECINSTR = 0x4
    sections = []
    for i in range(e_shnum):
        sh = struct.unpack_from('<IIQQQQIIQQ', data, e_shoff + i * e_shentsize)
        sh_type, sh_flags, sh_addr, sh_offset, sh_size = sh[1], sh[2], sh[3], sh[4], sh[5]
        if sh_type == 8:  # SHT_NOBITS (.bss-like) -- has no file content to disassemble
            continue
        if sh_flags & SHF_EXECINSTR:
            sections.append((sh_offset, sh_offset + sh_size))
    return sections


def get_scan_regions(data: bytes, load_segs: list[tuple[int, int, int, int]]) -> list[tuple[int, int]]:
    """
    The regions to actually disassemble for xref-hunting: prefer precise
    SHF_EXECINSTR sections; fall back to the whole PF_X PT_LOAD range only
    if the section header table has been stripped away entirely.
    """
    sections = get_exec_sections(data)
    if sections:
        return sections
    print("  [WARN] no section headers found (fully stripped?) -- falling back to "
          "whole PT_LOAD PF_X range, which may include embedded rodata and cause "
          "linear-disassembly desync")
    return get_exec_segments(load_segs)


# ---------------------------------------------------------------------------
# Instruction target resolution
# ---------------------------------------------------------------------------

def resolve_rel_target(insn) -> Optional[int]:
    """
    Direct relative call/jmp/Jcc (opcode E8/E9, or a one/two-byte Jcc).
    Returns the target file offset, computed purely from the instruction's
    own offset + size + its encoded rel8/rel32 -- translation-invariant,
    so no VA conversion needed here.
    """
    if insn.mnemonic in ('call', 'jmp') or insn.mnemonic in COND_JUMPS:
        try:
            return int(insn.op_str.strip(), 16)
        except ValueError:
            return None
    return None


def resolve_mov_rip_slot(insn, load_segs: list[tuple[int, int, int, int]]) -> Optional[tuple[int, str]]:
    """
    For 'mov reg64, qword ptr [rip+X]' -- loading a pointer VALUE from a
    RIP-relative memory slot into a register, WITHOUT itself calling
    anything -- return (slot_file_offset, register_name). This is the
    common two-instruction indirect-call shape:
        mov  rax, [rip+X]     ; load target's address into a register
        call rax              ; separate instruction, calls through it
    which is fundamentally different from FF15/FF25 (which combine the
    memory read and the call into ONE instruction) -- resolve_got_slot_offset
    alone can't see this, since there IS no call/jmp on this instruction.

    IMPORTANT: the slot's file offset is computed via its VIRTUAL ADDRESS,
    not by naive file-offset arithmetic. RIP-relative displacement math is
    only offset-invariant when source and target sit in the SAME segment
    (same file-offset-to-vaddr delta) -- e.g. a jump within .text. A GOT/
    data reference from .text almost always lands in a DIFFERENT segment
    (e.g. .data.rel.ro) with a DIFFERENT delta, so computing purely in
    file-offset space silently gives the wrong slot. Converting to VA
    first (via load_segs) and back sidesteps that entirely.

    Encoding: [REX.W] 8B <modrm> <disp32>, modrm mod=00/rm=101 (RIP-relative).
    reg field of modrm (bits 5:3) selects the destination register.
    """
    b = insn.bytes
    idx = 0
    rex_w = False
    if b[0] & 0xf0 == 0x40:
        rex_w = bool(b[0] & 0x08)
        idx = 1
    if idx < len(b) and b[idx] == 0x8b:  # MOV r64/r32, r/m64/r32
        if idx + 1 < len(b):
            modrm = b[idx + 1]
            if (modrm & 0xc7) == 0x05:  # mod=00, rm=101 -> RIP-relative
                if idx + 2 + 4 <= len(b):
                    disp = struct.unpack_from('<i', b, idx + 2)[0]
                    insn_vaddr = offset_to_vaddr(load_segs, insn.address)
                    if insn_vaddr is None:
                        return None
                    slot_vaddr = insn_vaddr + insn.size + disp
                    slot_off = vaddr_to_offset(load_segs, slot_vaddr)
                    if slot_off is None:
                        return None
                    reg_field = (modrm >> 3) & 0x07
                    rex_r = bool(b[0] & 0x04) if idx == 1 else False
                    reg_num = reg_field | (8 if rex_r else 0)
                    reg_names_64 = ['rax', 'rcx', 'rdx', 'rbx', 'rsp', 'rbp', 'rsi', 'rdi',
                                    'r8', 'r9', 'r10', 'r11', 'r12', 'r13', 'r14', 'r15']
                    reg_name = reg_names_64[reg_num] if rex_w else None
                    return (slot_off, reg_name)
    return None


def resolve_got_slot_offset(insn, load_segs: list[tuple[int, int, int, int]]) -> Optional[int]:
    """
    For an indirect RIP-relative call/jmp through memory --
    'call qword ptr [rip+X]' (FF 15) or 'jmp qword ptr [rip+X]' (FF 25) --
    return the file offset of the referenced memory slot (the GOT entry).
    Still translation-invariant WITHIN a segment: for the actual slot
    file-offset, we convert through the instruction's virtual address
    rather than doing naive file-offset arithmetic, since RIP-relative
    math is only offset-invariant when source and target share the same
    file-offset-to-vaddr delta (true for a jump within .text, but NOT
    generally true for a GOT/data reference landing in a different
    segment with a different delta -- e.g. .text at delta=0 vs
    .data.rel.ro at some other delta due to page-aligned placement).

    Encoding: [REX?] FF <modrm> <disp32>. The modrm byte IS the second
    byte after the optional REX prefix (0x15 for call, 0x25 for jmp,
    mod=00/reg=010or100/rm=101 -- RIP-relative) -- not a separate byte
    after that.
    """
    b = insn.bytes
    idx = 0
    if b[0] & 0xf0 == 0x40:  # optional REX prefix
        idx = 1
    if idx + 1 < len(b) and b[idx] == 0xff and b[idx + 1] in (0x15, 0x25):
        if idx + 2 + 4 <= len(b):
            disp = struct.unpack_from('<i', b, idx + 2)[0]
            insn_vaddr = offset_to_vaddr(load_segs, insn.address)
            if insn_vaddr is None:
                return None
            slot_vaddr = insn_vaddr + insn.size + disp
            return vaddr_to_offset(load_segs, slot_vaddr)
    return None


def read_ptr_at_offset(data: bytes, offset: int) -> Optional[int]:
    """Read an 8-byte little-endian pointer value stored at a file offset."""
    if offset is None or offset + 8 > len(data):
        return None
    return struct.unpack_from('<Q', data, offset)[0]


def get_section_headers(data: bytes) -> list[dict]:
    """Parse the full ELF section header table, with names resolved via .shstrtab."""
    e_shoff = struct.unpack_from('<Q', data, 40)[0]
    e_shentsize = struct.unpack_from('<H', data, 58)[0]
    e_shnum = struct.unpack_from('<H', data, 60)[0]
    e_shstrndx = struct.unpack_from('<H', data, 62)[0]
    if e_shoff == 0 or e_shnum == 0:
        return []

    strtab_hdr = struct.unpack_from('<IIQQQQIIQQ', data, e_shoff + e_shstrndx * e_shentsize)
    strtab_off = strtab_hdr[4]

    def secname(name_off):
        end = data.find(b'\x00', strtab_off + name_off)
        return data[strtab_off + name_off: end].decode('utf-8', errors='replace')

    sections = []
    for i in range(e_shnum):
        sh = struct.unpack_from('<IIQQQQIIQQ', data, e_shoff + i * e_shentsize)
        sections.append({
            'name': secname(sh[0]), 'type': sh[1], 'flags': sh[2],
            'addr': sh[3], 'offset': sh[4], 'size': sh[5],
        })
    return sections


def get_relocated_got_file_offsets(data: bytes, target_vaddr: int,
                                    load_segs: list[tuple[int, int, int, int]]) -> set[int]:
    """
    For PIE binaries, a GOT/.data.rel.ro slot that a 'call [rip+X]' reads
    from does NOT contain the real target address on disk -- it's a
    placeholder patched in by the dynamic linker at load time, per an
    R_X86_64_RELATIVE relocation entry in .rela.dyn (r_offset = the slot's
    VA to patch, r_addend = the value to write there once relocated).
    Reading the slot's on-disk bytes to compare against target_vaddr
    therefore never matches for PIE binaries -- this function instead
    reads the relocation table itself (ground truth) to find every slot
    that WILL resolve to target_vaddr, and returns their FILE offsets.
    """
    sections = get_section_headers(data)
    rela_dyn = next((s for s in sections if s['name'] == '.rela.dyn'), None)
    if rela_dyn is None:
        return set()

    R_X86_64_RELATIVE = 8
    entry_size = 24  # Elf64_Rela: r_offset(8) + r_info(8) + r_addend(8)
    count = rela_dyn['size'] // entry_size

    slot_offsets = set()
    base = rela_dyn['offset']
    for i in range(count):
        r_offset, r_info, r_addend = struct.unpack_from('<QQq', data, base + i * entry_size)
        r_type = r_info & 0xffffffff
        if r_type == R_X86_64_RELATIVE and r_addend == target_vaddr:
            slot_file_off = vaddr_to_offset(load_segs, r_offset)
            if slot_file_off is not None:
                slot_offsets.add(slot_file_off)
    return slot_offsets


# ---------------------------------------------------------------------------
# Xref discovery
# ---------------------------------------------------------------------------

def disasm_exec_segments(data: bytes, exec_segs: list[tuple[int, int]]):
    """Yield every instruction across all executable segments."""
    for start, end in exec_segs:
        chunk = data[start:end]
        for insn in CS.disasm(chunk, start):
            yield insn


def find_xrefs_to(data: bytes, target_offset: int,
                   exec_segs: list[tuple[int, int]],
                   load_segs: list[tuple[int, int, int, int]]) -> list[dict]:
    """
    Find every instruction (Jcc, direct call/jmp, or indirect call/jmp
    through a GOT slot / PLT stub) that ultimately targets target_offset.

    Returns a list of {'xref_offset', 'kind'} dicts. 'kind' is one of:
      'direct'     - relative call/jmp/Jcc straight to target_offset
      'direct_got' - indirect call/jmp through a GOT slot holding target's VA
      'via_plt'    - relative call/jmp to a PLT-style stub which itself
                     indirects through a GOT slot holding target's VA

    Two passes: first resolve all direct relative targets (and identify
    which of those targets are themselves PLT-style stubs pointing at
    target_offset); then resolve indirect GOT calls, explicitly skipping
    any instruction that IS one of those stubs -- otherwise a stub's own
    jmp [rip+X] would get double-counted as a spurious extra "direct_got"
    xref on top of the (correct) 'via_plt' entry for whatever called it.
    """
    target_vaddr = offset_to_vaddr(load_segs, target_offset)
    insns = list(disasm_exec_segments(data, exec_segs))

    # For PIE binaries, GOT slots are unresolved placeholders on disk until
    # the dynamic linker patches them at load time -- so also compute which
    # slots WILL resolve to target_vaddr via .rela.dyn (ground truth),
    # rather than relying solely on reading the (possibly-zero) on-disk bytes.
    relocated_slots = (get_relocated_got_file_offsets(data, target_vaddr, load_segs)
                        if target_vaddr is not None else set())

    def slot_resolves_to_target(got_off):
        if got_off in relocated_slots:
            return True
        return read_ptr_at_offset(data, got_off) == target_vaddr

    xrefs = []
    stub_cache: dict[int, bool] = {}
    known_stub_offsets: set[int] = set()

    # Pass 1: direct relative call/jmp/Jcc, and via-PLT-stub detection.
    for insn in insns:
        rel_target = resolve_rel_target(insn)
        if rel_target is None:
            continue
        if rel_target == target_offset:
            xrefs.append({'xref_offset': insn.address, 'kind': 'direct'})
            continue

        if rel_target in stub_cache:
            is_target_stub = stub_cache[rel_target]
        else:
            is_target_stub = False
            stub_chunk = data[rel_target: rel_target + 16]
            for stub_insn in CS.disasm(stub_chunk, rel_target):
                got_off = resolve_got_slot_offset(stub_insn, load_segs)
                if got_off is not None and slot_resolves_to_target(got_off):
                    is_target_stub = True
                break  # only the stub's first instruction matters
            stub_cache[rel_target] = is_target_stub

        if is_target_stub:
            xrefs.append({'xref_offset': insn.address, 'kind': 'via_plt'})
            known_stub_offsets.add(rel_target)

    # Pass 2: indirect call/jmp straight through a GOT slot, no stub
    # in between -- skipping the stubs identified in pass 1.
    for insn in insns:
        if insn.address in known_stub_offsets:
            continue
        got_off = resolve_got_slot_offset(insn, load_segs)
        if got_off is not None and slot_resolves_to_target(got_off):
            xrefs.append({'xref_offset': insn.address, 'kind': 'direct_got'})

    # Pass 3: two-instruction indirect call --
    #   mov reg, [rip+X]   (loads the target's address into a register)
    #   ...                (a few unrelated instructions may sit between)
    #   call reg / jmp reg (a SEPARATE instruction, using that register)
    # This is a fundamentally different shape from FF15/FF25 (which do the
    # memory read and the call in one instruction) and is a very common
    # compiler-generated pattern for indirect calls through a global
    # function pointer / vtable slot -- e.g. this is exactly the shape
    # `mov 0x2e9e(%rip),%rax ; call *%rax` produces.
    WINDOW = 20  # bounded forward lookahead within the same instruction stream
    for i, insn in enumerate(insns):
        mov_result = resolve_mov_rip_slot(insn, load_segs)
        if mov_result is None:
            continue
        slot_off, reg_name = mov_result
        if reg_name is None or not slot_resolves_to_target(slot_off):
            continue

        # Look ahead for call/jmp <reg>, bailing out early if the register
        # gets redefined first (simple def-use heuristic -- not a full
        # data-flow analysis, but sufficient for the common compiler-
        # generated case where the call follows shortly after the load).
        for nxt in insns[i + 1: i + 1 + WINDOW]:
            if nxt.mnemonic in ('call', 'jmp') and nxt.op_str.strip() == reg_name:
                xrefs.append({'xref_offset': nxt.address, 'kind': 'via_register'})
                break
            # bail out if this register gets overwritten before use
            if nxt.op_str.strip().startswith(reg_name + ',') or nxt.op_str.strip() == reg_name:
                if nxt.mnemonic in ('mov', 'lea', 'xor', 'pop', 'add', 'sub'):
                    break

    return xrefs


# ---------------------------------------------------------------------------
# cmp / access instruction location (matches the shape patcher.py expects)
# ---------------------------------------------------------------------------

_BLOCK_BOUNDARY_MNEMONICS = {'ret', 'jmp', 'int3', 'ud2', 'retf', 'iret', 'iretd', 'iretq'}


def find_landing_pad_start(data: bytes, exec_segs: list[tuple[int, int]],
                            xref_offset: int, max_lookback: int = 400) -> int:
    """
    Precisely locate the START of the cold block (landing pad) containing
    xref_offset, by scanning backward for the nearest preceding block
    boundary (ret/jmp/int3/ud2) -- rather than assuming it's "somewhere
    within N bytes" of the call. This matters because compilers pack
    multiple DISTINCT cold paths (one per check) tightly together at a
    function's tail -- a fuzzy window is wide enough to accidentally
    match a completely different, unrelated block's start, especially
    when several checks' landing pads sit only ~20-30 bytes apart.
    Returns xref_offset itself if no boundary is found within max_lookback
    (e.g. if this is already right after a jump table or section start).
    """
    sec_start, sec_end = None, None
    for s, e in exec_segs:
        if s <= xref_offset < e:
            sec_start, sec_end = s, e
            break
    if sec_start is None:
        return xref_offset

    search_start = max(sec_start, xref_offset - max_lookback)
    chunk = data[search_start: xref_offset + 1]
    insns = list(CS.disasm(chunk, search_start))

    boundary_end = search_start
    for insn in insns:
        if insn.address >= xref_offset:
            break
        if insn.mnemonic in _BLOCK_BOUNDARY_MNEMONICS:
            boundary_end = insn.address + insn.size
    return boundary_end


def find_preceding_cmp(data: bytes, xref_offset: int, window: int = 32) -> Optional[int]:
    """
    Heuristically locate the CMP instruction immediately preceding the
    xref (Jcc/call) at xref_offset, by linearly disassembling a window of
    bytes ending at xref_offset and taking the last instruction that lands
    exactly on it. Standard heuristic for compiler-generated code, where
    the bytes right before a known-good instruction are themselves valid
    code (not data) in the overwhelming majority of cases.
    """
    start = max(0, xref_offset - window)
    chunk = data[start: xref_offset + 15]
    insns = list(CS.disasm(chunk, start))

    prev = None
    for insn in insns:
        if insn.address == xref_offset:
            break
        if insn.address + insn.size == xref_offset:
            prev = insn
    if prev is not None and prev.mnemonic == 'cmp':
        return prev.address
    return None


def find_fallthrough_access(data: bytes, xref_offset: int) -> Optional[int]:
    """
    The file offset immediately after the xref instruction -- the naive
    "safe path" location. Kept for backward compatibility / as a fallback,
    but prefer find_real_access() below: in real optimized code the
    compiler very often schedules one or more UNRELATED instructions
    between the check and the actual bounds-checked memory access (e.g.
    a plain register copy), so "the very next instruction" is frequently
    wrong. See find_real_access's docstring for the concrete evidence.
    """
    chunk = data[xref_offset: xref_offset + 15]
    insns = list(CS.disasm(chunk, xref_offset))
    if not insns:
        return None
    return insns[0].address + insns[0].size


# All x86-64 GPR spellings, mapped to a canonical name, so "edi"/"di"/"dil"
# and "rdi" are recognized as the same register for def-use tracking.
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
    return {_REG_ALIASES[m.group(1)] for m in _REG_PATTERN.finditer(op_str)}


def extract_bracket_operand(op_str: str) -> Optional[str]:
    """Return the substring inside [...] (the memory operand), or None if there isn't one."""
    start = op_str.find('[')
    if start == -1:
        return None
    end = op_str.find(']', start)
    if end == -1:
        return None
    return op_str[start:end + 1]


def find_real_access(data: bytes, exec_segs: list[tuple[int, int]], cmp_offset: int,
                      jcc_offset: int, window: int = 40, lookback: int = 6,
                      max_distance: int = 8) -> Optional[int]:
    """
    Find the REAL bounds-checked memory access, rather than naively
    assuming it's whatever instruction happens to sit immediately after
    the check's fall-through. This matters because real (even lightly
    optimized) compiler output very often schedules unrelated instructions
    between the check and the actual use -- e.g. a plain register copy
    with no memory operand at all, or a load through a completely
    different, unrelated register. Concretely, for:
        cmp rbx, 2
        ja  <panic>
        mov r14, rdi          ; unrelated -- not even a memory access
        lea rax, [rdi + rbx]  ; the REAL access -- uses rbx, the checked reg
    naively taking "the next instruction" finds `mov r14, rdi`, which is
    wrong on two counts: it doesn't touch memory, and it doesn't involve
    the checked register at all.

    Approach: identify which register(s) the cmp instruction itself
    involves, then do a shallow backward scan from the cmp to also catch
    registers that FED INTO it (e.g. `lea rdi, [r14+r15]` before `cmp rdi`
    means r14/r15 are related too) -- then scan FORWARD from the jump's
    fall-through for the first instruction whose MEMORY OPERAND (the
    bracketed part, not the whole operand string) references any of
    those related registers -- tracking forward propagation as it goes,
    since a register a few steps removed from the checked one (e.g.
    `lea rsi, [...]; add rsi, rax` -- rsi is now derived from the checked
    rax) is just as much a real access as a direct reference.

    max_distance caps how many instructions past the Jcc we're willing to
    trust a match from -- beyond that, the "relatedness" chain has had too
    many opportunities to coincidentally connect to unrelated code, so we
    report NOT FOUND (None) rather than returning an increasingly
    unreliable guess. This is a hard cutoff, not a fallback to the naive
    next-instruction: if nothing genuinely related turns up within range,
    we say so rather than guessing.
    """
    # Find which exec section this code lives in, to bound disassembly.
    sec_start, sec_end = None, None
    for s, e in exec_segs:
        if s <= cmp_offset < e:
            sec_start, sec_end = s, e
            break
    if sec_start is None:
        return None

    scan_start = max(sec_start, cmp_offset - lookback * 15)
    scan_end = min(sec_end, jcc_offset + window * 15)
    chunk = data[scan_start:scan_end]
    insns = list(CS.disasm(chunk, scan_start))

    cmp_idx = next((i for i, insn in enumerate(insns) if insn.address == cmp_offset), None)
    jcc_idx = next((i for i, insn in enumerate(insns) if insn.address == jcc_offset), None)
    if cmp_idx is None or jcc_idx is None:
        return None

    related = extract_registers(insns[cmp_idx].op_str)
    for insn in reversed(insns[max(0, cmp_idx - lookback):cmp_idx]):
        if insn.mnemonic in ('lea', 'mov', 'add', 'sub', 'movzx', 'movsx'):
            parts = insn.op_str.split(',', 1)
            if len(parts) == 2:
                dest_regs = extract_registers(parts[0])
                if dest_regs & related:
                    related |= extract_registers(parts[1])

    for distance, insn in enumerate(insns[jcc_idx + 1:], start=1):
        if distance > max_distance:
            break

        mem_operand = extract_bracket_operand(insn.op_str)
        if mem_operand is not None and extract_registers(mem_operand) & related:
            return insn.address

        # Forward propagation: if this instruction combines a related
        # register into a new destination (e.g. `add rsi, rax` when rax
        # is related), that destination becomes related too, so a LATER
        # instruction using it is still correctly recognized.
        if insn.mnemonic in ('lea', 'mov', 'add', 'sub', 'movzx', 'movsx'):
            parts = insn.op_str.split(',', 1)
            if len(parts) == 2:
                dest_regs = extract_registers(parts[0])
                src_regs = extract_registers(parts[1])
                if src_regs & related:
                    related |= dest_regs

    return None


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def main():
    if len(sys.argv) < 5:
        print(__doc__)
        sys.exit(1)

    binary_path = Path(sys.argv[1])
    patterns_path = Path(sys.argv[2])
    category = sys.argv[3]
    profile = sys.argv[4]
    target_name = sys.argv[5] if len(sys.argv) > 5 else None

    with open(patterns_path, encoding="utf-8") as f:
        all_patterns = json.load(f)

    profile_patterns = all_patterns.get(category, {}).get(profile, {})
    if not profile_patterns:
        print(f"[ERROR] no patterns for category={category!r} profile={profile!r}")
        sys.exit(1)

    if target_name is None:
        target_name = next((n for n in profile_patterns if "panic_bounds_check" in n), None)
    if target_name is None or target_name not in profile_patterns:
        print(f"[ERROR] target pattern {target_name!r} not found in {category}/{profile}")
        sys.exit(1)

    data = binary_path.read_bytes()
    load_segs = get_load_segments(data)
    exec_segs = get_scan_regions(data, load_segs)

    pattern = profile_patterns[target_name]["pattern"]
    matches = find_pattern_offsets(data, pattern)
    if not matches:
        print(f"[FAIL] pattern for {target_name!r} not found in {binary_path.name}")
        sys.exit(1)
    if len(matches) > 1:
        print(f"[WARN] {len(matches)} matches for {target_name!r}, using the first: "
              f"{[hex(m) for m in matches]}")

    target_offset = matches[0]
    print(f"[INFO] {target_name} @ {hex(target_offset)}")

    xrefs = find_xrefs_to(data, target_offset, exec_segs, load_segs)
    if not xrefs:
        print("[INFO] no xrefs found")
        return

    print(f"[INFO] {len(xrefs)} xref(s) found:")
    for xref in xrefs:
        xref_off = xref['xref_offset']
        cmp_off = find_preceding_cmp(data, xref_off)
        access_off = find_fallthrough_access(data, xref_off)
        print(f"  xref @ {hex(xref_off)} ({xref['kind']})  "
              f"cmp_offset={hex(cmp_off) if cmp_off else 'NOT FOUND'}  "
              f"access_offset={hex(access_off) if access_off else 'NOT FOUND'}")


if __name__ == '__main__':
    main()