"""locate a panic_bounds_check call site and find the cmp and access
instructions patcher.py expects, by hunting xrefs to its pattern.

    python3 find_checks.py <binary> <patterns.json> <category> <profile> [target_name]

    category      "static" or "vec", the top-level key in patterns.json
    profile       o0stripped .. o3stripped
    target_name   which pattern to xref against; default is the first name
                  containing "panic_bounds_check"

addressing: everything is a file offset unless explicitly converted. relative
call/jmp/jcc targets are pure offset arithmetic, so they need no conversion. the
one place a real va is needed is reading a got slot, because the pointer stored
there is an absolute address baked in by the linker - so the pattern match is
converted through the program headers before comparing.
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
    DISASSEMBLER = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    DISASSEMBLER.detail = True
except ImportError:
    print("[ERROR] capstone not installed: pip install capstone --break-system-packages")
    sys.exit(1)


COND_JUMPS = {
    'ja', 'jae', 'jb', 'jbe', 'jg', 'jge', 'jl', 'jle',
    'je', 'jne', 'jz', 'jnz', 'jc', 'jnc', 'jo', 'jno',
    'js', 'jns', 'jp', 'jnp',
}



def hexpattern_to_regex(hex_pattern: str) -> re.Pattern:
    # '48 83 ?? e8' -> compiled bytes regex, ?? matching any byte.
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
    # return every file offset where hex_pattern matches (wildcards included).
    regex = hexpattern_to_regex(hex_pattern)
    return [match.start() for match in regex.finditer(data)]



def get_load_segments(data: bytes) -> list[tuple[int, int, int, int]]:
    # return (p_offset, p_vaddr, p_filesz, p_flags) for each PT_LOAD segment.
    e_phoff = struct.unpack_from('<Q', data, 32)[0]
    e_phentsize = struct.unpack_from('<H', data, 54)[0]
    e_phnum = struct.unpack_from('<H', data, 56)[0]
    segments = []
    for i in range(e_phnum):
        program_header = struct.unpack_from('<IIQQQQQQ', data, e_phoff + i * e_phentsize)
        p_type, p_flags, p_offset, p_vaddr, _, p_filesz, _, _ = program_header
        if p_type == 1:  # PT_LOAD
            segments.append((p_offset, p_vaddr, p_filesz, p_flags))
    return segments


def offset_to_vaddr(load_segments: list[tuple[int, int, int, int]], offset: int) -> Optional[int]:
    # translate a file offset to its runtime virtual address, or None if unmapped.
    for p_offset, p_vaddr, p_filesz, _ in load_segments:
        if p_offset <= offset < p_offset + p_filesz:
            return p_vaddr + (offset - p_offset)
    return None


def vaddr_to_offset(load_segments: list[tuple[int, int, int, int]], vaddr: int) -> Optional[int]:
    # translate a runtime virtual address to its file offset, or None if unmapped.
    for p_offset, p_vaddr, p_filesz, _ in load_segments:
        if p_vaddr <= vaddr < p_vaddr + p_filesz:
            return p_offset + (vaddr - p_vaddr)
    return None


def get_exec_segments(load_segments: list[tuple[int, int, int, int]]) -> list[tuple[int, int]]:
    # (file_start, file_end) for each executable (PF_X) PT_LOAD segment.
    return [(segment_offset, segment_offset + filesz) for segment_offset, _, filesz, flags in load_segments if flags & 1]


def get_exec_sections(data: bytes) -> list[tuple[int, int]]:
    # (file_start, file_end) per SHF_EXECINSTR section.
    #
    # scoped to sections rather than whole PF_X segments on purpose: lld and
    # friends merge .text with got/vtable/jump-table data into a single r-x
    # segment, and linear disassembly of that range walks into the data and
    # desyncs, silently corrupting everything decoded after it.
    #
    # empty when the section table is stripped, in which case callers fall back
    # to get_exec_segments.
    e_shoff = struct.unpack_from('<Q', data, 40)[0]
    e_shentsize = struct.unpack_from('<H', data, 58)[0]
    e_shnum = struct.unpack_from('<H', data, 60)[0]
    if e_shoff == 0 or e_shnum == 0:
        return []

    SHF_EXECINSTR = 0x4
    sections = []
    for i in range(e_shnum):
        section_header = struct.unpack_from('<IIQQQQIIQQ', data, e_shoff + i * e_shentsize)
        sh_type, sh_flags, sh_addr, sh_offset, sh_size = section_header[1], section_header[2], section_header[3], section_header[4], section_header[5]
        if sh_type == 8:  # SHT_NOBITS (.bss-like) -- has no file content to disassemble
            continue
        if sh_flags & SHF_EXECINSTR:
            sections.append((sh_offset, sh_offset + sh_size))
    return sections


def get_scan_regions(data: bytes, load_segments: list[tuple[int, int, int, int]]) -> list[tuple[int, int]]:
    # regions to disassemble for xref hunting: exact sections when the table
    # is present, the whole PF_X range only when it has been stripped away.
    sections = get_exec_sections(data)
    if sections:
        return sections
    print("  [WARN] no section headers found (fully stripped?) -- falling back to "
          "whole PT_LOAD PF_X range, which may include embedded rodata and cause "
          "linear-disassembly desync")
    return get_exec_segments(load_segments)



def resolve_rel_target(instruction) -> Optional[int]:
    # direct relative call/jmp/jcc -> target file offset.
    #
    # derived from the instruction's own offset and encoded displacement, so it
    # needs no va conversion.
    if instruction.mnemonic in ('call', 'jmp') or instruction.mnemonic in COND_JUMPS:
        try:
            return int(instruction.op_str.strip(), 16)
        except ValueError:
            return None
    return None


def resolve_mov_rip_slot(instruction, load_segments: list[tuple[int, int, int, int]]) -> Optional[tuple[int, str]]:
    # 'mov reg64, [rip+x]' - loading a pointer into a register without
    # calling anything. returns (slot file offset, register name).
    #
    # this is the two-instruction indirect call shape, distinct from ff15/ff25,
    # which fold the load and the call into one instruction:
    #
    #     mov  rax, [rip+x]
    #     call rax
    #
    # the slot offset goes through the virtual address rather than raw offset
    # arithmetic: rip-relative math is only offset-invariant inside one segment,
    # and a got reference from .text usually lands in another one.
    instruction_bytes = instruction.bytes
    index = 0
    rex_w = False
    if instruction_bytes[0] & 0xf0 == 0x40:
        rex_w = bool(instruction_bytes[0] & 0x08)
        index = 1
    if index < len(instruction_bytes) and instruction_bytes[index] == 0x8b:  # mov r64/r32, r/m64/r32
        if index + 1 < len(instruction_bytes):
            modrm = instruction_bytes[index + 1]
            if (modrm & 0xc7) == 0x05:  # mod=00, rm=101 -> RIP-relative
                if index + 2 + 4 <= len(instruction_bytes):
                    displacement = struct.unpack_from('<i', instruction_bytes, index + 2)[0]
                    instruction_vaddr = offset_to_vaddr(load_segments, instruction.address)
                    if instruction_vaddr is None:
                        return None
                    slot_vaddr = instruction_vaddr + instruction.size + displacement
                    slot_offset = vaddr_to_offset(load_segments, slot_vaddr)
                    if slot_offset is None:
                        return None
                    register_field = (modrm >> 3) & 0x07
                    rex_r = bool(instruction_bytes[0] & 0x04) if index == 1 else False
                    register_number = register_field | (8 if rex_r else 0)
                    register_names_64 = ['rax', 'rcx', 'rdx', 'rbx', 'rsp', 'rbp', 'rsi', 'rdi',
                                    'r8', 'r9', 'r10', 'r11', 'r12', 'r13', 'r14', 'r15']
                    register_name = register_names_64[register_number] if rex_w else None
                    return (slot_offset, register_name)
    return None


def resolve_got_slot_offset(instruction, load_segments: list[tuple[int, int, int, int]]) -> Optional[int]:
    # 'call [rip+x]' (ff 15) or 'jmp [rip+x]' (ff 25) -> file offset of the
    # slot being read. again via the va, because the segment deltas differ.
    instruction_bytes = instruction.bytes
    index = 0
    if instruction_bytes[0] & 0xf0 == 0x40:  # optional rex prefix
        index = 1
    if index + 1 < len(instruction_bytes) and instruction_bytes[index] == 0xff and instruction_bytes[index + 1] in (0x15, 0x25):
        if index + 2 + 4 <= len(instruction_bytes):
            displacement = struct.unpack_from('<i', instruction_bytes, index + 2)[0]
            instruction_vaddr = offset_to_vaddr(load_segments, instruction.address)
            if instruction_vaddr is None:
                return None
            slot_vaddr = instruction_vaddr + instruction.size + displacement
            return vaddr_to_offset(load_segments, slot_vaddr)
    return None


def read_pointer_at_offset(data: bytes, offset: int) -> Optional[int]:
    # read an 8-byte little-endian pointer value stored at a file offset.
    if offset is None or offset + 8 > len(data):
        return None
    return struct.unpack_from('<Q', data, offset)[0]


def get_section_headers(data: bytes) -> list[dict]:
    # parse the full ELF section header table, with names resolved via .shstrtab.
    e_shoff = struct.unpack_from('<Q', data, 40)[0]
    e_shentsize = struct.unpack_from('<H', data, 58)[0]
    e_shnum = struct.unpack_from('<H', data, 60)[0]
    e_shstrndx = struct.unpack_from('<H', data, 62)[0]
    if e_shoff == 0 or e_shnum == 0:
        return []

    strtab_header = struct.unpack_from('<IIQQQQIIQQ', data, e_shoff + e_shstrndx * e_shentsize)
    strtab_offset = strtab_header[4]

    def secname(name_offset):
        end = data.find(b'\x00', strtab_offset + name_offset)
        return data[strtab_offset + name_offset: end].decode('utf-8', errors='replace')

    sections = []
    for i in range(e_shnum):
        section_header = struct.unpack_from('<IIQQQQIIQQ', data, e_shoff + i * e_shentsize)
        sections.append({
            'name': secname(section_header[0]), 'type': section_header[1], 'flags': section_header[2],
            'addr': section_header[3], 'offset': section_header[4], 'size': section_header[5],
        })
    return sections


def get_relocated_got_file_offsets(data: bytes, target_vaddr: int,
                                    load_segments: list[tuple[int, int, int, int]]) -> set[int]:
    # file offsets of every .rela.dyn slot that will resolve to target_vaddr.
    #
    # in a PIE the slot holds a placeholder on disk that the loader patches at
    # runtime, so its bytes never match. R_X86_64_RELATIVE entries whose addend
    # is target_vaddr are the ground truth instead.
    sections = get_section_headers(data)
    rela_dyn = next((section for section in sections if section['name'] == '.rela.dyn'), None)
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
            slot_file_offset = vaddr_to_offset(load_segments, r_offset)
            if slot_file_offset is not None:
                slot_offsets.add(slot_file_offset)
    return slot_offsets



def disassemble_exec_segments(data: bytes, exec_segments: list[tuple[int, int]]):
    # yield every instruction across all executable segments.
    for start, end in exec_segments:
        chunk = data[start:end]
        for instruction in DISASSEMBLER.disasm(chunk, start):
            yield instruction


def find_xrefs_to(data: bytes, target_offset: int,
                   exec_segments: list[tuple[int, int]],
                   load_segments: list[tuple[int, int, int, int]]) -> list[dict]:
    # every instruction that ends up at target_offset.
    #
    # kinds: 'direct' (relative call/jmp/jcc), 'direct_got' (indirect through a
    # got slot holding the target's va), 'via_plt' (relative branch to a stub that
    # then indirects through such a slot), 'via_register' (mov reg, [rip+x]
    # followed by call reg).
    #
    # stubs found in pass 1 are skipped in pass 2, otherwise a stub's own jmp gets
    # counted a second time as its own xref.
    target_vaddr = offset_to_vaddr(load_segments, target_offset)
    instructions = list(disassemble_exec_segments(data, exec_segments))

    # a pie's got slots are placeholders on disk, so ask .rela.dyn which ones
    # will resolve to the target instead of trusting the bytes
    relocated_slots = (get_relocated_got_file_offsets(data, target_vaddr, load_segments)
                        if target_vaddr is not None else set())

    def slot_resolves_to_target(got_offset):
        if got_offset in relocated_slots:
            return True
        return read_pointer_at_offset(data, got_offset) == target_vaddr

    xrefs = []
    stub_cache: dict[int, bool] = {}
    known_stub_offsets: set[int] = set()

    # pass 1: direct relative targets, and which of those are plt stubs
    for instruction in instructions:
        rel_target = resolve_rel_target(instruction)
        if rel_target is None:
            continue
        if rel_target == target_offset:
            xrefs.append({'xref_offset': instruction.address, 'kind': 'direct'})
            continue

        if rel_target in stub_cache:
            is_target_stub = stub_cache[rel_target]
        else:
            is_target_stub = False
            stub_chunk = data[rel_target: rel_target + 16]
            for stub_instruction in DISASSEMBLER.disasm(stub_chunk, rel_target):
                got_offset = resolve_got_slot_offset(stub_instruction, load_segments)
                if got_offset is not None and slot_resolves_to_target(got_offset):
                    is_target_stub = True
                break  # only the stub's first instruction matters
            stub_cache[rel_target] = is_target_stub

        if is_target_stub:
            xrefs.append({'xref_offset': instruction.address, 'kind': 'via_plt'})
            known_stub_offsets.add(rel_target)

    # pass 2: straight through a got slot, skipping the stubs found above
    for instruction in instructions:
        if instruction.address in known_stub_offsets:
            continue
        got_offset = resolve_got_slot_offset(instruction, load_segments)
        if got_offset is not None and slot_resolves_to_target(got_offset):
            xrefs.append({'xref_offset': instruction.address, 'kind': 'direct_got'})

    # pass 3: mov reg, [rip+x] followed within a short window by call reg. the
    # call is a separate instruction, so the ff15/ff25 paths never see this.
    WINDOW = 20  # bounded forward lookahead within the same instruction stream
    for i, instruction in enumerate(instructions):
        mov_result = resolve_mov_rip_slot(instruction, load_segments)
        if mov_result is None:
            continue
        slot_offset, register_name = mov_result
        if register_name is None or not slot_resolves_to_target(slot_offset):
            continue

        # look ahead for the call, giving up if the register is redefined
        # first. a def-use check, not data flow: enough for compiler output.
        for next_instruction in instructions[i + 1: i + 1 + WINDOW]:
            if next_instruction.mnemonic in ('call', 'jmp') and next_instruction.op_str.strip() == register_name:
                xrefs.append({'xref_offset': next_instruction.address, 'kind': 'via_register'})
                break
            # bail out if this register gets overwritten before use
            if next_instruction.op_str.strip().startswith(register_name + ',') or next_instruction.op_str.strip() == register_name:
                if next_instruction.mnemonic in ('mov', 'lea', 'xor', 'pop', 'add', 'sub'):
                    break

    return xrefs



def find_preceding_cmp(data: bytes, xref_offset: int, window: int = 32) -> Optional[int]:
    # the cmp immediately before the xref, found by disassembling a window
    # back from it and taking the instruction that lands exactly on it.
    start = max(0, xref_offset - window)
    chunk = data[start: xref_offset + 15]
    instructions = list(DISASSEMBLER.disasm(chunk, start))

    previous = None
    for instruction in instructions:
        if instruction.address == xref_offset:
            break
        if instruction.address + instruction.size == xref_offset:
            previous = instruction
    if previous is not None and previous.mnemonic == 'cmp':
        return previous.address
    return None


def find_fallthrough_access(data: bytes, xref_offset: int) -> Optional[int]:
    # the instruction right after the xref: the path taken when the check
    # passes, which is the access offset patcher.py wants.
    chunk = data[xref_offset: xref_offset + 15]
    instructions = list(DISASSEMBLER.disasm(chunk, xref_offset))
    if not instructions:
        return None
    return instructions[0].address + instructions[0].size



def main():
    if len(sys.argv) < 5:
        print(__doc__)
        sys.exit(1)

    binary_path = Path(sys.argv[1])
    patterns_path = Path(sys.argv[2])
    category = sys.argv[3]
    profile = sys.argv[4]
    target_name = sys.argv[5] if len(sys.argv) > 5 else None

    with open(patterns_path, encoding="utf-8") as handle:
        all_patterns = json.load(handle)

    profile_patterns = all_patterns.get(category, {}).get(profile, {})
    if not profile_patterns:
        print(f"[ERROR] no patterns for category={category!r} profile={profile!r}")
        sys.exit(1)

    if target_name is None:
        target_name = next((name for name in profile_patterns if "panic_bounds_check" in name), None)
    if target_name is None or target_name not in profile_patterns:
        print(f"[ERROR] target pattern {target_name!r} not found in {category}/{profile}")
        sys.exit(1)

    data = binary_path.read_bytes()
    load_segments = get_load_segments(data)
    exec_segments = get_scan_regions(data, load_segments)

    pattern = profile_patterns[target_name]["pattern"]
    matches = find_pattern_offsets(data, pattern)
    if not matches:
        print(f"[FAIL] pattern for {target_name!r} not found in {binary_path.name}")
        sys.exit(1)
    if len(matches) > 1:
        print(f"[WARN] {len(matches)} matches for {target_name!r}, using the first: "
              f"{[hex(match_offset) for match_offset in matches]}")

    target_offset = matches[0]
    print(f"[INFO] {target_name} @ {hex(target_offset)}")

    xrefs = find_xrefs_to(data, target_offset, exec_segments, load_segments)
    if not xrefs:
        print("[INFO] no xrefs found")
        return

    print(f"[INFO] {len(xrefs)} xref(s) found:")
    for xref in xrefs:
        xref_offset = xref['xref_offset']
        cmp_offset = find_preceding_cmp(data, xref_offset)
        access_offset = find_fallthrough_access(data, xref_offset)
        print(f"  xref @ {hex(xref_offset)} ({xref['kind']})  "
              f"cmp_offset={hex(cmp_offset) if cmp_offset else 'NOT FOUND'}  "
              f"access_offset={hex(access_offset) if access_offset else 'NOT FOUND'}")


if __name__ == '__main__':
    main()