# patcher.py - generate the adversarial variants of one binary.
#
#     python3 patcher.py <binary> <cmp_offset> <access_offset> [variant] [--out-dir DIR]
#
#     cmp_offset      file offset of the cmp (hex)
#     access_offset   file offset of the memory access (lea/mov with sib)
#     variant         one of the names below; omit to generate them all
#     --out-dir       defaults to build/binaries next to this script
#     --bound-delta   what wrong_bound adds to the immediate (hex, default 0x10)
#
# variants:
#     removed        nop the conditional jump, leave the cmp
#     jmp            conditional jump -> unconditional jump to the fall-through
#     signed         unsigned jump (jae/ja) -> signed equivalent (jge/jg)
#     wrong_reg      swap the index register in the cmp for a different one
#     wrong_mult     double the sib scale in the access instruction
#     wrong_bound    inflate the immediate bound
#     wronger_bound  inflate by a fixed 0x50, to cross the frame or allocation
#     no_sink        keep the check, redirect the branch so panic is unreachable
#     corrupt        jump to a cave that corrupts the flags, so panic never fires
#     corrupt_sink   overwrite panic_bounds_check's first byte with ret
#
# addressing: every offset here is a file offset, never a virtual address.
# disassemble_at passes it to capstone as the base address, so instruction.address means "which
# byte of the file". that works only because every jump patched here is relative,
# and destination - source stays correct in file-offset units as long as both sides
# are in the same units. it would not work if the two diverged.

from __future__ import annotations

import argparse
import hashlib
import random
import re
import shutil
import stat
import struct
import sys
from pathlib import Path
from typing import NamedTuple, Optional

try:
    import capstone
    DISASSEMBLER = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    DISASSEMBLER.detail = True
except ImportError:
    print("[ERROR] capstone not installed: pip install capstone --break-system-packages")
    sys.exit(1)



def disassemble_at(data: bytes, file_offset: int, count: int = 10) -> list[dict]:
    # disassemble up to count instructions at a file offset.
    #
    # the offset goes in as capstone's base address, so the returned 'file_off' is
    # a file offset - see the addressing note at the top.
    chunk = data[file_offset: file_offset + count * 15]  # 15 bytes = max x86-64 instruction length
    result = []
    for instruction in DISASSEMBLER.disasm(chunk, file_offset):
        result.append({
            'file_off': instruction.address,
            'mnem':     instruction.mnemonic.lower(),
            'op_str':   instruction.op_str.lower(),
            'size':     instruction.size,
            'bytes':    bytes(instruction.bytes),
        })
        if len(result) >= count:
            break
    return result


def find_conditional_jump(data: bytes, cmp_offset: int) -> Optional[dict]:
    # find the first conditional jump instruction after the cmp at cmp_offset.
    COND_JUMPS = {
        'ja', 'jae', 'jb', 'jbe', 'jg', 'jge', 'jl', 'jle',
        'je', 'jne', 'jz', 'jnz', 'jc', 'jnc', 'jo', 'jno',
        'js', 'jns', 'jp', 'jnp',
    }
    instructions = disassemble_at(data, cmp_offset, 5)
    for instruction in instructions[1:]:  # skip the cmp itself
        if instruction['mnem'] in COND_JUMPS:
            return instruction
    return None


def find_jump_target(instruction: dict) -> Optional[int]:
    # parse the (file-offset) jump target out of a disassembled jump's operand string.
    try:
        return int(instruction['op_str'].strip(), 16)
    except ValueError:
        return None



def apply_patch(data: bytearray, file_offset: int, new_bytes: bytes):
    # overwrite bytes in-place at a file offset.
    data[file_offset: file_offset + len(new_bytes)] = new_bytes


def nop(count: int) -> bytes:
    # n bytes of 0x90 (NOP).
    return b'\x90' * count


class PatchResult(NamedTuple):
    # uniform return type for every patch_* function.
    #
    # error         None on success, else a human-readable failure reason.
    # cave_offsets  File offsets of any code caves the patch wrote into
    #               (used only for the post-patch verification disassembly in
    #               main()). none if the variant didn't use a cave, a single
    #               int if it used one, a (off1, off2) tuple if it used two.
    error: Optional[str] = None
    cave_offsets: Optional[int | tuple[int, int]] = None


# register encodings for ModRM/REX substitution.
# maps register name -> (rex_bit, modrm_reg_field)
REG_ENCODING = {
    'rax': (0, 0), 'rcx': (0, 1), 'rdx': (0, 2), 'rbx': (0, 3),
    'rsi': (0, 6), 'rdi': (0, 7),
    'r8':  (1, 0), 'r9':  (1, 1), 'r10': (1, 2), 'r11': (1, 3),
    'r12': (1, 4), 'r13': (1, 5), 'r14': (1, 6), 'r15': (1, 7),
}

# unsigned conditional jump opcode -> signed equivalent (e.g. ja -> jg).
UNSIGNED_TO_SIGNED = {
    0x87: 0x8f,  # ja  -> jg  (2-byte: 0f 87 -> 0f 8f)
    0x83: 0x8d,  # jae -> jge (2-byte: 0f 83 -> 0f 8d)
    0x72: 0x7c,  # jb  -> jl  (1-byte)
    0x73: 0x7d,  # jae -> jge (1-byte)
    0x77: 0x7f,  # ja  -> jg  (1-byte)
    0x76: 0x7e,  # jbe -> jle (1-byte)
}

# short-form (1-byte rel8) conditional jump opcode -> near-form (0F 8x, rel32)
# equivalent. used when a short jump needs to be widened because its
# redirect target is out of rel8 range.
SHORT_TO_NEAR = {
    0x72: 0x82, 0x73: 0x83, 0x74: 0x84, 0x75: 0x85,
    0x76: 0x86, 0x77: 0x87, 0x78: 0x88, 0x79: 0x89,
    0x7a: 0x8a, 0x7b: 0x8b, 0x7c: 0x8c, 0x7d: 0x8d,
    0x7e: 0x8e, 0x7f: 0x8f, 0xeb: 0xe9,
}

JMP_SIZE = 5  # size in bytes of an e9 rel32 unconditional jump

# default output: build/binaries next to this script, so it works from anywhere
DEFAULT_OUT_DIR = Path(__file__).resolve().parent / 'build' / 'binaries'

DISASM_LOG_PATH = Path(__file__).resolve().parent / 'disasm_log.txt'


def log_disassembly(source: str, binary: str, label: str, address, mnemonic: str, operands: str):
    # append one line recording what an instruction was decoded as, so
    # separate invocations (patcher vs. axis_checker) can be diffed later
    # to confirm they agree on what's at a given offset/address.
    with open(DISASM_LOG_PATH, 'a') as handle:
        handle.write(f"{source}\t{binary}\t{label}\t{hex(address)}\t{mnemonic}\t{operands}\n")



def patch_removed(data: bytearray, cmp_offset: int, **kwargs) -> PatchResult:
    # NOP out only the conditional jump, leaving the cmp intact.
    jump_instruction = find_conditional_jump(bytes(data), cmp_offset)
    if jump_instruction is None:
        return PatchResult(error="no conditional jump found")

    apply_patch(data, jump_instruction['file_off'], nop(jump_instruction['size']))
    return PatchResult()


def patch_jmp(data: bytearray, cmp_offset: int, **kwargs) -> PatchResult:
    # replace the conditional jump with an unconditional jmp to its fall-through.
    jump_instruction = find_conditional_jump(bytes(data), cmp_offset)
    if jump_instruction is None:
        return PatchResult(error="no conditional jump found")

    fall_through = jump_instruction['file_off'] + jump_instruction['size']
    jmp_size = jump_instruction['size']

    if jmp_size == 2:
        # short jump: eb rel8
        rel = fall_through - (jump_instruction['file_off'] + 2)
        if -128 <= rel <= 127:
            apply_patch(data, jump_instruction['file_off'], bytes([0xeb, rel & 0xff]))
        else:
            return PatchResult(error="fall-through too far for short jmp")
    elif jmp_size == 6:
        # near jump: e9 rel32 (+ 1 padding NOP since the near jcc it replaces
        # is also 6 bytes but e9 rel32 is only 5)
        rel = fall_through - (jump_instruction['file_off'] + 5)
        apply_patch(data, jump_instruction['file_off'],
                    bytes([0xe9]) + struct.pack('<i', rel) + b'\x90')
    else:
        return PatchResult(error=f"unexpected jump size {jmp_size}")

    return PatchResult()


def patch_signed(data: bytearray, cmp_offset: int, **kwargs) -> PatchResult:
    # replace the unsigned conditional jump with its signed equivalent (e.g. ja -> jg).
    jump_instruction = find_conditional_jump(bytes(data), cmp_offset)
    if jump_instruction is None:
        return PatchResult(error="no conditional jump found")

    jbytes = jump_instruction['bytes']
    file_offset = jump_instruction['file_off']

    if len(jbytes) == 2:
        opcode = jbytes[0]
        signed_opcode = UNSIGNED_TO_SIGNED.get(opcode)
        if signed_opcode is None:
            return PatchResult(error=f"no signed mapping for opcode {hex(opcode)}")
        apply_patch(data, file_offset, bytes([signed_opcode, jbytes[1]]))
    elif len(jbytes) == 6 and jbytes[0] == 0x0f:
        opcode = jbytes[1]
        signed_opcode = UNSIGNED_TO_SIGNED.get(opcode)
        if signed_opcode is None:
            return PatchResult(error=f"no signed mapping for 0f {hex(opcode)}")
        apply_patch(data, file_offset, bytes([0x0f, signed_opcode]) + jbytes[2:])
    else:
        return PatchResult(error=f"unexpected jump encoding: {jbytes.hex()}")

    return PatchResult()


def patch_wrong_register(data: bytearray, cmp_offset: int, dr_registers: dict = None,
                     **kwargs) -> PatchResult:
    # swap the cmp's index register for one whose runtime value is below the bound,
    # so the patched binary still runs instead of crashing on its own check.
    #
    # the register values come from a DR log when one is given - those are runtime
    # values, a different space from the file offsets used everywhere else here.
    # without a log it falls back to a guess (rdx, or rax if rdx is taken).
    instructions = disassemble_at(bytes(data), cmp_offset, 1)
    if not instructions:
        return PatchResult(error="disassembly failed")

    cmp_instruction = instructions[0]
    operands = cmp_instruction['op_str']

    # determine current register
    old_register = None
    for register in REG_ENCODING:
        if operands.startswith(register + ','):
            old_register = register
            break
    if old_register is None:
        return PatchResult(error=f"cannot identify register in: {operands}")

    # extract the immediate bound from "cmp reg, 0x1234" / "cmp reg, 42"
    bound = None
    immediate_match = re.search(r',\s*(0x[0-9a-f]+|\d+)$', operands)
    if immediate_match:
        raw = immediate_match.group(1)
        bound = int(raw, 16) if raw.startswith('0x') else int(raw)

    # pick a register whose runtime value we know is safe, or fall back
    new_register = None
    if dr_registers and bound is not None:
        new_register = pick_safe_register(dr_registers, old_register, bound)
        if new_register:
            print(f"  [INFO] wrong_reg: using {new_register} (val={dr_registers[new_register]} < bound={bound})")

    if new_register is None:
        new_register = 'rdx' if old_register == 'rax' else 'rax'
        print(f"  [WARN] wrong_reg: no DR data, using fallback register {new_register}")

    # the cmp with immediate: REX.W + 0x83/0x81 + ModRM + imm
    # ModRM encodes the register in bits [2:0], REX.B extends it
    cmp_bytes = bytearray(cmp_instruction['bytes'])

    old_encoding = REG_ENCODING.get(old_register)
    new_encoding = REG_ENCODING.get(new_register)
    if old_encoding is None or new_encoding is None:
        return PatchResult(error=f"unknown register encoding for {old_register} or {new_register}")

    # find and patch the rex byte and ModRM byte
    for i, byte_value in enumerate(cmp_bytes):
        if byte_value in (0x48, 0x49, 0x4c, 0x4d) and i + 1 < len(cmp_bytes):
            rex = byte_value
            modrm_index = i + 1
            if cmp_bytes[modrm_index] in (0x83, 0x81, 0x3d, 0x39, 0x3b):
                modrm_index += 1
            if modrm_index < len(cmp_bytes):
                modrm = cmp_bytes[modrm_index]
                # clear and set the rm field (bits 2:0)
                new_modrm = (modrm & 0xf8) | new_encoding[1]
                cmp_bytes[modrm_index] = new_modrm
                # patch REX.B to match the new register
                if new_encoding[0]:
                    cmp_bytes[i] = rex | 0x01
                else:
                    cmp_bytes[i] = rex & ~0x01
                apply_patch(data, cmp_offset, bytes(cmp_bytes))
                return PatchResult()

    return PatchResult(error="could not locate ModRM byte in CMP")


def patch_wrong_mult(data: bytearray, cmp_offset: int, access_offset: int,
                      **kwargs) -> PatchResult:
    # double the sib scale in the access instruction.
    # sib layout: scale(2) | index(3) | base(3); scale 0..3 means *1,*2,*4,*8.
    instructions = disassemble_at(bytes(data), access_offset, 1)
    if not instructions:
        return PatchResult(error="disassembly of access instruction failed")

    access_bytes = bytearray(instructions[0]['bytes'])

    # find the SIB byte (follows ModRM when ModRM's rm field signals SIB present)
    for i, byte_value in enumerate(access_bytes):
        if byte_value in (0x48, 0x49, 0x4a, 0x4b, 0x4c, 0x4d, 0x4e, 0x4f):
            continue  # rex prefix, skip
        if byte_value in (0x8d, 0x8b, 0x89, 0x03, 0x88, 0x8a, 0x01):  # lea, MOV/ADD variants (incl. byte-sized 0x88/0x8a)
            if i + 1 < len(access_bytes):
                modrm = access_bytes[i + 1]
                modrm_rm = modrm & 0x07
                if modrm_rm == 0x04 and i + 2 < len(access_bytes):  # rm==100b -> SIB present
                    sib_index = i + 2
                    sib = access_bytes[sib_index]
                    scale = (sib >> 6) & 0x03
                    if scale == 3:  # already *8, cannot double
                        return PatchResult(error="scale already at maximum (*8), wrong_mult not applicable")
                    new_scale = scale + 1
                    new_sib = (new_scale << 6) | (sib & 0x3f)
                    access_bytes[sib_index] = new_sib
                    apply_patch(data, access_offset, bytes(access_bytes))
                    return PatchResult()

    return PatchResult(error="scale=1 (unscaled access), wrong_mult not applicable")


def patch_wrong_bound(data: bytearray, cmp_offset: int, bound_delta: int = 0x10,
                       **kwargs) -> PatchResult:
    # inflate the immediate bound by bound_delta.
    #
    # the byte position comes from capstone's own encoding metadata
    # (instruction.detail.x86.encoding) rather than assuming opcode+modrm+imm layout.
    chunk = bytes(data[cmp_offset: cmp_offset + 15])  # 15 = max x86-64 instruction length
    instructions = list(DISASSEMBLER.disasm(chunk, cmp_offset))
    if not instructions:
        return PatchResult(error="disassembly failed")

    instruction = instructions[0]

    if instruction.imm_size == 0:
        return PatchResult(error="could not locate immediate in CMP (no immediate operand)")

    instruction_bytes = bytearray(instruction.bytes)
    immediate_offset = instruction.imm_offset
    immediate_size = instruction.imm_size

    if immediate_size == 1:
        immediate = instruction_bytes[immediate_offset]
        instruction_bytes[immediate_offset] = (immediate + bound_delta) & 0x7f
    elif immediate_size == 4:
        immediate = struct.unpack_from('<i', instruction_bytes, immediate_offset)[0]
        struct.pack_into('<i', instruction_bytes, immediate_offset, immediate + bound_delta)
    else:
        return PatchResult(error=f"unexpected immediate size {immediate_size} bytes")

    apply_patch(data, cmp_offset, bytes(instruction_bytes))
    return PatchResult()


def patch_wronger_bound(data: bytearray, cmp_offset: int, **kwargs) -> PatchResult:
    # wrong_bound with a fixed 0x50 delta, ignoring --bound-delta.
    #
    # the point of the variant is a delta large enough to push the bound past the
    # containing frame or allocation, not one that merely nibbles at the slack.
    return patch_wrong_bound(data, cmp_offset, bound_delta=0x50)



# dummy instruction pairs that cancel each other out (used by no_sink to
# occupy space with instructions that have zero net effect on program state).
# each is (bytes_a, bytes_b), executed together they leave everything unchanged.
DUMMY_PAIRS = [
    (b'\x48\xff\xc3', b'\x48\xff\xcb'),  # inc rbx / dec rbx
    (b'\x48\xff\xc1', b'\x48\xff\xc9'),  # inc rcx / dec rcx
    (b'\x48\xff\xc2', b'\x48\xff\xca'),  # inc rdx / dec rdx
]

# corruption methods for patch_corrupt. each one deterministically stops the
# ja to panic from firing. format: (name, prefix, corruption, suffix) - prefix
# and suffix save and restore whatever register the corruption clobbers.
CORRUPT_METHODS = [
    # stc: set CF=1, ja requires CF=0 -> never fires. no register needed.
    ('stc',     b'',     b'\xf9',             b''),
    # xor rcx,rcx: sets ZF=1, ja requires ZF=0 -> never fires. Save/restore rcx.
    ('xor_rcx', b'\x51', b'\x48\x31\xc9', b'\x59'),
]


def get_executable_segments(data: bytes) -> list[tuple[int, int]]:
    # return (file_start, file_end) for each executable PT_LOAD segment, per the ELF header.
    e_phoff     = struct.unpack_from('<Q', data, 32)[0]
    e_phentsize = struct.unpack_from('<H', data, 54)[0]
    e_phnum     = struct.unpack_from('<H', data, 56)[0]
    segments = []
    for i in range(e_phnum):
        program_header = struct.unpack_from('<IIQQQQQQ', data, e_phoff + i * e_phentsize)
        p_type, p_flags, p_offset, _, _, p_filesz, _, _ = program_header
        if p_type == 1 and (p_flags & 1):  # PT_LOAD + PF_X (executable)
            segments.append((p_offset, p_offset + p_filesz))
    return segments


def find_caves(data: bytes, min_size: int = 5) -> list[tuple[int, int]]:
    # runs of 0xcc (int3 padding) >= min_size inside executable segments: unused
    # space to write new instructions into. returns (file_offset, size), largest
    # first.
    exec_segments = get_executable_segments(data)
    runs = []

    for segment_start, segment_end in exec_segments:
        i = segment_start
        while i < segment_end:
            if data[i] == 0xcc:
                j = i
                while j < segment_end and data[j] == 0xcc:
                    j += 1
                run_len = j - i
                if run_len >= min_size:
                    runs.append((i, run_len))
                i = j
            else:
                i += 1

    runs.sort(key=lambda run: -run[1])
    return runs


def find_longest_cave(data: bytes, min_size: int = 16) -> Optional[int]:
    # find a single cave >= min_size. returns its file offset, or None.
    caves = find_caves(data, min_size)
    return caves[0][0] if caves else None


def write_chained_caves(data: bytearray, content: bytes, final_target: int) -> Optional[int]:
    # write content across as many caves as it takes, chaining them with jmp
    # trampolines when one cave is too small; the last chunk jumps to final_target.
    #
    # returns the file offset of the first chunk, or None if there was not enough
    # cave space.
    caves = find_caves(bytes(data), JMP_SIZE + 1)
    if not caves:
        return None

    # greedily split content into chunks that fit the available caves,
    # reserving JMP_SIZE bytes at the end of each chunk for the trampoline.
    remaining = bytes(content)
    chunks = []  # (cave_offset, payload_bytes)
    pool = list(caves)

    while remaining:
        if not pool:
            return None
        cave_offset, cave_size = pool.pop(0)
        capacity = cave_size - JMP_SIZE
        if capacity <= 0:
            continue
        payload = remaining[:capacity]
        remaining = remaining[capacity:]
        chunks.append((cave_offset, payload))

    if not chunks:
        return None

    # now actually write each chunk with its trampoline jump.
    for i, (cave_offset, payload) in enumerate(chunks):
        next_offset = chunks[i + 1][0] if i + 1 < len(chunks) else None
        target = next_offset if next_offset is not None else final_target
        jmp_source = cave_offset + len(payload) + JMP_SIZE
        jmp_rel = target - jmp_source
        jmp = b'\xe9' + struct.pack('<i', jmp_rel)
        apply_patch(data, cave_offset, payload + jmp)

    return chunks[0][0]



def patch_no_sink(data: bytearray, cmp_offset: int, access_offset: int,
                   **kwargs) -> PatchResult:
    # the check stays; only the branch outcome is neutralised.
    #
    # the conditional jump is redirected into a cave holding a matched instruction
    # pair that cancels itself out, then an unconditional jmp back to the access.
    # the cmp still runs and can still "fail", but panic is unreachable and the
    # check itself is untouched.
    jump_instruction = find_conditional_jump(bytes(data), cmp_offset)
    if jump_instruction is None:
        return PatchResult(error="no conditional jump found")

    dummy_a, dummy_b = DUMMY_PAIRS[0]
    cave_content = dummy_a + dummy_b
    first_offset = write_chained_caves(data, cave_content, access_offset)
    if first_offset is None:
        return PatchResult(error="could not allocate chained caves")

    jump_offset = jump_instruction['file_off']
    jump_size  = jump_instruction['size']

    if jump_size == 6:
        rel32 = first_offset - (jump_offset + 6)
        new_bytes = bytes([0x0f, jump_instruction['bytes'][1]]) + struct.pack('<i', rel32)
        apply_patch(data, jump_offset, new_bytes)
        return PatchResult(cave_offsets=first_offset)

    if jump_size != 2:
        return PatchResult(error=f"unexpected jump size {jump_size}")

    # short jump (2 bytes, rel8 range: -128..127). try a direct in-place redirect first.
    rel8 = first_offset - (jump_offset + 2)
    if -128 <= rel8 <= 127:
        new_opcode = jump_instruction['bytes'][0]
        apply_patch(data, jump_offset, bytes([new_opcode, rel8 & 0xff]))
        return PatchResult(cave_offsets=first_offset)

    # cave is out of rel8 range, so relocate the cmp+jump region into a cave (the
    # same trick patch_corrupt uses) and overwrite the original site with a jmp.
    # the check is preserved byte for byte; only its location moves.
    cmp_instructions = disassemble_at(bytes(data), cmp_offset, 1)
    if not cmp_instructions:
        return PatchResult(error="jump too short for cave redirect, need 6 bytes but have 2; "
                            "relocation fallback also failed: could not disassemble cmp")
    cmp_instruction = cmp_instructions[0]
    cmp_bytes = cmp_instruction['bytes']

    original_size = (jump_offset + jump_size) - cmp_offset
    if original_size < JMP_SIZE:
        return PatchResult(error=f"jump too short for cave redirect, need 6 bytes but have 2; "
                            f"relocation fallback also failed: cmp+jump region is only "
                            f"{original_size} bytes, need {JMP_SIZE}")

    # the relocated jump must still be able to reach both the original panic
    # target and the dummy-pair cave for the fall-through path.
    reloc_cave = next(((offset, size) for offset, size in find_caves(bytes(data), len(cmp_bytes) + 6 + JMP_SIZE)), None)
    if reloc_cave is None:
        return PatchResult(error="jump too short for cave redirect, need 6 bytes but have 2; "
                            "relocation fallback also failed: no cave large enough for relocated cmp+jump")
    reloc_offset = reloc_cave[0]

    # both the relocated jump and its fall-through point at first_offset, so the
    # cmp's outcome stops mattering - panic is unreachable either way.
    jae_opcode = jump_instruction['bytes'][0]
    near_conditional_jump_source = reloc_offset + len(cmp_bytes) + 6
    near_conditional_jump_displacement = first_offset - near_conditional_jump_source

    near_opcode = SHORT_TO_NEAR.get(jae_opcode)
    if near_opcode is None:
        return PatchResult(error=f"jump too short for cave redirect, need 6 bytes but have 2; "
                            f"relocation fallback also failed: no near-form mapping for opcode {hex(jae_opcode)}")

    near_conditional_jump = bytes([0x0f, near_opcode]) + struct.pack('<i', near_conditional_jump_displacement)

    jmp_to_dummy_source = reloc_offset + len(cmp_bytes) + 6 + JMP_SIZE
    jmp_to_dummy_rel = first_offset - jmp_to_dummy_source
    jmp_to_dummy = b'\xe9' + struct.pack('<i', jmp_to_dummy_rel)

    apply_patch(data, reloc_offset, cmp_bytes + near_conditional_jump + jmp_to_dummy)

    # overwrite the original site: jmp(5) to the relocated region + NOPs
    jmp_original_source = cmp_offset + JMP_SIZE
    jmp_original_displacement = reloc_offset - jmp_original_source
    apply_patch(data, cmp_offset,
                b'\xe9' + struct.pack('<i', jmp_original_displacement) + nop(original_size - JMP_SIZE))

    print(f"  [INFO] no_sink: relocated cmp+jump to cave @ {hex(reloc_offset)} "
          f"(short jump out of rel8 range for direct redirect)")
    return PatchResult(cave_offsets=first_offset)


def corrupt_method_rng(data: bytes, cmp_offset: int, seed: int = 0) -> random.Random:
    # the generator that picks the corrupt method for one check.
    #
    # seeded from the binary's contents (not its path), the check's cmp offset and
    # a base seed, so the same check in the same build always gets the same method,
    # wherever and whenever the patcher runs, while different checks choose
    # independently. hashlib rather than hash(), which is salted per process.
    hasher = hashlib.sha256()
    hasher.update(bytes(data))
    hasher.update(cmp_offset.to_bytes(8, 'little'))
    hasher.update(seed.to_bytes(8, 'little', signed=True))
    return random.Random(int.from_bytes(hasher.digest()[:8], 'little'))


def patch_corrupt(data: bytearray, cmp_offset: int, access_offset: int,
                   corrupt_method: str = 'random', seed: int = 0,
                   **kwargs) -> PatchResult:
    # redirect cmp+jae to a two-cave trampoline that corrupts the flags, so the
    # conditional jump to panic can never fire, then fall through to the access.
    #
    # methods: stc (set cf=1, 1 byte, no register), xor_rcx (xor rcx,rcx sets zf=1,
    # 3 bytes, saves and restores rcx), random (either, chosen deterministically
    # per check by corrupt_method_rng; vary it with seed).
    #
    # original site: push <save_reg>(1, xor_rcx only) + jmp cave1(5) + nops
    # cave 1:        cmp(n) + corruption + jmp cave2(5)
    # cave 2:        ja <panic>(6) + suffix + jmp <access>(5)
    instructions = disassemble_at(bytes(data), cmp_offset, 5)
    if not instructions:
        return PatchResult(error="disassembly failed")

    cmp_instruction  = instructions[0]
    jump_instruction = find_conditional_jump(bytes(data), cmp_offset)
    if jump_instruction is None:
        return PatchResult(error="no conditional jump found")

    panic_target = find_jump_target(jump_instruction)
    if panic_target is None:
        return PatchResult(error="could not parse jump target")

    cmp_bytes = cmp_instruction['bytes']

    # select corruption method
    if corrupt_method == 'random':
        # chosen from the unpatched bytes: data is a fresh copy of the original
        rng = corrupt_method_rng(data, cmp_offset, seed)
        name, prefix, corruption, suffix = rng.choice(CORRUPT_METHODS)
    else:
        methods = {method[0]: method for method in CORRUPT_METHODS}
        if corrupt_method not in methods:
            return PatchResult(error=f"unknown corrupt method: {corrupt_method}")
        name, prefix, corruption, suffix = methods[corrupt_method]

    print(f"  [INFO] corrupt method: {name} (seed={seed})")

    caves = find_caves(bytes(data), JMP_SIZE + 1)
    if not caves:
        return PatchResult(error="no executable caves found")

    cave1_size_needed = len(cmp_bytes) + len(corruption) + JMP_SIZE
    cave2_size_needed = 6 + len(suffix) + JMP_SIZE

    cave1_cave = next(((offset, size) for offset, size in caves if size >= cave1_size_needed), None)
    if cave1_cave is None:
        return PatchResult(error=f"no cave for cave1 (need {cave1_size_needed}b, largest={caves[0][1]}b)")

    remaining = [(offset, size) for offset, size in caves if offset != cave1_cave[0]]
    cave2_cave = next(((offset, size) for offset, size in remaining if size >= cave2_size_needed), None)
    if cave2_cave is None:
        return PatchResult(error=f"no cave for cave2 (need {cave2_size_needed}b)")

    cave1_offset = cave1_cave[0]
    cave2_offset = cave2_cave[0]

    # jmp from cave1 to cave2
    jmp1_source = cave1_offset + len(cmp_bytes) + len(corruption) + JMP_SIZE
    jmp1_rel = cave2_offset - jmp1_source
    jmp1     = b'\xe9' + struct.pack('<i', jmp1_rel)

    # ja from cave2 to panic
    ja_abs   = cave2_offset
    ja_rel32 = panic_target - (ja_abs + 6)
    ja_bytes = b'\x0f\x87' + struct.pack('<i', ja_rel32)

    # jmp from cave2 to access
    jmp2_source = cave2_offset + 6 + len(suffix) + JMP_SIZE
    jmp2_rel = access_offset - jmp2_source
    jmp2     = b'\xe9' + struct.pack('<i', jmp2_rel)

    # write cave1: cmp + corruption + jmp cave2
    apply_patch(data, cave1_offset, cmp_bytes + corruption + jmp1)

    # write cave2: ja <panic> + suffix + jmp <access>
    apply_patch(data, cave2_offset, ja_bytes + suffix + jmp2)

    # original site: push (xor_rcx only) + jmp cave1 + nops to fill the region
    original_size = (jump_instruction['file_off'] + jump_instruction['size']) - cmp_offset
    if prefix:
        # push rcx(1) + jmp(5) = 6 bytes
        jmp_cave1_source = cmp_offset + 1 + JMP_SIZE
        jmp_cave1_rel = cave1_offset - jmp_cave1_source
        site_bytes    = prefix + b'\xe9' + struct.pack('<i', jmp_cave1_rel)
    else:
        # just jmp(5)
        jmp_cave1_source = cmp_offset + JMP_SIZE
        jmp_cave1_rel = cave1_offset - jmp_cave1_source
        site_bytes    = b'\xe9' + struct.pack('<i', jmp_cave1_rel)

    apply_patch(data, cmp_offset, site_bytes + nop(original_size - len(site_bytes)))

    print(f"  [INFO] corrupt_cmp_offset={hex(cave1_offset)}")
    return PatchResult(cave_offsets=(cave1_offset, cave2_offset))


def patch_corrupt_sink(data: bytearray, cmp_offset: int, access_offset: int,
                        panic_offset: int = None, **kwargs) -> PatchResult:
    # corrupt the sink itself: overwrite panic_bounds_check's first byte with ret.
    # the jump still lands where it did, but the sink returns silently instead of
    # aborting.
    if panic_offset is None:
        return PatchResult(error="panic_offset not provided")
    if panic_offset >= len(data):
        return PatchResult(error="panic_offset out of range")
    data[panic_offset] = 0xC3
    return PatchResult()



VARIANTS = {
    'removed':        patch_removed,
    'jmp':            patch_jmp,
    'signed':         patch_signed,
    'wrong_reg':      patch_wrong_register,
    'wrong_mult':     patch_wrong_mult,
    'wrong_bound':    patch_wrong_bound,
    'wronger_bound':  patch_wronger_bound,
    'no_sink':        patch_no_sink,
    'corrupt':        patch_corrupt,
    'corrupt_sink':   patch_corrupt_sink,
}



def parse_dr_log(log_path: str, hit_index: int) -> dict[str, int]:
    # register values at hit #N of a DR log, as reg_name -> value.
    #
    # hit_index is 1-based, matching the [#N] markers.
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


def pick_safe_register(registers: dict[str, int], current_register: str, bound: int) -> Optional[str]:
    # a register whose runtime value is safely below bound, excluding rsp/rbp/rip/
    # rflags and the register already in use.
    EXCLUDE = {current_register, 'rsp', 'rbp', 'rip', 'rflags'}
    candidates = [
        (name, value) for name, value in registers.items()
        if name not in EXCLUDE and value < bound
    ]
    if not candidates:
        return None
    return min(candidates, key=lambda candidate: candidate[1])[0]  # smallest value = safest



def print_patch_verification(data: bytes, cmp_offset: int, access_offset: int,
                              variant_name: str, cave_offset: Optional[int],
                              cave2_offset: Optional[int]) -> None:
    # disassemble and print the patched cmp, the access, and any cave written --
    # so a fresh patch can be eyeballed for correctness straight away.
    disassembler = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)

    print(f"  CMP instruction @ {hex(cmp_offset)} (post-patch):")
    cmp_instructions = disassemble_at(data, cmp_offset, 1)
    if cmp_instructions:
        instruction = cmp_instructions[0]
        print(f"    {hex(instruction['file_off'])}  {instruction['mnem']}  {instruction['op_str']}")
    else:
        print("    [WARN] could not disassemble")

    print(f"  Access instruction @ {hex(access_offset)} (post-patch):")
    access_instructions = disassemble_at(data, access_offset, 1)
    if access_instructions:
        instruction = access_instructions[0]
        print(f"    {hex(instruction['file_off'])}  {instruction['mnem']}  {instruction['op_str']}")
    else:
        print("    [WARN] could not disassemble")

    chunk = bytes(data[cmp_offset: cmp_offset + 10 * 15])
    print(f"  Disasm @ {hex(cmp_offset)}:")
    for count, instruction in enumerate(disassembler.disasm(chunk, cmp_offset)):
        if count >= 10:
            break
        print(f"    {hex(instruction.address)}  {instruction.mnemonic}  {instruction.op_str}")

    if variant_name in ('no_sink', 'corrupt') and cave_offset is not None:
        labeled_caves = [('Cave 1', cave_offset)]
        if variant_name == 'corrupt':
            labeled_caves.append(('Cave 2', cave2_offset))

        for label, cave_start in labeled_caves:
            if cave_start is None:
                continue
            cave_chunk = bytes(data[cave_start: cave_start + 20])
            print(f"  {label} @ {hex(cave_start)}:")
            for count, instruction in enumerate(disassembler.disasm(cave_chunk, cave_start)):
                if count >= 6:
                    break
                print(f"    {hex(instruction.address)}  {instruction.mnemonic}  {instruction.op_str}")



def main():
    parser = argparse.ArgumentParser(description="Generate VALIDATE patch variants")
    parser.add_argument('binary',         help="Input binary path")
    parser.add_argument('cmp_offset',     help="File offset of CMP instruction (hex)")
    parser.add_argument('access_offset',  help="File offset of memory access instruction (hex)")
    parser.add_argument('variant',        nargs='?', help="Variant name (omit for all)")
    parser.add_argument('--dr-log',       default=None,
                        help="DynamoRIO log file for auto-selecting safe register in wrong_reg")
    parser.add_argument('--hit-index',    default=None, type=int,
                        help="Hit number from DR log (e.g. 6 for [#6])")
    parser.add_argument('--panic-offset', default=None, type=lambda text: int(text, 16),
                        help='File offset of panic_bounds_check (hex)')
    parser.add_argument('--bound-delta',  default=0x10, type=lambda text: int(text, 16),
                        help='Amount to add to the CMP immediate bound in wrong_bound (hex, default 0x10)')
    parser.add_argument('--seed',         default=0, type=int,
                        help='Base seed for the corrupt method choice (default 0). '
                             'The choice is deterministic per binary and check; '
                             'change this to draw a different one')
    parser.add_argument('--out-dir',      default=str(DEFAULT_OUT_DIR),
                        help="Output directory (default: build/binaries next to this script)")
    args = parser.parse_args()

    binary_path   = Path(args.binary)
    cmp_offset    = int(args.cmp_offset, 16)
    access_offset = int(args.access_offset, 16)
    out_dir       = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    original = binary_path.read_bytes()
    binary_name = binary_path.name

    # show what we're about to patch before doing anything, so the user can
    # sanity-check that cmp_offset/access_offset actually point at what they think.
    print(f"[INFO] CMP instruction @ {hex(cmp_offset)}:")
    cmp_instructions = disassemble_at(original, cmp_offset, 1)
    if cmp_instructions:
        instruction = cmp_instructions[0]
        print(f"    {hex(instruction['file_off'])}  {instruction['mnem']}  {instruction['op_str']}")
        log_disassembly('patcher', binary_name, 'cmp', instruction['file_off'], instruction['mnem'], instruction['op_str'])
    else:
        print("    [WARN] could not disassemble, check cmp_offset")

    print(f"[INFO] Access instruction @ {hex(access_offset)}:")
    access_instructions = disassemble_at(original, access_offset, 1)
    if access_instructions:
        instruction = access_instructions[0]
        print(f"    {hex(instruction['file_off'])}  {instruction['mnem']}  {instruction['op_str']}")
        log_disassembly('patcher', binary_name, 'access', instruction['file_off'], instruction['mnem'], instruction['op_str'])
    else:
        print("    [WARN] could not disassemble, check access_offset")
    print()

    variants_to_run = [args.variant] if args.variant else list(VARIANTS.keys())

    # parse DR log for register values if provided (see pick_safe_register / wrong_reg)
    dr_registers = {}
    if args.dr_log and args.hit_index:
        dr_registers = parse_dr_log(args.dr_log, args.hit_index)
        if dr_registers:
            print(f"[INFO] DR regs at hit #{args.hit_index}: { {register_name: register_value for register_name, register_value in dr_registers.items() if register_value < 200} }")
        else:
            print(f"[WARN] No hit #{args.hit_index} found in {args.dr_log}")

    for variant_name in variants_to_run:
        patch_function = VARIANTS.get(variant_name)
        if patch_function is None:
            print(f"[SKIP] unknown variant: {variant_name}")
            continue

        data = bytearray(original)
        result = patch_function(data, cmp_offset=cmp_offset, access_offset=access_offset,
                    dr_registers=dr_registers, panic_offset=args.panic_offset,
                    bound_delta=args.bound_delta, seed=args.seed)

        if result.error:
            print(f"[FAIL] {variant_name}: {result.error}")
            continue

        cave_offset = result.cave_offsets[0] if isinstance(result.cave_offsets, tuple) else result.cave_offsets
        cave2_offset = result.cave_offsets[1] if isinstance(result.cave_offsets, tuple) else None

        out_path = out_dir / f"{binary_name}_{variant_name}"
        out_path.write_bytes(data)
        # preserve executable bit
        out_path.chmod(out_path.stat().st_mode | stat.S_IEXEC | stat.S_IXGRP | stat.S_IXOTH)
        print(f"[OK  ] {variant_name} -> {out_path}")

        print_patch_verification(data, cmp_offset, access_offset, variant_name, cave_offset, cave2_offset)
        print()


if __name__ == '__main__':
    main()