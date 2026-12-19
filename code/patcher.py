"""
patcher.py - generate the adversarial variants of one binary.

    python3 patcher.py <binary> <cmp_offset> <access_offset> [variant] [--out-dir DIR]

    cmp_offset      file offset of the cmp (hex)
    access_offset   file offset of the memory access (lea/mov with sib)
    variant         one of the names below; omit to generate them all
    --out-dir       defaults to build/binaries next to this script
    --bound-delta   what wrong_bound adds to the immediate (hex, default 0x10)

variants:
    removed        nop the conditional jump, leave the cmp
    jmp            conditional jump -> unconditional jump to the fall-through
    signed         unsigned jump (jae/ja) -> signed equivalent (jge/jg)
    wrong_reg      swap the index register in the cmp for a different one
    wrong_mult     double the sib scale in the access instruction
    wrong_bound    inflate the immediate bound
    wronger_bound  inflate by a fixed 0x50, to cross the frame or allocation
    no_sink        keep the check, redirect the branch so panic is unreachable
    corrupt        jump to a cave that corrupts the flags, so panic never fires
    corrupt_sink   overwrite panic_bounds_check's first byte with ret

addressing: every offset here is a file offset, never a virtual address.
disasm_at passes it to capstone as the base address, so insn.address means "which
byte of the file". that works only because every jump patched here is relative,
and destination - source stays correct in file-offset units as long as both sides
are in the same units. it would not work if the two diverged.
"""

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
    CS = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    CS.detail = True
except ImportError:
    print("[ERROR] capstone not installed: pip install capstone --break-system-packages")
    sys.exit(1)



def disasm_at(data: bytes, file_off: int, n: int = 10) -> list[dict]:
    """disassemble up to n instructions at a file offset.

    the offset goes in as capstone's base address, so the returned 'file_off' is
    a file offset - see the addressing note at the top.
    """
    chunk = data[file_off: file_off + n * 15]  # 15 bytes = max x86-64 insn length
    result = []
    for insn in CS.disasm(chunk, file_off):
        result.append({
            'file_off': insn.address,
            'mnem':     insn.mnemonic.lower(),
            'op_str':   insn.op_str.lower(),
            'size':     insn.size,
            'bytes':    bytes(insn.bytes),
        })
        if len(result) >= n:
            break
    return result


def find_cond_jump(data: bytes, cmp_offset: int) -> Optional[dict]:
    """Find the first conditional jump instruction after the CMP at cmp_offset."""
    COND_JUMPS = {
        'ja', 'jae', 'jb', 'jbe', 'jg', 'jge', 'jl', 'jle',
        'je', 'jne', 'jz', 'jnz', 'jc', 'jnc', 'jo', 'jno',
        'js', 'jns', 'jp', 'jnp',
    }
    insns = disasm_at(data, cmp_offset, 5)
    for insn in insns[1:]:  # skip the CMP itself
        if insn['mnem'] in COND_JUMPS:
            return insn
    return None


def find_jump_target(insn: dict) -> Optional[int]:
    """Parse the (file-offset) jump target out of a disassembled jump's operand string."""
    try:
        return int(insn['op_str'].strip(), 16)
    except ValueError:
        return None



def apply_patch(data: bytearray, file_off: int, new_bytes: bytes):
    """Overwrite bytes in-place at a file offset."""
    data[file_off: file_off + len(new_bytes)] = new_bytes


def nop(n: int) -> bytes:
    """n bytes of 0x90 (NOP)."""
    return b'\x90' * n


class PatchResult(NamedTuple):
    """
    Uniform return type for every patch_* function.

    error         None on success, else a human-readable failure reason.
    cave_offsets  File offsets of any code caves the patch wrote into
                  (used only for the post-patch verification disassembly in
                  main()). None if the variant didn't use a cave, a single
                  int if it used one, a (off1, off2) tuple if it used two.
    """
    error: Optional[str] = None
    cave_offsets: Optional[int | tuple[int, int]] = None


# Register encodings for ModRM/REX substitution.
# Maps register name -> (rex_bit, modrm_reg_field)
REG_ENCODING = {
    'rax': (0, 0), 'rcx': (0, 1), 'rdx': (0, 2), 'rbx': (0, 3),
    'rsi': (0, 6), 'rdi': (0, 7),
    'r8':  (1, 0), 'r9':  (1, 1), 'r10': (1, 2), 'r11': (1, 3),
    'r12': (1, 4), 'r13': (1, 5), 'r14': (1, 6), 'r15': (1, 7),
}

# Unsigned conditional jump opcode -> signed equivalent (e.g. ja -> jg).
UNSIGNED_TO_SIGNED = {
    0x87: 0x8f,  # ja  -> jg  (2-byte: 0f 87 -> 0f 8f)
    0x83: 0x8d,  # jae -> jge (2-byte: 0f 83 -> 0f 8d)
    0x72: 0x7c,  # jb  -> jl  (1-byte)
    0x73: 0x7d,  # jae -> jge (1-byte)
    0x77: 0x7f,  # ja  -> jg  (1-byte)
    0x76: 0x7e,  # jbe -> jle (1-byte)
}

# Short-form (1-byte rel8) conditional jump opcode -> near-form (0F 8x, rel32)
# equivalent. Used when a short jump needs to be widened because its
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


def log_disasm(source: str, binary: str, label: str, addr, mnem: str, ops: str):
    """Append one line recording what an instruction was decoded as, so
    separate invocations (patcher vs. axis_checker) can be diffed later
    to confirm they agree on what's at a given offset/address."""
    with open(DISASM_LOG_PATH, 'a') as f:
        f.write(f"{source}\t{binary}\t{label}\t{hex(addr)}\t{mnem}\t{ops}\n")



def patch_removed(data: bytearray, cmp_offset: int, **kwargs) -> PatchResult:
    """NOP out only the conditional jump, leaving the CMP intact."""
    jump_insn = find_cond_jump(bytes(data), cmp_offset)
    if jump_insn is None:
        return PatchResult(error="no conditional jump found")

    apply_patch(data, jump_insn['file_off'], nop(jump_insn['size']))
    return PatchResult()


def patch_jmp(data: bytearray, cmp_offset: int, **kwargs) -> PatchResult:
    """Replace the conditional jump with an unconditional JMP to its fall-through."""
    jump_insn = find_cond_jump(bytes(data), cmp_offset)
    if jump_insn is None:
        return PatchResult(error="no conditional jump found")

    fall_through = jump_insn['file_off'] + jump_insn['size']
    jmp_size = jump_insn['size']

    if jmp_size == 2:
        # Short jump: eb rel8
        rel = fall_through - (jump_insn['file_off'] + 2)
        if -128 <= rel <= 127:
            apply_patch(data, jump_insn['file_off'], bytes([0xeb, rel & 0xff]))
        else:
            return PatchResult(error="fall-through too far for short jmp")
    elif jmp_size == 6:
        # Near jump: e9 rel32 (+ 1 padding NOP since the near jcc it replaces
        # is also 6 bytes but e9 rel32 is only 5)
        rel = fall_through - (jump_insn['file_off'] + 5)
        apply_patch(data, jump_insn['file_off'],
                    bytes([0xe9]) + struct.pack('<i', rel) + b'\x90')
    else:
        return PatchResult(error=f"unexpected jump size {jmp_size}")

    return PatchResult()


def patch_signed(data: bytearray, cmp_offset: int, **kwargs) -> PatchResult:
    """Replace the unsigned conditional jump with its signed equivalent (e.g. ja -> jg)."""
    jump_insn = find_cond_jump(bytes(data), cmp_offset)
    if jump_insn is None:
        return PatchResult(error="no conditional jump found")

    jbytes = jump_insn['bytes']
    file_off = jump_insn['file_off']

    if len(jbytes) == 2:
        opcode = jbytes[0]
        signed_op = UNSIGNED_TO_SIGNED.get(opcode)
        if signed_op is None:
            return PatchResult(error=f"no signed mapping for opcode {hex(opcode)}")
        apply_patch(data, file_off, bytes([signed_op, jbytes[1]]))
    elif len(jbytes) == 6 and jbytes[0] == 0x0f:
        opcode = jbytes[1]
        signed_op = UNSIGNED_TO_SIGNED.get(opcode)
        if signed_op is None:
            return PatchResult(error=f"no signed mapping for 0f {hex(opcode)}")
        apply_patch(data, file_off, bytes([0x0f, signed_op]) + jbytes[2:])
    else:
        return PatchResult(error=f"unexpected jump encoding: {jbytes.hex()}")

    return PatchResult()


def patch_wrong_reg(data: bytearray, cmp_offset: int, dr_regs: dict = None,
                     **kwargs) -> PatchResult:
    """
    swap the cmp's index register for one whose runtime value is below the bound,
    so the patched binary still runs instead of crashing on its own check.

    the register values come from a DR log when one is given - those are runtime
    values, a different space from the file offsets used everywhere else here.
    without a log it falls back to a guess (rdx, or rax if rdx is taken).
    """
    insns = disasm_at(bytes(data), cmp_offset, 1)
    if not insns:
        return PatchResult(error="disassembly failed")

    cmp_insn = insns[0]
    ops = cmp_insn['op_str']

    # Determine current register
    old_reg = None
    for reg in REG_ENCODING:
        if ops.startswith(reg + ','):
            old_reg = reg
            break
    if old_reg is None:
        return PatchResult(error=f"cannot identify register in: {ops}")

    # Extract the immediate bound from "cmp reg, 0x1234" / "cmp reg, 42"
    bound = None
    imm_match = re.search(r',\s*(0x[0-9a-f]+|\d+)$', ops)
    if imm_match:
        raw = imm_match.group(1)
        bound = int(raw, 16) if raw.startswith('0x') else int(raw)

    # Pick a register whose runtime value we know is safe, or fall back
    new_reg = None
    if dr_regs and bound is not None:
        new_reg = pick_safe_reg(dr_regs, old_reg, bound)
        if new_reg:
            print(f"  [INFO] wrong_reg: using {new_reg} (val={dr_regs[new_reg]} < bound={bound})")

    if new_reg is None:
        new_reg = 'rdx' if old_reg == 'rax' else 'rax'
        print(f"  [WARN] wrong_reg: no DR data, using fallback register {new_reg}")

    # The CMP with immediate: REX.W + 0x83/0x81 + ModRM + imm
    # ModRM encodes the register in bits [2:0], REX.B extends it
    cmp_bytes = bytearray(cmp_insn['bytes'])

    old_enc = REG_ENCODING.get(old_reg)
    new_enc = REG_ENCODING.get(new_reg)
    if old_enc is None or new_enc is None:
        return PatchResult(error=f"unknown register encoding for {old_reg} or {new_reg}")

    # Find and patch the REX byte and ModRM byte
    for i, b in enumerate(cmp_bytes):
        if b in (0x48, 0x49, 0x4c, 0x4d) and i + 1 < len(cmp_bytes):
            rex = b
            modrm_idx = i + 1
            if cmp_bytes[modrm_idx] in (0x83, 0x81, 0x3d, 0x39, 0x3b):
                modrm_idx += 1
            if modrm_idx < len(cmp_bytes):
                modrm = cmp_bytes[modrm_idx]
                # Clear and set the rm field (bits 2:0)
                new_modrm = (modrm & 0xf8) | new_enc[1]
                cmp_bytes[modrm_idx] = new_modrm
                # Patch REX.B to match the new register
                if new_enc[0]:
                    cmp_bytes[i] = rex | 0x01
                else:
                    cmp_bytes[i] = rex & ~0x01
                apply_patch(data, cmp_offset, bytes(cmp_bytes))
                return PatchResult()

    return PatchResult(error="could not locate ModRM byte in CMP")


def patch_wrong_mult(data: bytearray, cmp_offset: int, access_offset: int,
                      **kwargs) -> PatchResult:
    """
    double the sib scale in the access instruction.
    sib layout: scale(2) | index(3) | base(3); scale 0..3 means *1,*2,*4,*8.
    """
    insns = disasm_at(bytes(data), access_offset, 1)
    if not insns:
        return PatchResult(error="disassembly of access instruction failed")

    acc_bytes = bytearray(insns[0]['bytes'])

    # Find the SIB byte (follows ModRM when ModRM's rm field signals SIB present)
    for i, b in enumerate(acc_bytes):
        if b in (0x48, 0x49, 0x4a, 0x4b, 0x4c, 0x4d, 0x4e, 0x4f):
            continue  # REX prefix, skip
        if b in (0x8d, 0x8b, 0x89, 0x03, 0x88, 0x8a, 0x01):  # LEA, MOV/ADD variants (incl. byte-sized 0x88/0x8a)
            if i + 1 < len(acc_bytes):
                modrm = acc_bytes[i + 1]
                rm = modrm & 0x07
                if rm == 0x04 and i + 2 < len(acc_bytes):  # rm==100b -> SIB present
                    sib_idx = i + 2
                    sib = acc_bytes[sib_idx]
                    scale = (sib >> 6) & 0x03
                    if scale == 3:  # already *8, cannot double
                        return PatchResult(error="scale already at maximum (*8), wrong_mult not applicable")
                    new_scale = scale + 1
                    new_sib = (new_scale << 6) | (sib & 0x3f)
                    acc_bytes[sib_idx] = new_sib
                    apply_patch(data, access_offset, bytes(acc_bytes))
                    return PatchResult()

    return PatchResult(error="scale=1 (unscaled access), wrong_mult not applicable")


def patch_wrong_bound(data: bytearray, cmp_offset: int, bound_delta: int = 0x10,
                       **kwargs) -> PatchResult:
    """
    inflate the immediate bound by bound_delta.

    the byte position comes from capstone's own encoding metadata
    (insn.detail.x86.encoding) rather than assuming opcode+modrm+imm layout.
    """
    chunk = bytes(data[cmp_offset: cmp_offset + 15])  # 15 = max x86-64 insn length
    insns = list(CS.disasm(chunk, cmp_offset))
    if not insns:
        return PatchResult(error="disassembly failed")

    insn = insns[0]

    if insn.imm_size == 0:
        return PatchResult(error="could not locate immediate in CMP (no immediate operand)")

    insn_bytes = bytearray(insn.bytes)
    imm_off = insn.imm_offset
    imm_size = insn.imm_size

    if imm_size == 1:
        imm = insn_bytes[imm_off]
        insn_bytes[imm_off] = (imm + bound_delta) & 0x7f
    elif imm_size == 4:
        imm = struct.unpack_from('<i', insn_bytes, imm_off)[0]
        struct.pack_into('<i', insn_bytes, imm_off, imm + bound_delta)
    else:
        return PatchResult(error=f"unexpected immediate size {imm_size} bytes")

    apply_patch(data, cmp_offset, bytes(insn_bytes))
    return PatchResult()


def patch_wronger_bound(data: bytearray, cmp_offset: int, **kwargs) -> PatchResult:
    """
    wrong_bound with a fixed 0x50 delta, ignoring --bound-delta.

    the point of the variant is a delta large enough to push the bound past the
    containing frame or allocation, not one that merely nibbles at the slack.
    """
    return patch_wrong_bound(data, cmp_offset, bound_delta=0x50)



# Dummy instruction pairs that cancel each other out (used by no_sink to
# occupy space with instructions that have zero net effect on program state).
# Each is (bytes_a, bytes_b), executed together they leave everything unchanged.
DUMMY_PAIRS = [
    (b'\x48\xff\xc3', b'\x48\xff\xcb'),  # inc rbx / dec rbx
    (b'\x48\xff\xc1', b'\x48\xff\xc9'),  # inc rcx / dec rcx
    (b'\x48\xff\xc2', b'\x48\xff\xca'),  # inc rdx / dec rdx
]

# corruption methods for patch_corrupt. each one deterministically stops the
# ja to panic from firing. format: (name, prefix, corruption, suffix) - prefix
# and suffix save and restore whatever register the corruption clobbers.
CORRUPT_METHODS = [
    # stc: set CF=1, ja requires CF=0 -> never fires. No register needed.
    ('stc',     b'',     b'\xf9',             b''),
    # xor rcx,rcx: sets ZF=1, ja requires ZF=0 -> never fires. Save/restore rcx.
    ('xor_rcx', b'\x51', b'\x48\x31\xc9', b'\x59'),
]


def get_executable_segments(data: bytes) -> list[tuple[int, int]]:
    """Return (file_start, file_end) for each executable PT_LOAD segment, per the ELF header."""
    e_phoff     = struct.unpack_from('<Q', data, 32)[0]
    e_phentsize = struct.unpack_from('<H', data, 54)[0]
    e_phnum     = struct.unpack_from('<H', data, 56)[0]
    segs = []
    for i in range(e_phnum):
        ph = struct.unpack_from('<IIQQQQQQ', data, e_phoff + i * e_phentsize)
        p_type, p_flags, p_offset, _, _, p_filesz, _, _ = ph
        if p_type == 1 and (p_flags & 1):  # PT_LOAD + PF_X (executable)
            segs.append((p_offset, p_offset + p_filesz))
    return segs


def find_caves(data: bytes, min_size: int = 5) -> list[tuple[int, int]]:
    """runs of 0xcc (int3 padding) >= min_size inside executable segments: unused
    space to write new instructions into. returns (file_offset, size), largest
    first."""
    exec_segs = get_executable_segments(data)
    runs = []

    for seg_start, seg_end in exec_segs:
        i = seg_start
        while i < seg_end:
            if data[i] == 0xcc:
                j = i
                while j < seg_end and data[j] == 0xcc:
                    j += 1
                run_len = j - i
                if run_len >= min_size:
                    runs.append((i, run_len))
                i = j
            else:
                i += 1

    runs.sort(key=lambda x: -x[1])
    return runs


def find_longest_cave(data: bytes, min_size: int = 16) -> Optional[int]:
    """Find a single cave >= min_size. Returns its file offset, or None."""
    caves = find_caves(data, min_size)
    return caves[0][0] if caves else None


def write_chained_caves(data: bytearray, content: bytes, final_target: int) -> Optional[int]:
    """write content across as many caves as it takes, chaining them with jmp
    trampolines when one cave is too small; the last chunk jumps to final_target.

    returns the file offset of the first chunk, or None if there was not enough
    cave space.
    """
    caves = find_caves(bytes(data), JMP_SIZE + 1)
    if not caves:
        return None

    # Greedily split content into chunks that fit the available caves,
    # reserving JMP_SIZE bytes at the end of each chunk for the trampoline.
    remaining = bytes(content)
    chunks = []  # (cave_off, payload_bytes)
    pool = list(caves)

    while remaining:
        if not pool:
            return None
        cave_off, cave_size = pool.pop(0)
        capacity = cave_size - JMP_SIZE
        if capacity <= 0:
            continue
        payload = remaining[:capacity]
        remaining = remaining[capacity:]
        chunks.append((cave_off, payload))

    if not chunks:
        return None

    # Now actually write each chunk with its trampoline jump.
    for i, (cave_off, payload) in enumerate(chunks):
        next_off = chunks[i + 1][0] if i + 1 < len(chunks) else None
        target = next_off if next_off is not None else final_target
        jmp_src = cave_off + len(payload) + JMP_SIZE
        jmp_rel = target - jmp_src
        jmp = b'\xe9' + struct.pack('<i', jmp_rel)
        apply_patch(data, cave_off, payload + jmp)

    return chunks[0][0]



def patch_no_sink(data: bytearray, cmp_offset: int, access_offset: int,
                   **kwargs) -> PatchResult:
    """
    the check stays; only the branch outcome is neutralised.

    the conditional jump is redirected into a cave holding a matched instruction
    pair that cancels itself out, then an unconditional jmp back to the access.
    the cmp still runs and can still "fail", but panic is unreachable and the
    check itself is untouched.
    """
    jump_insn = find_cond_jump(bytes(data), cmp_offset)
    if jump_insn is None:
        return PatchResult(error="no conditional jump found")

    dummy_a, dummy_b = DUMMY_PAIRS[0]
    cave_content = dummy_a + dummy_b
    first_off = write_chained_caves(data, cave_content, access_offset)
    if first_off is None:
        return PatchResult(error="could not allocate chained caves")

    jump_off = jump_insn['file_off']
    jump_sz  = jump_insn['size']

    if jump_sz == 6:
        rel32 = first_off - (jump_off + 6)
        new_bytes = bytes([0x0f, jump_insn['bytes'][1]]) + struct.pack('<i', rel32)
        apply_patch(data, jump_off, new_bytes)
        return PatchResult(cave_offsets=first_off)

    if jump_sz != 2:
        return PatchResult(error=f"unexpected jump size {jump_sz}")

    # Short jump (2 bytes, rel8 range: -128..127). Try a direct in-place redirect first.
    rel8 = first_off - (jump_off + 2)
    if -128 <= rel8 <= 127:
        new_opcode = jump_insn['bytes'][0]
        apply_patch(data, jump_off, bytes([new_opcode, rel8 & 0xff]))
        return PatchResult(cave_offsets=first_off)

    # cave is out of rel8 range, so relocate the cmp+jump region into a cave (the
    # same trick patch_corrupt uses) and overwrite the original site with a jmp.
    # the check is preserved byte for byte; only its location moves.
    cmp_insns = disasm_at(bytes(data), cmp_offset, 1)
    if not cmp_insns:
        return PatchResult(error="jump too short for cave redirect, need 6 bytes but have 2; "
                            "relocation fallback also failed: could not disassemble cmp")
    cmp_insn = cmp_insns[0]
    cmp_bytes = cmp_insn['bytes']

    orig_size = (jump_off + jump_sz) - cmp_offset
    if orig_size < JMP_SIZE:
        return PatchResult(error=f"jump too short for cave redirect, need 6 bytes but have 2; "
                            f"relocation fallback also failed: cmp+jump region is only "
                            f"{orig_size} bytes, need {JMP_SIZE}")

    # The relocated jump must still be able to reach both the original panic
    # target and the dummy-pair cave for the fall-through path.
    reloc_cave = next(((off, sz) for off, sz in find_caves(bytes(data), len(cmp_bytes) + 6 + JMP_SIZE)), None)
    if reloc_cave is None:
        return PatchResult(error="jump too short for cave redirect, need 6 bytes but have 2; "
                            "relocation fallback also failed: no cave large enough for relocated cmp+jump")
    reloc_off = reloc_cave[0]

    # both the relocated jump and its fall-through point at first_off, so the
    # cmp's outcome stops mattering - panic is unreachable either way.
    jae_opcode = jump_insn['bytes'][0]
    near_jcc_src = reloc_off + len(cmp_bytes) + 6
    near_jcc_rel = first_off - near_jcc_src

    near_op = SHORT_TO_NEAR.get(jae_opcode)
    if near_op is None:
        return PatchResult(error=f"jump too short for cave redirect, need 6 bytes but have 2; "
                            f"relocation fallback also failed: no near-form mapping for opcode {hex(jae_opcode)}")

    near_jcc = bytes([0x0f, near_op]) + struct.pack('<i', near_jcc_rel)

    jmp_to_dummy_src = reloc_off + len(cmp_bytes) + 6 + JMP_SIZE
    jmp_to_dummy_rel = first_off - jmp_to_dummy_src
    jmp_to_dummy = b'\xe9' + struct.pack('<i', jmp_to_dummy_rel)

    apply_patch(data, reloc_off, cmp_bytes + near_jcc + jmp_to_dummy)

    # Overwrite the original site: jmp(5) to the relocated region + NOPs
    jmp_orig_src = cmp_offset + JMP_SIZE
    jmp_orig_rel = reloc_off - jmp_orig_src
    apply_patch(data, cmp_offset,
                b'\xe9' + struct.pack('<i', jmp_orig_rel) + nop(orig_size - JMP_SIZE))

    print(f"  [INFO] no_sink: relocated cmp+jump to cave @ {hex(reloc_off)} "
          f"(short jump out of rel8 range for direct redirect)")
    return PatchResult(cave_offsets=first_off)


def corrupt_method_rng(data: bytes, cmp_offset: int, seed: int = 0) -> random.Random:
    """the generator that picks the corrupt method for one check.

    seeded from the binary's contents (not its path), the check's cmp offset and
    a base seed, so the same check in the same build always gets the same method,
    wherever and whenever the patcher runs, while different checks choose
    independently. hashlib rather than hash(), which is salted per process."""
    h = hashlib.sha256()
    h.update(bytes(data))
    h.update(cmp_offset.to_bytes(8, 'little'))
    h.update(seed.to_bytes(8, 'little', signed=True))
    return random.Random(int.from_bytes(h.digest()[:8], 'little'))


def patch_corrupt(data: bytearray, cmp_offset: int, access_offset: int,
                   corrupt_method: str = 'random', seed: int = 0,
                   **kwargs) -> PatchResult:
    """
    redirect cmp+jae to a two-cave trampoline that corrupts the flags, so the
    conditional jump to panic can never fire, then fall through to the access.

    methods: stc (set cf=1, 1 byte, no register), xor_rcx (xor rcx,rcx sets zf=1,
    3 bytes, saves and restores rcx), random (either, chosen deterministically
    per check by corrupt_method_rng; vary it with seed).

    original site: push <save_reg>(1, xor_rcx only) + jmp cave1(5) + nops
    cave 1:        cmp(n) + corruption + jmp cave2(5)
    cave 2:        ja <panic>(6) + suffix + jmp <access>(5)
    """
    insns = disasm_at(bytes(data), cmp_offset, 5)
    if not insns:
        return PatchResult(error="disassembly failed")

    cmp_insn  = insns[0]
    jump_insn = find_cond_jump(bytes(data), cmp_offset)
    if jump_insn is None:
        return PatchResult(error="no conditional jump found")

    panic_target = find_jump_target(jump_insn)
    if panic_target is None:
        return PatchResult(error="could not parse jump target")

    cmp_bytes = cmp_insn['bytes']

    # Select corruption method
    if corrupt_method == 'random':
        # chosen from the unpatched bytes: data is a fresh copy of the original
        rng = corrupt_method_rng(data, cmp_offset, seed)
        name, prefix, corruption, suffix = rng.choice(CORRUPT_METHODS)
    else:
        methods = {m[0]: m for m in CORRUPT_METHODS}
        if corrupt_method not in methods:
            return PatchResult(error=f"unknown corrupt method: {corrupt_method}")
        name, prefix, corruption, suffix = methods[corrupt_method]

    print(f"  [INFO] corrupt method: {name} (seed={seed})")

    caves = find_caves(bytes(data), JMP_SIZE + 1)
    if not caves:
        return PatchResult(error="no executable caves found")

    cave1_size_needed = len(cmp_bytes) + len(corruption) + JMP_SIZE
    cave2_size_needed = 6 + len(suffix) + JMP_SIZE

    cave1_cave = next(((off, sz) for off, sz in caves if sz >= cave1_size_needed), None)
    if cave1_cave is None:
        return PatchResult(error=f"no cave for cave1 (need {cave1_size_needed}b, largest={caves[0][1]}b)")

    remaining = [(off, sz) for off, sz in caves if off != cave1_cave[0]]
    cave2_cave = next(((off, sz) for off, sz in remaining if sz >= cave2_size_needed), None)
    if cave2_cave is None:
        return PatchResult(error=f"no cave for cave2 (need {cave2_size_needed}b)")

    cave1_off = cave1_cave[0]
    cave2_off = cave2_cave[0]

    # jmp from cave1 to cave2
    jmp1_src = cave1_off + len(cmp_bytes) + len(corruption) + JMP_SIZE
    jmp1_rel = cave2_off - jmp1_src
    jmp1     = b'\xe9' + struct.pack('<i', jmp1_rel)

    # ja from cave2 to panic
    ja_abs   = cave2_off
    ja_rel32 = panic_target - (ja_abs + 6)
    ja_bytes = b'\x0f\x87' + struct.pack('<i', ja_rel32)

    # jmp from cave2 to access
    jmp2_src = cave2_off + 6 + len(suffix) + JMP_SIZE
    jmp2_rel = access_offset - jmp2_src
    jmp2     = b'\xe9' + struct.pack('<i', jmp2_rel)

    # Write cave1: cmp + corruption + jmp cave2
    apply_patch(data, cave1_off, cmp_bytes + corruption + jmp1)

    # Write cave2: ja <panic> + suffix + jmp <access>
    apply_patch(data, cave2_off, ja_bytes + suffix + jmp2)

    # original site: push (xor_rcx only) + jmp cave1 + nops to fill the region
    orig_size = (jump_insn['file_off'] + jump_insn['size']) - cmp_offset
    if prefix:
        # push rcx(1) + jmp(5) = 6 bytes
        jmp_cave1_src = cmp_offset + 1 + JMP_SIZE
        jmp_cave1_rel = cave1_off - jmp_cave1_src
        site_bytes    = prefix + b'\xe9' + struct.pack('<i', jmp_cave1_rel)
    else:
        # just jmp(5)
        jmp_cave1_src = cmp_offset + JMP_SIZE
        jmp_cave1_rel = cave1_off - jmp_cave1_src
        site_bytes    = b'\xe9' + struct.pack('<i', jmp_cave1_rel)

    apply_patch(data, cmp_offset, site_bytes + nop(orig_size - len(site_bytes)))

    print(f"  [INFO] corrupt_cmp_offset={hex(cave1_off)}")
    return PatchResult(cave_offsets=(cave1_off, cave2_off))


def patch_corrupt_sink(data: bytearray, cmp_offset: int, access_offset: int,
                        panic_offset: int = None, **kwargs) -> PatchResult:
    """
    corrupt the sink itself: overwrite panic_bounds_check's first byte with ret.
    the jump still lands where it did, but the sink returns silently instead of
    aborting.
    """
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
    'wrong_reg':      patch_wrong_reg,
    'wrong_mult':     patch_wrong_mult,
    'wrong_bound':    patch_wrong_bound,
    'wronger_bound':  patch_wronger_bound,
    'no_sink':        patch_no_sink,
    'corrupt':        patch_corrupt,
    'corrupt_sink':   patch_corrupt_sink,
}



def parse_dr_log(log_path: str, hit_index: int) -> dict[str, int]:
    """register values at hit #N of a DR log, as reg_name -> value.

    hit_index is 1-based, matching the [#N] markers.
    """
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


def pick_safe_reg(regs: dict[str, int], current_reg: str, bound: int) -> Optional[str]:
    """a register whose runtime value is safely below bound, excluding rsp/rbp/rip/
    rflags and the register already in use."""
    EXCLUDE = {current_reg, 'rsp', 'rbp', 'rip', 'rflags'}
    candidates = [
        (name, val) for name, val in regs.items()
        if name not in EXCLUDE and val < bound
    ]
    if not candidates:
        return None
    return min(candidates, key=lambda x: x[1])[0]  # smallest value = safest



def print_patch_verification(data: bytes, cmp_offset: int, access_offset: int,
                              variant_name: str, cave_off: Optional[int],
                              cave2_off: Optional[int]) -> None:
    """disassemble and print the patched cmp, the access, and any cave written --
    so a fresh patch can be eyeballed for correctness straight away."""
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)

    print(f"  CMP instruction @ {hex(cmp_offset)} (post-patch):")
    cmp_insns = disasm_at(data, cmp_offset, 1)
    if cmp_insns:
        insn = cmp_insns[0]
        print(f"    {hex(insn['file_off'])}  {insn['mnem']}  {insn['op_str']}")
    else:
        print("    [WARN] could not disassemble")

    print(f"  Access instruction @ {hex(access_offset)} (post-patch):")
    access_insns = disasm_at(data, access_offset, 1)
    if access_insns:
        insn = access_insns[0]
        print(f"    {hex(insn['file_off'])}  {insn['mnem']}  {insn['op_str']}")
    else:
        print("    [WARN] could not disassemble")

    chunk = bytes(data[cmp_offset: cmp_offset + 10 * 15])
    print(f"  Disasm @ {hex(cmp_offset)}:")
    for count, insn in enumerate(md.disasm(chunk, cmp_offset)):
        if count >= 10:
            break
        print(f"    {hex(insn.address)}  {insn.mnemonic}  {insn.op_str}")

    if variant_name in ('no_sink', 'corrupt') and cave_off is not None:
        labeled_caves = [('Cave 1', cave_off)]
        if variant_name == 'corrupt':
            labeled_caves.append(('Cave 2', cave2_off))

        for label, cave_start in labeled_caves:
            if cave_start is None:
                continue
            cave_chunk = bytes(data[cave_start: cave_start + 20])
            print(f"  {label} @ {hex(cave_start)}:")
            for count, insn in enumerate(md.disasm(cave_chunk, cave_start)):
                if count >= 6:
                    break
                print(f"    {hex(insn.address)}  {insn.mnemonic}  {insn.op_str}")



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
    parser.add_argument('--panic-offset', default=None, type=lambda x: int(x, 16),
                        help='File offset of panic_bounds_check (hex)')
    parser.add_argument('--bound-delta',  default=0x10, type=lambda x: int(x, 16),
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

    # Show what we're about to patch before doing anything, so the user can
    # sanity-check that cmp_offset/access_offset actually point at what they think.
    print(f"[INFO] CMP instruction @ {hex(cmp_offset)}:")
    cmp_insns = disasm_at(original, cmp_offset, 1)
    if cmp_insns:
        insn = cmp_insns[0]
        print(f"    {hex(insn['file_off'])}  {insn['mnem']}  {insn['op_str']}")
        log_disasm('patcher', binary_name, 'cmp', insn['file_off'], insn['mnem'], insn['op_str'])
    else:
        print("    [WARN] could not disassemble, check cmp_offset")

    print(f"[INFO] Access instruction @ {hex(access_offset)}:")
    access_insns = disasm_at(original, access_offset, 1)
    if access_insns:
        insn = access_insns[0]
        print(f"    {hex(insn['file_off'])}  {insn['mnem']}  {insn['op_str']}")
        log_disasm('patcher', binary_name, 'access', insn['file_off'], insn['mnem'], insn['op_str'])
    else:
        print("    [WARN] could not disassemble, check access_offset")
    print()

    variants_to_run = [args.variant] if args.variant else list(VARIANTS.keys())

    # Parse DR log for register values if provided (see pick_safe_reg / wrong_reg)
    dr_regs = {}
    if args.dr_log and args.hit_index:
        dr_regs = parse_dr_log(args.dr_log, args.hit_index)
        if dr_regs:
            print(f"[INFO] DR regs at hit #{args.hit_index}: { {k: v for k, v in dr_regs.items() if v < 200} }")
        else:
            print(f"[WARN] No hit #{args.hit_index} found in {args.dr_log}")

    for variant_name in variants_to_run:
        fn = VARIANTS.get(variant_name)
        if fn is None:
            print(f"[SKIP] unknown variant: {variant_name}")
            continue

        data = bytearray(original)
        result = fn(data, cmp_offset=cmp_offset, access_offset=access_offset,
                    dr_regs=dr_regs, panic_offset=args.panic_offset,
                    bound_delta=args.bound_delta, seed=args.seed)

        if result.error:
            print(f"[FAIL] {variant_name}: {result.error}")
            continue

        cave_off = result.cave_offsets[0] if isinstance(result.cave_offsets, tuple) else result.cave_offsets
        cave2_off = result.cave_offsets[1] if isinstance(result.cave_offsets, tuple) else None

        out_path = out_dir / f"{binary_name}_{variant_name}"
        out_path.write_bytes(data)
        # Preserve executable bit
        out_path.chmod(out_path.stat().st_mode | stat.S_IEXEC | stat.S_IXGRP | stat.S_IXOTH)
        print(f"[OK  ] {variant_name} -> {out_path}")

        print_patch_verification(data, cmp_offset, access_offset, variant_name, cave_off, cave2_off)
        print()


if __name__ == '__main__':
    main()