"""
fix_funky_accesses.py — For each crate's input_tables/<crate>.tsv, checks
whether the checked register (from the cmp instruction) actually appears
in the access instruction's memory operand (accounting for register width
aliasing, e.g. edi vs rdi). Rows that fail this check ("funky") are
automatically replaced with a different verified candidate of the same
structural type (reg_reg/reg_imm/mem_reg/mem_imm) from that crate's
verified ground truth, re-deriving the access via find_real_access, until
a clean replacement is found or candidates are exhausted.

Usage:
    python3 fix_funky.py <base_dir>

    base_dir  the validating_rust_binaries/code folder (required)
"""

import sys
import os
import json
import re

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from find_checks import get_load_segments, CS, extract_bracket_operand, extract_registers, find_real_access


def vaddr_to_offset(vaddr, load_segs):
    for seg in load_segs:
        off, vst, sz = seg[0], seg[1], seg[2]
        if vst <= vaddr < vst + sz:
            return off + (vaddr - vst)
    return None


def offset_to_vaddr(offset, load_segs):
    for seg in load_segs:
        off, vst, sz = seg[0], seg[1], seg[2]
        if off <= offset < off + sz:
            return vst + (offset - off)
    return None


def disasm_at(data, offset, n_bytes=16):
    if offset is None or offset < 0 or offset >= len(data):
        return None
    insns = list(CS.disasm(data[offset:offset + n_bytes], offset))
    return insns[0] if insns else None


def classify_ops(ops: str) -> str:
    parts = [p.strip() for p in ops.split(",")]
    if len(parts) != 2:
        return "other"

    def kind(p):
        if "[" in p and "]" in p:
            return "mem"
        stripped = p.lstrip("-")
        if stripped.startswith("0x") or stripped.isdigit():
            return "imm"
        if p.isalnum():
            return "reg"
        return "?"

    a, b = kind(parts[0]), kind(parts[1])
    combo = {a, b}
    if combo == {"reg"}:
        return "reg_reg"
    if combo == {"reg", "imm"}:
        return "reg_imm"
    if combo == {"mem", "reg"}:
        return "mem_reg"
    if combo == {"mem", "imm"}:
        return "mem_imm"
    return "other"


def is_access_valid(data, load_segs, cmp_offset, access_offset):
    """Returns (is_valid, checked_regs, access_regs) for diagnostics."""
    cmp_insn = disasm_at(data, cmp_offset)
    access_insn = disasm_at(data, access_offset)
    if cmp_insn is None or access_insn is None:
        return False, set(), set()

    checked_regs = extract_registers(cmp_insn.op_str)
    mem_operand = extract_bracket_operand(access_insn.op_str)
    access_regs = extract_registers(mem_operand) if mem_operand else set()

    return bool(checked_regs & access_regs), checked_regs, access_regs


def find_replacement(data, load_segs, verified_entries, target_type, used_cmp_offsets,
                      exec_segs):
    """Try each unused verified entry of target_type until one has a valid
    (checked-register-in-access-operand) result. Returns the entry + new
    access info, or None if exhausted."""
    for e in verified_entries:
        cmp_offset = int(e["cmp_offset_verified"], 16)
        if cmp_offset in used_cmp_offsets:
            continue

        cmp_insn = disasm_at(data, cmp_offset)
        if cmp_insn is None:
            continue
        this_type = classify_ops(cmp_insn.op_str)
        if this_type != target_type:
            continue

        branch_offset_hex = e.get("branch_offset_verified")
        if not branch_offset_hex:
            continue
        branch_offset = int(branch_offset_hex, 16)

        access_offset = find_real_access(data, exec_segs, cmp_offset, branch_offset)
        if access_offset is None:
            continue

        valid, checked_regs, access_regs = is_access_valid(data, load_segs, cmp_offset, access_offset)
        if valid:
            return cmp_offset, access_offset, e

    return None


def main():
    if len(sys.argv) < 2:
        sys.exit("usage: python3 fix_funky.py <base_dir>")
    base_dir = sys.argv[1]
    tables_dir = os.path.join(base_dir, "input_tables_new")
    verified_dir = os.path.join(base_dir, "verified_ground_truth")
    unstripped_root = os.path.join(base_dir, "unstripped_binaries", "delft")

    binary_cache = {}

    def get_binary(crate, opt):
        key = (crate, opt)
        if key in binary_cache:
            return binary_cache[key]
        bin_dir = os.path.join(unstripped_root, crate, opt)
        if not os.path.isdir(bin_dir):
            binary_cache[key] = None
            return None
        path = None
        for c in sorted(os.listdir(bin_dir)):
            p = os.path.join(bin_dir, c)
            if os.path.isfile(p) and os.access(p, os.X_OK):
                with open(p, "rb") as f:
                    if f.read(4) == b"\x7fELF":
                        path = p
                        break
        if path is None:
            binary_cache[key] = None
            return None
        with open(path, "rb") as f:
            data = f.read()
        load_segs = get_load_segments(data)
        # exec_segs needed for find_real_access -- reuse get_exec_sections/segments
        from find_checks import get_exec_sections, get_exec_segments
        exec_segs = get_exec_sections(data)
        if not exec_segs:
            exec_segs = get_exec_segments(load_segs)
        result = (data, load_segs, exec_segs)
        binary_cache[key] = result
        return result

    for fname in sorted(os.listdir(tables_dir)):
        if not fname.endswith(".tsv"):
            continue
        crate = fname[:-4]
        tsv_path = os.path.join(tables_dir, fname)

        with open(tsv_path) as f:
            lines = f.read().splitlines()
        header, rows = lines[0], lines[1:]

        print(f"=== {crate} ===")

        used_cmp_offsets_per_opt = {}
        new_rows = []
        any_changed = False

        for row in rows:
            parts = row.split("\t")
            if len(parts) != 5:
                new_rows.append(row)
                continue
            binary, cmp_va_s, access_va_s, opt, arg = parts

            bininfo = get_binary(crate, opt)
            if bininfo is None:
                print(f"  [SKIP] {opt}: binary not found")
                new_rows.append(row)
                continue
            data, load_segs, exec_segs = bininfo

            cmp_va = int(cmp_va_s, 16)
            access_va = int(access_va_s, 16)
            cmp_offset = vaddr_to_offset(cmp_va, load_segs)
            access_offset = vaddr_to_offset(access_va, load_segs)

            used_cmp_offsets_per_opt.setdefault(opt, set()).add(cmp_offset)

            valid, checked_regs, access_regs = is_access_valid(data, load_segs, cmp_offset, access_offset)

            if valid:
                print(f"  [OK]    {opt} cmp={cmp_va_s} access={access_va_s} "
                      f"checked={checked_regs} access_regs={access_regs}")
                new_rows.append(row)
                continue

            print(f"  [FUNKY] {opt} cmp={cmp_va_s} access={access_va_s} "
                  f"checked={checked_regs} access_regs={access_regs} -- searching replacement...")

            cmp_insn = disasm_at(data, cmp_offset)
            target_type = classify_ops(cmp_insn.op_str) if cmp_insn else "other"

            verified_path = os.path.join(verified_dir, f"{crate}_{opt}_verified.json")
            if not os.path.isfile(verified_path):
                print(f"    [FAIL] no verified ground truth for {crate}/{opt}, keeping original")
                new_rows.append(row)
                continue
            with open(verified_path) as f:
                verified_entries = json.load(f)

            replacement = find_replacement(
                data, load_segs, verified_entries, target_type,
                used_cmp_offsets_per_opt[opt], exec_segs
            )

            if replacement is None:
                print(f"    [FAIL] no clean replacement found for type={target_type}, keeping original (flagged)")
                new_rows.append(row)
                continue

            new_cmp_offset, new_access_offset, entry = replacement
            new_cmp_va = offset_to_vaddr(new_cmp_offset, load_segs)
            new_access_va = offset_to_vaddr(new_access_offset, load_segs)
            used_cmp_offsets_per_opt[opt].add(new_cmp_offset)

            print(f"    [SWAP]  -> cmp={hex(new_cmp_va)} access={hex(new_access_va)}")
            new_rows.append(f"{binary}\t{hex(new_cmp_va)}\t{hex(new_access_va)}\t{opt}\t{arg}")
            any_changed = True

        if any_changed:
            with open(tsv_path, "w") as f:
                f.write(header + "\n")
                for r in new_rows:
                    f.write(r + "\n")
            print(f"  Updated {tsv_path}")
        print()


if __name__ == "__main__":
    main()