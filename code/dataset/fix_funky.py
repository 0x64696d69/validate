# fix_funky_accesses.py: for each crate's input_tables/<crate>.tsv, checks
# whether the checked register (from the cmp instruction) actually appears
# in the access instruction's memory operand (accounting for register width
# aliasing, e.g. edi vs rdi). rows that fail this check ("funky") are
# automatically replaced with a different verified candidate of the same
# structural type (reg_reg/reg_imm/mem_reg/mem_imm) from that crate's
# verified ground truth, re-deriving the access via find_real_access, until
# a clean replacement is found or candidates are exhausted.
#
# usage:
#     python3 fix_funky.py <base_dir>
#
#     base_dir  the validating_rust_binaries/code folder (required)

import sys
import os
import json
import re

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from find_checks import get_load_segments, DISASSEMBLER, extract_bracket_operand, extract_registers, find_real_access


def vaddr_to_offset(vaddr, load_segments):
    for segment in load_segments:
        segment_offset, segment_vaddr, segment_size = segment[0], segment[1], segment[2]
        if segment_vaddr <= vaddr < segment_vaddr + segment_size:
            return segment_offset + (vaddr - segment_vaddr)
    return None


def offset_to_vaddr(offset, load_segments):
    for segment in load_segments:
        segment_offset, segment_vaddr, segment_size = segment[0], segment[1], segment[2]
        if segment_offset <= offset < segment_offset + segment_size:
            return segment_vaddr + (offset - segment_offset)
    return None


def disassemble_at(data, offset, n_bytes=16):
    if offset is None or offset < 0 or offset >= len(data):
        return None
    instructions = list(DISASSEMBLER.disasm(data[offset:offset + n_bytes], offset))
    return instructions[0] if instructions else None


def classify_operands(operands: str) -> str:
    parts = [part.strip() for part in operands.split(",")]
    if len(parts) != 2:
        return "other"

    def kind(operand):
        if "[" in operand and "]" in operand:
            return "mem"
        stripped = operand.lstrip("-")
        if stripped.startswith("0x") or stripped.isdigit():
            return "imm"
        if operand.isalnum():
            return "reg"
        return "?"

    first_kind, second_kind = kind(parts[0]), kind(parts[1])
    combo = {first_kind, second_kind}
    if combo == {"reg"}:
        return "reg_reg"
    if combo == {"reg", "imm"}:
        return "reg_imm"
    if combo == {"mem", "reg"}:
        return "mem_reg"
    if combo == {"mem", "imm"}:
        return "mem_imm"
    return "other"


def is_access_valid(data, load_segments, cmp_offset, access_offset):
    # returns (is_valid, checked_registers, access_registers) for diagnostics.
    cmp_instruction = disassemble_at(data, cmp_offset)
    access_instruction = disassemble_at(data, access_offset)
    if cmp_instruction is None or access_instruction is None:
        return False, set(), set()

    checked_registers = extract_registers(cmp_instruction.op_str)
    memory_operand = extract_bracket_operand(access_instruction.op_str)
    access_registers = extract_registers(memory_operand) if memory_operand else set()

    return bool(checked_registers & access_registers), checked_registers, access_registers


def find_replacement(data, load_segments, verified_entries, target_type, used_cmp_offsets,
                      exec_segments):
    # try each unused verified entry of target_type until one has a valid
    # (checked-register-in-access-operand) result. returns the entry + new
    # access info, or None if exhausted.
    for entry in verified_entries:
        cmp_offset = int(entry["cmp_offset_verified"], 16)
        if cmp_offset in used_cmp_offsets:
            continue

        cmp_instruction = disassemble_at(data, cmp_offset)
        if cmp_instruction is None:
            continue
        this_type = classify_operands(cmp_instruction.op_str)
        if this_type != target_type:
            continue

        branch_offset_hex = entry.get("branch_offset_verified")
        if not branch_offset_hex:
            continue
        branch_offset = int(branch_offset_hex, 16)

        access_offset = find_real_access(data, exec_segments, cmp_offset, branch_offset)
        if access_offset is None:
            continue

        valid, checked_registers, access_registers = is_access_valid(data, load_segments, cmp_offset, access_offset)
        if valid:
            return cmp_offset, access_offset, entry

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
        binary_dir = os.path.join(unstripped_root, crate, opt)
        if not os.path.isdir(binary_dir):
            binary_cache[key] = None
            return None
        path = None
        for candidate in sorted(os.listdir(binary_dir)):
            candidate_path = os.path.join(binary_dir, candidate)
            if os.path.isfile(candidate_path) and os.access(candidate_path, os.X_OK):
                with open(candidate_path, "rb") as handle:
                    if handle.read(4) == b"\x7fELF":
                        path = candidate_path
                        break
        if path is None:
            binary_cache[key] = None
            return None
        with open(path, "rb") as handle:
            data = handle.read()
        load_segments = get_load_segments(data)
        # exec_segments needed for find_real_access -- reuse get_exec_sections/segments
        from find_checks import get_exec_sections, get_exec_segments
        exec_segments = get_exec_sections(data)
        if not exec_segments:
            exec_segments = get_exec_segments(load_segments)
        result = (data, load_segments, exec_segments)
        binary_cache[key] = result
        return result

    for file_name in sorted(os.listdir(tables_dir)):
        if not file_name.endswith(".tsv"):
            continue
        crate = file_name[:-4]
        tsv_path = os.path.join(tables_dir, file_name)

        with open(tsv_path) as handle:
            lines = handle.read().splitlines()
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
            data, load_segments, exec_segments = bininfo

            cmp_va = int(cmp_va_s, 16)
            access_va = int(access_va_s, 16)
            cmp_offset = vaddr_to_offset(cmp_va, load_segments)
            access_offset = vaddr_to_offset(access_va, load_segments)

            used_cmp_offsets_per_opt.setdefault(opt, set()).add(cmp_offset)

            valid, checked_registers, access_registers = is_access_valid(data, load_segments, cmp_offset, access_offset)

            if valid:
                print(f"  [OK]    {opt} cmp={cmp_va_s} access={access_va_s} "
                      f"checked={checked_registers} access_regs={access_registers}")
                new_rows.append(row)
                continue

            print(f"  [FUNKY] {opt} cmp={cmp_va_s} access={access_va_s} "
                  f"checked={checked_registers} access_regs={access_registers} -- searching replacement...")

            cmp_instruction = disassemble_at(data, cmp_offset)
            target_type = classify_operands(cmp_instruction.op_str) if cmp_instruction else "other"

            verified_path = os.path.join(verified_dir, f"{crate}_{opt}_verified.json")
            if not os.path.isfile(verified_path):
                print(f"    [FAIL] no verified ground truth for {crate}/{opt}, keeping original")
                new_rows.append(row)
                continue
            with open(verified_path) as handle:
                verified_entries = json.load(handle)

            replacement = find_replacement(
                data, load_segments, verified_entries, target_type,
                used_cmp_offsets_per_opt[opt], exec_segments
            )

            if replacement is None:
                print(f"    [FAIL] no clean replacement found for type={target_type}, keeping original (flagged)")
                new_rows.append(row)
                continue

            new_cmp_offset, new_access_offset, entry = replacement
            new_cmp_va = offset_to_vaddr(new_cmp_offset, load_segments)
            new_access_va = offset_to_vaddr(new_access_offset, load_segments)
            used_cmp_offsets_per_opt[opt].add(new_cmp_offset)

            print(f"    [SWAP]  -> cmp={hex(new_cmp_va)} access={hex(new_access_va)}")
            new_rows.append(f"{binary}\t{hex(new_cmp_va)}\t{hex(new_access_va)}\t{opt}\t{arg}")
            any_changed = True

        if any_changed:
            with open(tsv_path, "w") as handle:
                handle.write(header + "\n")
                for new_row in new_rows:
                    handle.write(new_row + "\n")
            print(f"  Updated {tsv_path}")
        print()


if __name__ == "__main__":
    main()