#!/usr/bin/env python3
# verify_addresses.py - does each row of a checks file still round-trip?
#
# for every row: does cmp_va decode to cmp/test/sub right now, and does
# va -> file offset -> va come back to the same address?
#
# the second check repeats run_pipeline.sh's own conversion exactly - its
# elf_va_to_file_offset, followed by axis_checker's build_elf_segments and file_to_va
# - so it exercises the two elf parsers actually in play rather than a tidied-up
# version of them. a row that decodes but does not round-trip is the useful
# failure: the address was recorded correctly, but the pipeline would analyse a
# different byte.
#
#     python3 verify_addresses.py inputs/inp_o0stripped.txt [--binary NAME]

from __future__ import annotations

import argparse
import struct
import sys
from pathlib import Path

import r2pipe

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR))

from test_access_heuristic import r2_disassemble  # noqa: E402


def elf_va_to_file_offset(binary: Path, va: int) -> int | None:
    # ported verbatim from run_pipeline.sh, including the missing p_filesz>0
    # filter - deliberately, so this tests the real thing.
    data = binary.read_bytes()
    e_phoff     = struct.unpack_from('<Q', data, 32)[0]
    e_phentsize = struct.unpack_from('<H', data, 54)[0]
    e_phnum     = struct.unpack_from('<H', data, 56)[0]
    for i in range(e_phnum):
        program_header = struct.unpack_from('<IIQQQQQQ', data, e_phoff + i * e_phentsize)
        p_type, _, p_offset, p_vaddr, _, p_filesz, _, _ = program_header
        if p_type == 1 and p_vaddr <= va < p_vaddr + p_filesz:
            return p_offset + (va - p_vaddr)
    return None


def build_elf_segments(data: bytes) -> list[tuple[int, int, int]]:
    # ported verbatim from axis_checker.py - including its p_filesz>0
    # filter, which run_pipeline.sh's own converter above does not have.
    e_phoff     = struct.unpack_from('<Q', data, 32)[0]
    e_phentsize = struct.unpack_from('<H', data, 54)[0]
    e_phnum     = struct.unpack_from('<H', data, 56)[0]
    segments = []
    for i in range(e_phnum):
        program_header = struct.unpack_from('<IIQQQQQQ', data, e_phoff + i * e_phentsize)
        p_type, _, p_offset, p_vaddr, _, p_filesz, _, _ = program_header
        if p_type == 1 and p_filesz > 0:
            segments.append((p_offset, p_vaddr, p_filesz))
    return segments


def file_to_va(segments, file_offset: int) -> int | None:
    # ported verbatim from axis_checker.py.
    for segment_offset, segment_va, segment_size in segments:
        if segment_offset <= file_offset < segment_offset + segment_size:
            return segment_va + (file_offset - segment_offset)
    return None


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('checks_file')
    parser.add_argument('--binary', default=None, help='Only check this binary')
    parser.add_argument('--target-root', default=None,
                     help='Override target/ dir (default: ../target relative to this script)')
    args = parser.parse_args()

    target_root = (Path(args.target_root) if args.target_root
                    else SCRIPT_DIR.parent / 'target')

    rows = []
    for line in Path(args.checks_file).read_text().splitlines():
        if not line.strip() or line.startswith('#'):
            continue
        parts = line.split('\t')
        if len(parts) < 4:
            continue
        binary, cmp_va_hex, access_va_hex, opt = parts[:4]
        if args.binary and binary != args.binary:
            continue
        rows.append((binary, cmp_va_hex, opt))

    if not rows:
        print(f"No matching rows in {args.checks_file}"
              f"{f' for binary={args.binary}' if args.binary else ''}")
        sys.exit(1)

    n_ok, n_bad = 0, 0
    for binary, cmp_va_hex, opt in rows:
        binary_path = target_root / opt / binary
        cmp_va = int(cmp_va_hex, 16)

        if not binary_path.exists():
            print(f"[ERROR] {binary}/{opt}: binary not found at {binary_path}")
            n_bad += 1
            continue

        data = binary_path.read_bytes()

        # check 1: does cmp_va itself decode to cmp/test/sub right now?
        r2 = r2pipe.open(str(binary_path), flags=['-2'])
        try:
            instructions = r2_disassemble(r2, cmp_va, 1)
            direct_ok = bool(instructions) and instructions[0]['mnem'] in ('cmp', 'test', 'sub')
            direct_instruction = f"{instructions[0]['mnem']} {instructions[0]['operands']}" if instructions else "<none>"
        finally:
            r2.quit()

        # check 2: the actual round trip run_pipeline.sh performs
        file_offset = elf_va_to_file_offset(binary_path, cmp_va)
        if file_offset is None:
            print(f"[BAD ] {binary}/{opt} cmp_va={cmp_va_hex}: "
                  f"elf_va_to_file_off found no matching segment at all")
            n_bad += 1
            continue

        segments = build_elf_segments(data)
        round_trip_va = file_to_va(segments, file_offset)

        if round_trip_va == cmp_va:
            status = "OK  "
        else:
            status = "BAD "

        if status == "OK  " and direct_ok:
            n_ok += 1
            print(f"[{status}] {binary}/{opt} cmp_va={cmp_va_hex}: "
                  f"direct='{direct_instruction}', round-trip clean")
        else:
            n_bad += 1
            print(f"[{status}] {binary}/{opt} cmp_va={cmp_va_hex}:")
            print(f"         direct decode: '{direct_instruction}' "
                  f"({'OK' if direct_ok else 'NOT cmp/test/sub'})")
            print(f"         file_offset={hex(file_offset)}, "
                  f"round_trip_va={hex(round_trip_va) if round_trip_va else None}")
            if round_trip_va is not None and round_trip_va != cmp_va:
                r2 = r2pipe.open(str(binary_path), flags=['-2'])
                try:
                    runtime_instructions = r2_disassemble(r2, round_trip_va, 1)
                    runtime_instruction = f"{runtime_instructions[0]['mnem']} {runtime_instructions[0]['operands']}" if runtime_instructions else "<none>"
                finally:
                    r2.quit()
                print(f"         *** ROUND-TRIP MISMATCH: off by "
                      f"{hex(round_trip_va - cmp_va)} -- axis_checker.py "
                      f"would actually analyze '{runtime_instruction}' instead ***")

    print()
    print(f"{n_ok}/{len(rows)} clean, {n_bad}/{len(rows)} need review")


if __name__ == '__main__':
    main()