#!/usr/bin/env python3
"""
verify_addresses.py - does each row of a checks file still round-trip?

for every row: does cmp_va decode to cmp/test/sub right now, and does
va -> file offset -> va come back to the same address?

the second check repeats run_pipeline.sh's own conversion exactly - its
elf_va_to_file_off, followed by axis_checker's build_elf_segments and file_to_va
- so it exercises the two elf parsers actually in play rather than a tidied-up
version of them. a row that decodes but does not round-trip is the useful
failure: the address was recorded correctly, but the pipeline would analyse a
different byte.

    python3 verify_addresses.py inputs/inp_o0stripped.txt [--binary NAME]
"""

from __future__ import annotations

import argparse
import struct
import sys
from pathlib import Path

import r2pipe

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR))

from test_access_heuristic import r2_disasm  # noqa: E402


def elf_va_to_file_off(binary: Path, va: int) -> int | None:
    """ported verbatim from run_pipeline.sh, including the missing p_filesz>0
    filter - deliberately, so this tests the real thing."""
    data = binary.read_bytes()
    e_phoff     = struct.unpack_from('<Q', data, 32)[0]
    e_phentsize = struct.unpack_from('<H', data, 54)[0]
    e_phnum     = struct.unpack_from('<H', data, 56)[0]
    for i in range(e_phnum):
        ph = struct.unpack_from('<IIQQQQQQ', data, e_phoff + i * e_phentsize)
        p_type, _, p_offset, p_vaddr, _, p_filesz, _, _ = ph
        if p_type == 1 and p_vaddr <= va < p_vaddr + p_filesz:
            return p_offset + (va - p_vaddr)
    return None


def build_elf_segments(data: bytes) -> list[tuple[int, int, int]]:
    """Ported verbatim from axis_checker.py - including its p_filesz>0
    filter, which run_pipeline.sh's own converter above does NOT have."""
    e_phoff     = struct.unpack_from('<Q', data, 32)[0]
    e_phentsize = struct.unpack_from('<H', data, 54)[0]
    e_phnum     = struct.unpack_from('<H', data, 56)[0]
    segs = []
    for i in range(e_phnum):
        ph = struct.unpack_from('<IIQQQQQQ', data, e_phoff + i * e_phentsize)
        p_type, _, p_offset, p_vaddr, _, p_filesz, _, _ = ph
        if p_type == 1 and p_filesz > 0:
            segs.append((p_offset, p_vaddr, p_filesz))
    return segs


def file_to_va(segs, file_off: int) -> int | None:
    """Ported verbatim from axis_checker.py."""
    for seg_off, seg_va, seg_size in segs:
        if seg_off <= file_off < seg_off + seg_size:
            return seg_va + (file_off - seg_off)
    return None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('checks_file')
    ap.add_argument('--binary', default=None, help='Only check this binary')
    ap.add_argument('--target-root', default=None,
                     help='Override target/ dir (default: ../target relative to this script)')
    args = ap.parse_args()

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

        # Check 1: does cmp_va itself decode to cmp/test/sub right now?
        r2 = r2pipe.open(str(binary_path), flags=['-2'])
        try:
            insns = r2_disasm(r2, cmp_va, 1)
            direct_ok = bool(insns) and insns[0]['mnem'] in ('cmp', 'test', 'sub')
            direct_insn = f"{insns[0]['mnem']} {insns[0]['operands']}" if insns else "<none>"
        finally:
            r2.quit()

        # Check 2: the actual round trip run_pipeline.sh performs
        file_off = elf_va_to_file_off(binary_path, cmp_va)
        if file_off is None:
            print(f"[BAD ] {binary}/{opt} cmp_va={cmp_va_hex}: "
                  f"elf_va_to_file_off found no matching segment at all")
            n_bad += 1
            continue

        segs = build_elf_segments(data)
        round_trip_va = file_to_va(segs, file_off)

        if round_trip_va == cmp_va:
            status = "OK  "
        else:
            status = "BAD "

        if status == "OK  " and direct_ok:
            n_ok += 1
            print(f"[{status}] {binary}/{opt} cmp_va={cmp_va_hex}: "
                  f"direct='{direct_insn}', round-trip clean")
        else:
            n_bad += 1
            print(f"[{status}] {binary}/{opt} cmp_va={cmp_va_hex}:")
            print(f"         direct decode: '{direct_insn}' "
                  f"({'OK' if direct_ok else 'NOT cmp/test/sub'})")
            print(f"         file_offset={hex(file_off)}, "
                  f"round_trip_va={hex(round_trip_va) if round_trip_va else None}")
            if round_trip_va is not None and round_trip_va != cmp_va:
                r2 = r2pipe.open(str(binary_path), flags=['-2'])
                try:
                    rt_insns = r2_disasm(r2, round_trip_va, 1)
                    rt_insn = f"{rt_insns[0]['mnem']} {rt_insns[0]['operands']}" if rt_insns else "<none>"
                finally:
                    r2.quit()
                print(f"         *** ROUND-TRIP MISMATCH: off by "
                      f"{hex(round_trip_va - cmp_va)} -- axis_checker.py "
                      f"would actually analyze '{rt_insn}' instead ***")

    print()
    print(f"{n_ok}/{len(rows)} clean, {n_bad}/{len(rows)} need review")


if __name__ == '__main__':
    main()