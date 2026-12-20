#!/usr/bin/env python3
# compute_ghidra_offset.py - which offset makes a Ghidra address land on a real
# cmp/test/sub?
#
# guessing one offset has failed twice (a sh_addr-based formula that did not
# generalise, and an assumed 0x100000/0x101000 that pointed at nothing), so this
# tries several and lets the disassembly decide.
#
#     python3 compute_ghidra_offset.py <binary> <ghidra_address> [offset1 offset2 ...]
#
# with no offsets given it tries 0, 0x1000, 0x10000, 0x100000, 0x101000, 0x400000.

from __future__ import annotations

import sys
from pathlib import Path

import r2pipe

sys.path.insert(0, str(Path(__file__).resolve().parent))

from test_access_heuristic import r2_disassemble  # noqa: E402

DEFAULT_OFFSETS = [0, 0x1000, 0x10000, 0x100000, 0x101000, 0x400000]


def main():
    if len(sys.argv) < 3:
        print(f"Usage: {sys.argv[0]} <binary> <ghidra_address> [offset1 offset2 ...]",
              file=sys.stderr)
        sys.exit(1)

    binary = sys.argv[1]
    ghidra_address = int(sys.argv[2], 16)
    offsets = ([int(address_text, 16) for address_text in sys.argv[3:]] if len(sys.argv) > 3
               else DEFAULT_OFFSETS)

    r2 = r2pipe.open(binary, flags=['-2'])
    try:
        print(f"ghidra_address = {hex(ghidra_address)}\n")
        found_any = False
        for offset in offsets:
            candidate_va = ghidra_address - offset
            if candidate_va < 0:
                print(f"offset={hex(offset):<12} -> candidate_va negative, skipping")
                continue
            instructions = r2_disassemble(r2, candidate_va, 1)
            if not instructions:
                print(f"offset={hex(offset):<12} -> candidate_va={hex(candidate_va)}  "
                      f"<no instruction decoded>")
                continue
            instruction = instructions[0]
            is_match = instruction['mnem'] in ('cmp', 'test', 'sub')
            marker = "  *** CMP/TEST/SUB MATCH ***" if is_match else ""
            print(f"offset={hex(offset):<12} -> candidate_va={hex(candidate_va)}  "
                  f"'{instruction['mnem']} {instruction['operands']}'{marker}")
            if is_match:
                found_any = True
        print()
        if not found_any:
            print("None of these offsets land on cmp/test/sub. Either the real "
                  "offset isn't in this candidate list, or something else is "
                  "wrong (wrong binary file, wrong Ghidra address copied, "
                  "binary rebuilt since the address was recorded, etc.)")
    finally:
        r2.quit()


if __name__ == '__main__':
    main()