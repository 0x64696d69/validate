#!/usr/bin/env python3
# find_access_for_cmp.py - given one or more confirmed cmp_va's, find each one's
# access_va.
#
# reuses test_access_heuristic's r2_disassemble and find_access_heuristic by import,
# rather than restating the heuristic. several cmp_va's for the same binary are
# processed in ascending order with a shared claimed-set, which is what keeps two
# chained checks sharing a register from both landing on the same access.
#
#     python3 find_access_for_cmp.py <binary> <cmp_va> [<cmp_va> ...]

from __future__ import annotations

import sys
from pathlib import Path

import r2pipe

sys.path.insert(0, str(Path(__file__).resolve().parent))

from test_access_heuristic import r2_disassemble, find_access_heuristic  # noqa: E402


def main():
    if len(sys.argv) < 3:
        print(f"Usage: {sys.argv[0]} <binary> <cmp_va> [<cmp_va> ...]",
              file=sys.stderr)
        sys.exit(1)

    binary = sys.argv[1]
    cmp_vas = sorted(int(address_text, 16) for address_text in sys.argv[2:])

    r2 = r2pipe.open(binary, flags=['-2'])
    claimed: set[int] = set()
    try:
        for cmp_va in cmp_vas:
            instructions = r2_disassemble(r2, cmp_va, 15)
            access_va, detail = find_access_heuristic(instructions, claimed, r2=r2)
            if access_va is not None:
                claimed.add(access_va)
            print(f"cmp_va={hex(cmp_va)}  access_va="
                  f"{hex(access_va) if access_va is not None else None}")
            print(f"  detail: {detail}")
    finally:
        r2.quit()


if __name__ == '__main__':
    main()