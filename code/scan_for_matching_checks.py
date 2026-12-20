#!/usr/bin/env python3
"""
scan_for_matching_checks.py - find cmp/test/sub instructions comparing against a
known bound constant, across a whole .text section.

given a binary and the immediate from an already-known reference check, this
reports every candidate whose access_va it can resolve, using the same heuristic
as find_access_for_cmp.py, so candidates can be compared against the reference
shape. it is static and immediate-based: it does not confirm that the jump
reaches panic. use confirm_checks.py for that, once a candidate is picked.

small integers are everywhere in a large binary - loop bounds, enum
discriminants, unrelated comparisons - so expect noise. if there are too many
candidates, rerun with --tolerance 0 and look for the access shape that matches
the reference.

    python3 scan_for_matching_checks.py <binary> <target_immediate_hex> [--tolerance N]
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

import r2pipe

sys.path.insert(0, str(Path(__file__).resolve().parent))

from test_access_heuristic import r2_disassemble, find_access_heuristic  # noqa: E402


def scan_text_section(r2, start: int, size: int, target_immediate: int,
                       tolerance: int, chunk: int = 2000) -> list[dict]:
    # walk [start, start+size) for cmp/test/sub whose first immediate is within
    # tolerance of target_immediate. r2_disassemble gives no instruction length, so chunks
    # overlap and each restarts at the last instruction seen, skipping it via
    # `seen` - wasteful, but it never misses a boundary.
    candidates = []
    seen: set[int] = set()
    address = start
    end = start + size

    while address < end:
        instructions = r2_disassemble(r2, address, chunk)
        if not instructions:
            break

        progressed = False
        last_va = address
        for instruction in instructions:
            va = instruction['va']
            if va is None or va >= end:
                continue
            if va in seen:
                continue
            seen.add(va)
            last_va = va
            progressed = True

            if instruction['mnem'] in ('cmp', 'test', 'sub'):
                match = re.search(r'0x[0-9a-fA-F]+', instruction['operands'])
                if match:
                    try:
                        immediate = int(match.group(0), 16)
                        if abs(immediate - target_immediate) <= tolerance:
                            candidates.append(instruction)
                    except ValueError:
                        pass

        if not progressed or last_va <= address:
            break
        address = last_va

    return candidates


def main():
    parser = argparse.ArgumentParser(description=__doc__,
                                  formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('binary')
    parser.add_argument('target_immediate', help='hex, e.g. 0x13')
    parser.add_argument('--tolerance', type=int, default=1,
                     help='max abs difference from target_immediate to still match '
                          '(default 1, matching reg77\'s own is_index/is_bound convention)')
    args = parser.parse_args()

    target_immediate = int(args.target_immediate, 16)

    r2 = r2pipe.open(args.binary, flags=['-2'])
    try:
        sections = r2.cmdj('iSj') or []
        text = next((section for section in sections if section.get('name') == '.text'), None)
        if text is None:
            print("[ERROR] no .text section found via 'iSj' -- is this a valid ELF?",
                  file=sys.stderr)
            sys.exit(1)

        start = text['vaddr']
        size = text['vsize']
        print(f"[INFO] scanning .text: {hex(start)}-{hex(start + size)} "
              f"({size} bytes) for cmp/test/sub vs {hex(target_immediate)} "
              f"(+/-{args.tolerance})")

        candidates = scan_text_section(r2, start, size, target_immediate, args.tolerance)
        print(f"[INFO] {len(candidates)} candidate(s) found")
        if len(candidates) > 50:
            print(f"[WARN] {len(candidates)} is a lot -- this is very likely mostly "
                  f"coincidental matches unrelated to the real check. Consider "
                  f"re-running with --tolerance 0, and look for the access shape "
                  f"that structurally matches your reference check.", file=sys.stderr)
        print()

        results = []
        for candidate in sorted(candidates, key=lambda entry: entry['va']):
            instructions = r2_disassemble(r2, candidate['va'], 15)
            # no shared claimed-set across candidates here: that mechanism
            # assumes ascending-address order reflects real ownership, which
            # holds for confirmed checks but not for a pool full of decoys.
            # evaluated independently, two cmp_va's can legitimately report the
            # same access_va - and that is worth seeing, not hiding.
            access_va, detail = find_access_heuristic(instructions)
            results.append((candidate['va'], candidate['mnem'], candidate['operands'], access_va, detail))

        access_va_owners: dict[int, list[int]] = {}
        for cmp_va, _, _, access_va, _ in results:
            if access_va is not None:
                access_va_owners.setdefault(access_va, []).append(cmp_va)

        for cmp_va, mnemonic, operands, access_va, detail in results:
            flag = ""
            if access_va is not None and len(access_va_owners[access_va]) > 1:
                others = [hex(other_cmp_va) for other_cmp_va in access_va_owners[access_va] if other_cmp_va != cmp_va]
                flag = (f"  *** SHARED with {others} -- likely cross-function "
                        f"contamination or a genuine chained check, not "
                        f"distinguishable from address alone ***")
            print(f"cmp_va={hex(cmp_va)}  '{mnemonic} {operands}'{flag}")
            print(f"  access_va={hex(access_va) if access_va is not None else None}")
            print(f"  detail: {detail}")
            print()
    finally:
        r2.quit()


if __name__ == '__main__':
    main()