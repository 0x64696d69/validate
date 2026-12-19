#!/usr/bin/env python3
"""
test_access_heuristic.py - check the "find the access instruction from a cmp"
heuristic against a checks file before trusting it.

the heuristic is a port of axis_checker's axis_register_consistency: scan a flat,
jump-blind linear window and look for the cmp's register used as a memory index.
this runs it over existing rows and compares each prediction with the access_va
the row already carries.

    python3 test_access_heuristic.py <checks_file_or_dir> \
        [--binary-root DIR] [--window N] [--verbose]

checks file: nine whitespace-separated fields.

    <binary> <cmp_va> <access_va> <hit_index> <label> \
    <target_index> <target_bound> <binary_arg> <opt_level>

binaries are looked up at <binary-root>/<opt_level>/<binary>, so --binary-root has
to point at a tree in that layout; nothing else about it matters.

requires r2pipe, and radare2 on PATH.
"""

from __future__ import annotations

import argparse
import re
import sys
from collections import defaultdict
from pathlib import Path

try:
    import r2pipe
except ImportError:
    print("[FATAL] r2pipe not installed. Run: pip install r2pipe --break-system-packages",
          file=sys.stderr)
    sys.exit(1)



def r2_disasm(r2, va: int, n_insns: int) -> list[dict]:
    raw = r2.cmdj(f'pdj {n_insns} @ {hex(va)}')
    if not raw:
        return []
    result = []
    for i in raw:
        if i.get('type') == 'ill' or i.get('disasm') == 'invalid':
            continue
        disasm = i.get('disasm', '')
        parts = disasm.split(None, 1)
        mnem = parts[0].lower() if parts else ''
        ops = parts[1] if len(parts) > 1 else ''
        result.append({'va': i['addr'], 'mnem': mnem, 'operands': ops,
                       'jump': i.get('jump')})
    return result


COND_JUMPS = {
    'jb', 'jnae', 'jc', 'jae', 'jnb', 'jnc', 'jbe', 'jna', 'ja', 'jnbe',
    'jl', 'jnge', 'jge', 'jnl', 'jle', 'jng', 'jg', 'jnle',
}



def _scan_window_for_register(insns: list[dict], reg: str,
                               claimed: set[int]) -> tuple[int | None, str | None]:
    """
    the shared matcher, used by the linear scan and the taken-branch fallback
    alike. it stops at ret - nothing meaningful follows a return in the same
    flow, and without that guard a scan wanders into zero padding that decodes as
    'add [rax], al' and matches convincingly but wrongly.
    """
    for insn in insns:
        if insn['mnem'] in ('ret', 'ret_far', 'retn'):
            return None, None
        ops_lower = insn['operands'].lower()
        if '[' not in ops_lower:
            continue
        is_sib = bool(re.search(rf'{reg}\s*\*', ops_lower))
        is_unscaled = bool(re.search(rf'\+\s*{reg}\b', ops_lower))
        is_leading = bool(re.search(rf'\[\s*{reg}\s*[+\]]', ops_lower))
        if not (is_sib or is_unscaled or is_leading):
            continue
        if insn['va'] in claimed:
            continue
        kind = ("SIB index" if is_sib else
                "unscaled index" if is_unscaled else
                "leading unscaled index")
        return insn['va'], f"{reg} is {kind} in '{insn['mnem']} {insn['operands']}'"
    return None, None


def find_access_heuristic(insns_linear: list[dict],
                           claimed: set[int] | None = None,
                           r2=None, window: int = 15) -> tuple[int | None, str]:
    """
    claimed: access vas already attributed to an earlier check in this binary,
    processed in ascending cmp_va order. a first match that is already claimed is
    skipped, so chained checks sharing a register do not both land on it.

    r2: when given, and the linear scan finds nothing, the conditional jump's
    taken branch is scanned too - the shape where the real access sits there and
    the fallthrough is only a jmp, which a bracket-operand scan walks straight
    past.
    """
    claimed = claimed or set()

    if not insns_linear:
        return None, "no instructions disassembled"

    cmp_insn = insns_linear[0]
    if cmp_insn['mnem'] not in ('cmp', 'test', 'sub'):
        return None, f"instruction at cmp_va is '{cmp_insn['mnem']}', not cmp/test/sub"

    ops = cmp_insn['operands'].lower()
    m = re.search(r'\b(r[a-z0-9]+|e[a-z]+)\b', ops)
    if not m:
        return None, f"cannot parse register from: {ops}"
    reg = m.group(1)

    va, detail = _scan_window_for_register(insns_linear[1:], reg, claimed)
    if va is not None:
        return va, detail

    if r2 is not None:
        for insn in insns_linear[1:]:
            if insn['mnem'] in COND_JUMPS and insn.get('jump') is not None:
                taken_insns = r2_disasm(r2, insn['jump'], window)
                va2, detail2 = _scan_window_for_register(taken_insns, reg, claimed)
                if va2 is not None:
                    return va2, f"{detail2} [via taken branch of {insn['mnem']} @ {hex(insn['va'])}]"
                break  # only the first conditional jump found, same single-jump assumption as the primary scan

        # last resort: follow the value the way Register Consistency does,
        # through register copies and stack slots. at o0 rustc reloads the
        # index from its stack slot into another register before the access
        # (`mov rsi, [rsp+0x28]; lea rax, [rsp + rsi*8]`), which a scan for
        # the cmp register's name cannot see. only reached when the scans
        # above found nothing, so rows they already handle are unaffected.
        from axis_checker import (trace_index_access, extract_registers,
                                  r2_disasm as ax_disasm, r2_disasm_back)
        cmp_va = cmp_insn['va']
        insn3, hit = trace_index_access(
            extract_registers(cmp_insn['operands']), cmp_va,
            ax_disasm(r2, cmp_va, window)[1:],
            r2_disasm_back(r2, cmp_va, 10),
            skip_vas=claimed)
        if insn3 is not None:
            return insn3['va'], (f"{'/'.join(sorted(hit))} (derived from {reg}) indexes "
                                 f"'{insn3['mnem']} {insn3['operands']}' [via value tracking]")

    return None, f"{reg} not found in any unclaimed memory operand within the window"



FIELDS = ('binary', 'cmp_va', 'access_va', 'hit_index', 'label',
          'target_index', 'target_bound', 'binary_arg', 'opt_level')


def load_checks(path: Path) -> list[dict]:
    files = sorted(path.rglob('inp_*.txt')) if path.is_dir() else [path]
    rows = []
    for f in files:
        for lineno, raw_line in enumerate(f.read_text().splitlines(), 1):
            line = raw_line.strip()
            if not line or line.startswith('#'):
                continue
            parts = line.split()
            if len(parts) < len(FIELDS):
                print(f"[WARN] {f}:{lineno}: expected {len(FIELDS)} fields, "
                      f"got {len(parts)}: {line!r}", file=sys.stderr)
                continue
            row = dict(zip(FIELDS, parts[:len(FIELDS)]))
            row['cmp_va'] = int(row['cmp_va'], 16)
            row['access_va'] = int(row['access_va'], 16)
            row['_source'] = f"{f}:{lineno}"
            rows.append(row)
    return rows



def main():
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('checks_path', type=Path,
                     help='a single checks file, or a directory to recursively '
                          'search for inp_*.txt files')
    ap.add_argument('--binary-root', default='.',
                     help='root containing <optlevel>/<binary> (default matches '
                          "run_pipeline.sh's hardcoded layout)")
    ap.add_argument('--window', type=int, default=15,
                     help='instructions to disassemble forward from cmp_va '
                          '(default 15, matches axis_checker.py)')
    ap.add_argument('--verbose', action='store_true',
                     help='print full disasm context for every WRONG_MATCH/NO_MATCH')
    args = ap.parse_args()

    rows = load_checks(args.checks_path)
    if not rows:
        print("No checks loaded - nothing to do.", file=sys.stderr)
        sys.exit(1)

    grouped: dict[tuple[str, str], list[dict]] = defaultdict(list)
    for row in rows:
        grouped[(row['binary'], row['opt_level'])].append(row)

    results = []
    for (binary, opt_level), check_rows in grouped.items():
        binary_path = Path(args.binary_root) / opt_level / binary
        if not binary_path.exists():
            print(f"[SKIP] {binary} ({opt_level}): not found at {binary_path}")
            for row in check_rows:
                results.append({**row, 'status': 'BINARY_NOT_FOUND',
                                 'found_va': None, 'detail': str(binary_path)})
            continue

        try:
            r2 = r2pipe.open(str(binary_path), flags=['-2'])
        except Exception as e:
            print(f"[ERROR] could not open {binary_path} in r2: {e}")
            for row in check_rows:
                results.append({**row, 'status': 'R2_ERROR',
                                 'found_va': None, 'detail': str(e)})
            continue

        try:
            check_rows_sorted = sorted(check_rows, key=lambda r: r['cmp_va'])
            claimed: set[int] = set()
            for row in check_rows_sorted:
                insns = r2_disasm(r2, row['cmp_va'], args.window)
                found_va, detail = find_access_heuristic(insns, claimed)
                if found_va is None:
                    status = 'NO_MATCH'
                elif found_va == row['access_va']:
                    status = 'PASS'
                else:
                    status = 'WRONG_MATCH'
                if found_va is not None:
                    claimed.add(found_va)
                results.append({**row, 'status': status, 'found_va': found_va, 'detail': detail})
        finally:
            r2.quit()

    # per-row report
    print()
    header = f"{'STATUS':<15} {'BINARY':<22} {'LABEL':<16} {'OPT':<12} {'CMP_VA':<10} {'EXPECTED':<10} {'FOUND':<10} DETAIL"
    print(header)
    print('-' * len(header))
    for r in results:
        found_str = hex(r['found_va']) if r['found_va'] is not None else '-'
        print(f"{r['status']:<15} {r['binary']:<22} {r['label']:<16} {r['opt_level']:<12} "
              f"{hex(r['cmp_va']):<10} {hex(r['access_va']):<10} {found_str:<10} {r['detail']}")
        if args.verbose and r['status'] in ('WRONG_MATCH', 'NO_MATCH'):
            print(f"    source: {r['_source']}")

    # two different cmp_va in the same binary/opt resolving to one access
    collision_groups: dict[tuple, list[dict]] = defaultdict(list)
    for r in results:
        if r['found_va'] is not None:
            collision_groups[(r['binary'], r['opt_level'], r['found_va'])].append(r)

    collisions = {k: v for k, v in collision_groups.items() if len(v) > 1}
    if collisions:
        print()
        print("=== COLLISIONS (multiple checks resolving to the same access) ===")
        for (binary, opt_level, found_va), members in collisions.items():
            labels = ', '.join(f"{m['label']}@{hex(m['cmp_va'])}" for m in members)
            print(f"  {binary} ({opt_level}) -> {hex(found_va)} claimed by: {labels}")

    # summary
    total = len(results)
    counts = defaultdict(int)
    for r in results:
        counts[r['status']] += 1

    print()
    print(f"Total checks:       {total}")
    for status in ('PASS', 'WRONG_MATCH', 'NO_MATCH', 'BINARY_NOT_FOUND', 'R2_ERROR'):
        if counts[status]:
            print(f"  {status:<17} {counts[status]}")

    scored = total - counts['BINARY_NOT_FOUND'] - counts['R2_ERROR']
    if scored:
        print(f"\nAccuracy (binaries actually found): {counts['PASS']}/{scored} "
              f"= {100 * counts['PASS'] / scored:.1f}%")

    sys.exit(0 if counts['PASS'] == scored and scored == total else 1)


if __name__ == '__main__':
    main()