#!/usr/bin/env python3
"""
collect_results.py - every run_pipeline.sh verdict in one CSV, one row per
(check, variant), plus a summary.

    python3 collect_results.py <results_dir> [--tables DIR] [--locator-csv FILE]
                               [--out validate_results.csv]

--tables        the tables the run used, to fill in the binary file name
--locator-csv   the locator's list of tampered copies (crate, opt, binary,
                variant, cmp_va, recovered): its rows are joined on (crate, opt,
                cmp_va, variant), so each tampered copy gets the locator's
                'recovered' next to the validator's verdict

Columns: crate, opt, binary, cmp_va, variant, locator_variant, verdict, expected,
correct, failing_axes, locator_recovered, detected_end_to_end.

variant uses patcher.py's names; locator_variant the locator evaluation's
(jmp = uncond_jmp, wrong_bound = wrong_bound_0x10, wronger_bound =
wrong_bound_0x50). detected_end_to_end: the locator recovered the check and the
validator gave the expected verdict.
"""

import argparse
import csv
import glob
import json
import os
import sys
from collections import defaultdict

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from evaluate_crates import EXPECTED  # noqa: E402

TO_LOCATOR = {'jmp': 'uncond_jmp', 'wrong_bound': 'wrong_bound_0x10',
              'wronger_bound': 'wrong_bound_0x50'}
FROM_LOCATOR = {v: k for k, v in TO_LOCATOR.items()}


def load_binaries(tables_dir):
    names = {}
    for t in glob.glob(os.path.join(tables_dir or '', '*.tsv')):
        for line in open(t).read().splitlines()[1:]:
            f = line.split('\t')
            if len(f) >= 4:
                names[(f[0], f[3], f[1].lower())] = f[5] if len(f) > 5 and f[5] != '-' else ''
    return names


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('results_dir')
    ap.add_argument('--tables')
    ap.add_argument('--locator-csv')
    ap.add_argument('--out', default='validate_results.csv')
    a = ap.parse_args()

    binaries = load_binaries(a.tables)
    locator = {}
    if a.locator_csv:
        for r in csv.DictReader(open(a.locator_csv, newline='')):
            v = FROM_LOCATOR.get(r['variant'], r['variant'])
            locator[(r['crate'], r['opt'], r['cmp_va'].lower(), v)] = r

    rows = []
    for path in sorted(glob.glob(os.path.join(a.results_dir, '*_0x*', '*', '*.json'))):
        label = os.path.basename(os.path.dirname(os.path.dirname(path)))
        opt = os.path.basename(os.path.dirname(path))
        crate, cmp_va = label.rsplit('_', 1)
        variant = os.path.basename(path)[len(label) + 1:-len('.json')]
        try:
            d = json.load(open(path))
            check = d['checks'][0]
            verdict = check.get('verdict', '')
            failing = ';'.join(ax['axis'] for ax in check.get('axes', [])
                               if ax.get('passed') is False)
        except (ValueError, KeyError, IndexError):
            verdict, failing = 'NO_RESULT', ''
        expected = EXPECTED.get(variant, '')
        correct = int(verdict == expected) if expected else ''
        loc = locator.get((crate, opt, cmp_va.lower(), variant))
        recovered = loc.get('recovered', '') if loc else ''
        e2e = ''
        if loc and recovered != '' and correct != '':
            e2e = int(recovered == '1' and correct == 1)
        rows.append({
            'crate': crate, 'opt': opt,
            'binary': binaries.get((crate, opt, cmp_va.lower()), '') or (loc or {}).get('binary', ''),
            'cmp_va': cmp_va, 'variant': variant,
            'locator_variant': TO_LOCATOR.get(variant, variant),
            'verdict': verdict, 'expected': expected, 'correct': correct,
            'failing_axes': failing, 'locator_recovered': recovered,
            'detected_end_to_end': e2e,
        })

    cols = ['crate', 'opt', 'binary', 'cmp_va', 'variant', 'locator_variant', 'verdict',
            'expected', 'correct', 'failing_axes', 'locator_recovered', 'detected_end_to_end']
    with open(a.out, 'w', newline='') as f:
        w = csv.DictWriter(f, fieldnames=cols)
        w.writeheader()
        w.writerows(rows)

    # summary
    by_var = defaultdict(lambda: [0, 0])
    for r in rows:
        if r['correct'] != '':
            by_var[r['variant']][0] += r['correct']
            by_var[r['variant']][1] += 1
    checks = {(r['crate'], r['opt'], r['cmp_va']) for r in rows}
    print(f"{len(checks)} checks, {len(rows)} verdicts -> {a.out}")
    print(f"{'variant':<15} {'correct':>8} {'of':>6} {'rate':>7}")
    for v in EXPECTED:
        if v in by_var:
            c, n = by_var[v]
            print(f"{v:<15} {c:>8} {n:>6} {100 * c / n:>6.1f}%")
    tampered = [r for r in rows if r['variant'] != 'unmodified' and r['correct'] != '']
    if tampered:
        c = sum(r['correct'] for r in tampered)
        print(f"{'all tampered':<15} {c:>8} {len(tampered):>6} {100 * c / len(tampered):>6.1f}%")
    if locator:
        seen = {(r['crate'], r['opt'], r['cmp_va'].lower(), r['variant']) for r in rows}
        ran = {r['crate'] for r in rows}
        in_scope = [k for k in locator if k[0] in ran]
        missing = [k for k in in_scope if k not in seen]
        print(f"locator copies with no validator verdict: {len(missing)} of {len(in_scope)}"
              f" (crates run: {len(ran)})")
        if missing:
            miss = os.path.splitext(a.out)[0] + '_missing.csv'
            with open(miss, 'w', newline='') as f:
                w = csv.writer(f)
                w.writerow(['crate', 'opt', 'cmp_va', 'variant'])
                for k in sorted(missing):
                    w.writerow([k[0], k[1], k[2], TO_LOCATOR.get(k[3], k[3])])
            print(f"  listed in {miss}")


if __name__ == '__main__':
    main()
