#!/usr/bin/env python3
# collect_results.py - every run_pipeline.sh verdict in one CSV, one row per
# (check, variant), plus a summary.
#
#     python3 collect_results.py <results_dir> [--tables DIR] [--locator-csv FILE]
#                                [--out validate_results.csv]
#
# --tables        the tables the run used, to fill in the binary file name
# --locator-csv   the locator's list of tampered copies (crate, opt, binary,
#                 variant, cmp_va, recovered): its rows are joined on (crate, opt,
#                 cmp_va, variant), so each tampered copy gets the locator's
#                 'recovered' next to the validator's verdict
#
# columns: crate, opt, binary, cmp_va, variant, locator_variant, verdict, expected,
# correct, failing_axes, locator_recovered, detected_end_to_end.
#
# variant uses patcher.py's names; locator_variant the locator evaluation's
# (jmp = uncond_jmp, wrong_bound = wrong_bound_0x10, wronger_bound =
# wrong_bound_0x50). detected_end_to_end: the locator recovered the check and the
# validator gave the expected verdict.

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
FROM_LOCATOR = {locator_name: patcher_name for patcher_name, locator_name in TO_LOCATOR.items()}


def load_binary_names(tables_dir):
    binary_names = {}
    for table_path in glob.glob(os.path.join(tables_dir or '', '*.tsv')):
        for line in open(table_path).read().splitlines()[1:]:
            fields = line.split('\t')
            if len(fields) >= 4:
                binary_names[(fields[0], fields[3], fields[1].lower())] = fields[5] if len(fields) > 5 and fields[5] != '-' else ''
    return binary_names


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('results_dir')
    parser.add_argument('--tables')
    parser.add_argument('--locator-csv')
    parser.add_argument('--out', default='validate_results.csv')
    options = parser.parse_args()

    binary_names = load_binary_names(options.tables)
    locator_copies = {}
    if options.locator_csv:
        for locator_row in csv.DictReader(open(options.locator_csv, newline='')):
            variant_name = FROM_LOCATOR.get(locator_row['variant'], locator_row['variant'])
            locator_copies[(locator_row['crate'], locator_row['opt'], locator_row['cmp_va'].lower(), variant_name)] = locator_row

    rows = []
    for result_path in sorted(glob.glob(os.path.join(options.results_dir, '*_0x*', '*', '*.json'))):
        label = os.path.basename(os.path.dirname(os.path.dirname(result_path)))
        opt = os.path.basename(os.path.dirname(result_path))
        crate, cmp_va = label.rsplit('_', 1)
        variant = os.path.basename(result_path)[len(label) + 1:-len('.json')]
        try:
            result = json.load(open(result_path))
            check = result['checks'][0]
            verdict = check.get('verdict', '')
            failing_axes = ';'.join(axis['axis'] for axis in check.get('axes', [])
                               if axis.get('passed') is False)
        except (ValueError, KeyError, IndexError):
            verdict, failing_axes = 'NO_RESULT', ''
        expected = EXPECTED.get(variant, '')
        correct = int(verdict == expected) if expected else ''
        locator_copy = locator_copies.get((crate, opt, cmp_va.lower(), variant))
        recovered = locator_copy.get('recovered', '') if locator_copy else ''
        detected_end_to_end = ''
        if locator_copy and recovered != '' and correct != '':
            detected_end_to_end = int(recovered == '1' and correct == 1)
        rows.append({
            'crate': crate, 'opt': opt,
            'binary': binary_names.get((crate, opt, cmp_va.lower()), '') or (locator_copy or {}).get('binary', ''),
            'cmp_va': cmp_va, 'variant': variant,
            'locator_variant': TO_LOCATOR.get(variant, variant),
            'verdict': verdict, 'expected': expected, 'correct': correct,
            'failing_axes': failing_axes, 'locator_recovered': recovered,
            'detected_end_to_end': detected_end_to_end,
        })

    columns = ['crate', 'opt', 'binary', 'cmp_va', 'variant', 'locator_variant', 'verdict',
            'expected', 'correct', 'failing_axes', 'locator_recovered', 'detected_end_to_end']
    with open(options.out, 'w', newline='') as handle:
        writer = csv.DictWriter(handle, fieldnames=columns)
        writer.writeheader()
        writer.writerows(rows)

    # summary
    per_variant = defaultdict(lambda: [0, 0])
    for row in rows:
        if row['correct'] != '':
            per_variant[row['variant']][0] += row['correct']
            per_variant[row['variant']][1] += 1
    checks = {(row['crate'], row['opt'], row['cmp_va']) for row in rows}
    print(f"{len(checks)} checks, {len(rows)} verdicts -> {options.out}")
    print(f"{'variant':<15} {'correct':>8} {'of':>6} {'rate':>7}")
    for variant_name in EXPECTED:
        if variant_name in per_variant:
            correct_count, total_count = per_variant[variant_name]
            print(f"{variant_name:<15} {correct_count:>8} {total_count:>6} {100 * correct_count / total_count:>6.1f}%")
    tampered = [row for row in rows if row['variant'] != 'unmodified' and row['correct'] != '']
    if tampered:
        correct_count = sum(row['correct'] for row in tampered)
        print(f"{'all tampered':<15} {correct_count:>8} {len(tampered):>6} {100 * correct_count / len(tampered):>6.1f}%")
    if locator_copies:
        seen_copies = {(row['crate'], row['opt'], row['cmp_va'].lower(), row['variant']) for row in rows}
        crates_run = {row['crate'] for row in rows}
        copies_in_scope = [copy_key for copy_key in locator_copies if copy_key[0] in crates_run]
        missing = [copy_key for copy_key in copies_in_scope if copy_key not in seen_copies]
        print(f"locator copies with no validator verdict: {len(missing)} of {len(copies_in_scope)}"
              f" (crates run: {len(crates_run)})")
        if missing:
            missing_path = os.path.splitext(options.out)[0] + '_missing.csv'
            with open(missing_path, 'w', newline='') as handle:
                writer = csv.writer(handle)
                writer.writerow(['crate', 'opt', 'cmp_va', 'variant'])
                for copy_key in sorted(missing):
                    writer.writerow([copy_key[0], copy_key[1], copy_key[2], TO_LOCATOR.get(copy_key[3], copy_key[3])])
            print(f"  listed in {missing_path}")


if __name__ == '__main__':
    main()
