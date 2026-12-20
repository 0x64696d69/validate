#!/usr/bin/env python3
# evaluate_crates.py - the crate results only, excluding toy/PoC/GitHub dirs.
#
# same statistics as evaluate_all.py. point it at one dir, or let it merge every
# ./results_* dir file by file, with the newest copy of each result winning.
#
#     python3 evaluate_crates.py [--results-dir DIR] [--opt-level LEVEL] [--full]

import json
import sys
import glob
import os
import re
import argparse
from pathlib import Path
from collections import defaultdict, Counter

EXPECTED = {
    'unmodified':   'VALID',
    'removed':      'JUMP_MODIFIED',
    'jmp':          'JUMP_MODIFIED',
    'corrupt':      'FLAG_CORRUPTED',
    'signed':       'WRONG_CONDITION',
    'wrong_reg':    'WRONG_REGISTER',
    'wrong_mult':   'STRIDE_VIOLATED',
    'wrong_bound':  'STRIDE_VIOLATED',
    'wronger_bound': 'STRIDE_VIOLATED',
    'no_sink':      'TARGET_HIJACKED',
    'corrupt_sink': 'SINK_CORRUPTED',
}

VARIANTS = list(EXPECTED.keys())

KNOWN_LIMITATIONS = {
    'wrong_mult':  'scale=1 (unscaled) or scale=8 (max) - wrong_mult N/A',
    'wrong_bound': 'intra-frame bound inflation may not exceed frame',
}

# the 17 crates - only these are included. adjust if the actual final set differs.
CRATE_NAMES = {
    'async_task', 'blocking', 'futures_timer', 'scoped_tls', 'owo_colors',
    'once_cell_polyfill', 'derive_builder', 'option_ext', 'terminal_size',
    'utf16_iter', 'pathdiff', 'lru_slab', 'headers', 'hostname',
    'simdutf8', 'write16', 'jiff',
}


def find_all_binaries_across(search_root: str = '.') -> list[str]:
    # scan every ./results_* dir for crate names, unioned together.
    binaries = set()
    for candidate_dir in glob.glob(os.path.join(search_root, 'results_*')):
        if not os.path.isdir(candidate_dir):
            continue
        binaries |= set(find_all_binaries(candidate_dir))
    return sorted(binaries)


def find_all_binaries(results_dir: str) -> list[str]:
    pattern = os.path.join(results_dir, '*_0x*')
    binaries = set()
    for path in glob.glob(pattern):
        label_full = Path(path).name
        match = re.search(r'^(.+)_0x[0-9a-fA-F]+$', label_full)
        if match:
            binaries.add(match.group(1))
    # the one difference from evaluate_all.py: restrict to the crate whitelist
    return sorted(binaries & CRATE_NAMES)


def find_results(binary_name: str, results_dirs, opt_level: str = None) -> dict:
    # results for one crate, merged across several results dirs at the level of
    # individual (label, opt, variant) files rather than whole directories: when
    # the same result exists in more than one dir the newest file wins, so a later
    # partial rerun overrides only what it reran.
    if isinstance(results_dirs, str):
        results_dirs = [results_dirs]

    # (label, opt, variant) -> (mtime, verdict)
    latest: dict[tuple, tuple] = {}

    for results_dir in results_dirs:
        if opt_level:
            pattern = os.path.join(results_dir, f'{binary_name}_0x*',
                                   opt_level, '*.json')
        else:
            pattern = os.path.join(results_dir, f'{binary_name}_0x*', '*', '*.json')

        for path in sorted(glob.glob(pattern)):
            file_name = Path(path).stem
            opt   = Path(path).parent.name
            variant = None
            for variant_name in sorted(VARIANTS, key=len, reverse=True):
                if file_name.endswith('_' + variant_name):
                    variant = variant_name
                    label   = file_name[len(binary_name)+1:-len(variant_name)-1]
                    break
            if variant is None:
                continue

            mtime = os.path.getmtime(path)
            key = (label, opt, variant)
            if key in latest and latest[key][0] >= mtime:
                continue  # an already-seen copy is newer or equal, keep it

            try:
                data    = json.loads(Path(path).read_text())
                checks  = data.get('checks', [])
                verdict = checks[0]['verdict'] if checks else 'UNRESOLVABLE'
            except Exception:
                verdict = 'ERROR'

            latest[key] = (mtime, verdict)

    results = {}
    for (label, opt, variant), (mtime, verdict) in latest.items():
        results.setdefault((label, opt), {})[variant] = verdict
    return results


def find_latest_results_dir(search_root: str = '.') -> str:
    # find the most recently modified ./results_<timestamp> directory.
    candidates = [
        candidate_dir for candidate_dir in glob.glob(os.path.join(search_root, 'results_*'))
        if os.path.isdir(candidate_dir)
    ]
    if not candidates:
        return None
    return max(candidates, key=os.path.getmtime)


def find_crate_to_dir_mapping(search_root: str = '.') -> dict:
    # deprecated in favour of file-level merging; kept for the informational print
    # of which results dirs exist.
    all_dirs = sorted(
        (candidate_dir for candidate_dir in glob.glob(os.path.join(search_root, 'results_*')) if os.path.isdir(candidate_dir)),
        key=os.path.getmtime
    )
    return all_dirs


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--results-dir', default=None,
                        help='Use one specific results dir instead of merging '
                             'across all ./results_* dirs (file-level, latest wins)')
    parser.add_argument('--opt-level',   default=None)
    parser.add_argument('--full', action='store_true',
                        help='Show all rows including correct ones')
    args = parser.parse_args()

    if args.results_dir is not None:
        # explicit single dir - old behavior, no merging.
        results_dirs = [args.results_dir]
        binaries = find_all_binaries(args.results_dir)
    else:
        results_dirs = find_crate_to_dir_mapping()
        if not results_dirs:
            print("[ERROR] no ./results_* directories found.")
            sys.exit(1)
        print(f"[INFO] Merging across {len(results_dirs)} results_* dir(s), "
              f"file-level (most recently modified result wins per label/opt/variant):")
        for candidate_dir in results_dirs:
            print(f"  {candidate_dir}")
        print()
        binaries = find_all_binaries_across()

    if not binaries:
        print(f"No crate results found (looked for: {sorted(CRATE_NAMES)})")
        sys.exit(1)

    all_found_dirs = set()
    for candidate_dir in results_dirs:
        pattern = os.path.join(candidate_dir, '*_0x*')
        for path in glob.glob(pattern):
            match = re.search(r'^(.+)_0x[0-9a-fA-F]+$', Path(path).name)
            if match:
                all_found_dirs.add(match.group(1))
    excluded = sorted(all_found_dirs - CRATE_NAMES)

    print(f"Found {len(binaries)} crate(s): {', '.join(binaries)}")
    if excluded:
        print(f"Excluded {len(excluded)} non-crate result dir(s): {', '.join(excluded)}")
    print()

    all_rows = []  # (binary, label, opt, variant, actual, expected, outcome, note)

    for binary in binaries:
        results = find_results(binary, results_dirs, args.opt_level)
        if not results:
            continue
        for (label, opt) in sorted(results.keys()):
            variants = results[(label, opt)]
            for variant in VARIANTS:
                expected = EXPECTED[variant]
                if variant not in variants:
                    if variant in KNOWN_LIMITATIONS:
                        all_rows.append((binary, label, opt, variant,
                                         'SKIP', expected, '~',
                                         KNOWN_LIMITATIONS[variant]))
                    else:
                        all_rows.append((binary, label, opt, variant,
                                         'MISSING', expected, '?',
                                         'no JSON produced'))
                    continue
                actual = variants[variant]
                if actual == expected:
                    outcome = 'Y'
                    note = ''
                else:
                    outcome = 'N'
                    note = ''
                all_rows.append((binary, label, opt, variant, actual, expected, outcome, note))

    # 1. problem rows
    filtered = [row for row in all_rows if row[6] in ('N', '~')]
    if filtered:
        print("=" * 130)
        print("PROBLEMATIC ROWS (N wrong, ~ known limitation)")
        print("=" * 130)
        print(f"{'Binary':<16} {'Label':<22} {'Variant':<15} "
              f"{'Got':<22} {'Expected':<22} {'OK':<4} Note")
        print('-' * 130)
        for binary, label, opt, variant, actual, expected, outcome, note in filtered:
            print(f"{binary:<16} {label:<22} {variant:<15} "
                  f"{actual:<22} {expected:<22} {outcome:<4} {note}")
        print()

    # 2. counters
    evaluated = [row for row in all_rows if row[6] in ('Y', 'N')]
    correct   = [row for row in evaluated if row[6] == 'Y']
    wrong     = [row for row in evaluated if row[6] == 'N']
    skipped   = [row for row in all_rows if row[6] in ('~', '?')]
    missing   = [row for row in all_rows if row[6] == '?']

    total_eval = len(evaluated)
    total_correct = len(correct)
    total_wrong = len(wrong)
    total_skipped = len(skipped)

    # 3. detection breakdown: tampered vs not
    true_positives = false_negatives = true_negatives = false_positives = 0
    detected_wrong_verdict = 0

    for binary, label, opt, variant, actual, expected, outcome, note in evaluated:
        if variant == 'unmodified':
            if actual == 'VALID':
                true_negatives += 1
            else:
                false_positives += 1
        else:
            if actual == 'VALID':
                false_negatives += 1
            elif actual == expected:
                true_positives += 1
            else:
                detected_wrong_verdict += 1

    # 4. per-variant, per-opt-level and per-crate accuracy
    variant_stats = defaultdict(lambda: {'correct': 0, 'wrong': 0, 'skip': 0, 'missing': 0})
    opt_stats = defaultdict(lambda: {'correct': 0, 'wrong': 0, 'skip': 0, 'missing': 0})
    binary_stats = defaultdict(lambda: {'correct': 0, 'wrong': 0, 'skip': 0, 'missing': 0})

    for binary, label, opt, variant, actual, expected, outcome, note in all_rows:
        for stats, key in ((variant_stats, variant), (opt_stats, opt), (binary_stats, binary)):
            if outcome == 'Y':
                stats[key]['correct'] += 1
            elif outcome == 'N':
                stats[key]['wrong'] += 1
            elif outcome == '~':
                stats[key]['skip'] += 1
            elif outcome == '?':
                stats[key]['missing'] += 1

    print("=" * 80)
    print("DETECTION METRICS (binary classifier: tampered vs untampered)")
    print("=" * 80)
    total_tampered_eval = true_positives + false_negatives + detected_wrong_verdict
    total_unmodified_evaluated = true_negatives + false_positives
    detection_rate = (true_positives + detected_wrong_verdict) / total_tampered_eval * 100 if total_tampered_eval else 0
    classification_rate = true_positives / total_tampered_eval * 100 if total_tampered_eval else 0
    false_positive_rate = false_positives / total_unmodified_evaluated * 100 if total_unmodified_evaluated else 0
    false_negative_rate = false_negatives / total_tampered_eval * 100 if total_tampered_eval else 0

    print(f"  True Positives  (tampered, correct verdict):  {true_positives}")
    print(f"  Detected, wrong verdict:                      {detected_wrong_verdict}")
    print(f"  False Negatives (tampered, missed as VALID):   {false_negatives}")
    print(f"  True Negatives  (unmodified, correctly VALID): {true_negatives}")
    print(f"  False Positives (unmodified, wrongly flagged): {false_positives}")
    print()
    print(f"  Detection rate    (TP + wrong-verdict) / tampered:  "
          f"{true_positives + detected_wrong_verdict}/{total_tampered_eval}  "
          f"= {detection_rate:.1f}%")
    print(f"  Classification rate        (exact verdict match):  "
          f"{true_positives}/{total_tampered_eval}  "
          f"= {classification_rate:.1f}%")
    print(f"  False positive rate                    FP / unmod:  "
          f"{false_positives}/{total_unmodified_evaluated}  "
          f"= {false_positive_rate:.1f}%")
    print(f"  False negative rate                  FN / tampered:  "
          f"{false_negatives}/{total_tampered_eval}  "
          f"= {false_negative_rate:.1f}%")
    print()

    print("=" * 80)
    print("OVERALL ACCURACY")
    print("=" * 80)
    known_limitation_count = len([row for row in all_rows if row[6] == '~'])
    percent_strict = total_correct / total_eval * 100 if total_eval else 0
    total_with_known = total_eval + known_limitation_count
    correct_with_known = total_correct + known_limitation_count
    overall_percent_with_known = correct_with_known / total_with_known * 100 if total_with_known else 0
    print(f"  Strict  (excl. known limitations):  {total_correct}/{total_eval} = {percent_strict:.1f}%")
    print(f"  Inclusive (known limitations = ok):  {correct_with_known}/{total_with_known} = {overall_percent_with_known:.1f}%")
    print(f"  {total_wrong} wrong  |  {known_limitation_count} known limitations  |  {len(missing)} missing")
    print()

    print("=" * 80)
    print("PER-VARIANT ACCURACY")
    print("=" * 80)
    print(f"  {'Variant':<16} {'Correct':>8} {'Wrong':>8} {'Skip':>8} "
          f"{'Missing':>8} {'Strict':>10} {'Inclusive':>10}")
    print("  " + "-" * 76)
    for variant in VARIANTS:
        variant_stats_entry = variant_stats[variant]
        evaluated_count = variant_stats_entry['correct'] + variant_stats_entry['wrong']
        percent = variant_stats_entry['correct'] / evaluated_count * 100 if evaluated_count else 0
        evaluated_with_known = evaluated_count + variant_stats_entry['skip']
        percent_with_known = (variant_stats_entry['correct'] + variant_stats_entry['skip']) / evaluated_with_known * 100 if evaluated_with_known else 0
        print(f"  {variant:<16} {variant_stats_entry['correct']:>8} {variant_stats_entry['wrong']:>8} {variant_stats_entry['skip']:>8} "
              f"{variant_stats_entry['missing']:>8} {percent:>9.1f}% {percent_with_known:>9.1f}%")
    print()

    print("=" * 80)
    print("PER-OPT-LEVEL ACCURACY")
    print("=" * 80)
    print(f"  {'Opt Level':<16} {'Correct':>8} {'Wrong':>8} {'Skip':>8} "
          f"{'Missing':>8} {'Strict':>10} {'Inclusive':>10}")
    print("  " + "-" * 76)
    for opt in sorted(opt_stats.keys()):
        variant_stats_entry = opt_stats[opt]
        evaluated_count = variant_stats_entry['correct'] + variant_stats_entry['wrong']
        percent = variant_stats_entry['correct'] / evaluated_count * 100 if evaluated_count else 0
        evaluated_with_known = evaluated_count + variant_stats_entry['skip']
        percent_with_known = (variant_stats_entry['correct'] + variant_stats_entry['skip']) / evaluated_with_known * 100 if evaluated_with_known else 0
        print(f"  {opt:<16} {variant_stats_entry['correct']:>8} {variant_stats_entry['wrong']:>8} {variant_stats_entry['skip']:>8} "
              f"{variant_stats_entry['missing']:>8} {percent:>9.1f}% {percent_with_known:>9.1f}%")
    print()

    print("=" * 80)
    print("PER-CRATE ACCURACY")
    print("=" * 80)
    print(f"  {'Crate':<25} {'Correct':>8} {'Wrong':>8} {'Skip':>8} "
          f"{'Missing':>8} {'Strict':>10} {'Inclusive':>10}")
    print("  " + "-" * 85)
    for binary in sorted(binary_stats.keys()):
        variant_stats_entry = binary_stats[binary]
        evaluated_count = variant_stats_entry['correct'] + variant_stats_entry['wrong']
        percent = variant_stats_entry['correct'] / evaluated_count * 100 if evaluated_count else 0
        evaluated_with_known = evaluated_count + variant_stats_entry['skip']
        percent_with_known = (variant_stats_entry['correct'] + variant_stats_entry['skip']) / evaluated_with_known * 100 if evaluated_with_known else 0
        print(f"  {binary:<25} {variant_stats_entry['correct']:>8} {variant_stats_entry['wrong']:>8} {variant_stats_entry['skip']:>8} "
              f"{variant_stats_entry['missing']:>8} {percent:>9.1f}% {percent_with_known:>9.1f}%")
    print()

    if args.full:
        print("=" * 130)
        print("FULL RESULTS")
        print("=" * 130)
        print(f"{'Crate':<16} {'Label':<22} {'Variant':<15} "
              f"{'Got':<22} {'Expected':<22} {'OK':<4}")
        print('-' * 130)
        for binary, label, opt, variant, actual, expected, outcome, note in all_rows:
            print(f"{binary:<16} {label:<22} {variant:<15} "
                  f"{actual:<22} {expected:<22} {outcome:<4}")

    wrong_rows = [row for row in all_rows if row[6] == 'N']
    if wrong_rows:
        print()
        print("=" * 100)
        print("FAILURE ANALYSIS")
        print("=" * 100)

        for variant in VARIANTS:
            variant_failures = [row for row in wrong_rows if row[3] == variant]
            if not variant_failures:
                continue
            print(f"\n  {variant} ({len(variant_failures)} failures)")
            print(f"  " + "-" * 70)

            verdict_counts = Counter(row[4] for row in variant_failures)
            print(f"    Verdicts produced: ", end="")
            print(", ".join(f"{verdict}={count}" for verdict, count in verdict_counts.most_common()))

            binary_counts = Counter(row[0] for row in variant_failures)
            print(f"    Crates affected: ", end="")
            print(", ".join(f"{binary_name}({count})" for binary_name, count in binary_counts.most_common()))

            opt_counts = Counter(row[2] for row in variant_failures)
            print(f"    Opt levels:        ", end="")
            print(", ".join(f"{opt_level}={count}" for opt_level, count in opt_counts.most_common()))

            print(f"    Details:")
            for binary, label, opt, verdict, actual, expected, outcome, note in variant_failures:
                print(f"      {binary:<20} {label:<20} {opt:<12} got={actual}")

        fp_rows = [row for row in wrong_rows if row[3] == 'unmodified']
        if fp_rows:
            print(f"\n  FALSE POSITIVES (unmodified classified as tampered)")
            print(f"  " + "-" * 70)
            for binary, label, opt, verdict, actual, expected, outcome, note in fp_rows:
                print(f"    {binary:<20} {label:<20} {opt:<12} got={actual}")
        print()


if __name__ == '__main__':
    main()