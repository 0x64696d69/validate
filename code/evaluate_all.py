#!/usr/bin/env python3
# evaluate_all.py - every result under results/, scored against what each variant
# was supposed to produce.
#
# per-variant, per-opt-level, per-binary and per-dataset-type accuracy, plus the
# tampered/untampered breakdown (tp/fn/tn/fp), and every row that came out wrong.
#
#     python3 evaluate_all.py [--results-dir DIR] [--opt-level LEVEL] [--full]

import json
import sys
import glob
import os
import re
import argparse
from pathlib import Path
from collections import defaultdict

EXPECTED = {
    'unmodified':   'VALID',
    'removed':      'JUMP_MODIFIED',
    'jmp':          'JUMP_MODIFIED',
    'corrupt':      'FLAG_CORRUPTED',
    'signed':       'WRONG_CONDITION',
    'wrong_reg':    'WRONG_REGISTER',
    'wrong_mult':   'STRIDE_VIOLATED',
    'wrong_bound':  'STRIDE_VIOLATED',
    'no_sink':      'TARGET_HIJACKED',
    'corrupt_sink': 'SINK_CORRUPTED',
}

VARIANTS = list(EXPECTED.keys())

KNOWN_LIMITATIONS = {
    'wrong_mult':  'scale=1 (unscaled) or scale=8 (max) - wrong_mult N/A',
    'wrong_bound': 'intra-frame bound inflation may not exceed frame',
}

# tampered variants (should be detected as not VALID)
TAMPERED_VARIANTS = set(VARIANTS) - {'unmodified'}


def find_all_binaries(results_dir: str) -> list[str]:
    pattern = os.path.join(results_dir, '*_0x*')
    binaries = set()
    for path in glob.glob(pattern):
        label_full = Path(path).name
        match = re.search(r'^(.+)_0x[0-9a-fA-F]+$', label_full)
        if match:
            binaries.add(match.group(1))
    return sorted(binaries)


def find_results(binary_name: str, results_dir: str,
                 opt_level: str = None) -> dict:
    if opt_level:
        pattern = os.path.join(results_dir, f'{binary_name}_0x*',
                               opt_level, '*.json')
    else:
        pattern = os.path.join(results_dir, f'{binary_name}_0x*', '*', '*.json')

    results = {}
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
        try:
            data    = json.loads(Path(path).read_text())
            checks  = data.get('checks', [])
            verdict = checks[0]['verdict'] if checks else 'UNRESOLVABLE'
        except Exception:
            verdict = 'ERROR'
        key = (label, opt)
        if key not in results:
            results[key] = {}
        results[key][variant] = verdict
    return results


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--results-dir', default='./results')
    parser.add_argument('--opt-level',   default=None)
    parser.add_argument('--full', action='store_true',
                        help='Show all rows including correct ones')
    args = parser.parse_args()

    binaries = find_all_binaries(args.results_dir)
    if not binaries:
        print(f"No binaries found in {args.results_dir}")
        sys.exit(1)

    print(f"Found {len(binaries)} binaries: {', '.join(binaries)}\n")

    # collect all rows
    all_rows = []  # (binary, label, opt, variant, actual, expected, outcome, note)

    for binary in binaries:
        results = find_results(binary, args.results_dir, args.opt_level)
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
    # exclude MISSING and SKIP from accuracy calculations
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
    # tp = tampered variant correctly detected (verdict != VALID, verdict == expected)
    # fn = tampered variant missed (verdict == VALID when it shouldn't be)
    # tn = unmodified correctly classified as VALID
    # fp = unmodified incorrectly classified as tampered (verdict != VALID)
    true_positives = false_negatives = true_negatives = false_positives = 0
    # also track: correct verdict vs detected-but-wrong-verdict
    detected_wrong_verdict = 0

    for binary, label, opt, variant, actual, expected, outcome, note in evaluated:
        if variant == 'unmodified':
            if actual == 'VALID':
                true_negatives += 1
            else:
                false_positives += 1
        else:  # tampered variant
            if actual == 'VALID':
                false_negatives += 1
            elif actual == expected:
                true_positives += 1
            else:
                # detected as tampered but wrong specific verdict
                detected_wrong_verdict += 1

    # 4. per-variant accuracy
    variant_stats = defaultdict(lambda: {'correct': 0, 'wrong': 0, 'skip': 0, 'missing': 0})
    for binary, label, opt, variant, actual, expected, outcome, note in all_rows:
        if outcome == 'Y':
            variant_stats[variant]['correct'] += 1
        elif outcome == 'N':
            variant_stats[variant]['wrong'] += 1
        elif outcome == '~':
            variant_stats[variant]['skip'] += 1
        elif outcome == '?':
            variant_stats[variant]['missing'] += 1

    # 5. per-opt-level accuracy
    opt_stats = defaultdict(lambda: {'correct': 0, 'wrong': 0, 'skip': 0, 'missing': 0})
    for binary, label, opt, variant, actual, expected, outcome, note in all_rows:
        if outcome == 'Y':
            opt_stats[opt]['correct'] += 1
        elif outcome == 'N':
            opt_stats[opt]['wrong'] += 1
        elif outcome == '~':
            opt_stats[opt]['skip'] += 1
        elif outcome == '?':
            opt_stats[opt]['missing'] += 1

    # 6. per-binary accuracy
    binary_stats = defaultdict(lambda: {'correct': 0, 'wrong': 0, 'skip': 0, 'missing': 0})
    for binary, label, opt, variant, actual, expected, outcome, note in all_rows:
        if outcome == 'Y':
            binary_stats[binary]['correct'] += 1
        elif outcome == 'N':
            binary_stats[binary]['wrong'] += 1
        elif outcome == '~':
            binary_stats[binary]['skip'] += 1
        elif outcome == '?':
            binary_stats[binary]['missing'] += 1

    # the report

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
        stats = variant_stats[variant]
        evaluated_count = stats['correct'] + stats['wrong']
        percent = stats['correct'] / evaluated_count * 100 if evaluated_count else 0
        evaluated_with_known = evaluated_count + stats['skip']
        percent_with_known = (stats['correct'] + stats['skip']) / evaluated_with_known * 100 if evaluated_with_known else 0
        print(f"  {variant:<16} {stats['correct']:>8} {stats['wrong']:>8} {stats['skip']:>8} "
              f"{stats['missing']:>8} {percent:>9.1f}% {percent_with_known:>9.1f}%")
    print()

    print("=" * 80)
    print("PER-OPT-LEVEL ACCURACY")
    print("=" * 80)
    print(f"  {'Opt Level':<16} {'Correct':>8} {'Wrong':>8} {'Skip':>8} "
          f"{'Missing':>8} {'Strict':>10} {'Inclusive':>10}")
    print("  " + "-" * 76)
    for opt in sorted(opt_stats.keys()):
        stats = opt_stats[opt]
        evaluated_count = stats['correct'] + stats['wrong']
        percent = stats['correct'] / evaluated_count * 100 if evaluated_count else 0
        evaluated_with_known = evaluated_count + stats['skip']
        percent_with_known = (stats['correct'] + stats['skip']) / evaluated_with_known * 100 if evaluated_with_known else 0
        print(f"  {opt:<16} {stats['correct']:>8} {stats['wrong']:>8} {stats['skip']:>8} "
              f"{stats['missing']:>8} {percent:>9.1f}% {percent_with_known:>9.1f}%")
    print()

    print("=" * 80)
    print("PER-BINARY ACCURACY")
    print("=" * 80)
    print(f"  {'Binary':<25} {'Correct':>8} {'Wrong':>8} {'Skip':>8} "
          f"{'Missing':>8} {'Strict':>10} {'Inclusive':>10}")
    print("  " + "-" * 85)
    for binary in sorted(binary_stats.keys()):
        stats = binary_stats[binary]
        evaluated_count = stats['correct'] + stats['wrong']
        percent = stats['correct'] / evaluated_count * 100 if evaluated_count else 0
        evaluated_with_known = evaluated_count + stats['skip']
        percent_with_known = (stats['correct'] + stats['skip']) / evaluated_with_known * 100 if evaluated_with_known else 0
        print(f"  {binary:<25} {stats['correct']:>8} {stats['wrong']:>8} {stats['skip']:>8} "
              f"{stats['missing']:>8} {percent:>9.1f}% {percent_with_known:>9.1f}%")
    print()

    # 8. per-dataset-type accuracy: poc toys vs real crates
    GITHUB_BINARIES = {'dust', 'fblog', 'runiq', 'sk', 'ssurl', 'xsv'}
    type_stats = defaultdict(lambda: {'correct': 0, 'wrong': 0, 'skip': 0, 'missing': 0})
    for binary, label, opt, variant, actual, expected, outcome, note in all_rows:
        if binary in GITHUB_BINARIES:
            dtype = 'GitHub'
        elif binary.startswith('toy'):
            dtype = 'Toy'
        else:
            dtype = 'PoC'
        if outcome == 'Y':
            type_stats[dtype]['correct'] += 1
        elif outcome == 'N':
            type_stats[dtype]['wrong'] += 1
        elif outcome == '~':
            type_stats[dtype]['skip'] += 1
        elif outcome == '?':
            type_stats[dtype]['missing'] += 1

    print("=" * 80)
    print("PER-DATASET-TYPE ACCURACY")
    print("=" * 80)
    print(f"  {'Dataset':<16} {'Correct':>8} {'Wrong':>8} {'Skip':>8} "
          f"{'Missing':>8} {'Strict':>10} {'Inclusive':>10}")
    print("  " + "-" * 76)
    for dtype in ['Toy', 'PoC', 'GitHub']:
        stats = type_stats[dtype]
        evaluated_count = stats['correct'] + stats['wrong']
        percent = stats['correct'] / evaluated_count * 100 if evaluated_count else 0
        evaluated_with_known = evaluated_count + stats['skip']
        percent_with_known = (stats['correct'] + stats['skip']) / evaluated_with_known * 100 if evaluated_with_known else 0
        print(f"  {dtype:<16} {stats['correct']:>8} {stats['wrong']:>8} {stats['skip']:>8} "
              f"{stats['missing']:>8} {percent:>9.1f}% {percent_with_known:>9.1f}%")
    print()

    # optional: the full table
    if args.full:
        print("=" * 130)
        print("FULL RESULTS")
        print("=" * 130)
        print(f"{'Binary':<16} {'Label':<22} {'Variant':<15} "
              f"{'Got':<22} {'Expected':<22} {'OK':<4}")
        print('-' * 130)
        for binary, label, opt, variant, actual, expected, outcome, note in all_rows:
            print(f"{binary:<16} {label:<22} {variant:<15} "
                  f"{actual:<22} {expected:<22} {outcome:<4}")

    # 9. failure analysis: which variants fail, and where
    wrong_rows = [row for row in all_rows if row[6] == 'N']
    if wrong_rows:
        print()
        print("=" * 100)
        print("FAILURE ANALYSIS")
        print("=" * 100)

        # per-variant: which binaries fail and what verdict was produced
        from collections import Counter
        for variant in VARIANTS:
            variant_failures = [row for row in wrong_rows if row[3] == variant]
            if not variant_failures:
                continue
            print(f"\n  {variant} ({len(variant_failures)} failures)")
            print(f"  " + "-" * 70)

            # group by actual verdict
            verdict_counts = Counter(row[4] for row in variant_failures)
            print(f"    Verdicts produced: ", end="")
            print(", ".join(f"{verdict}={count}" for verdict, count in verdict_counts.most_common()))

            # group by binary
            binary_counts = Counter(row[0] for row in variant_failures)
            print(f"    Binaries affected: ", end="")
            print(", ".join(f"{binary_name}({count})" for binary_name, count in binary_counts.most_common()))

            # group by opt level
            opt_counts = Counter(row[2] for row in variant_failures)
            print(f"    Opt levels:        ", end="")
            print(", ".join(f"{opt_level}={count}" for opt_level, count in opt_counts.most_common()))

            # list each failure
            print(f"    Details:")
            for binary, label, opt, verdict, actual, expected, outcome, note in variant_failures:
                print(f"      {binary:<20} {label:<20} {opt:<12} got={actual}")

        # false positive detail (unmodified wrongly flagged)
        fp_rows = [row for row in wrong_rows if row[3] == 'unmodified']
        if fp_rows:
            print(f"\n  FALSE POSITIVES (unmodified classified as tampered)")
            print(f"  " + "-" * 70)
            for binary, label, opt, verdict, actual, expected, outcome, note in fp_rows:
                print(f"    {binary:<20} {label:<20} {opt:<12} got={actual}")
        print()


if __name__ == '__main__':
    main()