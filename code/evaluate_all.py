#!/usr/bin/env python3
"""
evaluate_all.py - every result under results/, scored against what each variant
was supposed to produce.

per-variant, per-opt-level, per-binary and per-dataset-type accuracy, plus the
tampered/untampered breakdown (tp/fn/tn/fp), and every row that came out wrong.

    python3 evaluate_all.py [--results-dir DIR] [--opt-level LEVEL] [--full]
"""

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

# Tampered variants (should be detected as NOT VALID)
TAMPERED_VARIANTS = set(VARIANTS) - {'unmodified'}


def find_all_binaries(results_dir: str) -> list[str]:
    pattern = os.path.join(results_dir, '*_0x*')
    binaries = set()
    for path in glob.glob(pattern):
        label_full = Path(path).name
        m = re.search(r'^(.+)_0x[0-9a-fA-F]+$', label_full)
        if m:
            binaries.add(m.group(1))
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
        fname = Path(path).stem
        opt   = Path(path).parent.name
        variant = None
        for v in sorted(VARIANTS, key=len, reverse=True):
            if fname.endswith('_' + v):
                variant = v
                label   = fname[len(binary_name)+1:-len(v)-1]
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

    # Collect all rows
    all_rows = []  # (binary, label, opt, variant, actual, expected, ok, note)

    for binary in binaries:
        results = find_results(binary, args.results_dir, args.opt_level)
        if not results:
            continue
        for (label, opt) in sorted(results.keys()):
            variants = results[(label, opt)]
            for variant in VARIANTS:
                exp = EXPECTED[variant]
                if variant not in variants:
                    if variant in KNOWN_LIMITATIONS:
                        all_rows.append((binary, label, opt, variant,
                                         'SKIP', exp, '~',
                                         KNOWN_LIMITATIONS[variant]))
                    else:
                        all_rows.append((binary, label, opt, variant,
                                         'MISSING', exp, '?',
                                         'no JSON produced'))
                    continue
                actual = variants[variant]
                if actual == exp:
                    ok = 'Y'
                    note = ''
                else:
                    ok = 'N'
                    note = ''
                all_rows.append((binary, label, opt, variant, actual, exp, ok, note))

    # 1. problem rows
    filtered = [r for r in all_rows if r[6] in ('N', '~')]
    if filtered:
        print("=" * 130)
        print("PROBLEMATIC ROWS (N wrong, ~ known limitation)")
        print("=" * 130)
        print(f"{'Binary':<16} {'Label':<22} {'Variant':<15} "
              f"{'Got':<22} {'Expected':<22} {'OK':<4} Note")
        print('-' * 130)
        for binary, label, opt, variant, actual, exp, ok, note in filtered:
            print(f"{binary:<16} {label:<22} {variant:<15} "
                  f"{actual:<22} {exp:<22} {ok:<4} {note}")
        print()

    # 2. counters
    # Exclude MISSING and SKIP from accuracy calculations
    evaluated = [r for r in all_rows if r[6] in ('Y', 'N')]
    correct   = [r for r in evaluated if r[6] == 'Y']
    wrong     = [r for r in evaluated if r[6] == 'N']
    skipped   = [r for r in all_rows if r[6] in ('~', '?')]
    missing   = [r for r in all_rows if r[6] == '?']

    total_eval = len(evaluated)
    total_correct = len(correct)
    total_wrong = len(wrong)
    total_skipped = len(skipped)

    # 3. detection breakdown: tampered vs not
    # TP = tampered variant correctly detected (verdict != VALID, verdict == expected)
    # FN = tampered variant missed (verdict == VALID when it shouldn't be)
    # TN = unmodified correctly classified as VALID
    # FP = unmodified incorrectly classified as tampered (verdict != VALID)
    tp = fn = tn = fp = 0
    # Also track: correct verdict vs detected-but-wrong-verdict
    detected_wrong_verdict = 0

    for binary, label, opt, variant, actual, exp, ok, note in evaluated:
        if variant == 'unmodified':
            if actual == 'VALID':
                tn += 1
            else:
                fp += 1
        else:  # tampered variant
            if actual == 'VALID':
                fn += 1
            elif actual == exp:
                tp += 1
            else:
                # Detected as tampered but wrong specific verdict
                detected_wrong_verdict += 1

    # 4. per-variant accuracy
    variant_stats = defaultdict(lambda: {'correct': 0, 'wrong': 0, 'skip': 0, 'missing': 0})
    for binary, label, opt, variant, actual, exp, ok, note in all_rows:
        if ok == 'Y':
            variant_stats[variant]['correct'] += 1
        elif ok == 'N':
            variant_stats[variant]['wrong'] += 1
        elif ok == '~':
            variant_stats[variant]['skip'] += 1
        elif ok == '?':
            variant_stats[variant]['missing'] += 1

    # 5. per-opt-level accuracy
    opt_stats = defaultdict(lambda: {'correct': 0, 'wrong': 0, 'skip': 0, 'missing': 0})
    for binary, label, opt, variant, actual, exp, ok, note in all_rows:
        if ok == 'Y':
            opt_stats[opt]['correct'] += 1
        elif ok == 'N':
            opt_stats[opt]['wrong'] += 1
        elif ok == '~':
            opt_stats[opt]['skip'] += 1
        elif ok == '?':
            opt_stats[opt]['missing'] += 1

    # 6. per-binary accuracy
    binary_stats = defaultdict(lambda: {'correct': 0, 'wrong': 0, 'skip': 0, 'missing': 0})
    for binary, label, opt, variant, actual, exp, ok, note in all_rows:
        if ok == 'Y':
            binary_stats[binary]['correct'] += 1
        elif ok == 'N':
            binary_stats[binary]['wrong'] += 1
        elif ok == '~':
            binary_stats[binary]['skip'] += 1
        elif ok == '?':
            binary_stats[binary]['missing'] += 1

    # the report

    print("=" * 80)
    print("DETECTION METRICS (binary classifier: tampered vs untampered)")
    print("=" * 80)
    total_tampered_eval = tp + fn + detected_wrong_verdict
    total_unmod_eval = tn + fp
    detection_rate = (tp + detected_wrong_verdict) / total_tampered_eval * 100 if total_tampered_eval else 0
    classification_rate = tp / total_tampered_eval * 100 if total_tampered_eval else 0
    fpr = fp / total_unmod_eval * 100 if total_unmod_eval else 0
    fnr = fn / total_tampered_eval * 100 if total_tampered_eval else 0

    print(f"  True Positives  (tampered, correct verdict):  {tp}")
    print(f"  Detected, wrong verdict:                      {detected_wrong_verdict}")
    print(f"  False Negatives (tampered, missed as VALID):   {fn}")
    print(f"  True Negatives  (unmodified, correctly VALID): {tn}")
    print(f"  False Positives (unmodified, wrongly flagged): {fp}")
    print()
    print(f"  Detection rate    (TP + wrong-verdict) / tampered:  "
          f"{tp + detected_wrong_verdict}/{total_tampered_eval}  "
          f"= {detection_rate:.1f}%")
    print(f"  Classification rate        (exact verdict match):  "
          f"{tp}/{total_tampered_eval}  "
          f"= {classification_rate:.1f}%")
    print(f"  False positive rate                    FP / unmod:  "
          f"{fp}/{total_unmod_eval}  "
          f"= {fpr:.1f}%")
    print(f"  False negative rate                  FN / tampered:  "
          f"{fn}/{total_tampered_eval}  "
          f"= {fnr:.1f}%")
    print()

    print("=" * 80)
    print("OVERALL ACCURACY")
    print("=" * 80)
    n_known = len([r for r in all_rows if r[6] == '~'])
    pct_strict = total_correct / total_eval * 100 if total_eval else 0
    incl_total = total_eval + n_known
    incl_correct = total_correct + n_known
    pct_incl = incl_correct / incl_total * 100 if incl_total else 0
    print(f"  Strict  (excl. known limitations):  {total_correct}/{total_eval} = {pct_strict:.1f}%")
    print(f"  Inclusive (known limitations = ok):  {incl_correct}/{incl_total} = {pct_incl:.1f}%")
    print(f"  {total_wrong} wrong  |  {n_known} known limitations  |  {len(missing)} missing")
    print()

    print("=" * 80)
    print("PER-VARIANT ACCURACY")
    print("=" * 80)
    print(f"  {'Variant':<16} {'Correct':>8} {'Wrong':>8} {'Skip':>8} "
          f"{'Missing':>8} {'Strict':>10} {'Inclusive':>10}")
    print("  " + "-" * 76)
    for variant in VARIANTS:
        s = variant_stats[variant]
        evald = s['correct'] + s['wrong']
        pct = s['correct'] / evald * 100 if evald else 0
        evald_i = evald + s['skip']
        pct_i = (s['correct'] + s['skip']) / evald_i * 100 if evald_i else 0
        print(f"  {variant:<16} {s['correct']:>8} {s['wrong']:>8} {s['skip']:>8} "
              f"{s['missing']:>8} {pct:>9.1f}% {pct_i:>9.1f}%")
    print()

    print("=" * 80)
    print("PER-OPT-LEVEL ACCURACY")
    print("=" * 80)
    print(f"  {'Opt Level':<16} {'Correct':>8} {'Wrong':>8} {'Skip':>8} "
          f"{'Missing':>8} {'Strict':>10} {'Inclusive':>10}")
    print("  " + "-" * 76)
    for opt in sorted(opt_stats.keys()):
        s = opt_stats[opt]
        evald = s['correct'] + s['wrong']
        pct = s['correct'] / evald * 100 if evald else 0
        evald_i = evald + s['skip']
        pct_i = (s['correct'] + s['skip']) / evald_i * 100 if evald_i else 0
        print(f"  {opt:<16} {s['correct']:>8} {s['wrong']:>8} {s['skip']:>8} "
              f"{s['missing']:>8} {pct:>9.1f}% {pct_i:>9.1f}%")
    print()

    print("=" * 80)
    print("PER-BINARY ACCURACY")
    print("=" * 80)
    print(f"  {'Binary':<25} {'Correct':>8} {'Wrong':>8} {'Skip':>8} "
          f"{'Missing':>8} {'Strict':>10} {'Inclusive':>10}")
    print("  " + "-" * 85)
    for binary in sorted(binary_stats.keys()):
        s = binary_stats[binary]
        evald = s['correct'] + s['wrong']
        pct = s['correct'] / evald * 100 if evald else 0
        evald_i = evald + s['skip']
        pct_i = (s['correct'] + s['skip']) / evald_i * 100 if evald_i else 0
        print(f"  {binary:<25} {s['correct']:>8} {s['wrong']:>8} {s['skip']:>8} "
              f"{s['missing']:>8} {pct:>9.1f}% {pct_i:>9.1f}%")
    print()

    # 8. per-dataset-type accuracy: poc toys vs real crates
    GITHUB_BINARIES = {'dust', 'fblog', 'runiq', 'sk', 'ssurl', 'xsv'}
    type_stats = defaultdict(lambda: {'correct': 0, 'wrong': 0, 'skip': 0, 'missing': 0})
    for binary, label, opt, variant, actual, exp, ok, note in all_rows:
        if binary in GITHUB_BINARIES:
            dtype = 'GitHub'
        elif binary.startswith('toy'):
            dtype = 'Toy'
        else:
            dtype = 'PoC'
        if ok == 'Y':
            type_stats[dtype]['correct'] += 1
        elif ok == 'N':
            type_stats[dtype]['wrong'] += 1
        elif ok == '~':
            type_stats[dtype]['skip'] += 1
        elif ok == '?':
            type_stats[dtype]['missing'] += 1

    print("=" * 80)
    print("PER-DATASET-TYPE ACCURACY")
    print("=" * 80)
    print(f"  {'Dataset':<16} {'Correct':>8} {'Wrong':>8} {'Skip':>8} "
          f"{'Missing':>8} {'Strict':>10} {'Inclusive':>10}")
    print("  " + "-" * 76)
    for dtype in ['Toy', 'PoC', 'GitHub']:
        s = type_stats[dtype]
        evald = s['correct'] + s['wrong']
        pct = s['correct'] / evald * 100 if evald else 0
        evald_i = evald + s['skip']
        pct_i = (s['correct'] + s['skip']) / evald_i * 100 if evald_i else 0
        print(f"  {dtype:<16} {s['correct']:>8} {s['wrong']:>8} {s['skip']:>8} "
              f"{s['missing']:>8} {pct:>9.1f}% {pct_i:>9.1f}%")
    print()

    # optional: the full table
    if args.full:
        print("=" * 130)
        print("FULL RESULTS")
        print("=" * 130)
        print(f"{'Binary':<16} {'Label':<22} {'Variant':<15} "
              f"{'Got':<22} {'Expected':<22} {'OK':<4}")
        print('-' * 130)
        for binary, label, opt, variant, actual, exp, ok, note in all_rows:
            print(f"{binary:<16} {label:<22} {variant:<15} "
                  f"{actual:<22} {exp:<22} {ok:<4}")

    # 9. failure analysis: which variants fail, and where
    wrong_rows = [r for r in all_rows if r[6] == 'N']
    if wrong_rows:
        print()
        print("=" * 100)
        print("FAILURE ANALYSIS")
        print("=" * 100)

        # Per-variant: which binaries fail and what verdict was produced
        from collections import Counter
        for variant in VARIANTS:
            variant_failures = [r for r in wrong_rows if r[3] == variant]
            if not variant_failures:
                continue
            print(f"\n  {variant} ({len(variant_failures)} failures)")
            print(f"  " + "-" * 70)

            # Group by actual verdict
            verdict_counts = Counter(r[4] for r in variant_failures)
            print(f"    Verdicts produced: ", end="")
            print(", ".join(f"{v}={c}" for v, c in verdict_counts.most_common()))

            # Group by binary
            binary_counts = Counter(r[0] for r in variant_failures)
            print(f"    Binaries affected: ", end="")
            print(", ".join(f"{b}({c})" for b, c in binary_counts.most_common()))

            # Group by opt level
            opt_counts = Counter(r[2] for r in variant_failures)
            print(f"    Opt levels:        ", end="")
            print(", ".join(f"{o}={c}" for o, c in opt_counts.most_common()))

            # List each failure
            print(f"    Details:")
            for binary, label, opt, v, actual, exp, ok, note in variant_failures:
                print(f"      {binary:<20} {label:<20} {opt:<12} got={actual}")

        # False positive detail (unmodified wrongly flagged)
        fp_rows = [r for r in wrong_rows if r[3] == 'unmodified']
        if fp_rows:
            print(f"\n  FALSE POSITIVES (unmodified classified as tampered)")
            print(f"  " + "-" * 70)
            for binary, label, opt, v, actual, exp, ok, note in fp_rows:
                print(f"    {binary:<20} {label:<20} {opt:<12} got={actual}")
        print()


if __name__ == '__main__':
    main()