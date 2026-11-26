#!/usr/bin/env python3
"""
evaluate_crates.py - the crate results only, excluding toy/PoC/GitHub dirs.

same statistics as evaluate_all.py. point it at one dir, or let it merge every
./results_* dir file by file, with the newest copy of each result winning.

    python3 evaluate_crates.py [--results-dir DIR] [--opt-level LEVEL] [--full]
"""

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

# The 17 crates - ONLY these are included. Adjust if the actual final set differs.
CRATE_NAMES = {
    'async_task', 'blocking', 'futures_timer', 'scoped_tls', 'owo_colors',
    'once_cell_polyfill', 'derive_builder', 'option_ext', 'terminal_size',
    'utf16_iter', 'pathdiff', 'lru_slab', 'headers', 'hostname',
    'simdutf8', 'write16', 'jiff',
}


def find_all_binaries_across(search_root: str = '.') -> list[str]:
    """Scan every ./results_* dir for crate names, unioned together."""
    binaries = set()
    for d in glob.glob(os.path.join(search_root, 'results_*')):
        if not os.path.isdir(d):
            continue
        binaries |= set(find_all_binaries(d))
    return sorted(binaries)


def find_all_binaries(results_dir: str) -> list[str]:
    pattern = os.path.join(results_dir, '*_0x*')
    binaries = set()
    for path in glob.glob(pattern):
        label_full = Path(path).name
        m = re.search(r'^(.+)_0x[0-9a-fA-F]+$', label_full)
        if m:
            binaries.add(m.group(1))
    # the one difference from evaluate_all.py: restrict to the crate whitelist
    return sorted(binaries & CRATE_NAMES)


def find_results(binary_name: str, results_dirs, opt_level: str = None) -> dict:
    """
    results for one crate, merged across several results dirs at the level of
    individual (label, opt, variant) files rather than whole directories: when
    the same result exists in more than one dir the newest file wins, so a later
    partial rerun overrides only what it reran.
    """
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
    """Find the most recently modified ./results_<timestamp> directory."""
    candidates = [
        d for d in glob.glob(os.path.join(search_root, 'results_*'))
        if os.path.isdir(d)
    ]
    if not candidates:
        return None
    return max(candidates, key=os.path.getmtime)


def find_crate_to_dir_mapping(search_root: str = '.') -> dict:
    """
    deprecated in favour of file-level merging; kept for the informational print
    of which results dirs exist.
    """
    all_dirs = sorted(
        (d for d in glob.glob(os.path.join(search_root, 'results_*')) if os.path.isdir(d)),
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
        # Explicit single dir - old behavior, no merging.
        results_dirs = [args.results_dir]
        binaries = find_all_binaries(args.results_dir)
    else:
        results_dirs = find_crate_to_dir_mapping()
        if not results_dirs:
            print("[ERROR] no ./results_* directories found.")
            sys.exit(1)
        print(f"[INFO] Merging across {len(results_dirs)} results_* dir(s), "
              f"file-level (most recently modified result wins per label/opt/variant):")
        for d in results_dirs:
            print(f"  {d}")
        print()
        binaries = find_all_binaries_across()

    if not binaries:
        print(f"No crate results found (looked for: {sorted(CRATE_NAMES)})")
        sys.exit(1)

    all_found_dirs = set()
    for d in results_dirs:
        pattern = os.path.join(d, '*_0x*')
        for path in glob.glob(pattern):
            m = re.search(r'^(.+)_0x[0-9a-fA-F]+$', Path(path).name)
            if m:
                all_found_dirs.add(m.group(1))
    excluded = sorted(all_found_dirs - CRATE_NAMES)

    print(f"Found {len(binaries)} crate(s): {', '.join(binaries)}")
    if excluded:
        print(f"Excluded {len(excluded)} non-crate result dir(s): {', '.join(excluded)}")
    print()

    all_rows = []  # (binary, label, opt, variant, actual, expected, ok, note)

    for binary in binaries:
        results = find_results(binary, results_dirs, args.opt_level)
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
    tp = fn = tn = fp = 0
    detected_wrong_verdict = 0

    for binary, label, opt, variant, actual, exp, ok, note in evaluated:
        if variant == 'unmodified':
            if actual == 'VALID':
                tn += 1
            else:
                fp += 1
        else:
            if actual == 'VALID':
                fn += 1
            elif actual == exp:
                tp += 1
            else:
                detected_wrong_verdict += 1

    # 4. per-variant, per-opt-level and per-crate accuracy
    variant_stats = defaultdict(lambda: {'correct': 0, 'wrong': 0, 'skip': 0, 'missing': 0})
    opt_stats = defaultdict(lambda: {'correct': 0, 'wrong': 0, 'skip': 0, 'missing': 0})
    binary_stats = defaultdict(lambda: {'correct': 0, 'wrong': 0, 'skip': 0, 'missing': 0})

    for binary, label, opt, variant, actual, exp, ok, note in all_rows:
        for stats, key in ((variant_stats, variant), (opt_stats, opt), (binary_stats, binary)):
            if ok == 'Y':
                stats[key]['correct'] += 1
            elif ok == 'N':
                stats[key]['wrong'] += 1
            elif ok == '~':
                stats[key]['skip'] += 1
            elif ok == '?':
                stats[key]['missing'] += 1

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
    print("PER-CRATE ACCURACY")
    print("=" * 80)
    print(f"  {'Crate':<25} {'Correct':>8} {'Wrong':>8} {'Skip':>8} "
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

    if args.full:
        print("=" * 130)
        print("FULL RESULTS")
        print("=" * 130)
        print(f"{'Crate':<16} {'Label':<22} {'Variant':<15} "
              f"{'Got':<22} {'Expected':<22} {'OK':<4}")
        print('-' * 130)
        for binary, label, opt, variant, actual, exp, ok, note in all_rows:
            print(f"{binary:<16} {label:<22} {variant:<15} "
                  f"{actual:<22} {exp:<22} {ok:<4}")

    wrong_rows = [r for r in all_rows if r[6] == 'N']
    if wrong_rows:
        print()
        print("=" * 100)
        print("FAILURE ANALYSIS")
        print("=" * 100)

        for variant in VARIANTS:
            variant_failures = [r for r in wrong_rows if r[3] == variant]
            if not variant_failures:
                continue
            print(f"\n  {variant} ({len(variant_failures)} failures)")
            print(f"  " + "-" * 70)

            verdict_counts = Counter(r[4] for r in variant_failures)
            print(f"    Verdicts produced: ", end="")
            print(", ".join(f"{v}={c}" for v, c in verdict_counts.most_common()))

            binary_counts = Counter(r[0] for r in variant_failures)
            print(f"    Crates affected: ", end="")
            print(", ".join(f"{b}({c})" for b, c in binary_counts.most_common()))

            opt_counts = Counter(r[2] for r in variant_failures)
            print(f"    Opt levels:        ", end="")
            print(", ".join(f"{o}={c}" for o, c in opt_counts.most_common()))

            print(f"    Details:")
            for binary, label, opt, v, actual, exp, ok, note in variant_failures:
                print(f"      {binary:<20} {label:<20} {opt:<12} got={actual}")

        fp_rows = [r for r in wrong_rows if r[3] == 'unmodified']
        if fp_rows:
            print(f"\n  FALSE POSITIVES (unmodified classified as tampered)")
            print(f"  " + "-" * 70)
            for binary, label, opt, v, actual, exp, ok, note in fp_rows:
                print(f"    {binary:<20} {label:<20} {opt:<12} got={actual}")
        print()


if __name__ == '__main__':
    main()