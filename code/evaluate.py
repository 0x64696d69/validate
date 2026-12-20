#!/usr/bin/env python3
# evaluate.py - expected verdict per variant, checked against what came out.
#
#     python3 evaluate.py <binary_name> [--results-dir DIR] [--opt-level LEVEL]

import json, sys, glob, os, argparse
from pathlib import Path

EXPECTED = {
    'unmodified':  'VALID',
    'removed':     'JUMP_MODIFIED',
    'jmp':         'JUMP_MODIFIED',
    'corrupt':     'FLAG_CORRUPTED',
    'signed':      'WRONG_CONDITION',
    'wrong_reg':   'WRONG_REGISTER',
    'wrong_mult':  'STRIDE_VIOLATED',
    'wrong_bound': 'STRIDE_VIOLATED',
    'no_sink':     'TARGET_HIJACKED',
    'corrupt_sink':'SINK_CORRUPTED',
}

VARIANTS = list(EXPECTED.keys())

KNOWN_LIMITATIONS = {
    'wrong_mult':  'scale=1 (unscaled) or scale=8 (max) - wrong_mult N/A',
    'wrong_bound': 'intra-frame bound inflation may not exceed frame',
}


def find_results(binary_name: str, results_dir: str,
                 opt_level: str = None) -> dict:
    # returns {(label, opt_level): {variant: verdict}}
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
    parser.add_argument('binary_name')
    parser.add_argument('--results-dir', default='./results')
    parser.add_argument('--opt-level',   default=None)
    args = parser.parse_args()

    results = find_results(args.binary_name, args.results_dir, args.opt_level)
    if not results:
        print(f"No results found for '{args.binary_name}' in {args.results_dir}")
        sys.exit(1)

    opt_levels = sorted(set(result_key[1] for result_key in results))
    show_opt   = len(opt_levels) > 1 or args.opt_level is None

    rows = []
    for (label, opt) in sorted(results.keys()):
        variants = results[(label, opt)]
        for variant in VARIANTS:
            expected = EXPECTED[variant]
            if variant not in variants:
                if variant in KNOWN_LIMITATIONS:
                    rows.append((label, opt, variant, 'SKIP', expected, '~',
                                 KNOWN_LIMITATIONS[variant]))
                else:
                    rows.append((label, opt, variant, 'MISSING', expected, '?',
                                 'no JSON produced'))
                continue
            actual = variants[variant]
            if actual == expected:
                ok = 'Y'; note = ''
            elif variant in KNOWN_LIMITATIONS and actual == 'VALID':
                ok = '~'; note = KNOWN_LIMITATIONS[variant]
            else:
                ok = 'N'; note = ''
            rows.append((label, opt, variant, actual, expected, ok, note))

    print(f"\nResults for: {args.binary_name}"
          + (f" [{args.opt_level}]" if args.opt_level else ""))

    if show_opt:
        print(f"{'Label':<22} {'Opt':<13} {'Variant':<15} {'Got':<22} "
              f"{'Expected':<22} {'OK':<4} Note")
        print('-' * 120)
        for label, opt, variant, actual, expected, ok, *note in rows:
            print(f"{label:<22} {opt:<13} {variant:<15} {actual:<22} "
                  f"{expected:<22} {ok:<4} {note[0] if note else ''}")
    else:
        print(f"{'Label':<22} {'Variant':<15} {'Got':<25} "
              f"{'Expected':<25} {'OK':<4} Note")
        print('-' * 115)
        for label, opt, variant, actual, expected, ok, *note in rows:
            print(f"{label:<22} {variant:<15} {actual:<25} "
                  f"{expected:<25} {ok:<4} {note[0] if note else ''}")

    correct = sum(1 for row in rows if row[5] == 'Y')
    skipped = sum(1 for row in rows if row[5] == '~')
    wrong   = sum(1 for row in rows if row[5] == 'N')
    missing = sum(1 for row in rows if row[5] == '?')
    total   = len(rows)
    print(f"\n{correct}/{total} correct  |  {skipped} known limitations  "
          f"|  {wrong} wrong  |  {missing} missing")


if __name__ == '__main__':
    main()