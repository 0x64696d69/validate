"""
aggregate.py - one table of axis_checker verdicts, per variant and opt level.

    python3 aggregate.py <binary_name> [--results-dir DIR] [--opt-level LEVEL] [--csv]

omit binary_name to aggregate everything in results-dir.
"""

import json, sys, csv, io, glob, os, re, argparse
from pathlib import Path
from collections import defaultdict

VARIANTS = [
    'unmodified', 'removed', 'jmp', 'corrupt', 'signed',
    'wrong_reg', 'wrong_mult', 'wrong_bound', 'wronger_bound', 'no_sink',
    'corrupt_sink',
]

AXIS_TO_VERDICT = {
    'SINK_INTEGRITY':       'SINK_CORRUPTED',
    'PANIC_TARGET':         'TARGET_HIJACKED',
    'BRANCH_COUPLED':       'JUMP_MODIFIED',
    'FLAG_INTEGRITY':       'FLAG_CORRUPTED',
    'UNSIGNED_CONDITION':   'WRONG_CONDITION',
    'REGISTER_CONSISTENCY': 'WRONG_REGISTER',
    'STRIDE_CONTAINED':     'STRIDE_VIOLATED',
}


def get_failing_detail(check: dict) -> str:
    verdict = check.get('verdict', '')
    axis_name = next((k for k, v in AXIS_TO_VERDICT.items() if v == verdict), None)
    if axis_name is None:
        return ''
    for ax in check.get('axes', []):
        if ax.get('axis') == axis_name and ax.get('passed') is False:
            return ax.get('detail', '')
    return ''


def parse_results(binary_name: str | None, results_dir: str,
                  opt_level: str = None) -> list[dict]:
    # labels are '<binary>_<cmp_va>' directories, so anchoring the glob on '_0x'
    # stops toy0 also matching toy0_advanced. the binary and label are then
    # recovered from the directory name, which is why underscores inside a binary
    # name are fine here.
    name_glob = f'{binary_name}_0x*' if binary_name else '*_0x*'
    if opt_level:
        pattern = os.path.join(results_dir, name_glob, opt_level, '*.json')
    else:
        pattern = os.path.join(results_dir, name_glob, '*', '*.json')

    rows = []
    for path in sorted(glob.glob(pattern)):
        fname      = Path(path).stem
        opt        = Path(path).parent.name
        label_full = Path(path).parts[-3]   # the {binary}_{cmp_va} directory name

        variant = None
        for v in sorted(VARIANTS, key=len, reverse=True):
            if fname.endswith('_' + v):
                variant = v
                break
        if variant is None:
            continue

        if binary_name is not None:
            # binary_name is known exactly, so slice by its length
            binary = binary_name
            label  = fname[len(binary_name)+1:-len(variant)-1]
        else:
            # nothing known up front, so split the directory name on the trailing
            # _0x... - the same convention plot_results.py uses
            m = re.search(r'_(0x[0-9a-fA-F]+)$', label_full)
            if m:
                label  = m.group(1)
                binary = label_full[:m.start()]
            else:
                binary = label_full.split('_')[0]
                label  = ('_'.join(label_full.split('_')[1:])
                          if '_' in label_full else label_full)

        try:
            data    = json.loads(Path(path).read_text())
            checks  = data.get('checks', [])
            if not checks:
                continue
            check   = checks[0]
            verdict = check.get('verdict', 'UNRESOLVABLE')
            detail  = get_failing_detail(check) if verdict != 'VALID' else ''
        except Exception as e:
            verdict = 'ERROR'
            detail  = str(e)
        rows.append({
            'binary':    binary,
            'label':     label,
            'opt_level': opt,
            'variant':   variant,
            'verdict':   verdict,
            'detail':    detail,
        })

    variant_order = {v: i for i, v in enumerate(VARIANTS)}
    rows.sort(key=lambda r: (r['binary'], r['label'], r['opt_level'],
                             variant_order.get(r['variant'], 99)))
    return rows


def render_markdown(rows: list[dict], show_opt: bool, show_binary: bool = False) -> str:
    binary_col = (f"| {'Binary':<18} " if show_binary else "")
    binary_sep = ('|' + '-'*20 if show_binary else "")
    if show_opt:
        header = (f"{binary_col}| {'Label':<20} | {'Opt':<12} | {'Variant':<15} |"
                  f" {'Verdict':<22} | Detail |")
        sep    = (f"{binary_sep}|" + '-'*22 + '|' + '-'*14 + '|' + '-'*17 + '|'
                  + '-'*24 + '|' + '-'*50 + '|')
    else:
        header = (f"{binary_col}| {'Label':<20} | {'Variant':<15} |"
                  f" {'Verdict':<22} | Detail |")
        sep    = (f"{binary_sep}|" + '-'*22 + '|' + '-'*17 + '|'
                  + '-'*24 + '|' + '-'*50 + '|')
    lines = [header, sep]
    for r in rows:
        detail = r['detail'][:47] + '...' if len(r['detail']) > 50 else r['detail']
        prefix = f"| {r['binary']:<18} " if show_binary else ""
        if show_opt:
            lines.append(
                f"{prefix}| {r['label']:<20} | {r['opt_level']:<12} | {r['variant']:<15} |"
                f" {r['verdict']:<22} | {detail} |"
            )
        else:
            lines.append(
                f"{prefix}| {r['label']:<20} | {r['variant']:<15} |"
                f" {r['verdict']:<22} | {detail} |"
            )
    return '\n'.join(lines)


def render_csv(rows: list[dict], show_binary: bool = False) -> str:
    out = io.StringIO()
    writer = csv.writer(out)
    if show_binary:
        writer.writerow(['binary', 'label', 'opt_level', 'variant', 'verdict', 'detail'])
        for r in rows:
            writer.writerow([r['binary'], r['label'], r['opt_level'], r['variant'],
                             r['verdict'], r['detail']])
    else:
        writer.writerow(['label', 'opt_level', 'variant', 'verdict', 'detail'])
        for r in rows:
            writer.writerow([r['label'], r['opt_level'], r['variant'],
                             r['verdict'], r['detail']])
    return out.getvalue()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('binary_name', nargs='?', default=None,
                        help='Omit to aggregate every binary in results-dir at once')
    parser.add_argument('--results-dir', default='./results')
    parser.add_argument('--opt-level',   default=None,
                        help='Filter to specific opt level (e.g. o3stripped)')
    parser.add_argument('--csv',         action='store_true')
    args = parser.parse_args()

    rows = parse_results(args.binary_name, args.results_dir, args.opt_level)
    if not rows:
        print(f"No results found for '{args.binary_name or 'ANY BINARY'}' "
              f"(opt={args.opt_level or 'any'}) in {args.results_dir}")
        sys.exit(1)

    show_binary = args.binary_name is None

    # Show opt column only when multiple opt levels present
    opt_levels = set(r['opt_level'] for r in rows)
    show_opt   = len(opt_levels) > 1 or args.opt_level is None

    if args.csv:
        print(render_csv(rows, show_binary))
    else:
        print(render_markdown(rows, show_opt, show_binary))


if __name__ == '__main__':
    main()