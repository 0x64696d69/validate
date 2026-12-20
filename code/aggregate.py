# aggregate.py - one table of axis_checker verdicts, per variant and opt level.
#
#     python3 aggregate.py <binary_name> [--results-dir DIR] [--opt-level LEVEL] [--csv]
#
# omit binary_name to aggregate everything in results-dir.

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
    axis_name = next((axis_key for axis_key, axis_value in AXIS_TO_VERDICT.items() if axis_value == verdict), None)
    if axis_name is None:
        return ''
    for axis_result in check.get('axes', []):
        if axis_result.get('axis') == axis_name and axis_result.get('passed') is False:
            return axis_result.get('detail', '')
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
        file_name      = Path(path).stem
        opt        = Path(path).parent.name
        label_full = Path(path).parts[-3]   # the {binary}_{cmp_va} directory name

        variant = None
        for variant_name in sorted(VARIANTS, key=len, reverse=True):
            if file_name.endswith('_' + variant_name):
                variant = variant_name
                break
        if variant is None:
            continue

        if binary_name is not None:
            # binary_name is known exactly, so slice by its length
            binary = binary_name
            label  = file_name[len(binary_name)+1:-len(variant)-1]
        else:
            # nothing known up front, so split the directory name on the trailing
            # _0x... - the same convention plot_results.py uses
            match = re.search(r'_(0x[0-9a-fA-F]+)$', label_full)
            if match:
                label  = match.group(1)
                binary = label_full[:match.start()]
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
        except Exception as error:
            verdict = 'ERROR'
            detail  = str(error)
        rows.append({
            'binary':    binary,
            'label':     label,
            'opt_level': opt,
            'variant':   variant,
            'verdict':   verdict,
            'detail':    detail,
        })

    variant_order = {variant_name: i for i, variant_name in enumerate(VARIANTS)}
    rows.sort(key=lambda row: (row['binary'], row['label'], row['opt_level'],
                             variant_order.get(row['variant'], 99)))
    return rows


def render_markdown(rows: list[dict], show_opt: bool, show_binary: bool = False) -> str:
    binary_column = (f"| {'Binary':<18} " if show_binary else "")
    binary_separator = ('|' + '-'*20 if show_binary else "")
    if show_opt:
        header = (f"{binary_column}| {'Label':<20} | {'Opt':<12} | {'Variant':<15} |"
                  f" {'Verdict':<22} | Detail |")
        separator    = (f"{binary_separator}|" + '-'*22 + '|' + '-'*14 + '|' + '-'*17 + '|'
                  + '-'*24 + '|' + '-'*50 + '|')
    else:
        header = (f"{binary_column}| {'Label':<20} | {'Variant':<15} |"
                  f" {'Verdict':<22} | Detail |")
        separator    = (f"{binary_separator}|" + '-'*22 + '|' + '-'*17 + '|'
                  + '-'*24 + '|' + '-'*50 + '|')
    lines = [header, separator]
    for row in rows:
        detail = row['detail'][:47] + '...' if len(row['detail']) > 50 else row['detail']
        prefix = f"| {row['binary']:<18} " if show_binary else ""
        if show_opt:
            lines.append(
                f"{prefix}| {row['label']:<20} | {row['opt_level']:<12} | {row['variant']:<15} |"
                f" {row['verdict']:<22} | {detail} |"
            )
        else:
            lines.append(
                f"{prefix}| {row['label']:<20} | {row['variant']:<15} |"
                f" {row['verdict']:<22} | {detail} |"
            )
    return '\n'.join(lines)


def render_csv(rows: list[dict], show_binary: bool = False) -> str:
    out = io.StringIO()
    writer = csv.writer(out)
    if show_binary:
        writer.writerow(['binary', 'label', 'opt_level', 'variant', 'verdict', 'detail'])
        for row in rows:
            writer.writerow([row['binary'], row['label'], row['opt_level'], row['variant'],
                             row['verdict'], row['detail']])
    else:
        writer.writerow(['label', 'opt_level', 'variant', 'verdict', 'detail'])
        for row in rows:
            writer.writerow([row['label'], row['opt_level'], row['variant'],
                             row['verdict'], row['detail']])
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

    # show opt column only when multiple opt levels present
    opt_levels = set(row['opt_level'] for row in rows)
    show_opt   = len(opt_levels) > 1 or args.opt_level is None

    if args.csv:
        print(render_csv(rows, show_binary))
    else:
        print(render_markdown(rows, show_opt, show_binary))


if __name__ == '__main__':
    main()