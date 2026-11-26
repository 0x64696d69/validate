#!/usr/bin/env python3
"""
plot_results.py - the figures, built straight from a results directory.

    python3 plot_results.py [--out-dir DIR] [--results-dir DIR]
"""

import sys
import re
import argparse
import glob
import os
import json
from pathlib import Path
from collections import defaultdict, Counter

import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
import matplotlib.patches as mpatches
import numpy as np


VARIANTS = [
    'unmodified', 'removed', 'jmp', 'corrupt', 'signed',
    'wrong_reg', 'wrong_mult', 'wrong_bound', 'no_sink', 'corrupt_sink',
]

VERDICTS = [
    'VALID', 'JUMP_MODIFIED', 'TARGET_HIJACKED', 'FLAG_CORRUPTED',
    'WRONG_CONDITION', 'WRONG_REGISTER', 'STRIDE_VIOLATED', 'SINK_CORRUPTED',
    'UNRESOLVABLE',
]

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

VERDICT_COLORS = {
    'VALID':           '#2ecc71',
    'JUMP_MODIFIED':   '#e74c3c',
    'TARGET_HIJACKED': '#e67e22',
    'FLAG_CORRUPTED':  '#9b59b6',
    'WRONG_CONDITION': '#3498db',
    'WRONG_REGISTER':  '#1abc9c',
    'STRIDE_VIOLATED':     '#f39c12',
    'SINK_CORRUPTED':  '#c0392b',
    'UNRESOLVABLE':    '#95a5a6',
}


def load_from_results_dir(results_dir: str) -> list[dict]:
    rows = []
    for path in sorted(glob.glob(os.path.join(results_dir, '*', '*', '*.json'))):
        parts = Path(path).parts
        opt_level = parts[-2]
        fname = Path(path).stem

        variant = None
        for v in sorted(VARIANTS, key=len, reverse=True):
            if fname.endswith('_' + v):
                variant = v
                label_full = fname[:-(len(v)+1)]
                break
        if variant is None:
            continue

        # labels are '<binary>_<cmp_va>', so anchor on the trailing _0x... rather
        # than splitting on the first underscore: 'toy0_advanced_0x16d7f' would
        # otherwise split into binary='toy0', label='advanced_0x16d7f'.
        m = re.search(r'_(0x[0-9a-fA-F]+)$', label_full)
        if m:
            label  = m.group(1)
            binary = label_full[:m.start()]
        else:
            binary = label_full.split('_')[0]
            label  = '_'.join(label_full.split('_')[1:]) if '_' in label_full else label_full

        try:
            data = json.loads(Path(path).read_text())
            checks = data.get('checks', [])
            actual = checks[0]['verdict'] if checks else 'UNRESOLVABLE'
        except Exception:
            actual = 'ERROR'

        if actual in ('SKIP', 'ERROR'):
            continue

        exp = EXPECTED.get(variant, '?')
        if actual == exp:
            ok = 'Y'
        elif variant in ('wrong_mult', 'wrong_bound') and actual == 'VALID':
            ok = '~'
        else:
            ok = 'N'

        rows.append({
            'binary':  binary,
            'label':   label,
            'opt':     opt_level,
            'variant': variant,
            'got':     actual,
            'expected':exp,
            'ok':      ok,
            'note':    '',
        })
    return rows


# fig1: detection coverage per tamper category, 100% stacked bars

def plot_detection_coverage(rows: list[dict], out_dir: Path):
    tampered = [r for r in rows if r['variant'] != 'unmodified']
    by_expected = defaultdict(list)
    for r in tampered:
        by_expected[r['expected']].append(r['ok'])

    categories = [v for v in VERDICTS if v in by_expected and v != 'VALID']
    if not categories:
        print("[SKIP] fig1"); return

    correct    = np.array([by_expected[v].count('Y') for v in categories], dtype=float)
    limitation = np.array([by_expected[v].count('~') for v in categories], dtype=float)
    wrong      = np.array([by_expected[v].count('N') for v in categories], dtype=float)
    totals     = np.maximum(correct + limitation + wrong, 1)

    cp = correct    / totals * 100
    lp = limitation / totals * 100
    wp = wrong      / totals * 100

    # Sort by detection rate
    order = np.argsort(-(cp + lp))
    categories = [categories[i] for i in order]
    correct, limitation, wrong = correct[order], limitation[order], wrong[order]
    cp, lp, wp = cp[order], lp[order], wp[order]
    totals = totals[order]

    y = np.arange(len(categories))
    fig, ax = plt.subplots(figsize=(11, 5))

    ax.barh(y, cp,           color='#2ecc71', label='Detected',          height=0.55)
    ax.barh(y, lp,           color='#f39c12', label='Known limitation',   height=0.55, left=cp)
    ax.barh(y, wp,           color='#e74c3c', label='Missed',             height=0.55, left=cp+lp)

    for i in range(len(categories)):
        if cp[i] > 8:
            ax.text(cp[i]/2, i, f'{cp[i]:.0f}%\n({int(correct[i])})',
                    ha='center', va='center', fontsize=8, color='white', fontweight='bold')
        if lp[i] > 8:
            ax.text(cp[i] + lp[i]/2, i, f'{lp[i]:.0f}%\n({int(limitation[i])})',
                    ha='center', va='center', fontsize=8, color='white', fontweight='bold')
        if wp[i] > 8:
            ax.text(cp[i]+lp[i] + wp[i]/2, i, f'{wp[i]:.0f}%\n({int(wrong[i])})',
                    ha='center', va='center', fontsize=8, color='white', fontweight='bold')
        ax.text(101, i, f'n={int(totals[i])}', va='center', fontsize=8, color='#555')

    ax.set_yticks(y)
    ax.set_yticklabels([c.replace('_', ' ') for c in categories])
    ax.set_xlabel('Percentage of cases (%)')
    ax.set_xlim(0, 115)
    ax.set_title('Detection Coverage by Tamper Category (sorted by detection rate)')
    ax.xaxis.set_major_formatter(plt.FuncFormatter(lambda v, _: f'{int(v)}%'))
    ax.axvline(100, color='#ccc', linewidth=0.8, linestyle='--')
    ax.legend(loc='lower right')
    plt.tight_layout()
    out = out_dir / 'fig1_detection_coverage.jpg'
    plt.savefig(out, bbox_inches='tight', dpi=300)
    plt.close()
    print(f"[OK] {out}")


# fig2: every check x variant x opt level, one cell each

def plot_heatmap(rows: list[dict], out_dir: Path):
    row_keys = []
    seen = set()
    for r in rows:
        key = (r['binary'], r['label'], r['opt'])
        if key not in seen:
            seen.add(key)
            row_keys.append(key)

    col_keys   = VARIANTS
    status_map = {(r['binary'], r['label'], r['opt'], r['variant']): r['ok'] for r in rows}
    n_rows, n_cols = len(row_keys), len(col_keys)

    COLOR_MAP = {
        'Y': np.array([46,  204, 113]) / 255,
        '~': np.array([243, 156,  18]) / 255,
        'N': np.array([231,  76,  60]) / 255,
        '?': np.array([149, 165, 166]) / 255,
        '-': np.array([220, 220, 220]) / 255,
    }
    TEXT_COLOR = {'Y': 'white', '~': 'white', 'N': 'white', '?': '#666', '-': '#aaa'}

    img = np.ones((n_rows, n_cols, 3))
    for i, rkey in enumerate(row_keys):
        for j, variant in enumerate(col_keys):
            ok = status_map.get((*rkey, variant), '-')
            img[i, j] = COLOR_MAP.get(ok, COLOR_MAP['-'])

    fig, ax = plt.subplots(figsize=(16, max(4, n_rows * 0.42 + 2)))
    ax.imshow(img, aspect='auto', interpolation='nearest')

    for i, rkey in enumerate(row_keys):
        for j, variant in enumerate(col_keys):
            ok = status_map.get((*rkey, variant), '-')
            if ok != '-':
                ax.text(j, i, ok, ha='center', va='center',
                        fontsize=9, color=TEXT_COLOR.get(ok, 'black'), fontweight='bold')

    ax.set_xticks(range(n_cols))
    ax.set_xticklabels([v.replace('_', '\n') for v in col_keys], fontsize=8)
    ax.set_yticks(range(n_rows))
    ax.set_yticklabels([f"{b}/{l}/{o}" for b, l, o in row_keys], fontsize=7)
    ax.set_title('Detection Heatmap: All Checks x Variants x Opt Levels', pad=12)

    ax.set_xticks(np.arange(-0.5, n_cols, 1), minor=True)
    ax.set_yticks(np.arange(-0.5, n_rows, 1), minor=True)
    ax.grid(which='minor', color='white', linewidth=1.5)
    ax.tick_params(which='minor', bottom=False, left=False)
    ax.grid(False)

    patches = [mpatches.Patch(color=COLOR_MAP[k], label=l) for k, l in [
        ('Y','Detected'), ('~','Known limitation'), ('N','Missed'), ('-','Not produced')]]
    ax.legend(handles=patches, bbox_to_anchor=(1.01, 1), loc='upper left', fontsize=9)

    plt.tight_layout()
    out = out_dir / 'fig2_heatmap.jpg'
    plt.savefig(out, bbox_inches='tight', dpi=300)
    plt.close()
    print(f"[OK] {out}")


# fig3: which verdict each tampered variant produced

def plot_axis_contribution(rows: list[dict], out_dir: Path):
    tampered = [r for r in rows if r['variant'] != 'unmodified']
    variant_verdicts = defaultdict(Counter)
    for r in tampered:
        variant_verdicts[r['variant']][r['got']] += 1

    variants = [v for v in VARIANTS if v != 'unmodified' and v in variant_verdicts]
    verdict_list = [v for v in VERDICTS if any(
        variant_verdicts[var].get(v, 0) > 0 for var in variants)]

    fig, ax = plt.subplots(figsize=(13, 6))
    x = np.arange(len(variants))
    bottoms = np.zeros(len(variants))

    for verdict in verdict_list:
        counts = np.array([variant_verdicts[var].get(verdict, 0) for var in variants])
        bars   = ax.bar(x, counts, bottom=bottoms,
                        color=VERDICT_COLORS.get(verdict, '#95a5a6'),
                        label=verdict.replace('_', ' '), width=0.6)
        for bar, count in zip(bars, counts):
            if count > 0:
                ax.text(bar.get_x() + bar.get_width()/2,
                        bar.get_y() + bar.get_height()/2,
                        str(int(count)), ha='center', va='center',
                        fontsize=7.5, color='white', fontweight='bold')
        bottoms += counts

    ax.set_xticks(x)
    ax.set_xticklabels([v.replace('_', '\n') for v in variants], fontsize=8)
    ax.set_ylabel('Count')
    ax.set_title('Verdict Distribution per Tamper Variant')
    ax.legend(bbox_to_anchor=(1.01, 1), loc='upper left', fontsize=8)
    ax.yaxis.set_major_locator(plt.MaxNLocator(integer=True))
    plt.tight_layout()
    out = out_dir / 'fig3_verdict_distribution.jpg'
    plt.savefig(out, bbox_inches='tight', dpi=300)
    plt.close()
    print(f"[OK] {out}")


# fig4: detected vs known limitation vs missed, across all variants

def plot_limitations_breakdown(rows: list[dict], out_dir: Path):
    tampered = [r for r in rows if r['variant'] != 'unmodified']
    labels = ['Detected', 'Known limitation', 'Missed']
    keys   = ['Y', '~', 'N']
    colors = ['#2ecc71', '#f39c12', '#e74c3c']
    counts = [sum(1 for r in tampered if r['ok'] == k) for k in keys]
    total  = sum(counts)

    fig, ax = plt.subplots(figsize=(8, 3.5))
    y    = np.arange(len(labels))
    bars = ax.barh(y, counts, color=colors, height=0.5)
    for bar, count in zip(bars, counts):
        pct = count / total * 100 if total else 0
        ax.text(bar.get_width() + 0.3, bar.get_y() + bar.get_height()/2,
                f'{count}  ({pct:.1f}%)', va='center', fontsize=10)
    ax.set_yticks(y)
    ax.set_yticklabels(labels)
    ax.set_xlabel('Number of checks')
    ax.set_title(f'Detection Outcome Breakdown  (n={total} tampered variants)')
    ax.set_xlim(0, max(counts) * 1.3 + 1)
    ax.spines['left'].set_visible(False)
    ax.tick_params(left=False)
    plt.tight_layout()
    out = out_dir / 'fig4_outcome_breakdown.jpg'
    plt.savefig(out, bbox_inches='tight', dpi=300)
    plt.close()
    print(f"[OK] {out}")


# fig5: detection rate for stack checks against heap checks

def plot_stack_vs_heap(rows: list[dict], out_dir: Path):
    def is_heap(label: str) -> bool:
        return 'vector' in label.lower() or 'vec' in label.lower()

    tampered   = [r for r in rows if r['variant'] != 'unmodified']
    stack_rows = [r for r in tampered if not is_heap(r['label'])]
    heap_rows  = [r for r in tampered if is_heap(r['label'])]

    if not heap_rows:
        print("[SKIP] fig5 - no heap checks found"); return

    variants = [v for v in VARIANTS if v != 'unmodified']

    def detection_rate(subset, variant):
        v_rows = [r for r in subset if r['variant'] == variant]
        if not v_rows:
            return None
        detected = sum(1 for r in v_rows if r['ok'] in ('Y', '~'))
        return detected / len(v_rows) * 100

    x = np.arange(len(variants))
    stack_rates = [detection_rate(stack_rows, v) for v in variants]
    heap_rates  = [detection_rate(heap_rows,  v) for v in variants]

    fig, ax = plt.subplots(figsize=(13, 5))

    def plot_series(rates, label, color, marker):
        xs = [x[i] for i, r in enumerate(rates) if r is not None]
        ys = [r     for r in rates               if r is not None]
        ax.plot(xs, ys, color=color, marker=marker, markersize=8,
                linewidth=2, label=label, zorder=3)
        for xi, yi in zip(xs, ys):
            ax.text(xi, yi + 3, f'{yi:.0f}%', ha='center', fontsize=8, color=color)

    plot_series(stack_rates, 'Stack checks', '#2980b9', 'o')
    plot_series(heap_rates,  'Heap checks',  '#e67e22', 's')
    ax.axhline(100, color='#27ae60', linewidth=1, linestyle='--', alpha=0.5,
               label='100% detection')
    ax.set_xticks(x)
    ax.set_xticklabels([v.replace('_', '\n') for v in variants], fontsize=8)
    ax.set_ylabel('Detection rate (%)')
    ax.set_ylim(-5, 120)
    ax.set_title('Stack vs Heap: Detection Rate per Variant')
    ax.legend(fontsize=9)
    plt.tight_layout()
    out = out_dir / 'fig5_stack_vs_heap.jpg'
    plt.savefig(out, bbox_inches='tight', dpi=300)
    plt.close()
    print(f"[OK] {out}")


# fig6: detection rate per optimization level

def plot_opt_level_comparison(rows: list[dict], out_dir: Path):
    opt_levels = sorted(set(r['opt'] for r in rows))
    if len(opt_levels) < 2:
        print("[SKIP] fig6 - only one opt level"); return

    tampered = [r for r in rows if r['variant'] != 'unmodified']
    correct    = np.array([sum(1 for r in tampered if r['opt']==o and r['ok']=='Y') for o in opt_levels], dtype=float)
    limitation = np.array([sum(1 for r in tampered if r['opt']==o and r['ok']=='~') for o in opt_levels], dtype=float)
    wrong      = np.array([sum(1 for r in tampered if r['opt']==o and r['ok']=='N') for o in opt_levels], dtype=float)
    totals     = np.maximum(correct + limitation + wrong, 1)

    cp = correct    / totals * 100
    lp = limitation / totals * 100
    wp = wrong      / totals * 100

    x   = np.arange(len(opt_levels))
    fig, ax = plt.subplots(figsize=(9, 6))

    ax.bar(x, cp,    color='#2ecc71', label='Detected',         width=0.5)
    ax.bar(x, lp,    color='#f39c12', label='Known limitation',  width=0.5, bottom=cp)
    ax.bar(x, wp,    color='#e74c3c', label='Missed',            width=0.5, bottom=cp+lp)

    for i in range(len(opt_levels)):
        # Labels inside each segment
        if cp[i] > 5:
            ax.text(x[i], cp[i]/2,
                    f'{cp[i]:.1f}%\n({int(correct[i])})',
                    ha='center', va='center', fontsize=9,
                    color='white', fontweight='bold')
        if lp[i] > 5:
            ax.text(x[i], cp[i] + lp[i]/2,
                    f'{lp[i]:.1f}%\n({int(limitation[i])})',
                    ha='center', va='center', fontsize=9,
                    color='white', fontweight='bold')
        if wp[i] > 5:
            ax.text(x[i], cp[i] + lp[i] + wp[i]/2,
                    f'{wp[i]:.1f}%\n({int(wrong[i])})',
                    ha='center', va='center', fontsize=9,
                    color='white', fontweight='bold')
        # Overall detection rate + n above bar
        det_rate = cp[i] + lp[i]
        ax.text(x[i], 101.5,
                f'{det_rate:.1f}% detected\nn={int(totals[i])}',
                ha='center', va='bottom', fontsize=8.5, color='#333')

    ax.set_xticks(x)
    ax.set_xticklabels(opt_levels, fontsize=11)
    ax.set_ylabel('Percentage (%)')
    ax.set_ylim(0, 118)
    ax.set_title('Detection Rate by Optimization Level')
    ax.legend(loc='lower right')
    ax.yaxis.set_major_formatter(plt.FuncFormatter(lambda v, _: f'{int(v)}%'))
    ax.axhline(100, color='#ccc', linewidth=0.8, linestyle='--')
    plt.tight_layout()
    out = out_dir / 'fig6_opt_level_comparison.jpg'
    plt.savefig(out, bbox_inches='tight', dpi=300)
    plt.close()
    print(f"[OK] {out}")


# fig7: detection rate by binary type - toys, pocs, real-world tools

def plot_success_by_binary_type(rows: list[dict], out_dir: Path):
    """
    toys are toy0..toy4 and toy-*; the real-world ones are sk, dust, fblog, runiq,
    xsv and ssurl; everything else counts as a poc.
    """
    GITHUB_TOOLS = {'sk', 'dust', 'fblog', 'runiq', 'xsv', 'ssurl'}
    
    def categorize_binary(binary: str) -> str:
        if any(binary.startswith(t) for t in ['toy0', 'toy1', 'toy2', 'toy3', 'toy4', 'toy-']):
            return 'Toys'
        elif binary in GITHUB_TOOLS:
            return 'GitHub (Real-world)'
        else:
            return 'PoCs'
    
    tampered = [r for r in rows if r['variant'] != 'unmodified']
    
    # Group by category
    by_category = defaultdict(list)
    for r in tampered:
        cat = categorize_binary(r['binary'])
        by_category[cat].append(r)
    
    categories = ['Toys', 'PoCs', 'GitHub (Real-world)']
    categories = [c for c in categories if c in by_category]
    
    if len(categories) < 2:
        print("[SKIP] fig7 - need multiple binary types"); return
    
    correct    = np.array([sum(1 for r in by_category[c] if r['ok'] == 'Y') for c in categories], dtype=float)
    limitation = np.array([sum(1 for r in by_category[c] if r['ok'] == '~') for c in categories], dtype=float)
    wrong      = np.array([sum(1 for r in by_category[c] if r['ok'] == 'N') for c in categories], dtype=float)
    totals     = np.maximum(correct + limitation + wrong, 1)
    
    cp = correct    / totals * 100
    lp = limitation / totals * 100
    wp = wrong      / totals * 100
    
    x   = np.arange(len(categories))
    fig, ax = plt.subplots(figsize=(10, 6))
    
    ax.bar(x, cp,    color='#2ecc71', label='Detected',         width=0.5)
    ax.bar(x, lp,    color='#f39c12', label='Known limitation',  width=0.5, bottom=cp)
    ax.bar(x, wp,    color='#e74c3c', label='Missed',            width=0.5, bottom=cp+lp)
    
    for i in range(len(categories)):
        # Labels inside each segment
        if cp[i] > 5:
            ax.text(x[i], cp[i]/2,
                    f'{cp[i]:.1f}%\n({int(correct[i])})',
                    ha='center', va='center', fontsize=10,
                    color='white', fontweight='bold')
        if lp[i] > 5:
            ax.text(x[i], cp[i] + lp[i]/2,
                    f'{lp[i]:.1f}%\n({int(limitation[i])})',
                    ha='center', va='center', fontsize=10,
                    color='white', fontweight='bold')
        if wp[i] > 5:
            ax.text(x[i], cp[i] + lp[i] + wp[i]/2,
                    f'{wp[i]:.1f}%\n({int(wrong[i])})',
                    ha='center', va='center', fontsize=10,
                    color='white', fontweight='bold')
        # Overall detection rate + n above bar
        det_rate = cp[i] + lp[i]
        ax.text(x[i], 101.5,
                f'{det_rate:.1f}%\nn={int(totals[i])}',
                ha='center', va='bottom', fontsize=9, color='#333', fontweight='bold')
    
    ax.set_xticks(x)
    ax.set_xticklabels(categories, fontsize=12)
    ax.set_ylabel('Percentage (%)', fontsize=11)
    ax.set_ylim(0, 118)
    ax.set_title('Detection Rate by Binary Type', fontsize=13, fontweight='bold')
    ax.legend(loc='lower right', fontsize=10)
    ax.yaxis.set_major_formatter(plt.FuncFormatter(lambda v, _: f'{int(v)}%'))
    ax.axhline(100, color='#ccc', linewidth=0.8, linestyle='--')
    plt.tight_layout()
    out = out_dir / 'fig7_success_by_binary_type.jpg'
    plt.savefig(out, bbox_inches='tight', dpi=300)
    plt.close()
    print(f"[OK] {out}")



def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('evaluate_txt', nargs='?', default=None)
    parser.add_argument('--results-dir', default='./results')
    parser.add_argument('--out-dir',     default='./figures')
    args = parser.parse_args()

    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    if args.evaluate_txt:
        # parse text - placeholder, kept for compatibility
        print("Text mode not implemented in this version; use --results-dir")
        sys.exit(1)
    else:
        rows = load_from_results_dir(args.results_dir)
        print(f"Loaded {len(rows)} rows from {args.results_dir}\n")

    if not rows:
        print("No data found"); sys.exit(1)

    plot_detection_coverage(rows, out_dir)
    plot_heatmap(rows, out_dir)
    plot_axis_contribution(rows, out_dir)
    plot_limitations_breakdown(rows, out_dir)
    plot_stack_vs_heap(rows, out_dir)
    plot_opt_level_comparison(rows, out_dir)
    plot_success_by_binary_type(rows, out_dir)

    print(f"\nAll figures saved to {out_dir}/")


if __name__ == '__main__':
    main()