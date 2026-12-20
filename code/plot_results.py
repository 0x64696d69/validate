#!/usr/bin/env python3
# plot_results.py - the figures, built straight from a results directory.
#
#     python3 plot_results.py [--out-dir DIR] [--results-dir DIR]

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
        file_name = Path(path).stem

        variant = None
        for variant_name in sorted(VARIANTS, key=len, reverse=True):
            if file_name.endswith('_' + variant_name):
                variant = variant_name
                label_full = file_name[:-(len(variant_name)+1)]
                break
        if variant is None:
            continue

        # labels are '<binary>_<cmp_va>', so anchor on the trailing _0x... rather
        # than splitting on the first underscore: 'toy0_advanced_0x16d7f' would
        # otherwise split into binary='toy0', label='advanced_0x16d7f'.
        match = re.search(r'_(0x[0-9a-fA-F]+)$', label_full)
        if match:
            label  = match.group(1)
            binary = label_full[:match.start()]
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

        expected = EXPECTED.get(variant, '?')
        if actual == expected:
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
            'expected':expected,
            'ok':      ok,
            'note':    '',
        })
    return rows


# fig1: detection coverage per tamper category, 100% stacked bars

def plot_detection_coverage(rows: list[dict], out_dir: Path):
    tampered = [row for row in rows if row['variant'] != 'unmodified']
    by_expected = defaultdict(list)
    for row in tampered:
        by_expected[row['expected']].append(row['ok'])

    categories = [verdict for verdict in VERDICTS if verdict in by_expected and verdict != 'VALID']
    if not categories:
        print("[SKIP] fig1"); return

    correct    = np.array([by_expected[verdict].count('Y') for verdict in categories], dtype=float)
    limitation = np.array([by_expected[verdict].count('~') for verdict in categories], dtype=float)
    wrong      = np.array([by_expected[verdict].count('N') for verdict in categories], dtype=float)
    totals     = np.maximum(correct + limitation + wrong, 1)

    correct_percent = correct    / totals * 100
    limitation_percent = limitation / totals * 100
    wrong_percent = wrong      / totals * 100

    # sort by detection rate
    order = np.argsort(-(correct_percent + limitation_percent))
    categories = [categories[i] for i in order]
    correct, limitation, wrong = correct[order], limitation[order], wrong[order]
    correct_percent, limitation_percent, wrong_percent = correct_percent[order], limitation_percent[order], wrong_percent[order]
    totals = totals[order]

    y_positions = np.arange(len(categories))
    figure, axes = plt.subplots(figsize=(11, 5))

    axes.barh(y_positions, correct_percent,           color='#2ecc71', label='Detected',          height=0.55)
    axes.barh(y_positions, limitation_percent,           color='#f39c12', label='Known limitation',   height=0.55, left=correct_percent)
    axes.barh(y_positions, wrong_percent,           color='#e74c3c', label='Missed',             height=0.55, left=correct_percent+limitation_percent)

    for i in range(len(categories)):
        if correct_percent[i] > 8:
            axes.text(correct_percent[i]/2, i, f'{correct_percent[i]:.0f}%\n({int(correct[i])})',
                    ha='center', va='center', fontsize=8, color='white', fontweight='bold')
        if limitation_percent[i] > 8:
            axes.text(correct_percent[i] + limitation_percent[i]/2, i, f'{limitation_percent[i]:.0f}%\n({int(limitation[i])})',
                    ha='center', va='center', fontsize=8, color='white', fontweight='bold')
        if wrong_percent[i] > 8:
            axes.text(correct_percent[i]+limitation_percent[i] + wrong_percent[i]/2, i, f'{wrong_percent[i]:.0f}%\n({int(wrong[i])})',
                    ha='center', va='center', fontsize=8, color='white', fontweight='bold')
        axes.text(101, i, f'n={int(totals[i])}', va='center', fontsize=8, color='#555')

    axes.set_yticks(y_positions)
    axes.set_yticklabels([category.replace('_', ' ') for category in categories])
    axes.set_xlabel('Percentage of cases (%)')
    axes.set_xlim(0, 115)
    axes.set_title('Detection Coverage by Tamper Category (sorted by detection rate)')
    axes.xaxis.set_major_formatter(plt.FuncFormatter(lambda verdict, _: f'{int(verdict)}%'))
    axes.axvline(100, color='#ccc', linewidth=0.8, linestyle='--')
    axes.legend(loc='lower right')
    plt.tight_layout()
    out = out_dir / 'fig1_detection_coverage.jpg'
    plt.savefig(out, bbox_inches='tight', dpi=300)
    plt.close()
    print(f"[OK] {out}")


# fig2: every check x variant x opt level, one cell each

def plot_heatmap(rows: list[dict], out_dir: Path):
    row_keys = []
    seen = set()
    for row in rows:
        key = (row['binary'], row['label'], row['opt'])
        if key not in seen:
            seen.add(key)
            row_keys.append(key)

    column_keys   = VARIANTS
    status_map = {(row['binary'], row['label'], row['opt'], row['variant']): row['ok'] for row in rows}
    row_count, column_count = len(row_keys), len(column_keys)

    COLOR_MAP = {
        'Y': np.array([46,  204, 113]) / 255,
        '~': np.array([243, 156,  18]) / 255,
        'N': np.array([231,  76,  60]) / 255,
        '?': np.array([149, 165, 166]) / 255,
        '-': np.array([220, 220, 220]) / 255,
    }
    TEXT_COLOR = {'Y': 'white', '~': 'white', 'N': 'white', '?': '#666', '-': '#aaa'}

    image = np.ones((row_count, column_count, 3))
    for i, result_key in enumerate(row_keys):
        for j, variant in enumerate(column_keys):
            ok = status_map.get((*result_key, variant), '-')
            image[i, j] = COLOR_MAP.get(ok, COLOR_MAP['-'])

    figure, axes = plt.subplots(figsize=(16, max(4, row_count * 0.42 + 2)))
    axes.imshow(image, aspect='auto', interpolation='nearest')

    for i, result_key in enumerate(row_keys):
        for j, variant in enumerate(column_keys):
            ok = status_map.get((*result_key, variant), '-')
            if ok != '-':
                axes.text(j, i, ok, ha='center', va='center',
                        fontsize=9, color=TEXT_COLOR.get(ok, 'black'), fontweight='bold')

    axes.set_xticks(range(column_count))
    axes.set_xticklabels([variant_name.replace('_', '\n') for variant_name in column_keys], fontsize=8)
    axes.set_yticks(range(row_count))
    axes.set_yticklabels([f"{binary}/{label}/{opt}" for binary, label, opt in row_keys], fontsize=7)
    axes.set_title('Detection Heatmap: All Checks x Variants x Opt Levels', pad=12)

    axes.set_xticks(np.arange(-0.5, column_count, 1), minor=True)
    axes.set_yticks(np.arange(-0.5, row_count, 1), minor=True)
    axes.grid(which='minor', color='white', linewidth=1.5)
    axes.tick_params(which='minor', bottom=False, left=False)
    axes.grid(False)

    patches = [mpatches.Patch(color=COLOR_MAP[outcome_key], label=label) for outcome_key, label in [
        ('Y','Detected'), ('~','Known limitation'), ('N','Missed'), ('-','Not produced')]]
    axes.legend(handles=patches, bbox_to_anchor=(1.01, 1), loc='upper left', fontsize=9)

    plt.tight_layout()
    out = out_dir / 'fig2_heatmap.jpg'
    plt.savefig(out, bbox_inches='tight', dpi=300)
    plt.close()
    print(f"[OK] {out}")


# fig3: which verdict each tampered variant produced

def plot_axis_contribution(rows: list[dict], out_dir: Path):
    tampered = [row for row in rows if row['variant'] != 'unmodified']
    variant_verdicts = defaultdict(Counter)
    for row in tampered:
        variant_verdicts[row['variant']][row['got']] += 1

    variants = [variant_name for variant_name in VARIANTS if variant_name != 'unmodified' and variant_name in variant_verdicts]
    verdict_list = [variant_name for variant_name in VERDICTS if any(
        variant_verdicts[var].get(variant_name, 0) > 0 for var in variants)]

    figure, axes = plt.subplots(figsize=(13, 6))
    x_positions = np.arange(len(variants))
    bottoms = np.zeros(len(variants))

    for verdict in verdict_list:
        counts = np.array([variant_verdicts[var].get(verdict, 0) for var in variants])
        bars   = axes.bar(x_positions, counts, bottom=bottoms,
                        color=VERDICT_COLORS.get(verdict, '#95a5a6'),
                        label=verdict.replace('_', ' '), width=0.6)
        for bar, count in zip(bars, counts):
            if count > 0:
                axes.text(bar.get_x() + bar.get_width()/2,
                        bar.get_y() + bar.get_height()/2,
                        str(int(count)), ha='center', va='center',
                        fontsize=7.5, color='white', fontweight='bold')
        bottoms += counts

    axes.set_xticks(x_positions)
    axes.set_xticklabels([variant_name.replace('_', '\n') for variant_name in variants], fontsize=8)
    axes.set_ylabel('Count')
    axes.set_title('Verdict Distribution per Tamper Variant')
    axes.legend(bbox_to_anchor=(1.01, 1), loc='upper left', fontsize=8)
    axes.yaxis.set_major_locator(plt.MaxNLocator(integer=True))
    plt.tight_layout()
    out = out_dir / 'fig3_verdict_distribution.jpg'
    plt.savefig(out, bbox_inches='tight', dpi=300)
    plt.close()
    print(f"[OK] {out}")


# fig4: detected vs known limitation vs missed, across all variants

def plot_limitations_breakdown(rows: list[dict], out_dir: Path):
    tampered = [row for row in rows if row['variant'] != 'unmodified']
    labels = ['Detected', 'Known limitation', 'Missed']
    keys   = ['Y', '~', 'N']
    colors = ['#2ecc71', '#f39c12', '#e74c3c']
    counts = [sum(1 for row in tampered if row['ok'] == outcome_key) for outcome_key in keys]
    total  = sum(counts)

    figure, axes = plt.subplots(figsize=(8, 3.5))
    y_positions    = np.arange(len(labels))
    bars = axes.barh(y_positions, counts, color=colors, height=0.5)
    for bar, count in zip(bars, counts):
        percent = count / total * 100 if total else 0
        axes.text(bar.get_width() + 0.3, bar.get_y() + bar.get_height()/2,
                f'{count}  ({percent:.1f}%)', va='center', fontsize=10)
    axes.set_yticks(y_positions)
    axes.set_yticklabels(labels)
    axes.set_xlabel('Number of checks')
    axes.set_title(f'Detection Outcome Breakdown  (n={total} tampered variants)')
    axes.set_xlim(0, max(counts) * 1.3 + 1)
    axes.spines['left'].set_visible(False)
    axes.tick_params(left=False)
    plt.tight_layout()
    out = out_dir / 'fig4_outcome_breakdown.jpg'
    plt.savefig(out, bbox_inches='tight', dpi=300)
    plt.close()
    print(f"[OK] {out}")


# fig5: detection rate for stack checks against heap checks

def plot_stack_vs_heap(rows: list[dict], out_dir: Path):
    def is_heap(label: str) -> bool:
        return 'vector' in label.lower() or 'vec' in label.lower()

    tampered   = [row for row in rows if row['variant'] != 'unmodified']
    stack_rows = [row for row in tampered if not is_heap(row['label'])]
    heap_rows  = [row for row in tampered if is_heap(row['label'])]

    if not heap_rows:
        print("[SKIP] fig5 - no heap checks found"); return

    variants = [variant_name for variant_name in VARIANTS if variant_name != 'unmodified']

    def detection_rate(subset, variant):
        v_rows = [row for row in subset if row['variant'] == variant]
        if not v_rows:
            return None
        detected = sum(1 for row in v_rows if row['ok'] in ('Y', '~'))
        return detected / len(v_rows) * 100

    x_positions = np.arange(len(variants))
    stack_rates = [detection_rate(stack_rows, variant_name) for variant_name in variants]
    heap_rates  = [detection_rate(heap_rows,  variant_name) for variant_name in variants]

    figure, axes = plt.subplots(figsize=(13, 5))

    def plot_series(rates, label, color, marker):
        x_points = [x_positions[i] for i, rate in enumerate(rates) if rate is not None]
        y_points = [rate     for rate in rates               if rate is not None]
        axes.plot(x_points, y_points, color=color, marker=marker, markersize=8,
                linewidth=2, label=label, zorder=3)
        for x_point, y_point in zip(x_points, y_points):
            axes.text(x_point, y_point + 3, f'{y_point:.0f}%', ha='center', fontsize=8, color=color)

    plot_series(stack_rates, 'Stack checks', '#2980b9', 'o')
    plot_series(heap_rates,  'Heap checks',  '#e67e22', 's')
    axes.axhline(100, color='#27ae60', linewidth=1, linestyle='--', alpha=0.5,
               label='100% detection')
    axes.set_xticks(x_positions)
    axes.set_xticklabels([variant_name.replace('_', '\n') for variant_name in variants], fontsize=8)
    axes.set_ylabel('Detection rate (%)')
    axes.set_ylim(-5, 120)
    axes.set_title('Stack vs Heap: Detection Rate per Variant')
    axes.legend(fontsize=9)
    plt.tight_layout()
    out = out_dir / 'fig5_stack_vs_heap.jpg'
    plt.savefig(out, bbox_inches='tight', dpi=300)
    plt.close()
    print(f"[OK] {out}")


# fig6: detection rate per optimization level

def plot_opt_level_comparison(rows: list[dict], out_dir: Path):
    opt_levels = sorted(set(row['opt'] for row in rows))
    if len(opt_levels) < 2:
        print("[SKIP] fig6 - only one opt level"); return

    tampered = [row for row in rows if row['variant'] != 'unmodified']
    correct    = np.array([sum(1 for row in tampered if row['opt']==opt and row['ok']=='Y') for opt in opt_levels], dtype=float)
    limitation = np.array([sum(1 for row in tampered if row['opt']==opt and row['ok']=='~') for opt in opt_levels], dtype=float)
    wrong      = np.array([sum(1 for row in tampered if row['opt']==opt and row['ok']=='N') for opt in opt_levels], dtype=float)
    totals     = np.maximum(correct + limitation + wrong, 1)

    correct_percent = correct    / totals * 100
    limitation_percent = limitation / totals * 100
    wrong_percent = wrong      / totals * 100

    x_positions   = np.arange(len(opt_levels))
    figure, axes = plt.subplots(figsize=(9, 6))

    axes.bar(x_positions, correct_percent,    color='#2ecc71', label='Detected',         width=0.5)
    axes.bar(x_positions, limitation_percent,    color='#f39c12', label='Known limitation',  width=0.5, bottom=correct_percent)
    axes.bar(x_positions, wrong_percent,    color='#e74c3c', label='Missed',            width=0.5, bottom=correct_percent+limitation_percent)

    for i in range(len(opt_levels)):
        # labels inside each segment
        if correct_percent[i] > 5:
            axes.text(x_positions[i], correct_percent[i]/2,
                    f'{correct_percent[i]:.1f}%\n({int(correct[i])})',
                    ha='center', va='center', fontsize=9,
                    color='white', fontweight='bold')
        if limitation_percent[i] > 5:
            axes.text(x_positions[i], correct_percent[i] + limitation_percent[i]/2,
                    f'{limitation_percent[i]:.1f}%\n({int(limitation[i])})',
                    ha='center', va='center', fontsize=9,
                    color='white', fontweight='bold')
        if wrong_percent[i] > 5:
            axes.text(x_positions[i], correct_percent[i] + limitation_percent[i] + wrong_percent[i]/2,
                    f'{wrong_percent[i]:.1f}%\n({int(wrong[i])})',
                    ha='center', va='center', fontsize=9,
                    color='white', fontweight='bold')
        # overall detection rate + n above bar
        detected_rate = correct_percent[i] + limitation_percent[i]
        axes.text(x_positions[i], 101.5,
                f'{detected_rate:.1f}% detected\nn={int(totals[i])}',
                ha='center', va='bottom', fontsize=8.5, color='#333')

    axes.set_xticks(x_positions)
    axes.set_xticklabels(opt_levels, fontsize=11)
    axes.set_ylabel('Percentage (%)')
    axes.set_ylim(0, 118)
    axes.set_title('Detection Rate by Optimization Level')
    axes.legend(loc='lower right')
    axes.yaxis.set_major_formatter(plt.FuncFormatter(lambda tick_value, _: f'{int(tick_value)}%'))
    axes.axhline(100, color='#ccc', linewidth=0.8, linestyle='--')
    plt.tight_layout()
    out = out_dir / 'fig6_opt_level_comparison.jpg'
    plt.savefig(out, bbox_inches='tight', dpi=300)
    plt.close()
    print(f"[OK] {out}")


# fig7: detection rate by binary type - toys, pocs, real-world tools

def plot_success_by_binary_type(rows: list[dict], out_dir: Path):
    # toys are toy0..toy4 and toy-*; the real-world ones are sk, dust, fblog, runiq,
    # xsv and ssurl; everything else counts as a poc.
    GITHUB_TOOLS = {'sk', 'dust', 'fblog', 'runiq', 'xsv', 'ssurl'}
    
    def categorize_binary(binary: str) -> str:
        if any(binary.startswith(prefix) for prefix in ['toy0', 'toy1', 'toy2', 'toy3', 'toy4', 'toy-']):
            return 'Toys'
        elif binary in GITHUB_TOOLS:
            return 'GitHub (Real-world)'
        else:
            return 'PoCs'
    
    tampered = [row for row in rows if row['variant'] != 'unmodified']
    
    # group by category
    by_category = defaultdict(list)
    for row in tampered:
        binary_category = categorize_binary(row['binary'])
        by_category[binary_category].append(row)
    
    categories = ['Toys', 'PoCs', 'GitHub (Real-world)']
    categories = [category for category in categories if category in by_category]
    
    if len(categories) < 2:
        print("[SKIP] fig7 - need multiple binary types"); return
    
    correct    = np.array([sum(1 for row in by_category[category] if row['ok'] == 'Y') for category in categories], dtype=float)
    limitation = np.array([sum(1 for row in by_category[category] if row['ok'] == '~') for category in categories], dtype=float)
    wrong      = np.array([sum(1 for row in by_category[category] if row['ok'] == 'N') for category in categories], dtype=float)
    totals     = np.maximum(correct + limitation + wrong, 1)
    
    correct_percent = correct    / totals * 100
    limitation_percent = limitation / totals * 100
    wrong_percent = wrong      / totals * 100
    
    x_positions   = np.arange(len(categories))
    figure, axes = plt.subplots(figsize=(10, 6))
    
    axes.bar(x_positions, correct_percent,    color='#2ecc71', label='Detected',         width=0.5)
    axes.bar(x_positions, limitation_percent,    color='#f39c12', label='Known limitation',  width=0.5, bottom=correct_percent)
    axes.bar(x_positions, wrong_percent,    color='#e74c3c', label='Missed',            width=0.5, bottom=correct_percent+limitation_percent)
    
    for i in range(len(categories)):
        # labels inside each segment
        if correct_percent[i] > 5:
            axes.text(x_positions[i], correct_percent[i]/2,
                    f'{correct_percent[i]:.1f}%\n({int(correct[i])})',
                    ha='center', va='center', fontsize=10,
                    color='white', fontweight='bold')
        if limitation_percent[i] > 5:
            axes.text(x_positions[i], correct_percent[i] + limitation_percent[i]/2,
                    f'{limitation_percent[i]:.1f}%\n({int(limitation[i])})',
                    ha='center', va='center', fontsize=10,
                    color='white', fontweight='bold')
        if wrong_percent[i] > 5:
            axes.text(x_positions[i], correct_percent[i] + limitation_percent[i] + wrong_percent[i]/2,
                    f'{wrong_percent[i]:.1f}%\n({int(wrong[i])})',
                    ha='center', va='center', fontsize=10,
                    color='white', fontweight='bold')
        # overall detection rate + n above bar
        detected_rate = correct_percent[i] + limitation_percent[i]
        axes.text(x_positions[i], 101.5,
                f'{detected_rate:.1f}%\nn={int(totals[i])}',
                ha='center', va='bottom', fontsize=9, color='#333', fontweight='bold')
    
    axes.set_xticks(x_positions)
    axes.set_xticklabels(categories, fontsize=12)
    axes.set_ylabel('Percentage (%)', fontsize=11)
    axes.set_ylim(0, 118)
    axes.set_title('Detection Rate by Binary Type', fontsize=13, fontweight='bold')
    axes.legend(loc='lower right', fontsize=10)
    axes.yaxis.set_major_formatter(plt.FuncFormatter(lambda tick_value, _: f'{int(tick_value)}%'))
    axes.axhline(100, color='#ccc', linewidth=0.8, linestyle='--')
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