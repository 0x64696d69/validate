"""
analyze_timing_scaling.py - does validation time scale with binary size?

fits time ~ size^k by log-log regression over axis_checker_timing_*.tsv, and
compares a few candidate forms against each other. numbers only, no plots.

    python3 analyze_timing_scaling.py <timing_tsv> [<timing_tsv2> ...]
"""

import sys
import csv
import math
import numpy as np

def r_squared_from_residuals(y_actual, y_pred):
    mean_y = sum(y_actual) / len(y_actual)
    ss_res = sum((y - yp) ** 2 for y, yp in zip(y_actual, y_pred))
    ss_tot = sum((y - mean_y) ** 2 for y in y_actual)
    return 1 - (ss_res / ss_tot) if ss_tot != 0 else float("nan")


def fit_all_models(rows):
    """
    fit several candidate forms and compare them on one footing: every r^2 is
    measured predicting raw time, not log time, so a log-space fit isn't flattered
    against a linear one.
    """
    sizes = np.array([r[0] for r in rows], dtype=float)
    times = np.array([r[1] for r in rows], dtype=float)
    log_sizes = np.log(sizes)
    log_times = np.log(times)

    results = {}

    # 1. Linear: time = a + b*size
    b, a = np.polyfit(sizes, times, 1)
    pred = a + b * sizes
    results["linear"] = ((a, b), r_squared_from_residuals(times, pred),
                          f"time = {a:.4f} + {b:.3e}*size")

    # 2. Logarithmic: time = a + b*ln(size)
    b, a = np.polyfit(log_sizes, times, 1)
    pred = a + b * log_sizes
    results["logarithmic"] = ((a, b), r_squared_from_residuals(times, pred),
                               f"time = {a:.4f} + {b:.4f}*ln(size)")

    # 3. Power: time = e^a * size^b, fitted in log-log space but scored in raw time
    b, a = np.polyfit(log_sizes, log_times, 1)
    pred = np.exp(a) * sizes ** b
    results["power"] = ((math.exp(a), b), r_squared_from_residuals(times, pred),
                         f"time = {math.exp(a):.4f} * size^{b:.4f}")

    # 4. Exponential: time = e^a * e^(b*size)
    b, a = np.polyfit(sizes, log_times, 1)
    pred = np.exp(a) * np.exp(b * sizes)
    results["exponential"] = ((math.exp(a), b), r_squared_from_residuals(times, pred),
                               f"time = {math.exp(a):.4f} * e^({b:.3e}*size)")

    # 5. Quadratic: time = a + b*size + c*size^2
    c, b, a = np.polyfit(sizes, times, 2)
    pred = a + b * sizes + c * sizes ** 2
    results["quadratic"] = ((a, b, c), r_squared_from_residuals(times, pred),
                             f"time = {a:.4f} + {b:.3e}*size + {c:.3e}*size^2")

    return results


def print_model_comparison(rows, label):
    models = fit_all_models(rows)
    print(f"  --- Candidate model comparison ({label}, n={len(rows)}) ---")
    ranked = sorted(models.items(), key=lambda kv: -kv[1][1])
    for name, (params, r2, formula) in ranked:
        marker = " <-- best fit" if name == ranked[0][0] else ""
        print(f"    {name:<12} R^2={r2:.4f}   {formula}{marker}")
    print()


def load_rows(paths):
    rows = []
    for path in paths:
        with open(path) as f:
            reader = csv.DictReader(f, delimiter="\t")
            for r in reader:
                try:
                    size = float(r["binary_size_bytes"])
                    seconds = float(r["seconds"])
                    opt = r.get("opt_level", "?")
                except (ValueError, KeyError):
                    continue
                if size > 0 and seconds > 0:
                    rows.append((size, seconds, opt))
    return rows


def log_log_regression(rows):
    """fit log(time) = k*log(size) + b. k near 1 is linear, above it superlinear."""
    xs = [math.log(r[0]) for r in rows]
    ys = [math.log(r[1]) for r in rows]
    n = len(xs)
    mean_x = sum(xs) / n
    mean_y = sum(ys) / n

    num = sum((x - mean_x) * (y - mean_y) for x, y in zip(xs, ys))
    den = sum((x - mean_x) ** 2 for x in xs)
    k = num / den if den != 0 else float("nan")
    b = mean_y - k * mean_x

    y_pred = [k * x + b for x in xs]
    ss_res = sum((y - yp) ** 2 for y, yp in zip(ys, y_pred))
    ss_tot = sum((y - mean_y) ** 2 for y in ys)
    r_squared = 1 - (ss_res / ss_tot) if ss_tot != 0 else float("nan")

    return k, b, r_squared


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        sys.exit(1)

    rows = load_rows(sys.argv[1:])
    if len(rows) < 3:
        print(f"[ERROR] only {len(rows)} valid (size, time) pairs found, need at least 3")
        sys.exit(1)

    sizes = [r[0] for r in rows]
    times = [r[1] for r in rows]

    print(f"n = {len(rows)} runs")
    print(f"binary size range: {min(sizes):,.0f} - {max(sizes):,.0f} bytes")
    print(f"validation time range: {min(times):.4f} - {max(times):.4f} s")
    print(f"mean validation time: {sum(times)/len(times):.4f} s")
    print()

    # o0..o3 are different binaries with different sizes, not one size with
    # different content - worth stating, so the pooled fit isn't read as a
    # same-size comparison across opt levels.
    by_opt = {}
    for size, seconds, opt in rows:
        by_opt.setdefault(opt, []).append((size, seconds))

    print("=== Size and timing by optimization level ===")
    for opt in sorted(by_opt.keys()):
        opt_rows = by_opt[opt]
        opt_sizes = [s for s, _ in opt_rows]
        opt_times = [t for _, t in opt_rows]
        print(f"  {opt}: n={len(opt_rows)}  "
              f"size=[{min(opt_sizes):,.0f}, {max(opt_sizes):,.0f}] bytes  "
              f"time=[{min(opt_times):.4f}, {max(opt_times):.4f}] s  "
              f"mean_time={sum(opt_times)/len(opt_times):.4f} s")
    print()

    k, b, r2 = log_log_regression(rows)
    print(f"=== Global fit (all opt levels pooled) ===")
    print(f"time ~ size^{k:.3f}  (R^2 = {r2:.3f})")
    print()

    print("=== Per-opt-level fits (checks whether the relationship is ")
    print("    consistent across opt levels, or confounded by something ")
    print("    opt-level-specific beyond size alone) ===")
    for opt in sorted(by_opt.keys()):
        opt_rows_full = [(s, t, opt) for s, t in by_opt[opt]]
        if len(opt_rows_full) < 3:
            print(f"  {opt}: not enough data points (n={len(opt_rows_full)}) to fit")
            continue
        k_opt, b_opt, r2_opt = log_log_regression(opt_rows_full)
        print(f"  {opt}: time ~ size^{k_opt:.3f}  (R^2 = {r2_opt:.3f}, n={len(opt_rows_full)})")
    print()

    if k < 0.85:
        verdict = "SUBLINEAR"
    elif k <= 1.15:
        verdict = "approximately LINEAR"
    else:
        verdict = "SUPERLINEAR"
    print(f"Interpretation: validation time scales {verdict} with binary size "
          f"(global exponent {k:.2f}).")
    print()

    print("=== Candidate functional form comparison ===")
    print("(R^2 computed in raw time-space for all models, so they're directly comparable)")
    print()
    print_model_comparison(rows, "global, all opt levels pooled")
    for opt in sorted(by_opt.keys()):
        opt_rows_full = [(s, t, opt) for s, t in by_opt[opt]]
        if len(opt_rows_full) < 5:
            continue
        print_model_comparison(opt_rows_full, opt)


if __name__ == "__main__":
    main()