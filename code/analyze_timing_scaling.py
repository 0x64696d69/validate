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

def r_squared_from_residuals(y_actual, y_predicted):
    mean_y = sum(y_actual) / len(y_actual)
    residual_sum_of_squares = sum((y_value - y_fit) ** 2 for y_value, y_fit in zip(y_actual, y_predicted))
    total_sum_of_squares = sum((y_value - mean_y) ** 2 for y_value in y_actual)
    return 1 - (residual_sum_of_squares / total_sum_of_squares) if total_sum_of_squares != 0 else float("nan")


def fit_all_models(rows):
    # fit several candidate forms and compare them on one footing: every r^2 is
    # measured predicting raw time, not log time, so a log-space fit isn't flattered
    # against a linear one.
    sizes = np.array([row[0] for row in rows], dtype=float)
    times = np.array([row[1] for row in rows], dtype=float)
    log_sizes = np.log(sizes)
    log_times = np.log(times)

    results = {}

    # 1. linear: time = a + b*size
    linear_term, constant_term = np.polyfit(sizes, times, 1)
    predicted = constant_term + linear_term * sizes
    results["linear"] = ((constant_term, linear_term), r_squared_from_residuals(times, predicted),
                          f"time = {constant_term:.4f} + {linear_term:.3e}*size")

    # 2. logarithmic: time = a + b*ln(size)
    linear_term, constant_term = np.polyfit(log_sizes, times, 1)
    predicted = constant_term + linear_term * log_sizes
    results["logarithmic"] = ((constant_term, linear_term), r_squared_from_residuals(times, predicted),
                               f"time = {constant_term:.4f} + {linear_term:.4f}*ln(size)")

    # 3. power: time = e^a * size^b, fitted in log-log space but scored in raw time
    linear_term, constant_term = np.polyfit(log_sizes, log_times, 1)
    predicted = np.exp(constant_term) * sizes ** linear_term
    results["power"] = ((math.exp(constant_term), linear_term), r_squared_from_residuals(times, predicted),
                         f"time = {math.exp(constant_term):.4f} * size^{linear_term:.4f}")

    # 4. exponential: time = e^a * e^(b*size)
    linear_term, constant_term = np.polyfit(sizes, log_times, 1)
    predicted = np.exp(constant_term) * np.exp(linear_term * sizes)
    results["exponential"] = ((math.exp(constant_term), linear_term), r_squared_from_residuals(times, predicted),
                               f"time = {math.exp(constant_term):.4f} * e^({linear_term:.3e}*size)")

    # 5. quadratic: time = a + b*size + c*size^2
    quadratic_term, linear_term, constant_term = np.polyfit(sizes, times, 2)
    predicted = constant_term + linear_term * sizes + quadratic_term * sizes ** 2
    results["quadratic"] = ((constant_term, linear_term, quadratic_term), r_squared_from_residuals(times, predicted),
                             f"time = {constant_term:.4f} + {linear_term:.3e}*size + {quadratic_term:.3e}*size^2")

    return results


def print_model_comparison(rows, label):
    models = fit_all_models(rows)
    print(f"  --- Candidate model comparison ({label}, n={len(rows)}) ---")
    ranked = sorted(models.items(), key=lambda model_item: -model_item[1][1])
    for name, (params, r2, formula) in ranked:
        marker = " <-- best fit" if name == ranked[0][0] else ""
        print(f"    {name:<12} R^2={r2:.4f}   {formula}{marker}")
    print()


def load_rows(paths):
    rows = []
    for path in paths:
        with open(path) as handle:
            reader = csv.DictReader(handle, delimiter="\t")
            for row in reader:
                try:
                    size = float(row["binary_size_bytes"])
                    seconds = float(row["seconds"])
                    opt = row.get("opt_level", "?")
                except (ValueError, KeyError):
                    continue
                if size > 0 and seconds > 0:
                    rows.append((size, seconds, opt))
    return rows


def log_log_regression(rows):
    # fit log(time) = slope*log(size) + intercept. slope near 1 is linear, above it superlinear.
    x_values = [math.log(row[0]) for row in rows]
    y_values = [math.log(row[1]) for row in rows]
    sample_count = len(x_values)
    mean_x = sum(x_values) / sample_count
    mean_y = sum(y_values) / sample_count

    numerator = sum((x_value - mean_x) * (y_value - mean_y) for x_value, y_value in zip(x_values, y_values))
    denominator = sum((x_value - mean_x) ** 2 for x_value in x_values)
    slope = numerator / denominator if denominator != 0 else float("nan")
    intercept = mean_y - slope * mean_x

    y_predicted = [slope * x_value + intercept for x_value in x_values]
    residual_sum_of_squares = sum((y_value - y_fit) ** 2 for y_value, y_fit in zip(y_values, y_predicted))
    total_sum_of_squares = sum((y_value - mean_y) ** 2 for y_value in y_values)
    r_squared = 1 - (residual_sum_of_squares / total_sum_of_squares) if total_sum_of_squares != 0 else float("nan")

    return slope, intercept, r_squared


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        sys.exit(1)

    rows = load_rows(sys.argv[1:])
    if len(rows) < 3:
        print(f"[ERROR] only {len(rows)} valid (size, time) pairs found, need at least 3")
        sys.exit(1)

    sizes = [row[0] for row in rows]
    times = [row[1] for row in rows]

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
        opt_sizes = [opt_size for opt_size, _ in opt_rows]
        opt_times = [elapsed for _, elapsed in opt_rows]
        print(f"  {opt}: n={len(opt_rows)}  "
              f"size=[{min(opt_sizes):,.0f}, {max(opt_sizes):,.0f}] bytes  "
              f"time=[{min(opt_times):.4f}, {max(opt_times):.4f}] s  "
              f"mean_time={sum(opt_times)/len(opt_times):.4f} s")
    print()

    slope, intercept, r2 = log_log_regression(rows)
    print(f"=== Global fit (all opt levels pooled) ===")
    print(f"time ~ size^{slope:.3f}  (R^2 = {r2:.3f})")
    print()

    print("=== Per-opt-level fits (checks whether the relationship is ")
    print("    consistent across opt levels, or confounded by something ")
    print("    opt-level-specific beyond size alone) ===")
    for opt in sorted(by_opt.keys()):
        opt_rows_full = [(opt_size, elapsed, opt) for opt_size, elapsed in by_opt[opt]]
        if len(opt_rows_full) < 3:
            print(f"  {opt}: not enough data points (n={len(opt_rows_full)}) to fit")
            continue
        k_opt, b_opt, r2_opt = log_log_regression(opt_rows_full)
        print(f"  {opt}: time ~ size^{k_opt:.3f}  (R^2 = {r2_opt:.3f}, n={len(opt_rows_full)})")
    print()

    if slope < 0.85:
        verdict = "SUBLINEAR"
    elif slope <= 1.15:
        verdict = "approximately LINEAR"
    else:
        verdict = "SUPERLINEAR"
    print(f"Interpretation: validation time scales {verdict} with binary size "
          f"(global exponent {slope:.2f}).")
    print()

    print("=== Candidate functional form comparison ===")
    print("(R^2 computed in raw time-space for all models, so they're directly comparable)")
    print()
    print_model_comparison(rows, "global, all opt levels pooled")
    for opt in sorted(by_opt.keys()):
        opt_rows_full = [(opt_size, elapsed, opt) for opt_size, elapsed in by_opt[opt]]
        if len(opt_rows_full) < 5:
            continue
        print_model_comparison(opt_rows_full, opt)


if __name__ == "__main__":
    main()