# VALIDATE

Detects post-compilation patching of Rust bounds checks in stripped, possibly optimized, binaries.

- The pattern database locates `panic_bounds_check` chains (extensible to other rustc versions/ compilation profiles). 

- The patcher then produces up to nine adversarial variants of a binary, still runnable yet with their checks slightly altered. 

- The checker evaluates seven axes and reports whether each variant still maintains the safety properties that are expected of a safe check.

Code for [Validating Rust Check Safety Using Binary Analysis](https://resolver.tudelft.nl/uuid:12c52efe-98cf-401f-983a-f8b4e32a9389)
(TU Delft, 2026).

## Quick start: evaluate a set of checks

Needs Docker and nothing else. The first run builds the image (~15 minutes).

```bash
git clone https://github.com/0x64696d69/validate && cd validate

./run_eval.sh \
    --binaries ~/subset_1.90/unstripped \
    --checks   ~/validating_rust_binaries/code/results/subset_tampered.csv \
    --out      ~/validate_out \
    --strip
```

- `--binaries`: the binaries, laid out as `<crate>/<opt>/<file>` (stripped or not).
- `--checks`: either a CSV with the columns `crate, opt, binary, cmp_va` (any other columns are
  ignored, so the locator evaluation's `subset_tampered.csv` works as is), or a folder of
  input tables (`<crate>.tsv`, format below).
- `--strip`: analyse stripped copies made from `--binaries`. Stripping does not move code, so
  addresses taken from the unstripped build stay valid.
- Try one crate first with `--crate blocking`. Rerunning the same command resumes where it
  stopped. `./run_eval.sh --help` lists the other options.

What it does, per check: run the binary once under DynamoRIO to capture register state at the
check, analyse the unmodified binary, generate every applicable tampered copy with
`patcher.py`, and analyse each copy.

The result is `~/validate_out/validate_results.csv`, one row per (check, variant):

| column | meaning |
|---|---|
| `crate, opt, binary, cmp_va` | the check |
| `variant` / `locator_variant` | the tampering, in `patcher.py`'s and the locator evaluation's names (`jmp` = `uncond_jmp`, `wrong_bound` = `wrong_bound_0x10`, `wronger_bound` = `wrong_bound_0x50`) |
| `verdict`, `expected`, `correct` | the validator's verdict, the verdict that variant should get, and whether they match (`unmodified` should be `VALID`) |
| `failing_axes` | the axes that failed |
| `locator_recovered`, `detected_end_to_end` | with a CSV as `--checks`: the locator's `recovered` for the same copy, and whether locator and validator together caught it |

A per-variant summary is printed at the end. Also in `~/validate_out`: `tables/` (the input
tables made from the CSV, with `skipped.tsv` for checks that could not be converted),
`results/` (one JSON per check and variant, and `failed_checks.tsv` if any), `logs/` (one log
per crate).

### Input table format

One TSV per crate, one row per check:

```
binary    cmp_va   access_va  opt_level  binary_arg  binary_file
blocking  0x36e88  0x36e91    o0         -           blocking-ab88a92e179b2a70
```

`binary` is the crate; `access_va` the memory access the check protects; `binary_arg` the
program's arguments (`-` for none); `binary_file`, optional, the executable inside
`<crate>/<opt>/` (without it, the first ELF there alphabetically). `code/from_locator_csv.py`
makes these from a CSV of checks; `code/dataset/` holds the scripts that sampled the original
tables from the ground truth (see its README).

## Pipeline stages

| # | Stage | Script | Produces |
|---|---|---|---|
| 1 | Discover candidate checks | `discover_checks.sh` (real binaries) or `run_all_opts.sh` + `confirm_checks.py` (PoCs) | confirmed `cmp_va` addresses |
| 2 | Build the input table | `generate_input_files.py`, `generate_github_input_files.py` | `inputs/inp_<opt>.txt` |
| 3 | Verify the table (advisory) | `verify_addresses.py`, `verify_caves.py`, `check_disasm.py`, `scan_for_matching_checks.py` | stdout reports |
| 4 | Run capture -> patch -> check -> aggregate | `run_pipeline.sh` | `results_<ts>/.../*.json` |
| 4b | All of 4 for a set of checks, in Docker, into one CSV | `run_eval.sh` (`code/eval_all.sh`, `code/from_locator_csv.py`, `code/collect_results.py`) | `validate_results.csv` |
| 5 | Evaluate | `evaluate*.py`, `aggregate.py`, `plot_results.py`, `analyze_timing_scaling.py` | tables, figures, rates |

## Requirements

- Linux, x86-64 ELF - `run_pipeline.sh` uses GNU `stat`, `bc`, and `timeout`
- Python 3 with `capstone`, `numpy`, `r2pipe`, `matplotlib` (pinned in `requirements.txt`)
- radare2 on `PATH`
- DynamoRIO (`drrun` plus a `cmake` config directory)
- `patterns.json`, and the binaries (stripped or not) of the build the addresses were taken from
- With Docker, none of the above: `run_eval.sh` builds and uses the image

## Configuration

Paths are hardcoded defaults, overridable by environment: `BIN_BASE_DIR`, `DR_CLIENT_DIR`, `DRRUN`, `TARGET_ROOT`, `PATTERNS_JSON`, `OUT_DIR`, `RESULTS_DIR`, `DR_LOG_DIR`.

## Standalone tools

Each stage is ran individually.

```bash
# locate panic_bounds_check chains from the pattern database
python3 panic_locator.py <binary> <patterns.json>

# capture register and heap state at one cmp_va (address-based client)
./dr_script_addr.sh <binary> <cmp_va> [--stdin <value>]

# capture by matching index/bound values instead (value-based client)
./dr_script.sh <binary> <target_index> <target_bound> [args]

# generate variants only
python3 patcher.py <binary> <cmp_offset> <access_offset> \
    [--dr-log <log>] [--hit-index N] [--panic-offset 0x...] [--out-dir dir] [variant]

# analyse one binary at one file offset
echo 0x10205 > /tmp/inp.txt
python3 axis_checker.py <binary> /tmp/inp.txt <patterns.json> \
    [--dr-log <log>] [--hit-index N] [--out result.json]

```

`axis_checker.py` takes one file offset per line in its input file - not the five-column row. `run_pipeline.sh` writes that temporary file for each row; called directly, you must convert the VA to a file offset first.
