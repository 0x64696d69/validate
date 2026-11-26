# VALIDATE

Detects post-compilation patching of Rust bounds checks in stripped, possibly optimized, binaries.

- The pattern database locates `panic_bounds_check` chains (extensible to other rustc versions/ compilation profiles). 

- The patcher then produces up to nine adversarial variants of a binary, still runnable yet with their checks slightly altered. 

- The checker evaluates seven axes and reports whether each variant still maintains the safety properties that are expected of a safe check.

Code for [Validating Rust Check Safety Using Binary Analysis](https://resolver.tudelft.nl/uuid:12c52efe-98cf-401f-983a-f8b4e32a9389)
(TU Delft, 2026).

## Pipeline stages

| # | Stage | Script | Produces |
|---|---|---|---|
| 1 | Discover candidate checks | `discover_checks.sh` (real binaries) or `run_all_opts.sh` + `confirm_checks.py` (PoCs) | confirmed `cmp_va` addresses |
| 2 | Build the input table | `generate_input_files.py`, `generate_github_input_files.py` | `inputs/inp_<opt>.txt` |
| 3 | Verify the table (advisory) | `verify_addresses.py`, `verify_caves.py`, `check_disasm.py`, `scan_for_matching_checks.py` | stdout reports |
| 4 | Run capture -> patch -> check -> aggregate | `run_pipeline.sh` | `results_<ts>/.../*.json` |
| 5 | Evaluate | `evaluate*.py`, `aggregate.py`, `plot_results.py`, `analyze_timing_scaling.py` | tables, figures, rates |

## Requirements

- Linux, x86-64 ELF - `run_pipeline.sh` uses GNU `stat`, `bc`, and `timeout`
- Python 3 with `capstone`, `numpy`, `r2pipe`, `matplotlib` (pinned in `requirements.txt`)
- radare2 on `PATH`
- DynamoRIO (`drrun` plus a `cmake` config directory)
- `patterns.json`, and the unstripped binaries the addresses were derived from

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
