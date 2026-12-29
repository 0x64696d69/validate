# Building the input tables

These scripts choose which bounds checks the validator is evaluated on. They produced
`code/input_tables_validator/` in the `validating_rust_binaries` repo (288 rows, Rust 1.97.1
subset). Rerunning them on those binaries reproduces those tables byte for byte.

| Script | Reads | Writes |
|---|---|---|
| `generate_gt.py` | ground truth `all_pairs.json` + unstripped binary | `verified_ground_truth/<crate>_<opt>_verified.json`: only `panic_bounds_check` sites whose address disassembles to a `cmp`/`test` |
| `generate_input.py` | `verified_ground_truth/` | `input_tables_new/<crate>.tsv`: at most 2 checks per (crate, opt level, operand form: reg_reg, reg_imm, mem_reg, mem_imm), deduplicated across crates by address and by instruction bytes; `access_va` from `find_checks.find_real_access` |
| `fix_funky.py` | `input_tables_new/`, `verified_ground_truth/` | edits `input_tables_new/` in place: a row whose access does not use the checked register is replaced by another verified check of the same form |
| `find_checks.py` | | helpers for the three scripts (a newer version than `code/find_checks.py`, which the other tools use) |
| `make_tables.sh` | | runs the three in order |

Each binary used is the first ELF file alphabetically in its `<crate>/<opt>/` folder, the same
rule `run_pipeline.sh` uses.

## Layout

The scripts expect `<base>/unstripped_binaries/delft/<crate>/<opt>/` and
`<base>/ground_truth_results/delft/delft_<crate>_<opt>/<binary>/all_pairs.json`. For another
build, link it into that layout rather than editing the scripts. For example, the Rust 1.90
corpus copies of the subset crates in `validating_rust_binaries`:

```bash
REPO=/path/to/validating_rust_binaries/code
BASE=/path/to/tables
mkdir -p $BASE/unstripped_binaries/delft $BASE/ground_truth_results/delft
for c in async_task blocking futures_timer headers hostname lru_slab once_cell_polyfill \
         option_ext owo_colors pathdiff scoped_tls simdutf8 terminal_size utf16_iter write16; do
  ln -s $REPO/unstripped_binaries/evaluated_crates/$c $BASE/unstripped_binaries/delft/$c
  for o in o0 o1 o2 o3; do
    ln -s $REPO/ground_truth_results/evaluated_crates/evaluated_crates_${c}_$o \
          $BASE/ground_truth_results/delft/delft_${c}_$o
  done
done
./make_tables.sh $BASE          # 220 rows for this build
```

Addresses are only valid for the exact build they were computed on. Stripping does not move
code, so tables made from unstripped binaries are valid for their stripped copies; a rebuild
(another compiler version or flags) needs new tables.

The sampling deduplicates across every crate in one run, with earlier crates (alphabetically)
claiming shared code. Run it once over exactly the set being evaluated.
