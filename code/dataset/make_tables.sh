#!/bin/bash
# build the validator input tables for one set of binaries, in three steps:
#   generate_gt.py -> generate_input.py -> fix_funky.py
#
#   ./make_tables.sh <base_dir> [crate ...]
#
# base_dir must contain, for every crate to process:
#   unstripped_binaries/delft/<crate>/<opt>/<binary>
#   ground_truth_results/delft/delft_<crate>_<opt>/<binary>/all_pairs.json
# (the folder names are fixed by the scripts; see README.md for linking another
# build into this layout). the tables end up in <base_dir>/input_tables_new/.
#
# with crate names given, only those crates get tables. the selection is
# deduplicated across all crates in one run, so run it once over exactly the set
# being evaluated.
set -e
BASE="${1:?usage: make_tables.sh <base_dir> [crate ...]}"
shift
HERE="$(cd "$(dirname "$0")" && pwd)"

if [ ! -d "$BASE/unstripped_binaries/delft" ] || [ ! -d "$BASE/ground_truth_results/delft" ]; then
    echo "[ERROR] $BASE needs unstripped_binaries/delft/ and ground_truth_results/delft/"
    exit 1
fi
if [ -e "$BASE/input_tables_new" ]; then
    echo "[ERROR] $BASE/input_tables_new already exists; move it away first"
    exit 1
fi

if [ $# -gt 0 ]; then
    export CRATES="$(IFS=,; echo "$*")"
    echo "[INFO] crates: $CRATES"
fi

echo "== 1/3 generate_gt.py: verified panic_bounds_check sites"
python3 "$HERE/generate_gt.py" "$BASE" | tail -3
echo "== 2/3 generate_input.py: sample checks per crate/opt/form"
python3 "$HERE/generate_input.py" "$BASE" | grep -E "^Generated|^After|^Type distribution|^Written"
echo "== 3/3 fix_funky.py: replace rows whose access does not use the checked register"
python3 "$HERE/fix_funky.py" "$BASE" | grep -cE "\[SWAP\]" | sed 's/^/swapped rows: /'

echo
echo "rows: $(cat "$BASE"/input_tables_new/*.tsv | grep -vc '^binary')"
echo "tables in $BASE/input_tables_new/"
