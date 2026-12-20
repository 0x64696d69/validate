#!/bin/bash
# the whole tampering evaluation for a set of checks, inside the container:
# (convert) -> (strip) -> run_pipeline.sh per crate -> one results CSV.
# run_eval.sh at the repository root calls this through docker; it can also be
# run directly where the tools are installed.
#
#   ./eval_all.sh --binaries DIR --checks PATH --out DIR [options]
#
#   --binaries DIR     binaries as <crate>/<opt>/<file>
#   --checks PATH      a .csv list of checks (crate, opt, binary, cmp_va), or a
#                      folder of run_pipeline tables (<crate>.tsv)
#   --out DIR          everything is written here; rerunning resumes
#   --strip            strip the binaries first (into DIR/stripped) and analyse
#                      the stripped copies
#   --crate NAME       only this crate (repeatable)
#   --patches a,b,c    only these variants (default: all)
#   --seed N           corrupt-method seed (default 0)
#   --no-dr            skip dynamorio, static analysis only
set -o pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"

BINARIES="" CHECKS="" OUT="" STRIP=0 SEED=0 NO_DR="" PATCHES="" CRATES=()
while [[ $# -gt 0 ]]; do
    case $1 in
        --binaries) BINARIES="$2"; shift 2 ;;
        --checks)   CHECKS="$2";   shift 2 ;;
        --out)      OUT="$2";      shift 2 ;;
        --strip)    STRIP=1;       shift 1 ;;
        --crate)    CRATES+=("$2"); shift 2 ;;
        --patches)  PATCHES="$2";  shift 2 ;;
        --seed)     SEED="$2";     shift 2 ;;
        --no-dr)    NO_DR="--no-dr"; shift 1 ;;
        -h|--help)  sed -n 2,21p "$0"; exit 0 ;;
        *) echo "unknown option: $1"; exit 1 ;;
    esac
done
[[ -z "$BINARIES" || -z "$CHECKS" || -z "$OUT" ]] && { sed -n 2,21p "$0"; exit 1; }
[ -d "$BINARIES" ] || { echo "[ERROR] no such folder: $BINARIES"; exit 1; }
[ -e "$CHECKS" ]   || { echo "[ERROR] no such file or folder: $CHECKS"; exit 1; }
mkdir -p "$OUT/logs"

# 1. tables
if [ -f "$CHECKS" ]; then
    echo "== converting $CHECKS into tables"
    python3 "$HERE/from_locator_csv.py" "$CHECKS" "$BINARIES" "$OUT/tables" || exit 1
    TABLES="$OUT/tables"
else
    TABLES="$CHECKS"
fi

# 2. stripped copies, same layout
BIN_DIR="$BINARIES"
if [ "$STRIP" = "1" ]; then
    echo "== stripping into $OUT/stripped"
    n=0
    while IFS= read -r -d '' f; do
        rel="${f#$BINARIES/}"
        dst="$OUT/stripped/$rel"
        if [ ! -f "$dst" ]; then
            mkdir -p "$(dirname "$dst")"
            strip --strip-all -o "$dst" "$f" 2>/dev/null || cp "$f" "$dst"
            chmod +x "$dst"
        fi
        n=$((n + 1))
    done < <(find "$BINARIES" -mindepth 3 -maxdepth 3 -type f -print0)
    echo "   $n binaries"
    BIN_DIR="$OUT/stripped"
fi
export BIN_BASE_DIR="$BIN_DIR"
export TARGET_ROOT="$BIN_DIR"
export OUT_DIR="$OUT/work/binaries"
export DR_LOG_DIR="$OUT/work/dr_logs"

# 3. the pipeline, one table at a time
mapfile -t TSVS < <(find "$TABLES" -maxdepth 1 -name '*.tsv' ! -name skipped.tsv | sort)
if [ ${#CRATES[@]} -gt 0 ]; then
    keep=()
    for t in "${TSVS[@]}"; do
        for c in "${CRATES[@]}"; do [ "$(basename "$t" .tsv)" = "$c" ] && keep+=("$t"); done
    done
    TSVS=("${keep[@]}")
fi
[ ${#TSVS[@]} -eq 0 ] && { echo "[ERROR] no tables to run in $TABLES"; exit 1; }

total=$(cat "${TSVS[@]}" | grep -vc '^binary')
echo "== running $total checks from ${#TSVS[@]} tables (binaries: $BIN_DIR)"
echo "   progress per crate: $OUT/logs/<crate>.log"
PATCH_ARGS=()
[ -n "$PATCHES" ] && PATCH_ARGS=(--patches "unmodified,$PATCHES")
cd "$HERE"
for t in "${TSVS[@]}"; do
    c="$(basename "$t" .tsv)"
    rows=$(grep -vc '^binary' "$t")
    printf '   %-22s %3d checks ... ' "$c" "$rows"
    start=$(date +%s)
    ./run_pipeline.sh "$t" "${PATTERNS_JSON:-$HERE/patterns.json}" \
        --results-dir "$OUT/results" --resume --clean-binaries --seed "$SEED" \
        $NO_DR "${PATCH_ARGS[@]}" >> "$OUT/logs/$c.log" 2>&1
    done_n=$(find "$OUT/results" -path "*/${c}_0x*" -name .done 2>/dev/null | wc -l)
    echo "done: $done_n/$rows ($(( $(date +%s) - start ))s)"
done

# 4. one CSV
echo "== collecting"
LOC_ARGS=()
[ -f "$CHECKS" ] && LOC_ARGS=(--locator-csv "$CHECKS")
python3 "$HERE/collect_results.py" "$OUT/results" --tables "$TABLES" \
    "${LOC_ARGS[@]}" --out "$OUT/validate_results.csv"
