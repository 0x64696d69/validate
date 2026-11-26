#!/bin/bash
# discovery across opt levels. runs dr_script.sh plus confirm_checks.py for one
# binary at all four stripped levels, with the same index, bound and argument --
# it is the same logical check even though the addresses differ.
#
#   ./run_all_opts.sh <binary_name> <target_index> <target_bound> [binary_args...]
#   ./run_all_opts.sh <binary_name> <target_index> <target_bound> --stdin <value>
#
# env: TARGET_ROOT, PATTERNS_JSON, DR_CLIENT_DIR, GREENLIGHT_DIR

set -o pipefail

BINARY_NAME="$1"
TARGET_INDEX="$2"
TARGET_BOUND="$3"
shift 3

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
GREENLIGHT_DIR="${GREENLIGHT_DIR:-$SCRIPT_DIR}"
TARGET_ROOT="${TARGET_ROOT:-$SCRIPT_DIR/../binaries}"
PATTERNS_JSON="${PATTERNS_JSON:-$SCRIPT_DIR/../patterns.json}"
DR_CLIENT_DIR="${DR_CLIENT_DIR:-$SCRIPT_DIR/../dr_client}"
HITS_LOG="$DR_CLIENT_DIR/reg77_hits.log"

if [[ -z "$BINARY_NAME" || -z "$TARGET_INDEX" || -z "$TARGET_BOUND" ]]; then
    echo "Usage: $0 <binary_name> <target_index> <target_bound> [binary_args...]" >&2
    echo "       $0 <binary_name> <target_index> <target_bound> --stdin <value>" >&2
    exit 1
fi

STDIN_VALUE=""
if [[ "$1" == "--stdin" ]]; then
    STDIN_VALUE="$2"
    shift 2
fi

OPT_LEVELS=(o0stripped o1stripped o2stripped o3stripped)
declare -A SUMMARY

for OPT in "${OPT_LEVELS[@]}"; do
    echo "========================================"
    echo "=== $BINARY_NAME / $OPT ==="
    echo "========================================"

    BINARY_PATH="$TARGET_ROOT/$BINARY_NAME/$OPT/$BINARY_NAME"
    if [[ ! -x "$BINARY_PATH" ]]; then
        # same rule as run_pipeline.sh: first executable in <crate>/<opt>/ wins
        BINARY_PATH=$(find "$TARGET_ROOT/$BINARY_NAME/$OPT" -maxdepth 1 -type f -executable 2>/dev/null | sort | head -1)
    fi
    if [[ ! -x "$BINARY_PATH" ]]; then
        echo "[SKIP] not found / not executable: $BINARY_PATH"
        SUMMARY["$OPT"]="MISSING"
        echo ""
        continue
    fi

    echo "[1/2] dr_script.sh (target_index=$TARGET_INDEX target_bound=$TARGET_BOUND)"
    if [[ -n "$STDIN_VALUE" ]]; then
        echo "$STDIN_VALUE" | "$GREENLIGHT_DIR/dr_script.sh" "$BINARY_PATH" "$TARGET_INDEX" "$TARGET_BOUND"
    else
        "$GREENLIGHT_DIR/dr_script.sh" "$BINARY_PATH" "$TARGET_INDEX" "$TARGET_BOUND" "$@"
    fi

    if [[ ! -f "$HITS_LOG" ]]; then
        echo "[ERROR] $HITS_LOG not found after dr_script.sh ran."
        SUMMARY["$OPT"]="NO_LOG"
        echo ""
        continue
    fi

    echo ""
    echo "[2/2] confirm_checks.py"
    CONFIRM_OUT=$(python3 "$GREENLIGHT_DIR/confirm_checks.py" "$BINARY_PATH" "$HITS_LOG" "$PATTERNS_JSON" 2>&1)
    echo "$CONFIRM_OUT"

    N_CONFIRMED=$(echo "$CONFIRM_OUT" | grep -oP '\d+(?=/\d+ hit\(s\) confirmed)')
    N_TOTAL=$(echo "$CONFIRM_OUT"      | grep -oP '(?<=/)\d+(?= hit\(s\) confirmed)')
    if [[ -n "$N_CONFIRMED" ]]; then
        SUMMARY["$OPT"]="$N_CONFIRMED/$N_TOTAL confirmed"
    else
        SUMMARY["$OPT"]="parse failed - see output above"
    fi

    echo ""
done

echo "========================================"
echo "=== SUMMARY: $BINARY_NAME ==="
echo "========================================"
for OPT in "${OPT_LEVELS[@]}"; do
    printf "%-14s %s\n" "$OPT" "${SUMMARY[$OPT]:-N/A}"
done