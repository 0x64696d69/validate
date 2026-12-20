#!/bin/bash
# full pipeline for a checks file. every row gets: capture with the address-mode
# client, check the unmodified binary, generate the patch variants, check each
# variant, aggregate.
#
#   ./run_pipeline.sh <checks_file> <patterns_json> [options]
#
# checks_file is a tab-separated table, one row per check:
#
#   binary  cmp_va  access_va  opt_level  binary_arg  [binary_file]
#
# binary is the crate name. binary_file, optional, names the executable inside
# <bin_base_dir>/<crate>/<opt>/; without it (or with '-') the first elf there,
# alphabetically, is used.
#
# cmp_va is the label, so there is no separate label column. the hit index is
# not given either: it is resolved after the capture, by taking the last firing
# of cmp_va in that run's log.
#
#   --binary NAME       only rows for this binary
#   --results-dir DIR   where the json goes
#   --out-dir DIR       where patched binaries go
#   --patches a,b,c     only these variants
#   --bound-delta N     passed through to patcher.py
#   --seed N            passed through to patcher.py (corrupt method choice)
#   --no-dr             skip dynamorio, static analysis only
#   --resume            skip checks that already finished in --results-dir
#   --clean-binaries    delete each check's patched binaries once it is done

set -o pipefail

CHECKS_FILE=$1
PATTERNS=$2
shift 2

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
OUT_DIR="${OUT_DIR:-$SCRIPT_DIR/../out/binaries}"
export DR_CLIENT_DIR="${DR_CLIENT_DIR:-$SCRIPT_DIR/../dr_client}"
BIN_BASE_DIR="${BIN_BASE_DIR:-$SCRIPT_DIR/../binaries}"

# binaries are looked up under <bin_base_dir>/<crate>/<opt>/: the file the row
# names, else the first elf alphabetically. the addresses are only valid for the
# build they were derived from; stripping that build does not move them.
resolve_binary_path() {
    local crate_name="$1"
    local opt_level="$2"
    local binary_file="$3"
    python3 -c "
import os
bin_dir = '$BIN_BASE_DIR/$crate_name/$opt_level'
binary_file = '$binary_file'
if not os.path.isdir(bin_dir):
    print('FAIL')
    raise SystemExit
if binary_file and binary_file != '-':
    p = os.path.join(bin_dir, binary_file)
    print(p if os.path.isfile(p) else 'FAIL')
    raise SystemExit
candidates = []
for entry in sorted(os.listdir(bin_dir)):
    p = os.path.join(bin_dir, entry)
    if os.path.isfile(p) and os.access(p, os.X_OK):
        try:
            with open(p, 'rb') as f:
                if f.read(4) == b'\x7fELF':
                    candidates.append(p)
        except OSError:
            continue
print(candidates[0] if candidates else 'FAIL')
"
}
RESULTS_DIR="./results_$(date +%Y%m%d_%H%M%S)"
TIMING_LOG="./axis_checker_timing_$(date +%Y%m%d_%H%M%S).tsv"
echo -e "label\topt_level\tvariant\tbinary_size_bytes\tseconds" > "$TIMING_LOG"
DR_LOG_DIR="${DR_LOG_DIR:-$SCRIPT_DIR/../out/logs}"
FILTER_BINARY=""
NO_DR=0
FILTER_PATCHES=""
BOUND_DELTA=""
SEED_ARGS=""
RESUME=0
CLEAN_BINARIES=0
while [[ $# -gt 0 ]]; do
    case $1 in
        --out-dir)     OUT_DIR="$2";     shift 2 ;;
        --results-dir) RESULTS_DIR="$2"; shift 2 ;;
        --binary)      FILTER_BINARY="$2"; shift 2 ;;
        --no-dr)       NO_DR=1;          shift 1 ;;
        --patches)     FILTER_PATCHES="$2"; shift 2 ;;
        --bound-delta) BOUND_DELTA="$2"; shift 2 ;;
        --seed)        SEED_ARGS="--seed $2"; shift 2 ;;
        --resume)      RESUME=1;         shift 1 ;;
        --clean-binaries) CLEAN_BINARIES=1; shift 1 ;;
        *) echo "Unknown arg: $1"; exit 1 ;;
    esac
done

echo "[INFO] Results will be written to: $RESULTS_DIR"
echo ""
mkdir -p "$DR_LOG_DIR"

# cmp_va and access_va are static elf vas, so the same conversion applies.
elf_va_to_file_off() {
    local binary="$1"
    local va="$2"
    python3 -c "
import struct, sys
data = open('$binary', 'rb').read()
va = int('$va', 16)
e_phoff     = struct.unpack_from('<Q', data, 32)[0]
e_phentsize = struct.unpack_from('<H', data, 54)[0]
e_phnum     = struct.unpack_from('<H', data, 56)[0]
for i in range(e_phnum):
    ph = struct.unpack_from('<IIQQQQQQ', data, e_phoff + i*e_phentsize)
    p_type, _, p_offset, p_vaddr, _, p_filesz, _, _ = ph
    if p_type == 1 and p_vaddr <= va < p_vaddr + p_filesz:
        print(hex(p_offset + (va - p_vaddr)))
        sys.exit(0)
print('FAIL')
"
}

# the hit index is not known in advance. the client logs every firing as it
# happens, so the last firing of cmp_va in this run's log is the one to use.
resolve_last_hit_index() {
    local log="$1"
    local cmp_va="$2"
    python3 -c "
import re
load_base = None
last_n = None
target = int('$cmp_va', 16)
try:
    with open('$log') as f:
        for line in f:
            m = re.match(r'load_base=(0x[0-9a-fA-F]+)', line)
            if m:
                load_base = int(m.group(1), 16)
                continue
            m = re.search(r'\[#(\d+)\] hit at (0x[0-9a-fA-F]+)', line)
            if m and load_base is not None:
                va = int(m.group(2), 16)
                if va - load_base == target:
                    last_n = int(m.group(1))
except FileNotFoundError:
    pass
print(last_n if last_n is not None else 'FAIL')
"
}

while IFS=$'\t' read -r BINARY_NAME CMP_VA ACCESS_VA OPT_LEVEL BINARY_ARG BINARY_FILE \
    || [[ -n "$BINARY_NAME" ]]; do

    [[ "$BINARY_NAME" =~ ^#.*$ || -z "$BINARY_NAME" ]] && continue
    [[ "$BINARY_NAME" == "binary" ]] && continue  # skip TSV header row
    if [[ -n "$FILTER_BINARY" && "$BINARY_NAME" != "$FILTER_BINARY" ]]; then
        continue
    fi

    BINARY=$(resolve_binary_path "$BINARY_NAME" "$OPT_LEVEL" "$BINARY_FILE")
    if [ "$BINARY" = "FAIL" ]; then
        echo "[ERROR] Could not resolve binary for crate=$BINARY_NAME opt=$OPT_LEVEL file=${BINARY_FILE:--} under $BIN_BASE_DIR/$BINARY_NAME/$OPT_LEVEL/"
        continue
    fi
    LABEL="${BINARY_NAME}_${CMP_VA}"   # cmp_va IS the label now
    DR_LOG="$DR_LOG_DIR/${LABEL}_${OPT_LEVEL}.log"

    BIN_OUT_DIR="$OUT_DIR/$LABEL/$OPT_LEVEL"
    RES_OUT_DIR="$RESULTS_DIR/$LABEL/$OPT_LEVEL"

    if [ "$RESUME" = "1" ] && [ -f "$RES_OUT_DIR/.done" ]; then
        echo "[RESUME] $LABEL ($OPT_LEVEL) already done, skipping"
        continue
    fi

    CMP_OFFSET=$(elf_va_to_file_off "$BINARY" "$CMP_VA")
    ACCESS_OFFSET=$(elf_va_to_file_off "$BINARY" "$ACCESS_VA")

    if [ "$CMP_OFFSET" = "FAIL" ] || [ "$ACCESS_OFFSET" = "FAIL" ]; then
        echo "[ERROR] Could not convert offsets for $LABEL ($OPT_LEVEL)"
        continue
    fi

    echo "========================================"
    echo "VALIDATE Pipeline: $LABEL [$OPT_LEVEL]"
    echo "========================================"
    echo "  cmp:          $CMP_VA -> file $CMP_OFFSET"
    echo "  access:       $ACCESS_VA -> file $ACCESS_OFFSET"
    echo "  binary_arg:   $BINARY_ARG"
    echo "  opt_level:    $OPT_LEVEL"
    echo "  dr_log:       $DR_LOG"
    echo ""

    rm -rf "$BIN_OUT_DIR"
    mkdir -p "$BIN_OUT_DIR"
    rm -rf "$RES_OUT_DIR"
    mkdir -p "$RES_OUT_DIR"
    echo "$CMP_OFFSET" > /tmp/validate_inp.txt

    # dr capture, skipped with --no-dr
    DR_LOG_ARGS=()
    if [ "$NO_DR" = "1" ]; then
        echo "[DR] --no-dr set -- skipping DR entirely, pure static analysis."
        echo "     (no --dr-log/--hit-index passed at all; fine for stack-based"
        echo "     checks -- only heap-backed STRIDE_CONTAINED would be missing"
        echo "     its heap-size lookup specifically)"
    else
        echo "[DR] Running reg77_locator_client (address mode) for $LABEL ($OPT_LEVEL)..."
        if [[ "$BINARY_ARG" == STDIN:* ]]; then
            STDIN_VALUE="${BINARY_ARG#STDIN:}"
            echo "[DR] Command: $SCRIPT_DIR/dr_script_addr.sh $BINARY $CMP_VA --stdin $STDIN_VALUE"
            "$SCRIPT_DIR/dr_script_addr.sh" "$BINARY" "$CMP_VA" --stdin "$STDIN_VALUE" \
                > /tmp/dr_stdout_${LABEL}_${OPT_LEVEL}.txt 2>&1
        elif [[ "$BINARY_ARG" == "-" || -z "$BINARY_ARG" ]]; then
            echo "[DR] Command: $SCRIPT_DIR/dr_script_addr.sh $BINARY $CMP_VA"
            "$SCRIPT_DIR/dr_script_addr.sh" "$BINARY" "$CMP_VA" \
                > /tmp/dr_stdout_${LABEL}_${OPT_LEVEL}.txt 2>&1
        else
            # unquoted on purpose: binary_arg word-splits into several positional
            # arguments here (toy2c takes 257 numbers). ifs is back to normal by
            # this point; only the read above was scoped to tabs.
            echo "[DR] Command: $SCRIPT_DIR/dr_script_addr.sh $BINARY $CMP_VA $BINARY_ARG"
            "$SCRIPT_DIR/dr_script_addr.sh" "$BINARY" "$CMP_VA" $BINARY_ARG \
                > /tmp/dr_stdout_${LABEL}_${OPT_LEVEL}.txt 2>&1
        fi
        cp "$DR_CLIENT_DIR/reg77_hits.log" "$DR_LOG"
        echo "[DR] Log saved to $DR_LOG"

        HIT_INDEX=$(resolve_last_hit_index "$DR_LOG" "$CMP_VA")
        if [ "$HIT_INDEX" = "FAIL" ]; then
            echo "[WARN] cmp_va=$CMP_VA never fired in this run -- proceeding with"
            echo "       PURE STATIC analysis (no --dr-log/--hit-index passed at all)."
        else
            echo "[DR] Resolved hit_index=$HIT_INDEX (last firing of $CMP_VA in this run)"
            DR_LOG_ARGS=(--dr-log "$DR_LOG" --hit-index "$HIT_INDEX")
        fi
    fi
    echo ""

    # step 1: the unmodified binary, before anything is patched
    echo "[STEP 1] Analyzing unmodified binary..."
    cp "$BINARY" "$BIN_OUT_DIR/${BINARY_NAME}_unmodified"
    chmod +x "$BIN_OUT_DIR/${BINARY_NAME}_unmodified"

    _T0=$(date +%s.%N)
    timeout 120 python3 "$SCRIPT_DIR/axis_checker.py" \
        "$BIN_OUT_DIR/${BINARY_NAME}_unmodified" \
        /tmp/validate_inp.txt \
        "$PATTERNS" \
        "${DR_LOG_ARGS[@]}" \
        --out "$RES_OUT_DIR/${LABEL}_unmodified.json" \
        > /tmp/validate_step1.log 2>&1
    # show the start only. not "| head" on the live output: head closing the
    # pipe kills axis_checker before it writes its json.
    head -20 /tmp/validate_step1.log
    _T1=$(date +%s.%N)
    _BINSIZE=$(stat -c%s "$BIN_OUT_DIR/${BINARY_NAME}_unmodified" 2>/dev/null || echo 0)
    echo "$LABEL	$OPT_LEVEL	unmodified	$_BINSIZE	$(echo "$_T1 - $_T0" | bc)" >> "$TIMING_LOG"

    if grep -q "\[FATAL\]" /tmp/validate_step1.log; then
        echo ""
        echo "========================================"
        echo "[SKIP CHECK] axis_checker.py hit a [FATAL] condition (malformed r2 instruction)."
        echo "        Full output:"
        cat /tmp/validate_step1.log
        echo "========================================"
        printf '%s\t%s\t%s\n' "$LABEL" "$OPT_LEVEL" unmodified >> "$RESULTS_DIR/failed_checks.tsv"
        [ "$CLEAN_BINARIES" = "1" ] && rm -rf "$BIN_OUT_DIR"
        continue
    fi
    echo "  -> ${LABEL}_unmodified.json"

    PANIC_OFFSET=$(python3 -c "
import json, sys
try:
    d = json.load(open('$RES_OUT_DIR/${LABEL}_unmodified.json'))
    v = d.get('panic_bounds_check', '0x0')
    if v == 'not found': v = '0x0'
    print(v)
except: print('0x0')
")
    echo "  panic_bounds_check @ $PANIC_OFFSET"

    # step 2: every variant patcher.py can produce
    echo ""
    echo "[STEP 2] Generating patch variants..."

    PANIC_ARGS=""
    if [ "$PANIC_OFFSET" != "0x0" ] && [ -n "$PANIC_OFFSET" ]; then
        PANIC_ARGS="--panic-offset $PANIC_OFFSET"
    fi

    BOUND_DELTA_ARGS=""
    if [ -n "$BOUND_DELTA" ]; then
        BOUND_DELTA_ARGS="--bound-delta $BOUND_DELTA"
    fi

    PATCHER_OUT=$(python3 "$SCRIPT_DIR/patcher.py" \
        "$BINARY" \
        "$CMP_OFFSET" \
        "$ACCESS_OFFSET" \
        "${DR_LOG_ARGS[@]}" \
        $PANIC_ARGS \
        $BOUND_DELTA_ARGS \
        $SEED_ARGS \
        --out-dir "$BIN_OUT_DIR")

    echo "$PATCHER_OUT" | grep -E "^\[OK|^\[FAIL|^\[WARN|INFO"

    CORRUPT_CMP_OFFSET=$(echo "$PATCHER_OUT" | grep "corrupt_cmp_offset=" \
        | sed "s/.*corrupt_cmp_offset=//")
    if [ -n "$CORRUPT_CMP_OFFSET" ]; then
        echo "  [INFO] corrupt cmp in cave @ $CORRUPT_CMP_OFFSET"
    fi

    # step 3: check each variant
    echo ""
    echo "[STEP 3] Analyzing variants..."

    if [[ -n "$FILTER_PATCHES" ]]; then
        IFS=',' read -ra VARIANTS <<< "$FILTER_PATCHES"
    else
        VARIANTS=(unmodified removed jmp corrupt signed wrong_reg \
                  wrong_mult wrong_bound wronger_bound no_sink corrupt_sink)
    fi

    for VARIANT in "${VARIANTS[@]}"; do
        ACTUAL_BIN_NAME="$(basename "$BINARY")"
        PATCHED="$BIN_OUT_DIR/${ACTUAL_BIN_NAME}_${VARIANT}"

        if [ ! -f "$PATCHED" ]; then
            echo "  [SKIP] $VARIANT"
            continue
        fi

        CHECKER_INP="/tmp/validate_inp.txt"
        if [ "$VARIANT" = "corrupt" ] && [ -n "$CORRUPT_CMP_OFFSET" ]; then
            echo "$CORRUPT_CMP_OFFSET" > /tmp/validate_corrupt_inp.txt
            CHECKER_INP="/tmp/validate_corrupt_inp.txt"
        fi

        _T0=$(date +%s.%N)
        timeout 120 python3 "$SCRIPT_DIR/axis_checker.py" \
            "$PATCHED" \
            "$CHECKER_INP" \
            "$PATTERNS" \
            "${DR_LOG_ARGS[@]}" \
            --out "$RES_OUT_DIR/${LABEL}_${VARIANT}.json" \
            2>&1 | tee /tmp/validate_${VARIANT}.log
        _T1=$(date +%s.%N)
        _BINSIZE=$(stat -c%s "$PATCHED" 2>/dev/null || echo 0)
        echo "$LABEL	$OPT_LEVEL	$VARIANT	$_BINSIZE	$(echo "$_T1 - $_T0" | bc)" >> "$TIMING_LOG"
        echo "  exit: ${PIPESTATUS[0]}"

        if grep -q "\[FATAL\]" /tmp/validate_${VARIANT}.log; then
            echo ""
            echo "========================================"
            echo "[SKIP VARIANT] axis_checker.py hit a [FATAL] condition (malformed r2 instruction) on variant=$VARIANT."
            echo "        Full output:"
            cat /tmp/validate_${VARIANT}.log
            echo "========================================"
            printf '%s\t%s\t%s\n' "$LABEL" "$OPT_LEVEL" "$VARIANT" >> "$RESULTS_DIR/failed_checks.tsv"
        fi
    done

    # step 4: aggregate
    echo ""
    echo "[STEP 4] Results"
    echo "----------------------------------------"
    python3 "$SCRIPT_DIR/aggregate.py" "$BINARY_NAME" \
        --results-dir "$RESULTS_DIR" \
        --opt-level "$OPT_LEVEL"

    touch "$RES_OUT_DIR/.done"
    if [ "$CLEAN_BINARIES" = "1" ]; then
        rm -rf "$BIN_OUT_DIR"
    fi

    echo ""
    echo "Done. Full JSON results in $RES_OUT_DIR/"
    echo ""

done < "$CHECKS_FILE"