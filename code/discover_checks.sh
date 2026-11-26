#!/bin/bash
# discovery. finds panic_bounds_check chains with panic_locator.py, then runs
# the binary under the locator client to see which cmp/test/sub actually
# branches into one of them.
#
#   ./discover_checks.sh <binary> <patterns.json> [binary_args...]
#   ./discover_checks.sh <binary> <patterns.json> --stdin "value"
#
# --stdin pipes the value to the binary's stdin instead of passing it as argv,
# which is what stdin-driven PoCs need.
#
# env: GREENLIGHT_DIR, DR_CLIENT_DIR, DRRUN, LOCATOR_CLIENT

set -o pipefail

BINARY="$1"
PATTERNS="$2"
shift 2

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
GREENLIGHT_DIR="${GREENLIGHT_DIR:-$SCRIPT_DIR}"
DR_CLIENT_DIR="${DR_CLIENT_DIR:-$SCRIPT_DIR/../dr_client}"
DRRUN="${DRRUN:-}"
LOCATOR_CLIENT="${LOCATOR_CLIENT:-$DR_CLIENT_DIR/build/libreg77_locator_client.so}"

if [[ -z "$DRRUN" || ! -x "$DRRUN" ]]; then
    echo "DRRUN is not set: point it at dynamorio's drrun" >&2
    exit 1
fi
PANIC_VA_FILE="$DR_CLIENT_DIR/panic_va.txt"
HITS_LOG="$DR_CLIENT_DIR/reg77_locator_hits.log"

if [[ -z "$BINARY" || -z "$PATTERNS" ]]; then
    echo "Usage: $0 <binary> <patterns.json> [binary_args...]" >&2
    echo "       $0 <binary> <patterns.json> --stdin <value>"   >&2
    exit 1
fi

STDIN_VALUE=""
if [[ "$1" == "--stdin" ]]; then
    STDIN_VALUE="$2"
    shift 2
fi

echo "========================================"
echo "[1/3] Locating panic_bounds_check / panic_bounds_check_vec"
echo "========================================"

LOCATOR_OUT=$(python3 "$GREENLIGHT_DIR/panic_locator.py" "$BINARY" "$PATTERNS")
echo "$LOCATOR_OUT"

# the line after each [ok] is the chain's entry function - panic_bounds_check
# or panic_bounds_check_vec - and that address is all the client needs.
PANIC_VAS=$(echo "$LOCATOR_OUT" | grep -A1 '\[OK\]' | grep '@ 0x' \
            | grep -oP '0x[0-9a-fA-F]+' | sort -u)

if [[ -z "$PANIC_VAS" ]]; then
    echo "[ERROR] No [OK] panic chain found - nothing to feed the DR client." >&2
    echo "        Check that patterns.json has an entry for this binary's"   >&2
    echo "        opt level, or inspect the locator output above."          >&2
    exit 1
fi

echo "$PANIC_VAS" > "$PANIC_VA_FILE"
echo "[OK] panic target(s) written to $PANIC_VA_FILE:"
sed 's/^/    /' "$PANIC_VA_FILE"
echo ""

echo "========================================"
echo "[2/3] Running discovery client"
echo "========================================"

if [[ -n "$STDIN_VALUE" ]]; then
    echo "[DR] Command: echo '$STDIN_VALUE' | $DRRUN -c $LOCATOR_CLIENT -- $BINARY"
    echo "$STDIN_VALUE" | "$DRRUN" -c "$LOCATOR_CLIENT" -- "$BINARY"
else
    echo "[DR] Command: $DRRUN -c $LOCATOR_CLIENT -- $BINARY $*"
    "$DRRUN" -c "$LOCATOR_CLIENT" -- "$BINARY" "$@"
fi

echo ""
echo "========================================"
echo "[3/3] Confirmed bounds checks"
echo "========================================"

if [[ ! -f "$HITS_LOG" ]]; then
    echo "[ERROR] $HITS_LOG not found - did the DR client run correctly?" >&2
    exit 1
fi

cat "$HITS_LOG"
echo ""

# an address can appear twice: hits=first_seen the moment it is confirmed, then
# again at exit with the real count. keep the last line for each address.
DEDUPED=$(grep '^CHECK ' "$HITS_LOG" | awk -F'[= ]' '{ va=$3; line=$0; seen[va]=line }
    END { for (v in seen) print seen[v] }')

echo "=== Deduped (one line per cmp_va, latest known count) ==="
echo "$DEDUPED"
echo ""

N_CHECKS=$(echo "$DEDUPED" | grep -c '^CHECK ')
echo "Found $N_CHECKS confirmed bounds check(s)."
echo "hits=FIRST_SEEN means the process never reached a clean exit after this"
echo "check fired - it's still a real confirmed bounds check, you just don't"
echo "have a hit count for it. A numeric hits=N means the run exited cleanly."