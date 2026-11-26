#!/bin/bash
# value-matching capture. writes the index/bound pair the client should look
# for, rebuilds it, and runs the binary under drrun.
#
#   ./dr_script.sh <binary> <target_index> <target_bound> [binary_args...]
#
# report_all=1 makes the client log every candidate pair instead of only those
# matching that index and bound.

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
export DR_CLIENT_DIR="${DR_CLIENT_DIR:-$SCRIPT_DIR/../dr_client}"
export DRRUN="${DRRUN:-}"

BINARY="$1"
TARGET_INDEX="${2:-77}"
TARGET_BOUND="${3:-4}"
shift 3

if [[ -z "$DRRUN" || ! -x "$DRRUN" ]]; then
    echo "DRRUN is not set: point it at dynamorio's drrun" >&2
    exit 1
fi

if [[ "$REPORT_ALL" == "1" ]]; then
    echo "$TARGET_INDEX $TARGET_BOUND 1" > "$DR_CLIENT_DIR/target_index.txt"
else
    echo "$TARGET_INDEX $TARGET_BOUND" > "$DR_CLIENT_DIR/target_index.txt"
fi

touch "$DR_CLIENT_DIR/reg77_client.c"
cd "$DR_CLIENT_DIR/build"
make -s

"$DRRUN" \
    -c "$DR_CLIENT_DIR/build/libreg77_client.so" \
    -- "$BINARY" "$@"