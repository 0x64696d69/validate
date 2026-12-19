#!/bin/bash
# address-mode capture. watches one confirmed cmp_va and logs every firing of
# it, with registers and heap state at that point.
#
#   ./dr_script_addr.sh <binary> <cmp_va> [binary_args...]
#   ./dr_script_addr.sh <binary> <cmp_va> --stdin <value>
#
# cmp_va is a static elf va, same units as inputs/inp_<opt>.txt: no conversion
# needed here, the client rebases it itself.

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
export DR_CLIENT_DIR="${DR_CLIENT_DIR:-$SCRIPT_DIR/../dr_client}"
export DRRUN="${DRRUN:-}"

BINARY="$1"
CMP_VA="$2"
shift 2

if [[ -z "$DRRUN" || ! -x "$DRRUN" ]]; then
    echo "DRRUN is not set: point it at dynamorio's drrun" >&2
    exit 1
fi

echo "$CMP_VA" > "$DR_CLIENT_DIR/watch_addrs.txt"

touch "$DR_CLIENT_DIR/reg77_locator_client.c"
cd "$DR_CLIENT_DIR/build"
make -s

if [[ "$1" == "--stdin" ]]; then
    echo "$2" | "$DRRUN" \
        -c "$DR_CLIENT_DIR/build/libreg77_locator_client.so" \
        -- "$BINARY"
else
    "$DRRUN" \
        -c "$DR_CLIENT_DIR/build/libreg77_locator_client.so" \
        -- "$BINARY" "$@"
fi