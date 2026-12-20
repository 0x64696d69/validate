#!/bin/bash
# run the tampering evaluation in docker, in one command.
#
#   ./run_eval.sh --binaries DIR --checks FILE_OR_DIR --out DIR [options]
#
#   --binaries DIR     binaries as <crate>/<opt>/<file>
#   --checks PATH      a .csv list of checks (columns crate, opt, binary, cmp_va;
#                      e.g. results/subset_tampered.csv), or a folder of tables
#   --out DIR          results go here; rerun the same command to resume
#   --strip            strip the binaries first and analyse the stripped copies
#   --crate NAME       only this crate (repeatable), e.g. for a first try
#   --patches a,b,c    only these variants
#   --seed N           corrupt-method seed (default 0)
#   --no-dr            static analysis only, no dynamorio
#   --rebuild          rebuild the docker image first
#
# the result is DIR/validate_results.csv, one row per (check, variant).
set -e
ROOT="$(cd "$(dirname "$0")" && pwd)"
IMAGE="${VALIDATE_IMAGE:-validate}"

BINARIES="" CHECKS="" OUT="" REBUILD=0 PASS=()
while [[ $# -gt 0 ]]; do
    case $1 in
        --binaries) BINARIES="$2"; shift 2 ;;
        --checks)   CHECKS="$2";   shift 2 ;;
        --out)      OUT="$2";      shift 2 ;;
        --rebuild)  REBUILD=1;     shift 1 ;;
        --crate|--patches|--seed) PASS+=("$1" "$2"); shift 2 ;;
        --strip|--no-dr) PASS+=("$1"); shift 1 ;;
        -h|--help)  sed -n 2,18p "$0"; exit 0 ;;
        *) echo "unknown option: $1"; sed -n 2,18p "$0"; exit 1 ;;
    esac
done
if [[ -z "$BINARIES" || -z "$CHECKS" || -z "$OUT" ]]; then
    sed -n 2,18p "$0"; exit 1
fi
command -v docker >/dev/null || { echo "[ERROR] docker is not installed"; exit 1; }
[ -d "$BINARIES" ] || { echo "[ERROR] no such folder: $BINARIES"; exit 1; }
[ -e "$CHECKS" ]   || { echo "[ERROR] no such file or folder: $CHECKS"; exit 1; }

BINARIES="$(cd "$BINARIES" && pwd)"
mkdir -p "$OUT"
OUT="$(cd "$OUT" && pwd)"
if [ -f "$CHECKS" ]; then
    CHECKS_MOUNT="$(cd "$(dirname "$CHECKS")" && pwd)"
    CHECKS_IN="/checks/$(basename "$CHECKS")"
else
    CHECKS_MOUNT="$(cd "$CHECKS" && pwd)"
    CHECKS_IN="/checks"
fi

if [ "$REBUILD" = "1" ] || ! docker image inspect "$IMAGE" >/dev/null 2>&1; then
    echo "== building the docker image '$IMAGE' (first time: ~15 minutes)"
    docker build -t "$IMAGE" "$ROOT"
fi

# root inside the container (the dynamorio client is built under /app), then the
# output is handed back to the calling user.
docker run --rm -u 0 \
    -v "$BINARIES:/binaries:ro" \
    -v "$CHECKS_MOUNT:/checks:ro" \
    -v "$OUT:/out" \
    "$IMAGE" bash -c '
        /app/eval_all.sh --binaries /binaries --checks "$0" --out /out "${@}"
        rc=$?
        chown -R '"$(id -u):$(id -g)"' /out
        exit $rc' "$CHECKS_IN" "${PASS[@]}"

echo
echo "results: $OUT/validate_results.csv"
