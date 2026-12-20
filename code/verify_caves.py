#!/usr/bin/env python3
# verify_caves.py - does this binary have a usable 0xcc code cave?
#
# no_sink and corrupt_sink both need at least 6 bytes of int3 padding inside an
# executable segment. some binaries have none, which is why those two variants come
# out as "no json" for them - a property of the compiled binary, not of the check.
# reuses patcher.py's find_caves rather than repeating the search.
#
#     python3 verify_caves.py <binary> [<binary> ...]

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from patcher import find_caves, get_executable_segments  # noqa: E402


def main():
    if len(sys.argv) < 2:
        print(f"Usage: {sys.argv[0]} <binary> [<binary> ...]", file=sys.stderr)
        sys.exit(1)

    for binary_path in sys.argv[1:]:
        data = Path(binary_path).read_bytes()
        exec_segments = get_executable_segments(data)
        caves = find_caves(data, min_size=6)

        total_exec_bytes = sum(end - start for start, end in exec_segments)
        print(f"{binary_path}:")
        print(f"  executable segments: {len(exec_segments)} "
              f"({total_exec_bytes} bytes total)")
        if caves:
            biggest = caves[0]
            print(f"  caves >= 6 bytes: {len(caves)} found, "
                  f"biggest={biggest[1]} bytes @ {hex(biggest[0])}")
        else:
            print(f"  caves >= 6 bytes: NONE -- no_sink/corrupt_sink "
                  f"cannot produce a variant for this binary at all")
        print()


if __name__ == '__main__':
    main()