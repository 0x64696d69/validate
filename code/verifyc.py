"""
verifyc.py - build a crate unstripped and ask nm/objdump whether
panic_bounds_check is really there, and really called.

this is ground truth, independent of the project's own pattern matching and xref
hunting: cargo keeps the symbols, nm lists them, and objdump resolves the
relocations and names natively.

    python3 verifyc.py <repo_dir> [--test]

    --test   build the crate's own tests (cargo test --no-run) instead of the
             plain build. use it for library-only crates whose api is only
             exercised by their tests - a no-op harness reaches nothing, and
             link-dead-code stops the linker discarding code but cannot make the
             compiler monomorphise what nothing calls.

it cleans target/debug first, builds in the dev profile, then checks every
executable it finds under target/debug (or deps/ for tests).
"""

import subprocess
import sys
import os
import shutil
from pathlib import Path


def run(command, cwd=None, check=False):
    return subprocess.run(command, cwd=cwd, capture_output=True, text=True)


def find_executables(target_debug_dir: Path, test_mode: bool) -> list[Path]:
    # test binaries land in deps/ with a hash suffix, so the search differs by
    # mode; build-script helpers and non-elf files are skipped.
    search_dir = target_debug_dir / "deps" if test_mode else target_debug_dir
    if not search_dir.is_dir():
        return []

    executables = []
    for entry in search_dir.iterdir():
        if entry.is_file() and os.access(entry, os.X_OK):
            # skip build-script helpers and non-ELF junk
            if entry.suffix in (".d", ".rlib", ".rmeta", ".so"):
                continue
            with open(entry, "rb") as handle:
                if handle.read(4) == b"\x7fELF":
                    executables.append(entry)
    return executables


def check_binary(binary_path: Path):
    print(f"\n=== {binary_path} ===")

    nm_result = run(["nm", "-C", str(binary_path)])
    if nm_result.returncode != 0:
        print(f"  [WARN] nm failed: {nm_result.stderr.strip()[:200]}")
    else:
        panic_symbols = [line for line in nm_result.stdout.splitlines()
                          if "panic_bounds_check" in line]
        print(f"  nm: {len(panic_symbols)} panic_bounds_check symbol(s):")
        for line in panic_symbols[:10]:
            print(f"    {line}")

    objdump_result = run(["objdump", "-dr", "-C", str(binary_path)])
    if objdump_result.returncode != 0:
        print(f"  [WARN] objdump failed: {objdump_result.stderr.strip()[:200]}")
        return

    lines = objdump_result.stdout.splitlines()
    call_sites = []
    for i, line in enumerate(lines):
        if "panic_bounds_check" in line and ("call" in line or "jmp" in line or "j" in line.split(":")[-1][:3]):
            call_sites.append((i, line.strip()))

    print(f"  objdump: {len(call_sites)} line(s) mentioning panic_bounds_check "
          f"in a call/jump context:")
    for i, line in call_sites[:20]:
        # show a bit of context: the instruction address this call/jump lives at
        context = lines[i-1].strip() if i > 0 else ""
        print(f"    {line}")

    if not call_sites:
        # still worth showing if the symbol exists at all anywhere in objdump output
        any_mentions = [mention for mention in lines if "panic_bounds_check" in mention]
        print(f"  (total lines mentioning panic_bounds_check anywhere: {len(any_mentions)})")
        for mention in any_mentions[:10]:
            print(f"    {mention.strip()}")


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        sys.exit(1)

    repo_dir = Path(sys.argv[1]).expanduser().resolve()
    test_mode = "--test" in sys.argv[2:]

    if not repo_dir.is_dir():
        print(f"[ERROR] {repo_dir} is not a directory")
        sys.exit(1)

    target_debug_dir = repo_dir / "target" / "debug"
    if target_debug_dir.is_dir():
        print(f"Cleaning {target_debug_dir} ...")
        shutil.rmtree(target_debug_dir)

    if test_mode:
        print("Building tests (unstripped, dev profile): cargo test --no-run")
        result = run(["cargo", "test", "--no-run"], cwd=repo_dir)
    else:
        print("Building (unstripped, dev profile): cargo build")
        result = run(["cargo", "build"], cwd=repo_dir)

    if result.returncode != 0:
        print("[FAIL] build failed:")
        print(result.stderr[-3000:])
        sys.exit(1)
    print("[OK] build succeeded")
    # cargo prints useful info (test binary names, etc) on stderr even on success
    print(result.stderr[-1500:])

    executables = find_executables(target_debug_dir, test_mode)
    if not executables:
        print(f"[WARN] no executables found under "
              f"{target_debug_dir / 'deps' if test_mode else target_debug_dir}")
        return

    print(f"\nFound {len(executables)} executable(s): {[executable_path.name for executable_path in executables]}")
    for executable in executables:
        check_binary(executable)


if __name__ == "__main__":
    main()