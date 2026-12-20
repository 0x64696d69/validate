#!/usr/bin/env python3
# generate_github_input_files.py - the manual counterpart to
# generate_input_files.py, for the github binaries.
#
# their cmp_va's were found and confirmed by hand rather than by value matching:
# run confirm_checks.py, take the static va it reports for the panic target, find
# that same function in ghidra, and the difference is the offset for that binary.
# re-derive it per binary and re-check it per opt level - an offset derived one
# way does not carry over, which is why nothing here computes it automatically.
#
# rows are appended into the same inputs/inp_<opt>.txt files the other generator
# writes, and old rows for the binaries listed below are dropped first, so a rerun
# corrects rather than accumulates.
#
# static_cmp_va = ghidra_address - ghidra_offset
#
#     python3 generate_github_input_files.py

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
INPUTS_DIR = SCRIPT_DIR.parent / 'inputs'
SAMPLE_DATA = INPUTS_DIR / 'sample_data'


# fill in by hand: (binary, opt_level, ghidra_address, ghidra_offset, binary_arg)
#
# 'ss_url' and 'ss_rul' are not the same string, and neither matches 'ssurl'
# (the real binary name used everywhere else) - still unresolved.

MANUAL_GITHUB_CHECKS: list[tuple[str, str, int, int, str]] = [
    ('dust',    'o0stripped', 0x7b45e9, 0x100000, str(SAMPLE_DATA / 'dust_sample_dir')),
    ('dust',    'o1stripped', 0x4f372f, 0x100000, str(SAMPLE_DATA / 'dust_sample_dir')),
    ('dust',    'o2stripped', 0x4a47e8, 0x100000, str(SAMPLE_DATA / 'dust_sample_dir')),
    ('dust',    'o3stripped', 0x3028ab, 0x100000, str(SAMPLE_DATA / 'dust_sample_dir')),
    ('fblog',   'o0stripped', 0x9182b7, 0x100000, 'STDIN:{"level":"info","msg":"test"}'),
    ('fblog',   'o1stripped', 0x5d154f, 0x100000, 'STDIN:{"level":"info","msg":"test"}'),
    ('fblog',   'o2stripped', 0x578fa8, 0x100000, 'STDIN:{"level":"info","msg":"test"}'),
    ('fblog',   'o3stripped', 0x283688, 0x100000, 'STDIN:{"level":"info","msg":"test"}'),
    ('runiq',   'o0stripped', 0x5f1b17, 0x100000, str(SAMPLE_DATA / 'runiq_lines.txt')),
    ('runiq',   'o1stripped', 0x3efe7f, 0x100000, str(SAMPLE_DATA / 'runiq_lines.txt')),
    ('runiq',   'o2stripped', 0x3b3e98, 0x100000, str(SAMPLE_DATA / 'runiq_lines.txt')),
    ('runiq',   'o3stripped', 0x2125c8, 0x100000, str(SAMPLE_DATA / 'runiq_lines.txt')),
    ('sk',      'o0stripped', 0xe4cae7, 0x100000, 'STDIN:apple.txt'),
    ('sk',      'o1stripped', 0x6bf6ca, 0x100000, 'STDIN:apple.txt'),
    ('sk',      'o2stripped', 0x6627da, 0x100000, 'STDIN:apple.txt'),
    ('sk',      'o3stripped', 0x2d2268, 0x100000, 'STDIN:apple.txt'),
    ('ss_url',  'o0stripped', 0x5842b8, 0x100000, f'--encode {SAMPLE_DATA}/ssurl_config.json'),
    ('ss_rul',  'o1stripped', 0x322bf5, 0x100000, f'--encode {SAMPLE_DATA}/ssurl_config.json'),
    ('xsv',     'o0stripped', 0x6d1319, 0x100000, f'select 2 {SAMPLE_DATA}/xsv_sample.csv'),
    ('xsv',     'o1stripped', 0x4a6679, 0x100000, f'select 2 {SAMPLE_DATA}/xsv_sample.csv'),
    ('xsv',     'o2stripped', 0x465119, 0x100000, f'select 2 {SAMPLE_DATA}/xsv_sample.csv'),
    ('xsv',     'o3stripped', 0x2d4ccb, 0x100000, f'select 2 {SAMPLE_DATA}/xsv_sample.csv'),
]


def find_access_va(binary_path: Path, cmp_va_hex: str) -> str | None:
    result = subprocess.run(
        [sys.executable, str(SCRIPT_DIR / 'find_access_for_cmp.py'),
         str(binary_path), cmp_va_hex],
        capture_output=True, text=True)
    match = re.search(r'access_va=(0x[0-9a-fA-F]+|None)', result.stdout)
    if not match or match.group(1) == 'None':
        print(f"[WARN] {binary_path}: find_access_for_cmp.py found no "
              f"access_va for {cmp_va_hex}", file=sys.stderr)
        print(f"        stdout: {result.stdout.strip()}", file=sys.stderr)
        return None
    return match.group(1)


def load_existing_rows(path: Path, purge_binaries: set[str] = frozenset()
                        ) -> tuple[list[str], set[tuple[str, str]]]:
    # existing non-comment lines, plus the set of (binary, cmp_va) already
    # present - after dropping any line whose binary is in purge_binaries, so a
    # rerun replaces stale rows instead of keeping both.
    if not path.exists():
        return [], set()
    lines = []
    seen = set()
    for line in path.read_text().splitlines():
        if not line.strip() or line.startswith('#'):
            continue
        parts = line.split('\t')
        if len(parts) >= 2 and parts[0] in purge_binaries:
            continue  # stale row for a binary we're about to rewrite -- drop it
        lines.append(line)
        if len(parts) >= 2:
            seen.add((parts[0], parts[1]))
    return lines, seen


def main():
    if not MANUAL_GITHUB_CHECKS:
        print("MANUAL_GITHUB_CHECKS is empty -- fill it in before running.",
              file=sys.stderr)
        sys.exit(1)

    INPUTS_DIR.mkdir(exist_ok=True)

    binaries_per_opt: dict[str, set[str]] = {}
    for binary, opt, _, _, _ in MANUAL_GITHUB_CHECKS:
        binaries_per_opt.setdefault(opt, set()).add(binary)

    by_opt: dict[str, tuple[list[str], set[tuple[str, str]]]] = {}

    for binary, opt, ghidra_address, ghidra_offset, binary_arg in MANUAL_GITHUB_CHECKS:
        if opt not in by_opt:
            out_path = INPUTS_DIR / f"inp_{opt}.txt"
            purged_lines, _ = load_existing_rows(out_path, purge_binaries=binaries_per_opt[opt])
            # re-derive `seen` from the now-purged lines only
            seen = {(purged_line.split('\t')[0], purged_line.split('\t')[1]) for purged_line in purged_lines
                    if len(purged_line.split('\t')) >= 2}
            by_opt[opt] = (purged_lines, seen)
        existing_lines, seen = by_opt[opt]

        static_va = ghidra_address - ghidra_offset
        cmp_va_hex = hex(static_va)

        if (binary, cmp_va_hex) in seen:
            print(f"[SKIP] {binary}/{opt}: cmp_va={cmp_va_hex} already in "
                  f"inp_{opt}.txt, not duplicating.")
            continue

        binary_path = SCRIPT_DIR.parent / 'target' / opt / binary
        access_va = find_access_va(binary_path, cmp_va_hex)
        if access_va is None:
            print(f"[SKIP] {binary}/{opt}: cmp_va={cmp_va_hex} (from Ghidra "
                  f"{hex(ghidra_address)} - {hex(ghidra_offset)}) but access_va "
                  f"lookup failed -- needs manual review, not adding a row.",
                  file=sys.stderr)
            continue

        row = f"{binary}\t{cmp_va_hex}\t{access_va}\t{opt}\t{binary_arg}"
        existing_lines.append(row)
        seen.add((binary, cmp_va_hex))
        print(f"[OK] {binary}/{opt}: ghidra {hex(ghidra_address)} - "
              f"{hex(ghidra_offset)} = cmp_va={cmp_va_hex} access_va={access_va}")

    for opt, (lines, _) in by_opt.items():
        out_path = INPUTS_DIR / f"inp_{opt}.txt"
        out_path.write_text(
            "# binary\tcmp_va\taccess_va\topt_level\tbinary_arg\n"
            + "\n".join(lines) + ("\n" if lines else "")
        )
        print(f"[WRITE] {out_path}: {len(lines)} row(s) total (toy PoC rows preserved)")


if __name__ == '__main__':
    main()