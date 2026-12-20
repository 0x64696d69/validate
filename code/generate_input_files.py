#!/usr/bin/env python3
# generate_input_files.py - build the inputs/inp_<opt>.txt tables for the toys.
#
# runs run_all_opts.sh for every toy configured below, reads back which cmp_va's
# were confirmed at each opt level, looks up each one's access_va, and writes one
# file per opt level covering every toy.
#
# it does not guess: if more than one distinct cmp_va is confirmed for a toy at an
# opt level, every one of them gets its own row and a note is printed. picking the
# first yes would have been wrong more than once (a vec-growth false positive, and
# one toy with two genuinely separate checks).
#
# row format:
#     binary  cmp_va  access_va  opt_level  binary_arg
#
# binary_arg is '-' when the toy takes no input, 'STDIN:<value>' when it reads
# stdin (run_pipeline.sh understands that prefix), or a space-joined argument list.
#
#     python3 generate_input_files.py

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

# per-toy configuration: (target_index, target_bound, args_list, stdin_value),
# exactly one of args_list / stdin_value set.
#
# one row per toy on purpose. toy-taint has a second real check (arr_a) that is
# not encoded here, and toy-var-passing is absent because it has no real checks
# at all.

TOY_CONFIGS: dict[str, tuple[int, int, list[str] | None, str | None]] = {
    'toy0':                  (24, 25, [], None),
    'toy0_advanced':         (19, 20, ['20'], None),
    'toy1b':                 (24, 25, [], None),
    'toy2c':                 (255, 255, [str(i) for i in range(256)] + ['0'], None),
    'toy2e':                 (300, 300,
                               [str(i) for i in range(256)] + [str(i) for i in range(45)],
                               None),
    'toy3':                  (256, 256, None, '256'),
    'toy4':                  (10, 10, [], None),
    'toy-buffer-init':       (4, 256, [], None),
    'toy-taint':             (50, 50, [str(i) for i in range(1, 31)], None),
    'toy-var-passing-small': (63, 64, [], None),
}

OPT_LEVELS = ['o0stripped', 'o1stripped', 'o2stripped', 'o3stripped']

SCRIPT_DIR = Path(__file__).resolve().parent
RUN_ALL_OPTS = SCRIPT_DIR / 'run_all_opts.sh'
INPUTS_DIR = SCRIPT_DIR / 'inputs'

HEADER_RE = re.compile(r'^=== (\S+) / (\S+) ===$')
TABLE_YES_RE = re.compile(r'^#\d+\s+(0x[0-9a-fA-F]+)\s+YES\b')
SUMMARY_YES_RE = re.compile(r'^\s*cmp_va=(0x[0-9a-fA-F]+):.*verdict: YES')


def run_toy(toy: str, target_index: int, target_bound: int,
            args: list[str] | None, stdin_value: str | None) -> str:
    # run run_all_opts.sh for one toy, return its full captured stdout.
    command = [str(RUN_ALL_OPTS), toy, str(target_index), str(target_bound)]
    if stdin_value is not None:
        command += ['--stdin', stdin_value]
    elif args:
        command += args

    print(f"[RUN] {toy}: {' '.join(command[:4])}"
          f"{' ...(+%d more args)' % (len(command) - 4) if len(command) > 4 else ''}")
    result = subprocess.run(command, capture_output=True, text=True)
    if result.returncode not in (0, 1):
        print(f"[WARN] {toy}: run_all_opts.sh exited {result.returncode} "
              f"(may still be fine -- 1 just means 'not all confirmed')",
              file=sys.stderr)
    return result.stdout + result.stderr


def split_into_opt_blocks(output: str) -> dict[str, str]:
    # split run_all_opts.sh's combined output into one chunk per opt level.
    blocks: dict[str, str] = {}
    lines = output.splitlines()
    current_opt = None
    current_lines: list[str] = []
    for line in lines:
        match = HEADER_RE.match(line)
        if match:
            if current_opt is not None:
                blocks[current_opt] = '\n'.join(current_lines)
            current_opt = match.group(2)
            current_lines = []
        else:
            current_lines.append(line)
    if current_opt is not None:
        blocks[current_opt] = '\n'.join(current_lines)
    return blocks


def find_confirmed_cmp_vas(block: str) -> set[str]:
    # all distinct cmp_va's with a yes verdict anywhere in this block,
    # covering both the per-row table format and the capped-summary format.
    found = set()
    for line in block.splitlines():
        match = TABLE_YES_RE.match(line)
        if match:
            found.add(match.group(1))
            continue
        match = SUMMARY_YES_RE.match(line)
        if match:
            found.add(match.group(1))
    return found


def find_access_va(binary_path: Path, cmp_va: str) -> str | None:
    # call find_access_for_cmp.py and parse its printed access_va.
    result = subprocess.run(
        [sys.executable, str(SCRIPT_DIR / 'find_access_for_cmp.py'),
         str(binary_path), cmp_va],
        capture_output=True, text=True)
    match = re.search(r'access_va=(0x[0-9a-fA-F]+|None)', result.stdout)
    if not match or match.group(1) == 'None':
        print(f"[WARN] {binary_path}: find_access_for_cmp.py found no "
              f"access_va for {cmp_va}", file=sys.stderr)
        return None
    return match.group(1)


def main():
    INPUTS_DIR.mkdir(exist_ok=True)
    rows_per_opt: dict[str, list[str]] = {opt: [] for opt in OPT_LEVELS}

    for toy, (target_index, target_bound, args, stdin_value) in TOY_CONFIGS.items():
        output = run_toy(toy, target_index, target_bound, args, stdin_value)
        blocks = split_into_opt_blocks(output)

        for opt in OPT_LEVELS:
            block = blocks.get(opt, '')
            confirmed = find_confirmed_cmp_vas(block)

            if len(confirmed) == 0:
                print(f"[INFO] {toy}/{opt}: no confirmed check "
                      f"(expected for some toys -- optimized away, or never reached)")
                continue

            confirmed_sorted = sorted(confirmed)
            if len(confirmed_sorted) > 1:
                print(f"[NOTE] {toy}/{opt}: {len(confirmed_sorted)} DISTINCT confirmed "
                      f"cmp_va's found: {confirmed_sorted} -- writing ALL of them as "
                      f"separate rows (PANIC_TARGET confirmation is a much stronger "
                      f"signal post-today's-fixes than it was this morning), but this "
                      f"is still worth a quick sanity look -- confirm these are "
                      f"genuinely distinct real checks (like toy-taint's arr_a/arr_b) "
                      f"rather than something unexpected.")

            for cmp_va in confirmed_sorted:
                binary_path = SCRIPT_DIR.parent / 'target' / opt / toy
                access_va = find_access_va(binary_path, cmp_va)
                if access_va is None:
                    print(f"[SKIP] {toy}/{opt}: confirmed cmp_va={cmp_va} but "
                          f"access_va lookup failed -- needs manual review.",
                          file=sys.stderr)
                    continue

                # cmp_va is the label now - it's already unique by
                # construction, no separate label column or #idx suffix needed.
                if stdin_value is not None:
                    binary_arg = f"STDIN:{stdin_value}"
                elif args:
                    binary_arg = ' '.join(args)  # e.g. toy2c's 257 args, space-joined
                else:
                    binary_arg = "-"
                row = f"{toy}\t{cmp_va}\t{access_va}\t{opt}\t{binary_arg}"
                rows_per_opt[opt].append(row)
                print(f"[OK] {toy}/{opt}: cmp_va={cmp_va} access_va={access_va}")

    for opt in OPT_LEVELS:
        out_path = INPUTS_DIR / f"inp_{opt}.txt"
        rows = rows_per_opt[opt]
        out_path.write_text(
            "# binary\tcmp_va\taccess_va\topt_level\tbinary_arg\n"
            + "\n".join(rows) + ("\n" if rows else "")
        )
        print(f"[WRITE] {out_path}: {len(rows)} row(s)")


if __name__ == '__main__':
    main()