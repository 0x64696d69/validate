#!/usr/bin/env python3
"""
from_locator_csv.py - turn a list of checks from the locator evaluation into
input tables for run_pipeline.sh.

    python3 from_locator_csv.py <checks.csv> <bin_base_dir> <out_dir>

checks.csv needs the columns crate, opt, binary and cmp_va (any others, such as
variant, are ignored; a check that appears once per variant is taken once). This
is the shape of results/subset_tampered.csv in validating_rust_binaries.

bin_base_dir holds the binaries as <crate>/<opt>/<binary>, stripped or not:
stripping does not move code, so the addresses are the same either way.

For each check the access it protects is found the same way the original tables
were made (dataset/find_checks.find_real_access, from the first conditional jump
after the cmp). out_dir gets one <crate>.tsv per crate, with the binary named in
the sixth column, and skipped.tsv for checks that could not be converted.
"""

import csv
import os
import sys
from collections import defaultdict

import capstone

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), 'dataset'))
from find_checks import (get_load_segments, get_exec_sections,  # noqa: E402
                         get_exec_segments, find_real_access)

DISASSEMBLER = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
CONDITIONAL_JUMP_WINDOW = 4  # instructions after the cmp in which the conditional jump must sit


def va_to_offset(va, load_segments):
    for segment_offset, segment_va, segment_size, _ in load_segments:
        if segment_va <= va < segment_va + segment_size:
            return segment_offset + (va - segment_va)
    return None


def offset_to_va(offset, load_segments):
    for segment_offset, segment_va, segment_size, _ in load_segments:
        if segment_offset <= offset < segment_offset + segment_size:
            return segment_va + (offset - segment_offset)
    return None


def first_conditional_jump(data, cmp_offset):
    # (cmp mnemonic, file offset of the first conditional jump after it).
    instructions = list(DISASSEMBLER.disasm(data[cmp_offset:cmp_offset + 64], cmp_offset))
    if not instructions:
        return None, None
    mnemonic = instructions[0].mnemonic
    for instruction in instructions[1:1 + CONDITIONAL_JUMP_WINDOW]:
        if instruction.mnemonic.startswith('j') and instruction.mnemonic != 'jmp':
            return mnemonic, instruction.address
    return mnemonic, None


def main():
    if len(sys.argv) != 4:
        print(__doc__)
        sys.exit(1)
    csv_path, binaries_dir, out_dir = sys.argv[1:]

    checks = {}
    with open(csv_path, newline='') as handle:
        for csv_row in csv.DictReader(handle):
            check_key = (csv_row['crate'], csv_row['opt'], csv_row['binary'], csv_row['cmp_va'].lower())
            checks.setdefault(check_key, None)

    binaries = {}
    rows_per_crate = defaultdict(list)
    skipped = []
    for crate, opt, binary, cmp_va in sorted(checks):
        binary_path = os.path.join(binaries_dir, crate, opt, binary)
        if binary_path not in binaries:
            if not os.path.isfile(binary_path):
                binaries[binary_path] = None
            else:
                data = open(binary_path, 'rb').read()
                load_segments = get_load_segments(data)
                exec_segments = get_exec_sections(data) or get_exec_segments(load_segments)
                binaries[binary_path] = (data, load_segments, exec_segments)
        if binaries[binary_path] is None:
            skipped.append((crate, opt, binary, cmp_va, f'binary not found: {binary_path}'))
            continue
        data, load_segments, exec_segments = binaries[binary_path]

        cmp_offset = va_to_offset(int(cmp_va, 16), load_segments)
        if cmp_offset is None:
            skipped.append((crate, opt, binary, cmp_va, 'cmp_va outside every load segment'))
            continue
        mnemonic, jump_offset = first_conditional_jump(data, cmp_offset)
        if mnemonic not in ('cmp', 'test'):
            skipped.append((crate, opt, binary, cmp_va,
                            f"instruction at cmp_va is '{mnemonic}', not cmp/test (wrong build?)"))
            continue
        if jump_offset is None:
            skipped.append((crate, opt, binary, cmp_va,
                            f'no conditional jump within {CONDITIONAL_JUMP_WINDOW} instructions'))
            continue
        access_offset = find_real_access(data, exec_segments, cmp_offset, jump_offset)
        access_va = offset_to_va(access_offset, load_segments) if access_offset is not None else None
        if access_va is None:
            skipped.append((crate, opt, binary, cmp_va, 'no access found for the checked register'))
            continue
        rows_per_crate[crate].append((crate, cmp_va, hex(access_va), opt, '-', binary))

    os.makedirs(out_dir, exist_ok=True)
    for crate, crate_rows in rows_per_crate.items():
        with open(os.path.join(out_dir, f'{crate}.tsv'), 'w') as handle:
            handle.write('binary\tcmp_va\taccess_va\topt_level\tbinary_arg\tbinary_file\n')
            for table_row in crate_rows:
                handle.write('\t'.join(table_row) + '\n')
    with open(os.path.join(out_dir, 'skipped.tsv'), 'w') as handle:
        handle.write('crate\topt\tbinary\tcmp_va\treason\n')
        for skipped_check in skipped:
            handle.write('\t'.join(skipped_check) + '\n')

    converted = sum(len(table_row) for table_row in rows_per_crate.values())
    print(f'{len(checks)} checks: {converted} converted into {len(rows_per_crate)} tables, '
          f'{len(skipped)} skipped (see skipped.tsv)')
    for skipped_check in skipped[:10]:
        print('  skipped:', ' '.join(skipped_check))
    print(f'tables in {out_dir}/')


if __name__ == '__main__':
    main()
