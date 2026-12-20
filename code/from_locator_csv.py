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

CS = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
JCC_WINDOW = 4  # instructions after the cmp in which the conditional jump must sit


def va_to_offset(va, load_segs):
    for off, vaddr, filesz, _ in load_segs:
        if vaddr <= va < vaddr + filesz:
            return off + (va - vaddr)
    return None


def offset_to_va(offset, load_segs):
    for off, vaddr, filesz, _ in load_segs:
        if off <= offset < off + filesz:
            return vaddr + (offset - off)
    return None


def first_jcc(data, cmp_offset):
    """(cmp mnemonic, file offset of the first conditional jump after it)."""
    insns = list(CS.disasm(data[cmp_offset:cmp_offset + 64], cmp_offset))
    if not insns:
        return None, None
    mnem = insns[0].mnemonic
    for insn in insns[1:1 + JCC_WINDOW]:
        if insn.mnemonic.startswith('j') and insn.mnemonic != 'jmp':
            return mnem, insn.address
    return mnem, None


def main():
    if len(sys.argv) != 4:
        print(__doc__)
        sys.exit(1)
    csv_path, bin_base, out_dir = sys.argv[1:]

    checks = {}
    with open(csv_path, newline='') as f:
        for row in csv.DictReader(f):
            key = (row['crate'], row['opt'], row['binary'], row['cmp_va'].lower())
            checks.setdefault(key, None)

    binaries = {}
    rows = defaultdict(list)
    skipped = []
    for crate, opt, binary, cmp_va in sorted(checks):
        path = os.path.join(bin_base, crate, opt, binary)
        if path not in binaries:
            if not os.path.isfile(path):
                binaries[path] = None
            else:
                data = open(path, 'rb').read()
                load = get_load_segments(data)
                execs = get_exec_sections(data) or get_exec_segments(load)
                binaries[path] = (data, load, execs)
        if binaries[path] is None:
            skipped.append((crate, opt, binary, cmp_va, f'binary not found: {path}'))
            continue
        data, load, execs = binaries[path]

        cmp_off = va_to_offset(int(cmp_va, 16), load)
        if cmp_off is None:
            skipped.append((crate, opt, binary, cmp_va, 'cmp_va outside every load segment'))
            continue
        mnem, jcc_off = first_jcc(data, cmp_off)
        if mnem not in ('cmp', 'test'):
            skipped.append((crate, opt, binary, cmp_va,
                            f"instruction at cmp_va is '{mnem}', not cmp/test (wrong build?)"))
            continue
        if jcc_off is None:
            skipped.append((crate, opt, binary, cmp_va,
                            f'no conditional jump within {JCC_WINDOW} instructions'))
            continue
        acc_off = find_real_access(data, execs, cmp_off, jcc_off)
        acc_va = offset_to_va(acc_off, load) if acc_off is not None else None
        if acc_va is None:
            skipped.append((crate, opt, binary, cmp_va, 'no access found for the checked register'))
            continue
        rows[crate].append((crate, cmp_va, hex(acc_va), opt, '-', binary))

    os.makedirs(out_dir, exist_ok=True)
    for crate, crate_rows in rows.items():
        with open(os.path.join(out_dir, f'{crate}.tsv'), 'w') as f:
            f.write('binary\tcmp_va\taccess_va\topt_level\tbinary_arg\tbinary_file\n')
            for r in crate_rows:
                f.write('\t'.join(r) + '\n')
    with open(os.path.join(out_dir, 'skipped.tsv'), 'w') as f:
        f.write('crate\topt\tbinary\tcmp_va\treason\n')
        for s in skipped:
            f.write('\t'.join(s) + '\n')

    done = sum(len(r) for r in rows.values())
    print(f'{len(checks)} checks: {done} converted into {len(rows)} tables, '
          f'{len(skipped)} skipped (see skipped.tsv)')
    for s in skipped[:10]:
        print('  skipped:', ' '.join(s))
    print(f'tables in {out_dir}/')


if __name__ == '__main__':
    main()
