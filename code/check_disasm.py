"""
check_disasm.py - do capstone and r2 agree about what is at an address?

disassembles sampled (binary, cmp_va, access_va) rows with both engines used
across the pipeline - capstone in patcher.py and precompute_frame_sizes, r2 for
the seven axes - and prints each engine's reading side by side. read-only.

    python3 check_disasm.py [input_tables_dir] [n_samples]
"""

import sys
import os
import glob
import struct
import capstone
import r2pipe

CS = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
CS.detail = False


def build_segs(data: bytes):
    endian = '<' if data[5] == 1 else '>'
    e_phoff = struct.unpack_from(endian + 'Q', data, 32)[0]
    e_phentsize = struct.unpack_from(endian + 'H', data, 54)[0]
    e_phnum = struct.unpack_from(endian + 'H', data, 56)[0]
    segs = []
    for i in range(e_phnum):
        ph = struct.unpack_from(endian + 'IIQQQQQQ', data, e_phoff + i * e_phentsize)
        p_type, _, p_offset, p_vaddr, _, p_filesz, _, _ = ph
        if p_type == 1 and p_filesz > 0:
            segs.append((p_offset, p_vaddr, p_filesz))
    return segs


def va_to_file(segs, va):
    for off, vaddr, size in segs:
        if vaddr <= va < vaddr + size:
            return off + (va - vaddr)
    return None


def capstone_disasm(data, file_off, n=3):
    chunk = data[file_off: file_off + n * 15]
    out = []
    for insn in CS.disasm(chunk, file_off):
        out.append((insn.mnemonic.lower(), insn.op_str.lower()))
        if len(out) >= n:
            break
    return out


def r2_disasm(r2, va, n=3):
    raw = r2.cmdj(f'pdj {n} @ {hex(va)}')
    if not raw:
        return []
    out = []
    for i in raw:
        if i.get('type') == 'ill' or i.get('disasm') == 'invalid':
            continue
        d = i.get('disasm', '')
        parts = d.split(None, 1)
        mnem = parts[0].lower() if parts else ''
        ops = parts[1].lower() if len(parts) > 1 else ''
        out.append((mnem, ops))
    return out


def main():
    tables_dir = sys.argv[1] if len(sys.argv) > 1 else "./input_tables"
    n_samples = int(sys.argv[2]) if len(sys.argv) > 2 else 3

    base_dir = os.path.dirname(os.path.abspath(tables_dir)) if tables_dir != "./input_tables" else "."
    unstripped_root = os.path.join(base_dir, "unstripped_binaries", "delft") \
        if base_dir != "." else "unstripped_binaries/delft"

    for tsv_path in sorted(glob.glob(os.path.join(tables_dir, "*.tsv"))):
        crate = os.path.basename(tsv_path)[:-4]
        with open(tsv_path) as f:
            lines = f.read().splitlines()[1:]

        checked_this_crate = 0
        for line in lines:
            if checked_this_crate >= n_samples:
                break
            parts = line.split("\t")
            if len(parts) != 5:
                continue
            _, cmp_va_s, access_va_s, opt, _ = parts
            cmp_va = int(cmp_va_s, 16)
            access_va = int(access_va_s, 16)

            bin_dir = os.path.join(unstripped_root, crate, opt)
            if not os.path.isdir(bin_dir):
                continue
            binary_path = None
            for c in sorted(os.listdir(bin_dir)):
                p = os.path.join(bin_dir, c)
                if os.path.isfile(p) and os.access(p, os.X_OK):
                    with open(p, "rb") as f:
                        if f.read(4) == b"\x7fELF":
                            binary_path = p
                            break
            if binary_path is None:
                continue

            with open(binary_path, "rb") as f:
                data = f.read()
            segs = build_segs(data)

            cmp_off = va_to_file(segs, cmp_va)
            access_off = va_to_file(segs, access_va)
            if cmp_off is None or access_off is None:
                continue

            r2c = r2pipe.open(binary_path, flags=['-2'])
            r2c.cmd('aaa')

            print(f"=== {crate}/{opt} ===")
            for label, va, off in [("cmp", cmp_va, cmp_off), ("access", access_va, access_off)]:
                cs_result = capstone_disasm(data, off, 1)
                r2_result = r2_disasm(r2c, va, 1)

                cs_str = cs_result[0] if cs_result else None
                r2_str = r2_result[0] if r2_result else None

                print(f"  {label} @ va={hex(va)} off={hex(off)}")
                print(f"    capstone: {cs_str}")
                print(f"    r2:       {r2_str}")

            r2c.quit()
            print()
            checked_this_crate += 1

if __name__ == "__main__":
    main()