"""
generate_input_table.py — Converts verified_ground_truth/<crate>_<opt>_verified.json
files into rows matching the target input table format:

    binary    cmp_va    access_va    opt_level    binary_arg

cmp_va is taken directly from the verified entry (cmp_offset_verified,
converted back to a vaddr). access_va is DERIVED, not present in the
ground truth -- it's the memory access instruction that uses the
checked index, found via find_checks.find_real_access() starting from
the verified cmp and branch offsets.

binary_arg is left as '-' for all rows (placeholder, per current scope).

Usage:
    python3 generate_input.py <base_dir> [opt_levels...]

    base_dir     the validating_rust_binaries/code folder (required)
    opt_levels   defaults to all of o0 o1 o2 o3 (pass e.g. "o0" to restrict)
"""

import sys
import os
import json
import hashlib

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from find_checks import get_load_segments, get_exec_sections, get_exec_segments, find_real_access


def offset_to_vaddr(offset: int, load_segs) -> int | None:
    for seg in load_segs:
        seg_off, seg_vaddr, seg_size = seg[0], seg[1], seg[2]
        if seg_off <= offset < seg_off + seg_size:
            return seg_vaddr + (offset - seg_off)
    return None


def classify_ops(ops: str) -> str:
    """Classify operand structure: reg_reg, reg_imm, mem_reg, mem_imm, or other.
    Expects Intel syntax (capstone's default, e.g. 'rax, rsi' / 'rax, 0x4' /
    '[rbp - 0x8], rax'), not AT&T syntax."""
    parts = [p.strip() for p in ops.split(",")]
    if len(parts) != 2:
        return "other"

    def kind(p):
        if "[" in p and "]" in p:
            return "mem"
        # immediate: starts with a hex/decimal digit, or a minus sign then digit
        stripped = p.lstrip("-")
        if stripped.startswith("0x") or stripped.isdigit():
            return "imm"
        # otherwise assume it's a bare register name (rax, eax, r8d, etc.)
        if p.isalnum():
            return "reg"
        return "?"

    a, b = kind(parts[0]), kind(parts[1])
    combo = {a, b}
    if combo == {"reg"}:
        return "reg_reg"
    if combo == {"reg", "imm"}:
        return "reg_imm"
    if combo == {"mem", "reg"}:
        return "mem_reg"
    if combo == {"mem", "imm"}:
        return "mem_imm"
    return "other"


def main():
    if len(sys.argv) < 2:
        sys.exit("usage: python3 generate_input.py <base_dir> [opt_levels...]")
    base_dir = sys.argv[1]
    opt_levels = sys.argv[2:] if len(sys.argv) > 2 else ["o0", "o1", "o2", "o3"]
    n_per_type = 2  # max rows per (crate, type) combination

    verified_dir = os.path.join(base_dir, "verified_ground_truth")
    if not os.path.isdir(verified_dir):
        print(f"[ERROR] {verified_dir} not found")
        sys.exit(1)

    # cache binary bytes/segments per crate/opt so we don't reload repeatedly
    binary_cache = {}

    def get_binary_data(crate_name, opt_level):
        key = (crate_name, opt_level)
        if key in binary_cache:
            return binary_cache[key]
        binary_dir = os.path.join(base_dir, "unstripped_binaries", "delft", crate_name, opt_level)
        if not os.path.isdir(binary_dir):
            binary_cache[key] = None
            return None
        candidates = sorted(os.listdir(binary_dir))
        binary_path = None
        for c in candidates:
            p = os.path.join(binary_dir, c)
            if os.path.isfile(p) and os.access(p, os.X_OK):
                with open(p, "rb") as f:
                    if f.read(4) == b"\x7fELF":
                        binary_path = p
                        break
        if binary_path is None:
            binary_cache[key] = None
            return None

        with open(binary_path, "rb") as f:
            data = f.read()
        load_segs = get_load_segments(data)
        exec_segs = get_exec_sections(data)
        if not exec_segs:
            exec_segs = get_exec_segments(load_segs)

        result = (data, load_segs, exec_segs)
        binary_cache[key] = result
        return result

    rows = []
    skipped_no_access = 0

    crate_filter = os.environ.get("CRATES")
    wanted_crates = {c.strip() for c in crate_filter.split(",") if c.strip()} if crate_filter else None

    for fname in sorted(os.listdir(verified_dir)):
        if not fname.endswith("_verified.json"):
            continue
        # fname is "<crate>_<opt>_verified.json"
        base = fname[: -len("_verified.json")]
        # opt is always the last "_oN" segment
        crate_name, opt_level = base.rsplit("_", 1)

        if wanted_crates is not None and crate_name not in wanted_crates:
            continue

        if opt_level not in opt_levels:
            continue

        with open(os.path.join(verified_dir, fname)) as f:
            entries = json.load(f)

        if not entries:
            continue

        bininfo = get_binary_data(crate_name, opt_level)
        if bininfo is None:
            print(f"[SKIP] {crate_name}/{opt_level}: binary not found")
            continue
        data, load_segs, exec_segs = bininfo

        for e in entries:
            cmp_offset = int(e["cmp_offset_verified"], 16)
            branch_offset_hex = e.get("branch_offset_verified")
            branch_offset = int(branch_offset_hex, 16) if branch_offset_hex else None

            if branch_offset is None:
                skipped_no_access += 1
                continue

            access_offset = find_real_access(data, exec_segs, cmp_offset, branch_offset)
            if access_offset is None:
                skipped_no_access += 1
                continue

            cmp_va = offset_to_vaddr(cmp_offset, load_segs)
            access_va = offset_to_vaddr(access_offset, load_segs)
            if cmp_va is None or access_va is None:
                skipped_no_access += 1
                continue

            # Byte-window fingerprint covering cmp through a bit past the
            # access, so two checks that are the SAME underlying code (e.g.
            # identical monomorphized std/core generic compiled separately
            # into two different crates, landing at two DIFFERENT addresses)
            # are still recognized as duplicates by content, not just by
            # coincidentally-matching address.
            window_end = max(cmp_offset, access_offset) + 16
            byte_window = data[cmp_offset:window_end]
            content_hash = hashlib.sha256(byte_window).hexdigest()

            rows.append({
                "binary": crate_name,
                "cmp_va": hex(cmp_va),
                "access_va": hex(access_va),
                "opt_level": opt_level,
                "binary_arg": "-",
                "_type": classify_ops(e.get("cmp_ops_verified", "")),
                "_content_hash": content_hash,
            })

    print(f"Generated {len(rows)} candidate rows (pre-sampling), "
          f"skipped {skipped_no_access} entries (no branch offset or access not found)\n")

    # Cap to n_per_type rows per (crate, type) combination, for a diverse
    # sample -- but ALSO globally deduplicate across ALL crates, on two
    # levels: exact cmp_va (catches literal shared boilerplate landing at
    # the same address across crates, as found earlier -- e.g. 0x330b8
    # appearing identically in 5 different crates) and instruction-content
    # hash (catches the same underlying code compiled separately into two
    # crates at two DIFFERENT addresses, which address-dedup alone would
    # miss). A crate's own candidate list is processed in order, and a
    # candidate is skipped (moving on to the next one for that crate/type
    # slot) if either its address or its content has already been used by
    # ANY earlier crate in this run.
    from collections import defaultdict
    seen_counts = defaultdict(int)
    seen_global_va = set()
    seen_global_hash = set()
    sampled_rows = []
    skipped_duplicate = 0

    for r in rows:
        key = (r["binary"], r["opt_level"], r["_type"])
        if seen_counts[key] >= n_per_type:
            continue
        if r["cmp_va"] in seen_global_va or r["_content_hash"] in seen_global_hash:
            skipped_duplicate += 1
            continue
        sampled_rows.append(r)
        seen_counts[key] += 1
        seen_global_va.add(r["cmp_va"])
        seen_global_hash.add(r["_content_hash"])

    print(f"After sampling (max {n_per_type} per crate/type, globally deduplicated "
          f"by address and instruction content): {len(sampled_rows)} rows "
          f"({skipped_duplicate} duplicate candidates skipped)\n")

    type_counts = defaultdict(int)
    for r in sampled_rows:
        type_counts[r["_type"]] += 1
    print("Type distribution in sample:", dict(type_counts))
    print()

    rows = sampled_rows

    print("binary\tcmp_va\taccess_va\topt_level\tbinary_arg\ttype")
    for r in rows:
        print(f"{r['binary']}\t{r['cmp_va']}\t{r['access_va']}\t{r['opt_level']}\t{r['binary_arg']}\t{r['_type']}")

    out_dir = os.path.join(base_dir, "input_tables_new")
    os.makedirs(out_dir, exist_ok=True)

    from itertools import groupby
    rows_by_crate = {}
    for r in rows:
        rows_by_crate.setdefault(r["binary"], []).append(r)

    for crate, crate_rows in rows_by_crate.items():
        out_path = os.path.join(out_dir, f"{crate}.tsv")
        with open(out_path, "w") as f:
            f.write("binary\tcmp_va\taccess_va\topt_level\tbinary_arg\n")
            for r in crate_rows:
                f.write(f"{r['binary']}\t{r['cmp_va']}\t{r['access_va']}\t{r['opt_level']}\t{r['binary_arg']}\n")

    print(f"\nWritten {len(rows_by_crate)} per-crate files to {out_dir}/ "
          f"(type column omitted from files, shown above for review)")


if __name__ == "__main__":
    main()