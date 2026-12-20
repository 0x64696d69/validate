# generate_verified_gt.py: runs across all crates under unstripped_binaries/delft,
# for each of the 4 opt levels (o0-o3):
#
#   1. loads that crate/opt-level's ground truth JSON (all_pairs.json, or
#      whatever the actual filename is under ground_truth_results/).
#   2. filters to genuine panic_bounds_check entries (via panic_symbol).
#   3. translates each entry's cmp_address/branch_addr/call_addr from vaddr
#      to file offset, using the corresponding unstripped binary's real
#      ELF load segments (via find_checks.get_load_segments), and
#      verifies cmp_address actually disassembles to a cmp/test instruction
#      at that translated offset.
#   4. writes a per-crate, per-opt-level JSON containing only entries
#      that passed verification, with both the original addresses and
#      the translated file offsets included.
#
# binaries expected at:
#     unstripped_binaries/delft/<CRATE_NAME>/<OPT_LEVEL>/<BINARY_NAME>
#     (first alphabetically if multiple)
#
# ground truth expected at:
#     ground_truth_results/delft/delft_<CRATE_NAME>_<OPT_LEVEL>/<BINARY_NAME>/<ground_truth_filename>
#
# usage:
#     python3 generate_gt.py <base_dir> [ground_truth_filename]
#
#     base_dir       the validating_rust_binaries/code folder (required)
#     ground_truth_filename    defaults to all_pairs.json

import sys
import os
import json

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from find_checks import get_load_segments, DISASSEMBLER


TARGET_SYMBOL = "core::panicking::panic_bounds_check"
OPT_LEVELS = ["o0", "o1", "o2", "o3"]
CMP_LIKE = {"cmp", "cmpq", "cmpl", "cmpb", "cmpw", "test", "testq", "testl", "testb", "testw"}


def vaddr_to_offset(vaddr: int, load_segments):
    for segment in load_segments:
        segment_offset, segment_vaddr, segment_size = segment[0], segment[1], segment[2]
        if segment_vaddr <= vaddr < segment_vaddr + segment_size:
            return segment_offset + (vaddr - segment_vaddr)
    return None


def find_cmp_near(data: bytes, target_offset: int, call_offset, window: int = 32, branch_tolerance: int = 64):
    # search a small window backward and forward from target_offset for
    # cmp/test instructions, but only accept a candidate if its immediately
    # following conditional branch actually targets somewhere near the
    # ground-truth call_addr (the real panic call site) -- proximity to
    # target_offset alone isn't enough, since a function can have several
    # unrelated comparisons nearby, and matching on proximity risks
    # grabbing a stray, unrelated cmp instead of the real check.
    #
    # returns (found_offset, instruction) or (None, None).
    from find_checks import DISASSEMBLER as _CS  # reuse capstone instance

    COND_JUMPS = {
        'ja', 'jae', 'jb', 'jbe', 'jg', 'jge', 'jl', 'jle',
        'je', 'jne', 'jz', 'jnz', 'jc', 'jnc', 'jo', 'jno',
        'js', 'jns', 'jp', 'jnp',
    }

    search_start = max(0, target_offset - window)
    search_end = min(len(data), target_offset + window + 16)  # pad end for branch lookahead
    chunk = data[search_start:search_end]
    instructions = list(DISASSEMBLER.disasm(chunk, search_start))

    candidates = []
    for i, instruction in enumerate(instructions):
        if instruction.mnemonic not in CMP_LIKE:
            continue
        distance = abs(instruction.address - target_offset)
        candidates.append((distance, i, instruction))
    candidates.sort(key=lambda candidate: candidate[0])  # closest first

    for distance, i, instruction in candidates:
        # look at the next instruction(s) for a conditional branch
        for j in range(i + 1, min(i + 3, len(instructions))):
            next_instruction = instructions[j]
            if next_instruction.mnemonic in COND_JUMPS:
                try:
                    branch_target = int(next_instruction.op_str.strip(), 16)
                except ValueError:
                    continue
                if call_offset is not None and abs(branch_target - call_offset) <= branch_tolerance:
                    return instruction.address, instruction
                break  # only check the first branch after this cmp

    return None, None


def disassemble_at(data: bytes, offset, n_bytes: int = 16):
    if offset is None or offset < 0 or offset >= len(data):
        return None
    chunk = data[offset:offset + n_bytes]
    instructions = list(DISASSEMBLER.disasm(chunk, offset))
    return instructions[0] if instructions else None


def find_binary(binary_dir: str):
    if not os.path.isdir(binary_dir):
        return None
    candidates = []
    for entry in sorted(os.listdir(binary_dir)):
        candidate_path = os.path.join(binary_dir, entry)
        if os.path.isfile(candidate_path) and os.access(candidate_path, os.X_OK):
            try:
                with open(candidate_path, "rb") as handle:
                    if handle.read(4) == b"\x7fELF":
                        candidates.append(candidate_path)
            except OSError:
                continue
    return candidates[0] if candidates else None


def process_crate_opt(crate_name: str, opt_level: str, base_dir: str, ground_truth_filename: str):
    binary_dir = os.path.join(base_dir, "unstripped_binaries", "delft", crate_name, opt_level)
    binary_path = find_binary(binary_dir)
    if binary_path is None:
        print(f"  [{crate_name}/{opt_level}] [SKIP] no binary found under {binary_dir}")
        return None

    binary_name = os.path.basename(binary_path)
    ground_truth_path = os.path.join(base_dir, "ground_truth_results", "delft",
                            f"delft_{crate_name}_{opt_level}", binary_name, ground_truth_filename)
    if not os.path.isfile(ground_truth_path):
        print(f"  [{crate_name}/{opt_level}] [SKIP] no ground truth found at {ground_truth_path}")
        return None

    print(f"  [{crate_name}/{opt_level}] binary : {binary_path}")
    print(f"  [{crate_name}/{opt_level}] gt     : {ground_truth_path}")
    print(f"  [{crate_name}/{opt_level}] binary_name used for both: {binary_name!r}")

    with open(binary_path, "rb") as handle:
        data = handle.read()
    load_segments = get_load_segments(data)

    with open(ground_truth_path) as handle:
        entries = json.load(handle)
    entries = entries if isinstance(entries, list) else entries.get("entries", entries)

    bounds_checks = [entry for entry in entries if entry.get("panic_symbol") == TARGET_SYMBOL]

    verified = []
    failed_samples = []
    for entry in bounds_checks:
        cmp_address = int(entry["cmp_addr"], 16)
        cmp_offset = vaddr_to_offset(cmp_address, load_segments)
        instruction = disassemble_at(data, cmp_offset)
        exact_match = instruction is not None and instruction.mnemonic in CMP_LIKE

        call_offset = None
        if entry.get("call_addr"):
            call_offset = vaddr_to_offset(int(entry["call_addr"], 16), load_segments)

        if exact_match:
            found_offset = cmp_offset
        else:
            found_offset, instruction = find_cmp_near(data, cmp_offset, call_offset)

        if instruction is None or instruction.mnemonic not in CMP_LIKE:
            if len(failed_samples) < 10:
                failed_samples.append({
                    "cmp_addr": entry["cmp_addr"],
                    "cmp_offset": hex(cmp_offset) if cmp_offset is not None else None,
                    "found_mnem": instruction.mnemonic if instruction else None,
                    "found_ops": instruction.op_str if instruction else None,
                    "function": entry.get("function"),
                })
            continue  # failed verification, drop silently (counted below)

        entry_out = dict(entry)  # copy original fields
        entry_out["cmp_offset_verified"] = hex(found_offset)
        entry_out["cmp_mnem_verified"] = instruction.mnemonic
        entry_out["cmp_ops_verified"] = instruction.op_str
        entry_out["exact_match"] = exact_match
        if not exact_match:
            entry_out["window_shift_bytes"] = found_offset - cmp_offset

        # also translate branch/call addrs for convenience downstream
        for field in ("branch_addr", "call_addr"):
            if entry.get(field):
                address = int(entry[field], 16)
                offset = vaddr_to_offset(address, load_segments)
                if offset is not None:
                    entry_out[f"{field.replace('_addr', '')}_offset_verified"] = hex(offset)

        verified.append(entry_out)

    print(f"  [{crate_name}/{opt_level}] {len(entries)} total, "
          f"{len(bounds_checks)} panic_bounds_check, "
          f"{len(verified)} verified ({len(bounds_checks) - len(verified)} failed verification)")

    fail_rate = (len(bounds_checks) - len(verified)) / len(bounds_checks) if bounds_checks else 0
    if fail_rate > 0.3:
        print(f"    [HIGH FAILURE RATE] sample of failed entries:")
        for sample in failed_samples:
            print(f"      cmp_addr={sample['cmp_addr']:<12} -> offset={sample['cmp_offset']}  "
                  f"found: {sample['found_mnem']} {sample['found_ops']}  function={sample['function']}")

    return verified


def calibrate_base(bounds_checks, data, load_segments, candidate_bases):
    # for a set of candidate base offsets, translate each entry's cmp_address
    # minus that base through load segments, and count how many land on
    # a real cmp/test instruction. returns (best_base, best_count, all_results).
    results = []
    for base in candidate_bases:
        count = 0
        for entry in bounds_checks:
            cmp_address = int(entry["cmp_addr"], 16) - base
            offset = vaddr_to_offset(cmp_address, load_segments)
            instruction = disassemble_at(data, offset)
            if instruction is not None and instruction.mnemonic in CMP_LIKE:
                count += 1
        results.append((base, count))
    results.sort(key=lambda result: -result[1])
    return results


def main():
    if len(sys.argv) < 2:
        sys.exit("usage: python3 generate_gt.py <base_dir> [ground_truth_filename]")
    base_dir = sys.argv[1]
    ground_truth_filename = sys.argv[2] if len(sys.argv) > 2 else "all_pairs.json"
    calibrate_crate = sys.argv[3] if len(sys.argv) > 3 else None
    calibrate_opt = sys.argv[4] if len(sys.argv) > 4 else None

    if calibrate_crate:
        binary_dir = os.path.join(base_dir, "unstripped_binaries", "delft", calibrate_crate, calibrate_opt)
        binary_path = find_binary(binary_dir)
        binary_name = os.path.basename(binary_path)
        ground_truth_path = os.path.join(base_dir, "ground_truth_results", "delft",
                                f"delft_{calibrate_crate}_{calibrate_opt}", binary_name, ground_truth_filename)

        with open(binary_path, "rb") as handle:
            data = handle.read()
        load_segments = get_load_segments(data)

        with open(ground_truth_path) as handle:
            entries = json.load(handle)
        entries = entries if isinstance(entries, list) else entries.get("entries", entries)
        bounds_checks = [entry for entry in entries if entry.get("panic_symbol") == TARGET_SYMBOL]

        print(f"Calibrating base offset for {calibrate_crate}/{calibrate_opt} "
              f"({len(bounds_checks)} panic_bounds_check entries)")

        # try base=0 plus a range of page-aligned candidates. 0x1f80000 was
        # our hand-derived guess; scan around it plus common round values.
        candidates = [0]
        for base in [0x1000000, 0x1f00000, 0x1f70000, 0x1f80000, 0x1f90000,
                     0x2000000, 0x555555554000]:
            candidates.append(base)
        # also scan a fine-grained range around 0x1f80000 in case it's not exact
        for delta in range(-0x20000, 0x20000 + 1, 0x1000):
            candidates.append(0x1f80000 + delta)
        candidates = sorted(set(candidates))

        results = calibrate_base(bounds_checks, data, load_segments, candidates)

        print(f"\nTop 10 candidate bases by verification count "
              f"(out of {len(bounds_checks)} total):")
        for base, count in results[:10]:
            print(f"  base=0x{base:x}  verified={count}  ({100*count/len(bounds_checks):.1f}%)")

        sys.exit(0)

    # ... (normal per-crate/opt loop unchanged below)

    unstripped_root = os.path.join(base_dir, "unstripped_binaries", "delft")
    if not os.path.isdir(unstripped_root):
        print(f"[ERROR] {unstripped_root} not found")
        sys.exit(1)

    crates = sorted(crate_dir for crate_dir in os.listdir(unstripped_root)
                     if os.path.isdir(os.path.join(unstripped_root, crate_dir)))

    crate_filter = os.environ.get("CRATES")
    if crate_filter:
        wanted = {requested_crate.strip() for requested_crate in crate_filter.split(",") if requested_crate.strip()}
        crates = [requested_crate for requested_crate in crates if requested_crate in wanted]
        missing = wanted - set(crates)
        if missing:
            print(f"[WARN] requested crates not found under {unstripped_root}: {sorted(missing)}")

    print(f"Found {len(crates)} crates to process: {crates}\n")

    out_dir = os.path.join(base_dir, "verified_ground_truth")
    os.makedirs(out_dir, exist_ok=True)

    grand_total_verified = 0
    for crate in crates:
        for opt in OPT_LEVELS:
            verified = process_crate_opt(crate, opt, base_dir, ground_truth_filename)
            if verified is None:
                continue
            grand_total_verified += len(verified)

            out_path = os.path.join(out_dir, f"{crate}_{opt}_verified.json")
            with open(out_path, "w") as handle:
                json.dump(verified, handle, indent=2)

    print(f"\nTotal verified panic_bounds_check entries across all crates/opt-levels: "
          f"{grand_total_verified}")
    print(f"Written to {out_dir}/")


if __name__ == "__main__":
    main()