#!/usr/bin/env python3
"""The real array access after a bounds check when the index is first turned into a byte offset
(struct elements): `lea d,[i+i*2]; shl d,4; cmp byte [rax+d],..` (48-byte elements), `imul rcx,r12,0x58`,
`lea d,[i+i*4]; lea p,[rax+d*4]; cmp dword [p+8],0` (20-byte elements, field 8).

Used by Stride Containment when the first scaled operand after the check is such an address computation
(a lea), which only computes an offset and does not give the element size. Disassembly only.

follow(instructions_after_cmp, cmp_operands, jump) -> None or a dict:
  access_va, src (index register), E (element size, bytes), f (field offset inside an element),
  w (bytes the access moves), mem {base, index, scale, disp} of the access operand, array_base (the
  register holding the array start), form "scaled" | "derived", mult, plain (a plain byte index)."""
import re

FAM = {}
for r64, r32, r16, r8 in [("rax", "eax", "ax", "al"), ("rbx", "ebx", "bx", "bl"), ("rcx", "ecx", "cx", "cl"),
                          ("rdx", "edx", "dx", "dl"), ("rsi", "esi", "si", "sil"), ("rdi", "edi", "di", "dil"),
                          ("rbp", "ebp", "bp", "bpl"), ("rsp", "esp", "sp", "spl")]:
    for n in (r64, r32, r16, r8): FAM[n] = r64
for k in range(8, 16):
    for n in (f"r{k}", f"r{k}d", f"r{k}w", f"r{k}b"): FAM[n] = f"r{k}"
SIZE = {"byte": 1, "word": 2, "dword": 4, "qword": 8, "tbyte": 10, "xmmword": 16, "ymmword": 32, "zmmword": 64}
NOWRITE = {"cmp", "test", "push", "nop", "bt"}
MAXN = 12


def fam(tok):
    return FAM.get(tok.strip().lower()) if tok is not None else None


def is32(tok):
    return bool(re.fullmatch(r"e[a-z]{2}|r\d+d", tok.strip().lower()))


def num(tok):
    tok = tok.strip().lower()
    return int(tok, 0) if re.fullmatch(r"-?(0x[0-9a-f]+|\d+)", tok) else None


def mem(op):
    m = re.search(r"\[([^\]]*)\]", op)
    if not m:
        return None
    base = index = None; scale = 1; disp = 0
    for sign, term in re.findall(r"([+-]?)\s*([^+-]+)", m.group(1)):
        term = term.strip()
        if "*" in term:
            r, s = [x.strip() for x in term.split("*", 1)]
            if fam(r) is None or num(s) is None: return None
            index, scale = fam(r), num(s)
        elif fam(term):
            if base is None: base = fam(term)
            elif index is None: index = fam(term)
            else: return None
        elif num(term) is not None:
            disp += num(term) * (-1 if sign == "-" else 1)
        else:
            return None                                   # rip-relative, segment, ... : not an array access
    return dict(base=base, index=index, scale=scale, disp=disp)


def width(op):
    w = op.strip().split()[0].lower() if op.strip() else ""
    return SIZE.get(w)


def split_ops(ops):
    return [p.strip() for p in ops.split(",")] if ops.strip() else []


def follow(after, cmp_operands, jump=""):
    parts = split_ops(cmp_operands)
    if len(parts) != 2:
        return None
    regs = [((None, False) if "[" in p else (fam(p), is32(p))) for p in parts]   # a bound in memory is fine
    # which operand is the index: first for `cmp index, len; jae/jb`, second for `cmp len, index; jbe/ja`
    # (the validator's own rule for index_registers); unknown jump: none (no fallback)
    if jump in ("jae", "jnb", "jnc", "jb", "jnae", "jc"): idx = [0]
    elif jump in ("jbe", "jna", "ja", "jnbe"): idx = [1]
    else: return None
    scaled = {regs[i][0]: (regs[i][0], 1) for i in idx if regs[i][0]}   # reg -> (index source, multiplier)
    if not scaled:
        return None
    derived = {}                                          # reg -> (source, E, offset): array start + i*E + off
    for ins in after[:MAXN]:
        mn, ops = ins["mnem"], ins["operands"]
        if mn in ("call", "ret", "jmp") or mn.startswith("ret"):
            break
        if mn.startswith("j"):
            continue                                      # conditional jump: keep the fall-through path
        p = split_ops(ops)
        # 1. is this the access? a real memory operand built from a tracked register
        if mn not in ("lea", "nop") and not mn.startswith("prefetch"):
            for q in p:
                m = mem(q) if "[" in q else None
                if not m:
                    continue
                hit = None
                for a, b in ((m["index"], m["base"]), (m["base"], m["index"])):   # r2 may print [d + B]
                    if a in scaled and b is not None and b not in scaled and b not in derived:
                        src, mult = scaled[a]
                        sc = m["scale"] if a == m["index"] else 1
                        if b is None and m["base"] == a: sc = 1
                        hit = dict(form="scaled", src=src, mult=mult, reg=a, E=mult * sc, f=m["disp"], array_base=b,
                                   mem=dict(base=b, index=a, scale=sc, disp=m["disp"]))
                        break
                if hit is None and m["base"] in derived and m["index"] is None:
                    src, E, off, B = derived[m["base"]]
                    hit = dict(form="derived", src=src, mult=None, reg=m["base"], E=E, f=off + m["disp"], array_base=B,
                               mem=dict(base=m["base"], index=None, scale=1, disp=m["disp"]))
                if hit:
                    src_i = [i for i, (r, _) in enumerate(regs) if r == hit["src"]]
                    if not src_i or hit["E"] <= 0:
                        return None
                    o = parts[1 - src_i[0]]
                    other = ({"reg": [fam(o), is32(o)]} if fam(o) else
                             {"const": num(o) + (1 if jump in ("ja", "jnbe") else 0)} if num(o) is not None else None)
                    hit.update(access_va=ins["va"], access=f"{mn} {ops}", w=width(q),
                               src32=regs[src_i[0]][1], other=other)
                    if hit["E"] == 1 and hit["form"] == "scaled" and hit["mult"] == 1:
                        hit["plain"] = True              # a plain byte index: no struct, still a valid fallback
                    return hit
        # 2. update what the tracked registers hold
        dst = fam(p[0]) if p and "[" not in p[0] else None
        new = None
        if mn == "lea" and dst and len(p) == 2:
            m = mem(p[1])
            if m:
                b, i, s, d = m["base"], m["index"], m["scale"], m["disp"]
                if b and i and b == i and b in scaled and d == 0:                 # lea d,[x + x*k]
                    new = ("s", scaled[b][0], scaled[b][1] * (s + 1))
                elif b is None and i in scaled and d == 0:                        # lea d,[x*k]
                    new = ("s", scaled[i][0], scaled[i][1] * s)
                elif i in scaled and b and b not in scaled and b not in derived:  # lea p,[B + d*s + c]
                    new = ("d", scaled[i][0], scaled[i][1] * s, d, b)
                elif b in scaled and i and i not in scaled and i not in derived and s == 1:   # lea p,[d + B]
                    new = ("d", scaled[b][0], scaled[b][1], d, i)
                elif b in derived and i is None:                                  # lea p,[p + c]
                    src, E, off, B = derived[b]; new = ("d", src, E, off + d, B)
        elif mn == "shl" and dst in scaled and len(p) == 2 and num(p[1]) is not None:
            new = ("s", scaled[dst][0], scaled[dst][1] << num(p[1]))
        elif mn == "imul" and dst and len(p) == 3 and fam(p[1]) in scaled and num(p[2]) is not None:
            new = ("s", scaled[fam(p[1])][0], scaled[fam(p[1])][1] * num(p[2]))
        elif mn == "add" and dst in scaled and len(p) == 2 and fam(p[1]) in scaled \
                and scaled[fam(p[1])][1] == 1 and scaled[fam(p[1])][0] == scaled[dst][0]:
            new = ("s", scaled[dst][0], scaled[dst][1] + 1)                       # d = i*k + i
        elif mn == "add" and dst in derived and len(p) == 2 and num(p[1]) is not None:
            src, E, off, B = derived[dst]; new = ("d", src, E, off + num(p[1]), B)
        elif mn == "add" and dst and dst not in scaled and dst not in derived and len(p) == 2 \
                and fam(p[1]) in scaled:
            src, mult = scaled[fam(p[1])]; new = ("d", src, mult, 0, dst)         # B += i*E
        elif mn == "mov" and dst and len(p) == 2 and fam(p[1]) in scaled and "[" not in p[1]:
            new = ("s",) + scaled[fam(p[1])]
        elif mn == "mov" and dst and len(p) == 2 and fam(p[1]) in derived and "[" not in p[1]:
            new = ("d",) + derived[fam(p[1])]
        if dst and (new is not None or mn not in NOWRITE):
            scaled.pop(dst, None); derived.pop(dst, None)
        if new:
            if new[0] == "s": scaled[dst] = (new[1], new[2])
            else: derived[dst] = (new[1], new[2], new[3], new[4])
    return None
