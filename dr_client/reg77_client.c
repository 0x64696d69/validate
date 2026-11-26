#include "dr_api.h"
#include "drmgr.h"
#include "drwrap.h"
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

/* value-matching client. instruments every cmp/test/sub with two usable
   operands and logs the ones whose operands look like (index, bound), with a
   tolerance of one either side since the constant is not always exact.

   unlike the locator client, nothing here knows which instruction to look at
   in advance -- it is the thing that finds candidates in the first place, so
   the filtering happens at runtime rather than by address.

   the visit counter is bumped before any filtering: it records how often the
   instruction ran, not how often it matched.

   in:  target_index.txt (index, bound, optional report-all flag)
        debug_addr.txt (optional static va to trace in detail)
   out: reg77_hits.log, "[#N] hit at 0x..." blocks
*/

static file_t hits_log;
static uint64 hit_count = 0;
static uint64 target_index = 0;
static uint64 target_bound = 0;
static uint64 load_base = 0;
static int report_all_mode = 0;
static void *visit_lock;
static app_pc debug_target_pc = NULL;

// runtime file paths. DR_CLIENT_DIR wins so the pipeline can be relocated; the
// old absolute path is the fallback.
static const char *client_file(const char *name) {
    static char bufs[8][512];
    static int  next = 0;
    const char *dir = getenv("DR_CLIENT_DIR");
    char *buf;

    if (dir == NULL || dir[0] == '\0')
        dir = ".";

    buf = bufs[next++ & 7];
    dr_snprintf(buf, sizeof(bufs[0]), "%s/%s", dir, name);
    return buf;
}

static void event_exit(void);
static dr_emit_flags_t event_bb(void *drcontext, void *tag, instrlist_t *bb, instr_t *instr, bool for_trace, bool translating, void *user_data);

// heap hooks, same as the locator's: malloc/calloc/realloc/free are wrapped the
// moment libc loads, so stride_contained gets a real allocation size.
static void wrap_malloc_pre(void *wrapcxt, void **user_data) {
    size_t sz = (size_t)drwrap_get_arg(wrapcxt, 0);
    *user_data = (void *)(uintptr_t)sz;
}

static void wrap_malloc_post(void *wrapcxt, void *user_data) {
    void *ptr = drwrap_get_retval(wrapcxt);
    size_t sz = (size_t)(uintptr_t)user_data;
    if (!ptr || sz == 0) return;
    char buf[128];
    int len = dr_snprintf(buf, sizeof(buf),
        "[heap] ALLOC malloc ptr=0x%llx bytes=%llu\n",
        (unsigned long long)(uintptr_t)ptr,
        (unsigned long long)sz);
    dr_write_file(hits_log, buf, (size_t)len);
}

static void wrap_calloc_pre(void *wrapcxt, void **user_data) {
    size_t n  = (size_t)drwrap_get_arg(wrapcxt, 0);
    size_t sz = (size_t)drwrap_get_arg(wrapcxt, 1);
    *user_data = (void *)(uintptr_t)(n * sz);
}

static void wrap_calloc_post(void *wrapcxt, void *user_data) {
    void *ptr = drwrap_get_retval(wrapcxt);
    size_t sz = (size_t)(uintptr_t)user_data;
    if (!ptr || sz == 0) return;
    char buf[128];
    int len = dr_snprintf(buf, sizeof(buf),
        "[heap] ALLOC calloc ptr=0x%llx bytes=%llu\n",
        (unsigned long long)(uintptr_t)ptr,
        (unsigned long long)sz);
    dr_write_file(hits_log, buf, (size_t)len);
}

typedef struct { void *old_ptr; size_t new_sz; } realloc_pre_t;

static void wrap_realloc_pre(void *wrapcxt, void **user_data) {
    realloc_pre_t *d = dr_global_alloc(sizeof(realloc_pre_t));
    d->old_ptr = drwrap_get_arg(wrapcxt, 0);
    d->new_sz  = (size_t)drwrap_get_arg(wrapcxt, 1);
    *user_data = d;
}

static void wrap_realloc_post(void *wrapcxt, void *user_data) {
    realloc_pre_t *d = (realloc_pre_t *)user_data;
    void *new_ptr = drwrap_get_retval(wrapcxt);
    if (!new_ptr) { dr_global_free(d, sizeof(realloc_pre_t)); return; }
    char buf[128];
    int len = dr_snprintf(buf, sizeof(buf),
        "[heap] REALLOC old=0x%llx new=0x%llx bytes=%llu\n",
        (unsigned long long)(uintptr_t)d->old_ptr,
        (unsigned long long)(uintptr_t)new_ptr,
        (unsigned long long)d->new_sz);
    dr_write_file(hits_log, buf, (size_t)len);
    dr_global_free(d, sizeof(realloc_pre_t));
}

static void wrap_free_pre(void *wrapcxt, void **user_data) {
    void *ptr = drwrap_get_arg(wrapcxt, 0);
    if (!ptr) return;
    char buf[128];
    int len = dr_snprintf(buf, sizeof(buf),
        "[heap] FREE ptr=0x%llx\n",
        (unsigned long long)(uintptr_t)ptr);
    dr_write_file(hits_log, buf, (size_t)len);
}

static void module_load_event(void *drcontext, const module_data_t *mod, bool loaded) {
    const char *name = dr_module_preferred_name(mod);
    if (name && strstr(name, "libc.so")) { // glibc only, a musl target matches nothing
        app_pc malloc_pc  = (app_pc)dr_get_proc_address(mod->handle, "malloc");
        app_pc calloc_pc  = (app_pc)dr_get_proc_address(mod->handle, "calloc");
        app_pc realloc_pc = (app_pc)dr_get_proc_address(mod->handle, "realloc");
        app_pc free_pc    = (app_pc)dr_get_proc_address(mod->handle, "free");

        if (malloc_pc)  drwrap_wrap(malloc_pc,  wrap_malloc_pre,  wrap_malloc_post);
        if (calloc_pc)  drwrap_wrap(calloc_pc,  wrap_calloc_pre,  wrap_calloc_post);
        if (realloc_pc) drwrap_wrap(realloc_pc, wrap_realloc_pre, wrap_realloc_post);
        if (free_pc)    drwrap_wrap(free_pc,     wrap_free_pre,    NULL);

        char buf[128];
        int len = dr_snprintf(buf, sizeof(buf), "[heap] hooked libc @ %s\n", name);
        dr_write_file(hits_log, buf, (size_t)len);
    }
}

// value-matching mode still resolves the chain's got slot: walk the jump target
// looking for the indirect call that is followed by ud2, then read the slot at
// runtime to see where it actually points. the address-mode client drops all of
// this, because the static pipeline hands it the target directly.
//
// this is a heuristic on a disassembly string, not on the operand: the call is
// printed as "call qword ptr [rip+0x...]" and the hex after the first 0x is the
// slot we want.
static void log_got_resolution(void *drcontext, app_pc jump_target) {
    app_pc scan = jump_target;
    int max_insns = 24;

    for (int i = 0; i < max_insns; i++) {
        instr_t insn;
        instr_init(drcontext, &insn);
        app_pc after = decode(drcontext, scan, &insn);
        if (after == NULL) { instr_free(drcontext, &insn); break; }

        int op = instr_get_opcode(&insn);

        if (op == OP_call_ind) {
            app_pc got_slot = NULL;
            char call_dis[256];
            instr_disassemble_to_buffer(drcontext, &insn, call_dis, sizeof(call_dis));

            char *hex_start = strstr(call_dis, "0x");
            if (hex_start) {
                unsigned long long addr = 0;
                char *p = hex_start + 2;
                while ((*p >= '0' && *p <= '9') ||
                       (*p >= 'a' && *p <= 'f') ||
                       (*p >= 'A' && *p <= 'F')) {
                    unsigned int nibble;
                    if (*p >= '0' && *p <= '9')      nibble = *p - '0';
                    else if (*p >= 'a' && *p <= 'f') nibble = *p - 'a' + 10;
                    else                             nibble = *p - 'A' + 10;
                    addr = (addr << 4) | nibble;
                    p++;
                }
                got_slot = (app_pc)(uintptr_t)addr;
            }

            if (got_slot != NULL) {
                app_pc resolved = NULL;
                bool ok = dr_safe_read(got_slot, sizeof(app_pc), &resolved, NULL);
                if (ok && resolved != NULL) {
                    uint64 resolved_off = (uint64)(uintptr_t)resolved - load_base;
                    char buf[192];
                    int len = dr_snprintf(buf, sizeof(buf),
                        "[got] slot=0x%llx -> 0x%llx (+0x%llx)\n",
                        (unsigned long long)(uintptr_t)got_slot,
                        (unsigned long long)(uintptr_t)resolved,
                        (unsigned long long)resolved_off);
                    dr_write_file(hits_log, buf, (size_t)len);
                }
            }
        }

        if (op == OP_ret || op == OP_ret_far) { // left the panic block
            instr_free(drcontext, &insn);
            break;
        }

        instr_free(drcontext, &insn);
        scan = after;
    }
}

// the conditional jump right after the cmp, if there is one within a few
// instructions. that jump's taken target is where the panic chain starts.
static void log_jump_target_got(void *drcontext, app_pc cmp_pc) {
    app_pc scan = cmp_pc;
    int max_insns = 5;

    for (int i = 0; i < max_insns; i++) {
        instr_t insn;
        instr_init(drcontext, &insn);
        app_pc after = decode(drcontext, scan, &insn);
        if (after == NULL) { instr_free(drcontext, &insn); break; }

        int op = instr_get_opcode(&insn);

        if (op == OP_jnb  || op == OP_jnbe || op == OP_jb   || op == OP_jbe ||
            op == OP_jl   || op == OP_jnl  || op == OP_jle  || op == OP_jnle ||
            op == OP_jz   || op == OP_jnz  || op == OP_jo   || op == OP_jno  ||
            op == OP_js   || op == OP_jns  || op == OP_jp   || op == OP_jnp) {

            if (instr_num_srcs(&insn) > 0) {
                opnd_t tgt = instr_get_src(&insn, 0);
                if (opnd_is_pc(tgt)) {
                    app_pc jump_target = opnd_get_pc(tgt);
                    instr_free(drcontext, &insn);
                    log_got_resolution(drcontext, jump_target);
                    return;
                }
            }
        }

        instr_free(drcontext, &insn);
        scan = after;
    }
}

// one line of disassembly at pc. returns the instruction length, or 0 when the
// bytes don't decode.
static int disasm_at(void *drcontext, app_pc pc, char *buf, size_t bufsz) {
    char tmp[256];
    instr_t instr;
    instr_init(drcontext, &instr);
    app_pc next = decode(drcontext, pc, &instr);
    if (next == NULL) {
        dr_snprintf(buf, bufsz, "  0x%llx (+0x%llx)  <decode error>\n",
            (unsigned long long)(uintptr_t)pc,
            (unsigned long long)((uint64)(uintptr_t)pc - load_base));
        instr_free(drcontext, &instr);
        return 0;
    }
    instr_disassemble_to_buffer(drcontext, &instr, tmp, sizeof(tmp));
    dr_snprintf(buf, bufsz, "  0x%llx (+0x%llx)  %s\n",
            (unsigned long long)(uintptr_t)pc,
            (unsigned long long)((uint64)(uintptr_t)pc - load_base),
            tmp);
    int size = (int)(next - pc);
    instr_free(drcontext, &instr);
    return size;
}

// a register sometimes holds a value narrower than the full 64 bits, and dr
// gives back the whole register -- so mask by the operand size.
static reg_t reg_value_sized(reg_id_t reg, dr_mcontext_t *mc) {
    reg_t val = reg_get_value(reg_to_pointer_sized(reg), mc);
    switch (reg_get_size(reg)) {
    case OPSZ_1: return val & 0xff;
    case OPSZ_2: return val & 0xffff;
    case OPSZ_4: return val & 0xffffffff;
    default:     return val;
    }
}

#define KIND_REG 0
#define KIND_IMM 1
#define KIND_MEM 2

// turn one operand into up to two candidate values. a register contributes its
// own value plus whatever it points at, which is how an index that lives behind
// a load still gets matched.
static int resolve_opnd(uint kind, reg_id_t reg, uint64 imm, dr_mcontext_t *mc, reg_t *out_vals, char out_descs[2][64]) {
    if (kind == KIND_IMM) {
        out_vals[0] = (reg_t)imm;
        dr_snprintf(out_descs[0], 64, "$0x%llx", (unsigned long long)imm);
        return 1;
    }
    if (kind == KIND_REG) {
        reg_t rv = reg_value_sized(reg, mc);
        out_vals[0] = rv;
        dr_snprintf(out_descs[0], 64, "%s=%llu",
                    get_register_name(reg), (unsigned long long)rv);
        reg_t addr = reg_get_value(reg_to_pointer_sized(reg), mc);
        reg_t mem_val = 0;
        if (dr_safe_read((void *)addr, sizeof(reg_t), &mem_val, NULL)) {
            out_vals[1] = mem_val;
            dr_snprintf(out_descs[1], 64, "*%s=%llu",
                        get_register_name(reg), (unsigned long long)mem_val);
            return 2;
        }
        return 1;
    }
    if (kind == KIND_MEM) {
        reg_t addr = reg_get_value(reg_to_pointer_sized(reg), mc) + (reg_t)imm;
        reg_t mem_val = 0;
        if (dr_safe_read((void *)addr, sizeof(reg_t), &mem_val, NULL)) {
            out_vals[0] = mem_val;
            dr_snprintf(out_descs[0], 64, "(%s+0x%llx)=%llu",
                        get_register_name(reg), (unsigned long long)imm,
                        (unsigned long long)mem_val);
            return 1;
        }
        return 0;
    }
    return 0;
}

// the n instructions directly before addr, found by decoding forward from a
// safe distance back. x86 has no backwards disassembler, and no instruction is
// longer than 15 bytes.
static int prev_instructions(void *drcontext, app_pc addr, app_pc *out, int n) {
    app_pc scan = addr - n * 15;
    app_pc buf[256];
    int count = 0;
    while (scan < addr) {
        instr_t instr;
        instr_init(drcontext, &instr);
        app_pc next = decode(drcontext, scan, &instr);
        instr_free(drcontext, &instr);
        if (next == NULL || next > addr) { scan++; continue; } // resync a byte at a time
        if (count < 256) buf[count++] = scan;
        scan = next;
    }
    int start = count > n ? count - n : 0;
    int taken = count - start;
    for (int i = 0; i < taken; i++)
        out[i] = buf[start + i];
    return taken;
}

static const struct {
    const char *name;
    reg_id_t    id;
} gp_regs[] = {
    { "rax", DR_REG_RAX }, { "rbx", DR_REG_RBX },
    { "rcx", DR_REG_RCX }, { "rdx", DR_REG_RDX },
    { "rsi", DR_REG_RSI }, { "rdi", DR_REG_RDI },
    { "rbp", DR_REG_RBP }, { "rsp", DR_REG_RSP },
    { "r8",  DR_REG_R8  }, { "r9",  DR_REG_R9  },
    { "r10", DR_REG_R10 }, { "r11", DR_REG_R11 },
    { "r12", DR_REG_R12 }, { "r13", DR_REG_R13 },
    { "r14", DR_REG_R14 }, { "r15", DR_REG_R15 },
};
#define GP_REG_COUNT (sizeof(gp_regs) / sizeof(gp_regs[0]))

static void dump_regs(dr_mcontext_t *mc) {
    for (size_t i = 0; i < GP_REG_COUNT; i++) {
        reg_t val = reg_get_value(gp_regs[i].id, mc);
        char buf[64];
        int len = dr_snprintf(buf, sizeof(buf), "  %-4s = %llu (0x%llx)\n",
                              gp_regs[i].name,
                              (unsigned long long)val,
                              (unsigned long long)val);
        dr_write_file(hits_log, buf, (size_t)len);
    }
}

// the tolerance is deliberate: the constant in the binary is not always exactly
// the bound, so allow one either side rather than missing the check entirely.
static int is_index(reg_t v) { return v == target_index - 1 || v == target_index || v == target_index + 1; }
static int is_bound(reg_t v) { return v == target_bound - 1 || v == target_bound || v == target_bound + 1; }

// a register operand only counts if it is a full 64-bit gp register. narrower
// operands and the stack pointer never carry an index worth matching.
static int is_tracked_reg(uint kind, reg_id_t reg) {
    if (kind != KIND_REG) return 1;
    if (reg_get_size(reg) != OPSZ_8) return 0;
    reg_id_t base = reg_to_pointer_sized(reg);
    return base == DR_REG_RAX || base == DR_REG_RBX ||
           base == DR_REG_RCX || base == DR_REG_RDX ||
           base == DR_REG_RSI || base == DR_REG_RDI ||
           base == DR_REG_R8  || base == DR_REG_R9  ||
           base == DR_REG_R10 || base == DR_REG_R11 ||
           base == DR_REG_R12 || base == DR_REG_R13 ||
           base == DR_REG_R14 || base == DR_REG_R15;
}

// open-addressed counter, one slot per address. guarded because the target may
// be multi-threaded, and this is called on every instrumented instruction.
#define VISIT_SLOTS 8192

typedef struct { app_pc addr; uint64 count; } visit_slot;
static visit_slot visits[VISIT_SLOTS];

static uint64 record_visit(app_pc addr) {
    uint64 h = (uint64)(uintptr_t)addr >> 4; // low 4 bits carry no information
    uint idx = (uint)(h % VISIT_SLOTS);
    uint64 result = 0;

    dr_mutex_lock(visit_lock);
    for (uint i = 0; i < VISIT_SLOTS; i++) {
        uint slot = (idx + i) % VISIT_SLOTS;
        if (visits[slot].addr == addr) {
            result = ++visits[slot].count;
            break;
        }
        if (visits[slot].addr == NULL) {
            visits[slot].addr  = addr;
            visits[slot].count = 1;
            result = 1;
            break;
        }
    }
    dr_mutex_unlock(visit_lock);
    return result; // stays 0 only if the table is completely full
}

// called for every cmp/test/sub with two usable operands. counts the visit
// first, then filters, then writes one block per match.
static void check_pair(uint64 addr, uint kind0, uint reg0, uint64 imm0, uint kind1, uint reg1, uint64 imm1) {
    uint64 visits_so_far = record_visit((app_pc)(uintptr_t)addr);

    void *drcontext = dr_get_current_drcontext();
    dr_mcontext_t mc;
    mc.size  = sizeof(mc);
    mc.flags = DR_MC_INTEGER | DR_MC_CONTROL;
    dr_get_mcontext(drcontext, &mc);
    if (debug_target_pc != NULL && (app_pc)(uintptr_t)addr == debug_target_pc) {
        char dbuf[512]; int dlen;
        if (kind0 == KIND_MEM) {
            reg_t base_val = reg_get_value(reg_to_pointer_sized((reg_id_t)reg0), &mc);
            dlen = dr_snprintf(dbuf, sizeof(dbuf),
                "[DBGADDR] op0: base=%s=0x%llx disp=0x%llx -> addr=0x%llx\n",
                get_register_name((reg_id_t)reg0), (unsigned long long)base_val,
                (unsigned long long)imm0, (unsigned long long)(base_val + (reg_t)imm0));
            dr_write_file(hits_log, dbuf, (size_t)dlen);
        } else if (kind0 == KIND_IMM) {
            dlen = dr_snprintf(dbuf, sizeof(dbuf), "[DBGADDR] op0: imm=0x%llx\n",
                              (unsigned long long)imm0);
            dr_write_file(hits_log, dbuf, (size_t)dlen);
        }
        if (kind1 == KIND_MEM) {
            reg_t base_val = reg_get_value(reg_to_pointer_sized((reg_id_t)reg1), &mc);
            dlen = dr_snprintf(dbuf, sizeof(dbuf),
                "[DBGADDR] op1: base=%s=0x%llx disp=0x%llx -> addr=0x%llx\n",
                get_register_name((reg_id_t)reg1), (unsigned long long)base_val,
                (unsigned long long)imm1, (unsigned long long)(base_val + (reg_t)imm1));
            dr_write_file(hits_log, dbuf, (size_t)dlen);
        } else if (kind1 == KIND_IMM) {
            dlen = dr_snprintf(dbuf, sizeof(dbuf), "[DBGADDR] op1: imm=0x%llx\n",
                              (unsigned long long)imm1);
            dr_write_file(hits_log, dbuf, (size_t)dlen);
        }
    }
    if (!is_tracked_reg(kind0, (reg_id_t)reg0) ||
        !is_tracked_reg(kind1, (reg_id_t)reg1))
        return;
    if (kind0 == KIND_REG && kind1 == KIND_REG && reg0 == reg1) // cmp r, r says nothing
        return;

    reg_t vals0[2]; char descs0[2][64]; int n0;
    reg_t vals1[2]; char descs1[2][64]; int n1;

    n0 = resolve_opnd(kind0, (reg_id_t)reg0, imm0, &mc, vals0, descs0);
    n1 = resolve_opnd(kind1, (reg_id_t)reg1, imm1, &mc, vals1, descs1);

    int matched = 0, mi = 0, mj = 0;
    if (report_all_mode) {
        matched = 1; // report everything, as if index and bound didn't exist
    } else {
        for (int i = 0; i < n0 && !matched; i++) {
            for (int j = 0; j < n1 && !matched; j++) {
                if ((is_index(vals0[i]) && is_bound(vals1[j])) ||
                    (is_index(vals1[j]) && is_bound(vals0[i]))) {
                    matched = 1; mi = i; mj = j;
                }
            }
        }
    }
    if (!matched)
        return;

    ++hit_count;

    char header[256];
    int len = dr_snprintf(header, sizeof(header),
        "\n[#%llu] hit at 0x%llx  (%s, %s)  [pc executed %llu time(s) before this hit]:\n",
        (unsigned long long)hit_count,
        (unsigned long long)addr,
        descs0[mi], descs1[mj],
        (unsigned long long)(visits_so_far - 1));
    dr_write_file(hits_log, header, (size_t)len);

    char line[256];
    disasm_at(drcontext, (app_pc)(uintptr_t)addr, line, sizeof(line));
    dr_write_file(hits_log, line, strlen(line));

    dump_regs(&mc);
    char sep[] = "  ---\n";
    dr_write_file(hits_log, sep, strlen(sep));

    app_pc before[5];
    int nb = prev_instructions(drcontext, (app_pc)(uintptr_t)addr, before, 5);
    for (int i = 0; i < nb; i++) {
        disasm_at(drcontext, before[i], line, sizeof(line));
        dr_write_file(hits_log, line, strlen(line));
    }

    char mark[] = "  >>> ";
    dr_write_file(hits_log, mark, strlen(mark));
    disasm_at(drcontext, (app_pc)(uintptr_t)addr, line, sizeof(line));
    char *p = line; // strip the leading spaces disasm_at adds
    while (*p == ' ') p++;
    dr_write_file(hits_log, p, strlen(p));

    app_pc scan = (app_pc)(uintptr_t)addr;
    for (int i = 0; i < 5; i++) {
        instr_t instr;
        instr_init(drcontext, &instr);
        app_pc next = decode(drcontext, scan, &instr);
        instr_free(drcontext, &instr);
        if (next == NULL) break;
        disasm_at(drcontext, next, line, sizeof(line));
        dr_write_file(hits_log, line, strlen(line));
        scan = next;
    }

    log_jump_target_got(drcontext, (app_pc)(uintptr_t)addr);
}

// pull kind/register/immediate out of one operand. base_disp keeps its
// displacement -- "(%s+0x%llx)" in the log is what makes a heap index readable.
static int extract_opnd(opnd_t op, uint *kind, reg_id_t *reg, uint64 *imm) {
    if (opnd_is_immed_int(op)) {
        *kind = KIND_IMM; *reg = DR_REG_NULL;
        *imm = (uint64)opnd_get_immed_int(op); return 1;
    }
    if (opnd_is_reg(op)) {
        reg_id_t r = opnd_get_reg(op);
        if (r == DR_REG_NULL) return 0;
        *kind = KIND_REG; *reg = r; *imm = 0; return 1;
    }
    if (opnd_is_base_disp(op)) {
        reg_id_t base = opnd_get_base(op);
        if (base == DR_REG_NULL) return 0;
        *kind = KIND_MEM; *reg = base;
        *imm = (uint64)(int64_t)opnd_get_disp(op);
        return 1;
    }
    return 0;
}

// only cmp/test/sub carry a bounds check worth looking at. everything else goes
// straight through, so the instrumented surface stays small.
static dr_emit_flags_t event_bb(void *drcontext, void *tag, instrlist_t *bb, instr_t *instr, bool for_trace, bool translating, void *user_data) {
    int op = instr_get_opcode(instr);
    if (op != OP_cmp && op != OP_test && op != OP_sub)
        return DR_EMIT_DEFAULT;

    uint    kinds[2]; reg_id_t regs[2]; uint64 imms[2];
    int nops = 0;

    for (int s = 0; s < instr_num_srcs(instr) && nops < 2; s++) {
        uint kind; reg_id_t reg; uint64 imm;
        if (extract_opnd(instr_get_src(instr, s), &kind, &reg, &imm)) {
            kinds[nops] = kind; regs[nops] = reg; imms[nops] = imm; nops++;
        }
    }
    for (int d = 0; d < instr_num_dsts(instr) && nops < 2; d++) {
        uint kind; reg_id_t reg; uint64 imm;
        if (extract_opnd(instr_get_dst(instr, d), &kind, &reg, &imm)) {
            if (nops > 0 && kinds[0] == kind && regs[0] == reg && imms[0] == imm) continue;
            kinds[nops] = kind; regs[nops] = reg; imms[nops] = imm; nops++;
        }
    }

    if (nops < 2) return DR_EMIT_DEFAULT;

    app_pc addr = instr_get_app_pc(instr);

    dr_insert_clean_call(drcontext, bb, instr,
                         (void *)check_pair,
                         false, 7,
                         OPND_CREATE_INT64((uint64)(uintptr_t)addr),
                         OPND_CREATE_INT32(kinds[0]),
                         OPND_CREATE_INT32(regs[0]),
                         OPND_CREATE_INT64(imms[0]),
                         OPND_CREATE_INT32(kinds[1]),
                         OPND_CREATE_INT32(regs[1]),
                         OPND_CREATE_INT64(imms[1]));

    return DR_EMIT_DEFAULT;
}

DR_EXPORT void dr_client_main(client_id_t id, int argc, const char *argv[]) {
    drmgr_init();
    drwrap_init();
    visit_lock = dr_mutex_create();

    hits_log = dr_open_file(client_file("reg77_hits.log"),
                            DR_FILE_WRITE_OVERWRITE | DR_FILE_ALLOW_LARGE);
    DR_ASSERT(hits_log != INVALID_FILE);

    // "<index> <bound> [1]" -- the trailing 1 turns value matching off, so every
    // candidate pair gets reported.
    {
        file_t tf = dr_open_file(client_file("target_index.txt"), DR_FILE_READ);
        if (tf != INVALID_FILE) {
            char tbuf[64];
            int n = (int)dr_read_file(tf, tbuf, sizeof(tbuf) - 1);
            if (n > 0) {
                tbuf[n] = '\0';
                char *endptr;
                target_index = (uint64)strtoull(tbuf, &endptr, 10);
                while (*endptr == ' ' || *endptr == '\n' || *endptr == '\r') endptr++;
                char *endptr2;
                target_bound = (uint64)strtoull(endptr, &endptr2, 10);
                while (*endptr2 == ' ' || *endptr2 == '\n' || *endptr2 == '\r') endptr2++;
                if (*endptr2 == '1') {
                    report_all_mode = 1;
                }
                printf("Target index=%llu bound=%llu\n",
                       (unsigned long long)target_index,
                       (unsigned long long)target_bound);
            }
            dr_close_file(tf);
        }
    }

    module_data_t *main_mod = dr_get_main_module();
    load_base = (uint64)(uintptr_t)main_mod->start;

    // optional: one static va to dump operand detail for, when a candidate
    // needs explaining
    {
        file_t df = dr_open_file(client_file("debug_addr.txt"), DR_FILE_READ);
        if (df != INVALID_FILE) {
            char dbuf[64];
            int n = (int)dr_read_file(df, dbuf, sizeof(dbuf) - 1);
            if (n > 0) {
                dbuf[n] = '\0';
                uint64 static_off = (uint64)strtoull(dbuf, NULL, 0);
                debug_target_pc = (app_pc)(uintptr_t)(load_base + static_off);
            }
            dr_close_file(df);
        }
    }
    dr_free_module_data(main_mod);

    char buf[128];
    int len = dr_snprintf(buf, sizeof(buf),
        "load_base=0x%llx\n", (unsigned long long)load_base);
    dr_write_file(hits_log, buf, (size_t)len);

    drmgr_register_module_load_event(module_load_event);
    dr_register_exit_event(event_exit);
    drmgr_register_bb_instrumentation_event(NULL, event_bb, NULL);
}

static void event_exit(void) {
    char buf[128];
    int len = dr_snprintf(buf, sizeof(buf),
        "=== done. total hits: %llu ===\n",
        (unsigned long long)hit_count);
    dr_write_file(hits_log, buf, (size_t)len);
    dr_close_file(hits_log);
    dr_mutex_destroy(visit_lock);
    drwrap_exit();
    drmgr_exit();
}
