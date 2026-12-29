#include "dr_api.h"
#include "drmgr.h"
#include "drwrap.h"
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

/* address-mode client. watches a fixed list of runtime addresses the static
   pipeline has already confirmed, and logs every firing of each one.

   nothing is buffered: a hit goes to disk as it happens, so a target that
   aborts mid-run still leaves everything up to that point. deciding which
   firing mattered is left to python -- last block for an address wins.

   no got resolution here, the static pipeline supplies the target address
   directly. heap tracking stays, since a real allocation size is the one
   thing that cannot be recovered statically.

   in:  watch_addrs.txt, one static va per line (hex)
   out: reg77_hits.log, "[#N] hit at 0x..." blocks
*/

static file_t hits_log;
static uint64 hit_count = 0;
static uint64 load_base = 0;
static void *visit_lock;
static void *log_lock;   // held for each whole write to the log, so threads never interleave

#define MAX_WATCHED_ADDRS 256

static app_pc watched_addrs[MAX_WATCHED_ADDRS];
static int    watch_count = 0;

static void event_exit(void);

static void log_write(const char *buf, size_t len) {
    dr_mutex_lock(log_lock);
    dr_write_file(hits_log, buf, len);
    dr_mutex_unlock(log_lock);
}
static dr_emit_flags_t event_bb(void *drcontext, void *tag,
                                instrlist_t *bb, instr_t *instr,
                                bool for_trace, bool translating,
                                void *user_data);

// runtime file paths. the directory comes from DR_CLIENT_DIR so the pipeline
// can be relocated (a container, say); the old absolute path is the fallback.
static const char * client_file(const char *name) {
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

// heap hooks. libc is wrapped lazily when it loads, so the log records a real
// size for every allocation the target makes -- stride_contained needs it.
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
    log_write(buf, (size_t)len);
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
    log_write(buf, (size_t)len);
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
    log_write(buf, (size_t)len);
    dr_global_free(d, sizeof(realloc_pre_t));
}

static void wrap_free_pre(void *wrapcxt, void **user_data) {
    void *ptr = drwrap_get_arg(wrapcxt, 0);
    if (!ptr) return;
    char buf[128];
    int len = dr_snprintf(buf, sizeof(buf),
        "[heap] FREE ptr=0x%llx\n",
        (unsigned long long)(uintptr_t)ptr);
    log_write(buf, (size_t)len);
}

// posix_memalign(&ptr, align, size) and aligned_alloc(align, size). rust's
// system allocator uses posix_memalign for types aligned above 16 bytes.
typedef struct { void **out; size_t size; } memalign_pre_t;

static void wrap_posix_memalign_pre(void *wrapcxt, void **user_data) {
    memalign_pre_t *d = dr_global_alloc(sizeof(memalign_pre_t));
    d->out  = (void **)drwrap_get_arg(wrapcxt, 0);
    d->size = (size_t)drwrap_get_arg(wrapcxt, 2);
    *user_data = d;
}

static void wrap_posix_memalign_post(void *wrapcxt, void *user_data) {
    memalign_pre_t *d = (memalign_pre_t *)user_data;
    void *ptr = NULL;
    if ((int)(intptr_t)drwrap_get_retval(wrapcxt) == 0 && d->out != NULL
            && dr_safe_read(d->out, sizeof(ptr), &ptr, NULL) && ptr != NULL && d->size != 0) {
        char buf[128];
        int len = dr_snprintf(buf, sizeof(buf),
            "[heap] ALLOC posix_memalign ptr=0x%llx bytes=%llu\n",
            (unsigned long long)(uintptr_t)ptr, (unsigned long long)d->size);
        log_write(buf, (size_t)len);
    }
    dr_global_free(d, sizeof(memalign_pre_t));
}

static void wrap_aligned_alloc_pre(void *wrapcxt, void **user_data) {
    *user_data = (void *)(uintptr_t)(size_t)drwrap_get_arg(wrapcxt, 1);
}

static void wrap_aligned_alloc_post(void *wrapcxt, void *user_data) {
    void *ptr = drwrap_get_retval(wrapcxt);
    size_t sz = (size_t)(uintptr_t)user_data;
    if (!ptr || sz == 0) return;
    char buf[128];
    int len = dr_snprintf(buf, sizeof(buf),
        "[heap] ALLOC aligned_alloc ptr=0x%llx bytes=%llu\n",
        (unsigned long long)(uintptr_t)ptr, (unsigned long long)sz);
    log_write(buf, (size_t)len);
}

// libc arrives after the client starts, so hooking happens here rather than in
// dr_client_main.
static void module_load_event(void *drcontext, const module_data_t *mod, bool loaded) {
    const char *name = dr_module_preferred_name(mod);
    if (name && strstr(name, "libc.so")) { // glibc only, a musl target matches nothing
        app_pc malloc_pc  = (app_pc)dr_get_proc_address(mod->handle, "malloc");
        app_pc calloc_pc  = (app_pc)dr_get_proc_address(mod->handle, "calloc");
        app_pc realloc_pc = (app_pc)dr_get_proc_address(mod->handle, "realloc");
        app_pc free_pc    = (app_pc)dr_get_proc_address(mod->handle, "free");
        app_pc memalign_pc = (app_pc)dr_get_proc_address(mod->handle, "posix_memalign");
        app_pc aligned_pc  = (app_pc)dr_get_proc_address(mod->handle, "aligned_alloc");

        if (malloc_pc)  drwrap_wrap(malloc_pc,  wrap_malloc_pre,  wrap_malloc_post);
        if (calloc_pc)  drwrap_wrap(calloc_pc,  wrap_calloc_pre,  wrap_calloc_post);
        if (realloc_pc) drwrap_wrap(realloc_pc, wrap_realloc_pre, wrap_realloc_post);
        if (free_pc)    drwrap_wrap(free_pc,     wrap_free_pre,    NULL);
        if (memalign_pc) drwrap_wrap(memalign_pc, wrap_posix_memalign_pre, wrap_posix_memalign_post);
        if (aligned_pc)  drwrap_wrap(aligned_pc,  wrap_aligned_alloc_pre,  wrap_aligned_alloc_post);

        char buf[128];
        int len = dr_snprintf(buf, sizeof(buf), "[heap] hooked libc @ %s\n", name);
        log_write(buf, (size_t)len);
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

// the values the instruction reads from memory, as mem0, mem1, ...: the length in
// `cmp rax, qword [rsp + 0x20]` lives in a stack slot, never in a register. the
// address is the one this firing computes from its registers, and the read is
// the operand's own size (at most 8 bytes), zero-extended. caller holds log_lock.
static void dump_memory_operands(void *drcontext, app_pc pc, dr_mcontext_t *mc) {
    instr_t instr;
    instr_init(drcontext, &instr);
    if (decode(drcontext, pc, &instr) == NULL) {
        instr_free(drcontext, &instr);
        return;
    }
    int index = 0;
    if (instr_get_opcode(&instr) != OP_lea) {   // lea computes an address, it reads nothing
        for (int i = 0; i < instr_num_srcs(&instr); i++) {
            opnd_t operand = instr_get_src(&instr, i);
            if (!opnd_is_memory_reference(operand))
                continue;
            app_pc address = opnd_compute_address(operand, mc);
            uint size = opnd_size_in_bytes(opnd_get_size(operand));
            if (size == 0 || size > 8)
                size = 8;
            uint64 value = 0;
            if (address != NULL && dr_safe_read(address, size, &value, NULL)) {
                char buf[96];
                int len = dr_snprintf(buf, sizeof(buf), "  mem%d = %llu (0x%llx)\n",
                                      index, (unsigned long long)value,
                                      (unsigned long long)value);
                dr_write_file(hits_log, buf, (size_t)len);
            }
            index++;
        }
    }
    instr_free(drcontext, &instr);
}

// open-addressed counter, one slot per address, so a hit block can say how many
// times this address has fired so far.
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
    return result;
}

static bool is_watched(app_pc addr) {
    for (int i = 0; i < watch_count; i++)
        if (watched_addrs[i] == addr)
            return true;
    return false;
}

// every firing of a watched address lands here. one block per hit: header,
// the instruction itself, all gp registers, then a little context around it.
//
// todo: the block is written in several pieces and nothing holds a lock across
// them, so two threads firing at once can interleave their blocks. the counter
// above is the only part that is guarded.
static void log_hit(uint64 addr) {
    uint64 fired = record_visit((app_pc)(uintptr_t)addr);

    void *drcontext = dr_get_current_drcontext();
    dr_mcontext_t mc;
    mc.size  = sizeof(mc);
    mc.flags = DR_MC_INTEGER | DR_MC_CONTROL;
    dr_get_mcontext(drcontext, &mc);

    dr_mutex_lock(log_lock);   // the whole block, released at the end
    ++hit_count;

    char header[256];
    int len = dr_snprintf(header, sizeof(header),
        "\n[#%llu] hit at 0x%llx  (addr-mode, visit #%llu for this address):\n",
        (unsigned long long)hit_count,
        (unsigned long long)addr,
        (unsigned long long)fired);
    dr_write_file(hits_log, header, (size_t)len);

    char line[256];
    disasm_at(drcontext, (app_pc)(uintptr_t)addr, line, sizeof(line));
    dr_write_file(hits_log, line, strlen(line));

    dump_regs(&mc);
    dump_memory_operands(drcontext, (app_pc)(uintptr_t)addr, &mc);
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
    char *p = line;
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
    dr_mutex_unlock(log_lock);
}

// instrumentation is a single address comparison: if this instruction is one we
// were told to watch, insert a clean call. no opcode filtering, since nothing
// here inspects operands.
static dr_emit_flags_t event_bb(void *drcontext, void *tag, instrlist_t *bb, instr_t *instr, bool for_trace, bool translating, void *user_data) {
    app_pc addr = instr_get_app_pc(instr);
    if (addr == NULL || !is_watched(addr))
        return DR_EMIT_DEFAULT;

    dr_insert_clean_call(drcontext, bb, instr,
                         (void *)log_hit, false, 1,
                         OPND_CREATE_INT64((uint64)(uintptr_t)addr));

    return DR_EMIT_DEFAULT;
}

DR_EXPORT void dr_client_main(client_id_t id, int argc, const char *argv[]) {
    drmgr_init();
    drwrap_init();
    visit_lock = dr_mutex_create();
    log_lock   = dr_mutex_create();

    hits_log = dr_open_file(client_file("reg77_hits.log"),
                            DR_FILE_WRITE_OVERWRITE | DR_FILE_ALLOW_LARGE);
    DR_ASSERT(hits_log != INVALID_FILE);

    module_data_t *main_mod = dr_get_main_module();
    load_base = (uint64)(uintptr_t)main_mod->start;
    dr_free_module_data(main_mod);

    // static vas from the pipeline, rebased onto wherever the loader put the
    // main module this run
    {
        file_t wf = dr_open_file(client_file("watch_addrs.txt"), DR_FILE_READ);
        DR_ASSERT(wf != INVALID_FILE);

        static char wbuf[16384];   // 256 addresses of up to 19 characters, with room
        int n = (int)dr_read_file(wf, wbuf, sizeof(wbuf) - 1);
        dr_close_file(wf);
        if (n > 0) {
            wbuf[n] = '\0';
            char *line = wbuf;
            while (*line && watch_count < MAX_WATCHED_ADDRS) {
                while (*line == ' ' || *line == '\n' || *line == '\r') line++;
                if (*line == '\0') break;
                char *endptr;
                uint64 offset = (uint64)strtoull(line, &endptr, 0);
                if (endptr != line)
                    watched_addrs[watch_count++] = (app_pc)(uintptr_t)(load_base + offset);
                line = endptr;
            }
        }
    }
    DR_ASSERT(watch_count > 0); // an empty file means the pipeline found no checks

    char buf[128];
    int len = dr_snprintf(buf, sizeof(buf),
        "load_base=0x%llx\n", (unsigned long long)load_base);
    dr_write_file(hits_log, buf, (size_t)len);
    for (int i = 0; i < watch_count; i++) {
        len = dr_snprintf(buf, sizeof(buf),
            "  watch_addr[%d] = 0x%llx (runtime)\n", i,
            (unsigned long long)(uintptr_t)watched_addrs[i]);
        dr_write_file(hits_log, buf, (size_t)len);
    }

    drmgr_register_module_load_event(module_load_event);
    dr_register_exit_event(event_exit);
    drmgr_register_bb_instrumentation_event(NULL, event_bb, NULL);
}

static void event_exit(void) {
    char buf[128];
    int len = dr_snprintf(buf, sizeof(buf),
        "=== done. total hits: %llu ===\n", (unsigned long long)hit_count);
    dr_write_file(hits_log, buf, (size_t)len);
    dr_close_file(hits_log);
    dr_mutex_destroy(visit_lock);
    dr_mutex_destroy(log_lock);
    drwrap_exit();
    drmgr_exit();
}
