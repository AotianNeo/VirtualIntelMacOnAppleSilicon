// Offline Tier-3 LLVM 23 Lifter for HVDBT:
// Decodes hot x86-64 loop regions via CEngine's x86_decode.c + Zydis and emits
// exact, pointer-IV-promoted LLVM 23 SSA IR (.ll) + JSON metadata (.meta.json).
//
// Zero changes to CEngine runtime required; outputs feed directly into:
//   opt -passes="default<O3>" -> llc -mcpu=apple-m4 -> t3_compile.py -> t3_aot_inject.

#include <ctype.h>
#include <inttypes.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#include "tr_internal.h"
#include "Zydis.h"

// ---- Globals required by CEngine/x86_decode.c ----
_Thread_local bool tr_compat = false;
_Thread_local int tr_cpl = 3;
_Thread_local bool tr_x87_resident = false;
bool tr_has_tzcnt = true;
bool tr_precise_flags = false;

// ---- Guest Image Backing Store (Mach-O 64, PE32/PE32+, or Raw Flat Binary) ----
#define T3_MAX_SEGS 128

typedef struct {
    uint64_t vmaddr;
    uint64_t vmsize;
    uint64_t fileoff;
    uint64_t filesize;
    bool is_exec;
} Segment;

typedef struct {
    char *name;
    uint64_t addr;
} SymEntry;

typedef struct {
    uint8_t *file_buf;
    size_t file_size;
    Segment segs[T3_MAX_SEGS];
    int seg_cnt;
    SymEntry *syms;
    int sym_cnt;
    bool is_raw;
    uint64_t raw_base;

    // PE32 / PE32+ metadata
    bool is_pe;
    bool is_pe64;
    bool pe_dynamic_base;
    bool pe_filter_reloc_pages;
    uint64_t pe_image_base;
    struct {
        uint64_t start;
        uint64_t end;
    } *reloc_ranges;
    size_t reloc_range_cnt;
    size_t reloc_range_cap;
} GuestImage;

static GuestImage g_img;

static int cmp_u64(const void *a, const void *b) {
    uint64_t xa = *(const uint64_t *)a;
    uint64_t xb = *(const uint64_t *)b;
    return (xa < xb) ? -1 : (xa > xb) ? 1 : 0;
}

static int cmp_reloc_range(const void *a, const void *b) {
    uint64_t sa = *(const uint64_t *)a;
    uint64_t sb = *(const uint64_t *)b;
    return (sa < sb) ? -1 : (sa > sb) ? 1 : 0;
}

static void img_mark_reloc_range(uint64_t start, uint64_t end) {
    if (end <= start) return;
    if (g_img.reloc_range_cnt == g_img.reloc_range_cap) {
        size_t ncap = g_img.reloc_range_cap ? g_img.reloc_range_cap * 2 : 256;
        void *np = realloc(g_img.reloc_ranges, ncap * sizeof(*g_img.reloc_ranges));
        if (!np) return;
        g_img.reloc_ranges = np;
        g_img.reloc_range_cap = ncap;
    }
    g_img.reloc_ranges[g_img.reloc_range_cnt].start = start;
    g_img.reloc_ranges[g_img.reloc_range_cnt].end = end;
    g_img.reloc_range_cnt++;
}

static void img_finalize_reloc_ranges(void) {
    if (g_img.reloc_range_cnt <= 1) return;
    qsort(g_img.reloc_ranges, g_img.reloc_range_cnt, sizeof(*g_img.reloc_ranges), cmp_reloc_range);
    size_t w = 0;
    for (size_t i = 1; i < g_img.reloc_range_cnt; i++) {
        if (g_img.reloc_ranges[i].start <= g_img.reloc_ranges[w].end) {
            if (g_img.reloc_ranges[i].end > g_img.reloc_ranges[w].end)
                g_img.reloc_ranges[w].end = g_img.reloc_ranges[i].end;
        } else {
            w++;
            g_img.reloc_ranges[w] = g_img.reloc_ranges[i];
        }
    }
    g_img.reloc_range_cnt = w + 1;
}

static bool img_range_has_reloc(uint64_t va_start, uint64_t va_end) {
    if (va_end <= va_start || g_img.reloc_range_cnt == 0) return false;
    size_t lo = 0, hi = g_img.reloc_range_cnt;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (g_img.reloc_ranges[mid].end <= va_start) lo = mid + 1;
        else hi = mid;
    }
    return lo < g_img.reloc_range_cnt && g_img.reloc_ranges[lo].start < va_end;
}

static const uint8_t *img_ptr_for_va(uint64_t va, size_t *out_avail) {
    if (g_img.is_raw) {
        if (va < g_img.raw_base || va >= g_img.raw_base + g_img.file_size)
            return NULL;
        size_t off = (size_t)(va - g_img.raw_base);
        if (out_avail) *out_avail = g_img.file_size - off;
        return g_img.file_buf + off;
    }
    for (int i = 0; i < g_img.seg_cnt; i++) {
        const Segment *s = &g_img.segs[i];
        if (va >= s->vmaddr && va < s->vmaddr + s->filesize) {
            uint64_t off = (va - s->vmaddr) + s->fileoff;
            if (off < g_img.file_size) {
                if (out_avail) {
                    uint64_t rem_seg = s->filesize - (va - s->vmaddr);
                    uint64_t rem_file = g_img.file_size - off;
                    *out_avail = (size_t)(rem_seg < rem_file ? rem_seg : rem_file);
                }
                return g_img.file_buf + off;
            }
        }
    }
    return NULL;
}

static bool img_read_bytes(uint64_t va, uint8_t *out, size_t n) {
    memset(out, 0, n);
    bool any = false;
    size_t done = 0;
    while (done < n) {
        size_t avail = 0;
        const uint8_t *p = img_ptr_for_va(va + done, &avail);
        if (!p || avail == 0) {
            done++;
            continue;
        }
        size_t chunk = n - done;
        if (avail < chunk) chunk = avail;
        memcpy(out + done, p, chunk);
        any = true;
        done += chunk;
    }
    return any;
}

static bool img_read_page(uint64_t page_va, uint8_t out[4096]) {
    memset(out, 0, 4096);
    bool any = false;
    uint64_t va = page_va;
    uint64_t end = page_va + 4096ULL;
    while (va < end) {
        size_t avail = 0;
        const uint8_t *p = img_ptr_for_va(va, &avail);
        if (!p || avail == 0) {
            va++;
            continue;
        }
        size_t chunk = (size_t)(end - va);
        if (avail < chunk) chunk = avail;
        memcpy(out + (va - page_va), p, chunk);
        any = true;
        va += chunk;
    }
    return any;
}

// ---- Fetch callbacks used by x86_decode.c ----
int tr_fetch(u64 va, u8 *out, int n) {
    int got = 0;
    while (got < n) {
        size_t avail = 0;
        const uint8_t *p = img_ptr_for_va(va + (uint64_t)got, &avail);
        if (!p || avail == 0)
            break;
        int chunk = n - got;
        if ((size_t)chunk > avail) chunk = (int)avail;
        memcpy(out + got, p, (size_t)chunk);
        got += chunk;
    }
    return got;
}

const u8 *tr_fetch_fast(u64 va, int *avail_out) {
    size_t avail = 0;
    const uint8_t *p = img_ptr_for_va(va, &avail);
    if (!p || avail < 16)
        return NULL;
    uint64_t page_rem = 4096ULL - (va & 0xFFFULL);
    if (page_rem < avail) avail = (size_t)page_rem;
    if (avail > 64) avail = 64;
    *avail_out = (int)avail;
    return p;
}

// ---- Zydis Extended Decoder (VEX/AVX/FMA/BMI + PE Scanner, 64-bit & 32-bit) ----
static ZydisDecoder g_zdec64;
static ZydisDecoder g_zdec32;
static bool g_zdec_inited = false;

static void ensure_zydis(void) {
    if (!g_zdec_inited) {
        ZydisDecoderInit(&g_zdec64, ZYDIS_MACHINE_MODE_LONG_64, ZYDIS_STACK_WIDTH_64);
        ZydisDecoderInit(&g_zdec32, ZYDIS_MACHINE_MODE_LONG_COMPAT_32, ZYDIS_STACK_WIDTH_32);
        g_zdec_inited = true;
    }
}

static int zydis_gpr_idx(ZydisRegister r, uint8_t *out_bytes) {
    if (r >= ZYDIS_REGISTER_RAX && r <= ZYDIS_REGISTER_R15) {
        static const uint8_t map[16] = {0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15};
        if (out_bytes) *out_bytes = 8;
        return map[r - ZYDIS_REGISTER_RAX];
    }
    if (r >= ZYDIS_REGISTER_EAX && r <= ZYDIS_REGISTER_R15D) {
        if (out_bytes) *out_bytes = 4;
        return (int)(r - ZYDIS_REGISTER_EAX);
    }
    if (r >= ZYDIS_REGISTER_AX && r <= ZYDIS_REGISTER_R15W) {
        if (out_bytes) *out_bytes = 2;
        return (int)(r - ZYDIS_REGISTER_AX);
    }
    if (r >= ZYDIS_REGISTER_AL && r <= ZYDIS_REGISTER_R15B) {
        int off = (int)(r - ZYDIS_REGISTER_AL);
        if (off >= 4 && off <= 7) return -1; // AH..BH rare in VEX
        if (out_bytes) *out_bytes = 1;
        if (off < 4) return off;
        return off - 4; // SPL=4..R15B=15
    }
    return -1;
}

static int zydis_vec_idx(ZydisRegister r, uint8_t *out_bytes) {
    if (r >= ZYDIS_REGISTER_XMM0 && r <= ZYDIS_REGISTER_XMM15) {
        if (out_bytes) *out_bytes = 16;
        return (int)(r - ZYDIS_REGISTER_XMM0);
    }
    if (r >= ZYDIS_REGISTER_YMM0 && r <= ZYDIS_REGISTER_YMM15) {
        if (out_bytes) *out_bytes = 32;
        return (int)(r - ZYDIS_REGISTER_YMM0);
    }
    return -1;
}

int x86_ext_insn_len(const u8 *b, int avail, bool compat, bool *out_is_ud) {
    ensure_zydis();
    ZydisDecodedInstruction zi;
    ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT];
    ZyanStatus st = ZydisDecoderDecodeFull(compat ? &g_zdec32 : &g_zdec64, b,
                                           avail > 0 ? (ZyanUSize)avail : 0, &zi, ops);
    if (!ZYAN_SUCCESS(st)) {
        if (out_is_ud) *out_is_ud = true;
        return 0;
    }
    if (out_is_ud) *out_is_ud = false;
    return (int)zi.length;
}

int x86_decode_ext(u64 rip, Insn *in, const u8 *b, int avail) {
    ensure_zydis();
    ZydisDecodedInstruction zi;
    ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT];
    ZyanStatus st = ZydisDecoderDecodeFull(tr_compat ? &g_zdec32 : &g_zdec64, b,
                                           avail > 0 ? (ZyanUSize)avail : 0, &zi, ops);
    if (!ZYAN_SUCCESS(st) || zi.length == 0 || zi.length > 15 || zi.length > (u8)avail)
        return 0;

    Insn tmp = *in;
    tmp.op = OP_EXT;
    tmp.next = tr_compat ? (uint64_t)(uint32_t)(rip + zi.length) : (rip + zi.length);
    tmp.reads = 0;
    tmp.writes = 0;
    tmp.memop = false;
    tmp.riprel = false;
    tmp.no_base = false;
    tmp.no_index = true;
    tmp.vsib = false;
    tmp.seg = 0;
    tmp.addr32 = (zi.address_width == 32);
    tmp.addr16 = (zi.address_width == 16);
    tmp.disp = 0;
    tmp.imm = 0;
    memset(&tmp.ext, 0, sizeof tmp.ext);
    tmp.ext.mnem = (u16)zi.mnemonic;

    int oc = 0;
    for (u8 i = 0; i < zi.operand_count_visible && oc < 4; i++) {
        const ZydisDecodedOperand *op = &ops[i];
        if (op->type == ZYDIS_OPERAND_TYPE_REGISTER) {
            uint8_t bytes = 0;
            int g = zydis_gpr_idx(op->reg.value, &bytes);
            if (g >= 0) {
                tmp.ext.op_type[oc] = EXT_OP_GPR;
                tmp.ext.op_reg[oc] = (u8)g;
                tmp.ext.op_bytes[oc] = bytes;
                oc++;
                continue;
            }
            int v = zydis_vec_idx(op->reg.value, &bytes);
            if (v >= 0) {
                tmp.ext.op_type[oc] = EXT_OP_VEC;
                tmp.ext.op_reg[oc] = (u8)v;
                tmp.ext.op_bytes[oc] = bytes;
                oc++;
                continue;
            }
            return 0;
        } else if (op->type == ZYDIS_OPERAND_TYPE_MEMORY) {
            if (op->mem.segment == ZYDIS_REGISTER_FS) tmp.seg = 1;
            else if (op->mem.segment == ZYDIS_REGISTER_GS) tmp.seg = 2;
            tmp.memop = true;
            tmp.ext.op_type[oc] = EXT_OP_MEM;
            tmp.ext.op_bytes[oc] = (u8)(op->size / 8);
            if (op->mem.base == ZYDIS_REGISTER_RIP || op->mem.base == ZYDIS_REGISTER_EIP) {
                tmp.riprel = true;
                tmp.no_base = true;
            } else if (op->mem.base == ZYDIS_REGISTER_NONE) {
                tmp.no_base = true;
            } else {
                uint8_t dummy = 0;
                int b_idx = zydis_gpr_idx(op->mem.base, &dummy);
                if (b_idx < 0) return 0;
                tmp.base = (u8)b_idx;
            }
            if (op->mem.index != ZYDIS_REGISTER_NONE) {
                uint8_t dummy = 0;
                int i_idx = zydis_gpr_idx(op->mem.index, &dummy);
                if (i_idx < 0) return 0;
                tmp.no_index = false;
                tmp.index = (u8)i_idx;
                tmp.scale = (op->mem.scale == 8) ? 3 : (op->mem.scale == 4) ? 2 : (op->mem.scale == 2) ? 1 : 0;
            }
            tmp.disp = op->mem.disp.has_displacement ? op->mem.disp.value : 0;
            oc++;
        } else if (op->type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
            tmp.ext.op_type[oc] = EXT_OP_IMM;
            tmp.ext.op_bytes[oc] = (u8)(op->size / 8);
            tmp.has_imm = true;
            tmp.imm = op->imm.is_signed ? op->imm.value.s : (i64)op->imm.value.u;
            oc++;
        }
    }
    tmp.ext.op_cnt = (u8)oc;
    if (zi.mnemonic == ZYDIS_MNEMONIC_VUCOMISS || zi.mnemonic == ZYDIS_MNEMONIC_VUCOMISD ||
        zi.mnemonic == ZYDIS_MNEMONIC_VCOMISS  || zi.mnemonic == ZYDIS_MNEMONIC_VCOMISD ||
        zi.mnemonic == ZYDIS_MNEMONIC_ANDN || zi.mnemonic == ZYDIS_MNEMONIC_BLSI ||
        zi.mnemonic == ZYDIS_MNEMONIC_BLSMSK || zi.mnemonic == ZYDIS_MNEMONIC_BLSR) {
        tmp.writes = F_ARITH;
    }
    *in = tmp;
    return 1;
}

// ---- Minimal Mach-O 64-bit & Windows PE32 / PE32+ Parser ----
#define MH_MAGIC_64 0xfeedfacfu
#define LC_SYMTAB 0x2u
#define LC_SEGMENT_64 0x19u

static uint16_t rd16(const uint8_t *p) { uint16_t v; memcpy(&v, p, 2); return v; }
static uint32_t rd32(const uint8_t *p) { uint32_t v; memcpy(&v, p, 4); return v; }
static uint64_t rd64(const uint8_t *p) { uint64_t v; memcpy(&v, p, 8); return v; }

static bool load_pe_image(const char *path, bool allow_reloc_pages, bool force_legacy32) {
    FILE *f = fopen(path, "rb");
    if (!f) { perror("fopen PE"); return false; }
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    fseek(f, 0, SEEK_SET);
    if (sz < 128) { fclose(f); return false; }
    uint8_t *buf = (uint8_t *)malloc((size_t)sz);
    if (!buf || fread(buf, 1, (size_t)sz, f) != (size_t)sz) {
        free(buf); fclose(f); return false;
    }
    fclose(f);
    memset(&g_img, 0, sizeof g_img);
    g_img.file_buf = buf;
    g_img.file_size = (size_t)sz;
    g_img.is_pe = true;

    if (buf[0] != 'M' || buf[1] != 'Z') {
        fprintf(stderr, "t3_lift: %s is not a valid PE (missing MZ)\n", path);
        return false;
    }
    uint32_t e_lfanew = rd32(buf + 60);
    if (e_lfanew < 64 || (uint64_t)e_lfanew + 24ULL > (uint64_t)sz || e_lfanew > (16U << 20)) {
        fprintf(stderr, "t3_lift: %s invalid e_lfanew=0x%x\n", path, e_lfanew);
        return false;
    }
    if (memcmp(buf + e_lfanew, "PE\0\0", 4) != 0) {
        fprintf(stderr, "t3_lift: %s missing PE signature\n", path);
        return false;
    }
    uint16_t machine = rd16(buf + e_lfanew + 4);
    if (machine != 0x014CU && machine != 0x8664U) {
        fprintf(stderr, "t3_lift: %s unsupported PE machine=0x%04x\n", path, machine);
        return false;
    }
    uint16_t num_secs = rd16(buf + e_lfanew + 6);
    uint16_t opt_sz = rd16(buf + e_lfanew + 20);
    uint64_t opt_off = (uint64_t)e_lfanew + 24ULL;
    if (num_secs == 0 || num_secs > T3_MAX_SEGS || opt_sz < 68 || opt_sz > 4096 ||
        opt_off + (uint64_t)opt_sz > (uint64_t)sz) {
        fprintf(stderr, "t3_lift: %s malformed PE headers (secs=%u opt_sz=%u)\n", path, num_secs, opt_sz);
        return false;
    }

    const uint8_t *opt = buf + opt_off;
    uint16_t opt_magic = rd16(opt);
    if (opt_magic != 0x010BU && opt_magic != 0x020BU) {
        fprintf(stderr, "t3_lift: %s unsupported OptionalHeader magic=0x%04x\n", path, opt_magic);
        return false;
    }
    bool is_pe64 = (opt_magic == 0x020BU);
    g_img.is_pe64 = is_pe64;
    uint64_t image_base = is_pe64 ? rd64(opt + 24) : (uint64_t)rd32(opt + 28);
    uint32_t sec_align = rd32(opt + 32);
    if (sec_align == 0) sec_align = 4096U;
    uint16_t dll_chars = (opt_sz >= 72) ? rd16(opt + 70) : 0U;
    uint32_t num_dd = is_pe64 ? ((opt_sz >= 112) ? rd32(opt + 108) : 0U)
                              : ((opt_sz >= 96) ? rd32(opt + 92) : 0U);
    uint64_t dd_off = opt_off + (is_pe64 ? 112ULL : 96ULL);
    g_img.pe_image_base = image_base;
    g_img.pe_dynamic_base = (dll_chars & 0x0040U) != 0; // IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE
    g_img.pe_filter_reloc_pages = g_img.pe_dynamic_base && !allow_reloc_pages && !force_legacy32;

    uint64_t sec_tbl_off = opt_off + (uint64_t)opt_sz;
    if (sec_tbl_off + (uint64_t)num_secs * 40ULL > (uint64_t)sz) {
        fprintf(stderr, "t3_lift: %s truncated PE section table\n", path);
        return false;
    }

    // Map sections at ImageBase + VirtualAddress matching Windows loader & VIMGuestDiskScanner.c bit-for-bit.
    for (uint16_t i = 0; i < num_secs && g_img.seg_cnt < T3_MAX_SEGS; i++) {
        const uint8_t *sh = buf + sec_tbl_off + (size_t)i * 40U;
        uint32_t virt_sz = rd32(sh + 8);
        uint32_t virt_addr = rd32(sh + 12);
        uint32_t raw_sz = rd32(sh + 16);
        uint32_t raw_off = rd32(sh + 20);
        uint32_t chars = rd32(sh + 36);
        bool is_exec = (chars & (0x20000000U | 0x00000020U)) != 0; // IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_CNT_CODE

        uint64_t mapped_sz = virt_sz ? (uint64_t)virt_sz : (uint64_t)raw_sz;
        if (mapped_sz == 0) continue;

        if (sec_align < 4096U) {
            // Low-alignment PE: file mapped 1:1 from offset 0.
            uint64_t f_avail = ((uint64_t)virt_addr < (uint64_t)sz) ? ((uint64_t)sz - (uint64_t)virt_addr) : 0ULL;
            uint64_t init_sz = (mapped_sz < f_avail) ? mapped_sz : f_avail;
            if (init_sz == 0) continue;
            Segment *s = &g_img.segs[g_img.seg_cnt++];
            s->vmaddr = image_base + (uint64_t)virt_addr;
            s->vmsize = mapped_sz;
            s->fileoff = (uint64_t)virt_addr;
            s->filesize = init_sz;
            s->is_exec = is_exec;
        } else {
            uint64_t init_sz = (raw_sz < mapped_sz) ? (uint64_t)raw_sz : mapped_sz;
            if ((uint64_t)raw_off >= (uint64_t)sz) init_sz = 0;
            else if ((uint64_t)raw_off + init_sz > (uint64_t)sz) init_sz = (uint64_t)sz - (uint64_t)raw_off;
            if (init_sz == 0) continue;
            Segment *s = &g_img.segs[g_img.seg_cnt++];
            s->vmaddr = image_base + (uint64_t)virt_addr;
            s->vmsize = mapped_sz;
            s->fileoff = (uint64_t)raw_off;
            s->filesize = init_sz;
            s->is_exec = is_exec;
        }
    }

    // Parse Base Relocation Directory (data_dir[5]) when DYNAMIC_BASE is set (and not overridden/legacy32).
    if (g_img.pe_filter_reloc_pages && num_dd > 5U && dd_off + 6ULL * 8ULL <= opt_off + (uint64_t)opt_sz) {
        uint32_t reloc_rva = rd32(buf + dd_off + 5U * 8U);
        uint32_t reloc_sz = rd32(buf + dd_off + 5U * 8U + 4U);
        if (reloc_rva != 0 && reloc_sz >= 8U && reloc_sz <= (64U << 20)) {
            uint8_t *rbuf = (uint8_t *)malloc(reloc_sz);
            if (rbuf && img_read_bytes(image_base + (uint64_t)reloc_rva, rbuf, reloc_sz)) {
                size_t pos = 0;
                while (pos + 8U <= reloc_sz) {
                    uint32_t blk_rva = rd32(rbuf + pos);
                    uint32_t blk_sz = rd32(rbuf + pos + 4U);
                    if (blk_sz < 8U || pos + blk_sz > reloc_sz) break;
                    uint32_t n_ent = (blk_sz - 8U) / 2U;
                    for (uint32_t k = 0; k < n_ent; k++) {
                        uint16_t ent = rd16(rbuf + pos + 8U + (size_t)k * 2U);
                        uint8_t rtype = (uint8_t)(ent >> 12);
                        uint16_t roff = ent & 0x0FFFU;
                        if (rtype == 0) continue; // IMAGE_REL_BASED_ABSOLUTE (padding)
                        uint64_t rva = (uint64_t)blk_rva + (uint64_t)roff;
                        uint64_t span = (rtype == 10) ? 8ULL : (rtype == 3) ? 4ULL : 2ULL;
                        img_mark_reloc_range(image_base + rva, image_base + rva + span);
                        if (rtype == 4 && k + 1U < n_ent) k++; // IMAGE_REL_BASED_HIGHADJ extra word
                    }
                    pos += blk_sz;
                }
                img_finalize_reloc_ranges();
            }
            free(rbuf);
        }
    }
    return true;
}

static bool load_guest_image(const char *path, bool is_raw, uint64_t raw_base) {
    FILE *f = fopen(path, "rb");
    if (!f) { perror("fopen image"); return false; }
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    fseek(f, 0, SEEK_SET);
    if (sz <= 0) { fclose(f); return false; }
    uint8_t *buf = (uint8_t *)malloc((size_t)sz);
    if (!buf || fread(buf, 1, (size_t)sz, f) != (size_t)sz) {
        free(buf); fclose(f); return false;
    }
    fclose(f);
    memset(&g_img, 0, sizeof g_img);
    g_img.file_buf = buf;
    g_img.file_size = (size_t)sz;
    g_img.is_raw = is_raw;
    g_img.raw_base = raw_base;
    if (is_raw) return true;

    if ((size_t)sz < 32 || rd32(buf) != MH_MAGIC_64) {
        fprintf(stderr, "t3_lift: %s is not a 64-bit Mach-O file (use --raw for flat binary)\n", path);
        return false;
    }
    uint32_t ncmds = rd32(buf + 16);
    size_t off = 32;
    for (uint32_t i = 0; i < ncmds && off + 8 <= (size_t)sz; i++) {
        uint32_t cmd = rd32(buf + off);
        uint32_t cmdsize = rd32(buf + off + 4);
        if (cmdsize < 8 || off + cmdsize > (size_t)sz) break;
        if (cmd == LC_SEGMENT_64 && cmdsize >= 72 && g_img.seg_cnt < T3_MAX_SEGS) {
            Segment *s = &g_img.segs[g_img.seg_cnt++];
            s->vmaddr = rd64(buf + off + 24);
            s->vmsize = rd64(buf + off + 32);
            s->fileoff = rd64(buf + off + 40);
            s->filesize = rd64(buf + off + 48);
            s->is_exec = (memcmp(buf + off + 8, "__TEXT", 6) == 0);
        } else if (cmd == LC_SYMTAB && cmdsize >= 24) {
            uint32_t symoff = rd32(buf + off + 8);
            uint32_t nsyms  = rd32(buf + off + 12);
            uint32_t stroff = rd32(buf + off + 16);
            uint32_t strsize = rd32(buf + off + 20);
            if ((uint64_t)symoff + (uint64_t)nsyms * 16ULL <= (size_t)sz &&
                (uint64_t)stroff + (uint64_t)strsize <= (size_t)sz) {
                g_img.syms = (SymEntry *)calloc(nsyms, sizeof(SymEntry));
                for (uint32_t k = 0; k < nsyms; k++) {
                    const uint8_t *nl = buf + symoff + (size_t)k * 16;
                    uint32_t strx = rd32(nl);
                    uint8_t ntype = nl[4];
                    uint64_t nval = rd64(nl + 8);
                    if ((ntype & 0xE0) != 0) continue; // skip STAB debug syms
                    if ((ntype & 0x0E) != 0x0E) continue; // N_SECT only
                    if (strx < strsize) {
                        const char *nm = (const char *)(buf + stroff + strx);
                        if (nm[0]) {
                            g_img.syms[g_img.sym_cnt].name = strdup(nm);
                            g_img.syms[g_img.sym_cnt].addr = nval;
                            g_img.sym_cnt++;
                        }
                    }
                }
            }
        }
        off += cmdsize;
    }
    return true;
}

static bool lookup_symbol(const char *name, uint64_t *out_addr) {
    for (int i = 0; i < g_img.sym_cnt; i++) {
        if (strcmp(g_img.syms[i].name, name) == 0) {
            *out_addr = g_img.syms[i].addr;
            return true;
        }
    }
    // Also try with leading '_'
    char buf[256];
    snprintf(buf, sizeof buf, "_%s", name);
    for (int i = 0; i < g_img.sym_cnt; i++) {
        if (strcmp(g_img.syms[i].name, buf) == 0) {
            *out_addr = g_img.syms[i].addr;
            return true;
        }
    }
    return false;
}

// ---- Loop Discovery (mirrors CEngine translate.c t2_find_clean_loop) ----
#define T3_MAX_INSNS 640
#define T3_MAX_EXITS 64
#define T3_MAX_STREAMS 8

typedef struct {
    Insn list[T3_MAX_INSNS];
    int count;
    int tgt_idx[T3_MAX_INSNS];     // internal target index, or -1 if external
    int exit_id[T3_MAX_INSNS];     // for external branch target
    int fall_exit_id[T3_MAX_INSNS];// for external fall-through
    bool is_bb_head[T3_MAX_INSNS];
    uint64_t head_rip;
    uint64_t page_va;
    uint16_t min_off;
    uint16_t span_bytes;

    uint64_t exits[T3_MAX_EXITS];
    int exit_cnt;

    uint16_t gpr_read_mask;
    uint16_t gpr_write_mask;
    uint16_t gpr_live_in_mask;
    uint16_t xmm_read_mask;
    uint16_t xmm_write_mask;
    uint16_t xmm_live_in_mask;
    uint16_t vex128_xmm_write_mask;
    uint16_t ymm256_read_mask;
    uint16_t ymm256_write_mask;
    uint16_t ymm256_live_in_mask;
    int reg_args[7];
    int n_reg_args;
    struct {
        uint8_t reg;
        uint8_t half; // 0 = low 128b / XMM, 1 = high 128b YMM_hi
        uint8_t kind; // 0 = <16 x i8>, 1 = double, 2 = float
    } vec_args[8];
    int n_vec_args;
    int ret_gpr; // -1 if none, else 0..15 returned in x1 of {i64, i64}
    bool pass_ctx_ymm_hi; // pass EngineCtx.ymm_hi[8] directly in x(1+n_reg_args)
    bool uses_vex;
    bool first_avx_at_head;
    bool has_mem_ops;
    bool has_internal_jmp;
    bool single_bb;
    bool has_inner_backedge;
    int slice_exit;        // resume the loop head after a bounded run, or -1
    bool flags_live_in;
    bool flags_modified;
    bool compat;
    bool legacy32;
    uint8_t live_flags_before[T3_MAX_INSNS];
    uint8_t live_flags_after[T3_MAX_INSNS];

    // Pointer-base and pointer-IV promotion masks (unlocks LLVM 23 SCEV + LoopVectorize!)
    uint16_t ptr_base_mask; // invariant base GPRs -> inttoptr once in entry
    uint16_t ptr_iv_mask;   // GPRs updated ONLY by constant +/- delta -> ptr PHI + GEP

    // Scalar-lane XMM promotion (eliminates per-iter insertelement & unlocks LLVM SLP fmla.2d/4s!)
    uint16_t xmm_s64_mask;       // XMMs used exclusively as scalar double (lane 0)
    uint16_t xmm_s32_mask;       // XMMs used exclusively as scalar float (lane 0)
    uint16_t xmm_zero_hi_mask;   // Subset of s64/s32 whose upper lanes are always zeroed (movsd/ss mem)

    // Linear memory stream + counted loop metadata for 100% #PF-safe page-chunked wrapper
    int latch_exit_id;
    bool has_mem_writes;
    bool has_cold_call;
    bool has_vzeroupper_uncond;
    bool has_vzeroupper_cond;
    bool nested_inner_ok;
    bool deopt_ro;
    bool chunk_ok;
    int counter_reg;        // GPR index (e.g. RCX=1)
    int counter_kind;       // 0=none, 1=DEC_JNZ, 2=INC_CMP_ULT/NE (idx < limit)
    int limit_reg;          // for counter_kind==2
    int64_t counter_step;   // e.g. -1 or +1 or +32
    bool first_mem_at_head; // true if first instruction in loop is memory op
    int stream_cnt;
    struct {
        int base_reg;
        int64_t stride;     // bytes per iteration (> 0)
        int64_t min_disp;
        int64_t max_end;    // max(disp + access_bytes)
        bool is_write;
    } streams[T3_MAX_STREAMS];

    // Loop-invariant fixed-address memory accesses (e.g. [ebp-16], [esp+4]): 100% #PF-safe via pre-probing!
    bool fixed_mem_ok;
    int fixed_probe_cnt;
    struct {
        int base_reg;
        int64_t min_disp;
        int64_t max_end;
        bool is_write;
    } fixed_probes[T3_MAX_STREAMS];

    // Strict-dominance conditional memory ops in multi-BB counted loops (never speculated before guard)
    bool guarded_mem_ok;
} LoopRegion;

typedef enum {
    REJECT_NONE = 0,
    REJECT_NO_BACKEDGE,
    REJECT_TOO_BIG,
    REJECT_CALL_RET,
    REJECT_INNER_BACKEDGE,
    REJECT_UNSAFE_MEM,
    REJECT_RELOC_OVERLAP,
    REJECT_UNSUPPORTED_OP,
    REJECT_NO_REG_WRITE,
    REJECT_NO_REAL_WORK,
    REJECT_KIND_COUNT
} RejectKind;

typedef struct {
    size_t counts[REJECT_KIND_COUNT];
} RejectStats;

static const char *reject_kind_name(RejectKind rk) {
    switch (rk) {
        case REJECT_NO_BACKEDGE:     return "no_backedge";
        case REJECT_TOO_BIG:         return "too_big";
        case REJECT_CALL_RET:        return "call_ret";
        case REJECT_INNER_BACKEDGE:  return "inner_backedge";
        case REJECT_UNSAFE_MEM:      return "unsafe_mem";
        case REJECT_RELOC_OVERLAP:   return "reloc_overlap";
        case REJECT_UNSUPPORTED_OP:  return "unsupported_op";
        case REJECT_NO_REG_WRITE:    return "no_reg_write";
        case REJECT_NO_REAL_WORK:    return "no_real_work";
        default:                     return "none";
    }
}

static int cmp_insn_rip(const void *a, const void *b) {
    uint64_t ra = ((const Insn *)a)->rip;
    uint64_t rb = ((const Insn *)b)->rip;
    return (ra < rb) ? -1 : (ra > rb) ? 1 : 0;
}

static int find_insn_by_rip(const Insn *list, int count, uint64_t rip) {
    int lo = 0, hi = count;
    while (lo < hi) {
        int mid = (lo + hi) / 2;
        if (list[mid].rip < rip) lo = mid + 1;
        else hi = mid;
    }
    return (lo < count && list[lo].rip == rip) ? lo : -1;
}

static int add_exit(LoopRegion *lr, uint64_t rip) {
    if (tr_compat) rip &= 0xFFFFFFFFULL;
    for (int i = 0; i < lr->exit_cnt; i++)
        if (lr->exits[i] == rip) return i;
    if (lr->exit_cnt >= T3_MAX_EXITS) return -1;
    lr->exits[lr->exit_cnt] = rip;
    return lr->exit_cnt++;
}

static int add_latch_exit(LoopRegion *lr, uint64_t rip) {
    if (tr_compat) rip &= 0xFFFFFFFFULL;
    if (lr->exit_cnt >= T3_MAX_EXITS) return -1;
    lr->exits[lr->exit_cnt] = rip;
    return lr->exit_cnt++;
}
static bool find_loop_in_function(uint64_t fn_rip, uint64_t *out_head_rip) {
    uint64_t page = fn_rip & ~0xFFFULL;
    uint64_t page_end = page + 4096ULL;
    Insn seq[T3_MAX_INSNS];
    int cnt = 0;
    uint64_t cur = fn_rip;
    while (cur < page_end && cnt < T3_MAX_INSNS) {
        Insn in;
        x86_decode(cur, &in);
        if (in.op == OP_BAD || in.op == OP_UD || in.next <= cur || in.next > page_end)
            break;
        seq[cnt++] = in;
        if (in.op == OP_JCC || in.op == OP_JMP || in.op == OP_JRCXZ) {
            if (in.target >= fn_rip && in.target <= cur) {
                int h = find_insn_by_rip(seq, cnt, in.target);
                if (h >= 0) {
                    *out_head_rip = seq[h].rip;
                    return true;
                }
            }
        }
        if (in.op == OP_RET || in.op == OP_HLT)
            break;
        cur = in.next;
    }
    return false;
}

static bool decode_loop_region_ex(uint64_t head_rip, LoopRegion *lr, bool quiet, RejectKind *out_rej) {
    memset(lr, 0, sizeof *lr);
    lr->latch_exit_id = -1;
    if (out_rej) *out_rej = REJECT_NONE;
    if (tr_compat) head_rip &= 0xFFFFFFFFULL;
    lr->head_rip = head_rip;
    lr->page_va = head_rip & ~0xFFFULL;
    uint64_t page_end = lr->page_va + 4096ULL;

    // Decode linear instruction stream from head_rip until we find the furthest backedge to head_rip.
    Insn raw[T3_MAX_INSNS];
    int raw_cnt = 0;
    uint64_t cur = head_rip;
    int last_backedge = -1;
    bool hit_call_or_ret = false;
    bool saw_call = false;
    bool hit_bad_op = false;
    bool hit_capacity = false;
    while (cur < page_end) {
        if (raw_cnt >= T3_MAX_INSNS) { hit_capacity = true; break; }
        Insn in;
        x86_decode(cur, &in);
        if (in.op == OP_BAD || in.op == OP_UD || in.next <= cur || in.next > page_end) {
            hit_bad_op = true;
            break;
        }
        if (in.op == OP_CALL) saw_call = true;
        if (in.op == OP_SYSCALL || in.op == OP_INT || in.op == OP_SYSRET || in.op == OP_IRET)
            hit_call_or_ret = true;
        raw[raw_cnt] = in;
        if ((in.op == OP_JCC || in.op == OP_JMP || in.op == OP_JRCXZ) && in.target == head_rip) {
            last_backedge = raw_cnt;
        }
        raw_cnt++;
        if (in.op == OP_RET || in.op == OP_HLT) {
            if (last_backedge >= 0) break;
            hit_call_or_ret = true;
            break;
        }
        // If we hit a latch backedge, check if any forward branch in the loop targets past it (e.g., if/else diamond tail)
        if (last_backedge == raw_cnt - 1 && (in.op == OP_JCC || in.op == OP_JMP)) {
            bool has_fwd_inside = false;
            for (int k = 0; k < last_backedge; k++) {
                if ((raw[k].op == OP_JCC || raw[k].op == OP_JMP) &&
                    raw[k].target >= raw[last_backedge].next && raw[k].target < page_end) {
                    has_fwd_inside = true;
                }
            }
            if (!has_fwd_inside)
                break;
        }
        cur = in.next;
        if (last_backedge >= 0 && raw_cnt - last_backedge > 96)
            break;
    }
    if (last_backedge < 0) {
        if (out_rej) {
            *out_rej = hit_capacity ? REJECT_TOO_BIG :
                       (hit_call_or_ret || saw_call) ? REJECT_CALL_RET :
                       hit_bad_op ? REJECT_UNSUPPORTED_OP : REJECT_NO_BACKEDGE;
        }
        if (!quiet)
            fprintf(stderr, "t3_lift: no backedge targeting 0x%" PRIx64 " found on page\n", head_rip);
        return false;
    }

    lr->count = last_backedge + 1;
    memcpy(lr->list, raw, (size_t)lr->count * sizeof(Insn));
    qsort(lr->list, (size_t)lr->count, sizeof(Insn), cmp_insn_rip);

    lr->min_off = (uint16_t)(lr->list[0].rip - lr->page_va);
    uint64_t max_end = lr->list[lr->count - 1].next;
    lr->span_bytes = (uint16_t)(max_end - lr->list[0].rip);

    // Resolve CFG targets and basic block heads
    lr->is_bb_head[0] = true;
    for (int i = 0; i < lr->count; i++) {
        lr->tgt_idx[i] = -1;
        lr->exit_id[i] = -1;
        lr->fall_exit_id[i] = -1;
    }
    for (int i = 0; i < lr->count; i++) {
        const Insn *in = &lr->list[i];
        if (in->op == OP_CALL) {
            int eid = add_exit(lr, in->rip);
            if (eid < 0) { if (out_rej) *out_rej = REJECT_TOO_BIG; return false; }
            lr->exit_id[i] = eid;
            lr->has_cold_call = true;
            if (i + 1 < lr->count)
                lr->is_bb_head[i + 1] = true;
            continue;
        }
        if (in->op == OP_JCC || in->op == OP_JMP || in->op == OP_JRCXZ) {
            int t = find_insn_by_rip(lr->list, lr->count, in->target);
            if (t >= 0) {
                lr->tgt_idx[i] = t;
                lr->is_bb_head[t] = true;
            } else {
                int eid = add_exit(lr, in->target);
                if (eid < 0) { if (out_rej) *out_rej = REJECT_TOO_BIG; return false; }
                lr->exit_id[i] = eid;
            }
            if (in->op != OP_JMP) {
                if (i + 1 < lr->count && lr->list[i + 1].rip == in->next) {
                    lr->is_bb_head[i + 1] = true;
                } else {
                    int fid = (lr->tgt_idx[i] == 0 && lr->latch_exit_id < 0)
                                  ? add_latch_exit(lr, in->next)
                                  : add_exit(lr, in->next);
                    if (fid < 0) { if (out_rej) *out_rej = REJECT_TOO_BIG; return false; }
                    if (lr->tgt_idx[i] == 0 && lr->latch_exit_id < 0)
                        lr->latch_exit_id = fid;
                    lr->fall_exit_id[i] = fid;
                }
            } else if (i + 1 < lr->count) {
                lr->is_bb_head[i + 1] = true;
            }
        } else {
            if (i + 1 == lr->count) {
                int fid = (lr->latch_exit_id < 0) ? add_latch_exit(lr, in->next) : add_exit(lr, in->next);
                if (fid < 0) { if (out_rej) *out_rej = REJECT_TOO_BIG; return false; }
                if (lr->latch_exit_id < 0) lr->latch_exit_id = fid;
                lr->fall_exit_id[i] = fid;
            }
        }
    }
    if (lr->latch_exit_id < 0 && lr->exit_cnt > 0)
        lr->latch_exit_id = 0;
    if (lr->exit_cnt == 0 && out_rej) *out_rej = REJECT_NO_BACKEDGE;
    return lr->exit_cnt > 0;
}

static bool decode_loop_region(uint64_t head_rip, LoopRegion *lr, bool quiet) {
    return decode_loop_region_ex(head_rip, lr, quiet, NULL);
}

// ---- Instruction Operands & Register Usage Helpers ----
static int mem_access_bytes(const Insn *in) {
    if (!in->memop) return 0;
    if (in->op == OP_EXT) {
        for (int k = 0; k < in->ext.op_cnt; k++)
            if (in->ext.op_type[k] == EXT_OP_MEM)
                return in->ext.op_bytes[k];
        return 8;
    }
    if (in->op == OP_SSE) {
        if (in->opc == 0x10 || in->opc == 0x11) {
            if (in->pfx == 0xF3) return 4; // movss
            if (in->pfx == 0xF2) return 8; // movsd
            return 16;
        }
        if (in->opc == 0x58 || in->opc == 0x59 || in->opc == 0x5C || in->opc == 0x5E ||
            in->opc == 0x51 || in->opc == 0x5D || in->opc == 0x5F || in->opc == 0x2E ||
            in->opc == 0x2F || in->opc == 0x5A) {
            if (in->pfx == 0xF3) return 4;
            if (in->pfx == 0xF2) return 8;
            return 16;
        }
        if (in->opc == 0x6E || in->opc == 0x7E) {
            if (in->pfx == 0xF3 && in->opc == 0x7E) return 8; // movq xmm, m64
            return in->sz == 8 ? 8 : 4;
        }
        if (in->opc == 0xD6) return 8;
        if (in->opc == 0x2A) return in->sz == 8 ? 8 : 4;
        if (in->opc == 0x2C) return in->pfx == 0xF2 ? 8 : 4;
        return 16;
    }
    if (in->op == OP_MOVZX || in->op == OP_MOVSX)
        return in->srcsz;
    return in->sz ? in->sz : 8;
}

static bool insn_writes_mem(const Insn *in) {
    if (!in->memop) return false;
    switch (in->op) {
        case OP_MOV: return !in->to_reg;
        case OP_ALU: return !in->to_reg && in->sub != ALU_CMP && in->sub != ALU_TEST;
        case OP_INCDEC:
        case OP_NEG:
        case OP_NOT:
        case OP_SHIFT:
        case OP_SHD:
        case OP_SETCC:
        case OP_XCHG: return true;
        case OP_BT: return in->sub != 0;
        case OP_SSE:
            return in->opc == 0x11 || in->opc == 0x29 || in->opc == 0x7F || in->opc == 0xD6 ||
                   (in->opc == 0x7E && in->pfx == 0x66);
        case OP_EXT:
            return in->ext.op_cnt > 0 && in->ext.op_type[0] == EXT_OP_MEM;
        default: return false;
    }
}

static bool ext_is_fma(u16 mnem) {
    switch (mnem) {
        case ZYDIS_MNEMONIC_VFMADD132SS: case ZYDIS_MNEMONIC_VFMADD213SS: case ZYDIS_MNEMONIC_VFMADD231SS:
        case ZYDIS_MNEMONIC_VFMADD132SD: case ZYDIS_MNEMONIC_VFMADD213SD: case ZYDIS_MNEMONIC_VFMADD231SD:
        case ZYDIS_MNEMONIC_VFMADD132PS: case ZYDIS_MNEMONIC_VFMADD213PS: case ZYDIS_MNEMONIC_VFMADD231PS:
        case ZYDIS_MNEMONIC_VFMADD132PD: case ZYDIS_MNEMONIC_VFMADD213PD: case ZYDIS_MNEMONIC_VFMADD231PD:
        case ZYDIS_MNEMONIC_VFMSUB132SS: case ZYDIS_MNEMONIC_VFMSUB213SS: case ZYDIS_MNEMONIC_VFMSUB231SS:
        case ZYDIS_MNEMONIC_VFMSUB132SD: case ZYDIS_MNEMONIC_VFMSUB213SD: case ZYDIS_MNEMONIC_VFMSUB231SD:
        case ZYDIS_MNEMONIC_VFMSUB132PS: case ZYDIS_MNEMONIC_VFMSUB213PS: case ZYDIS_MNEMONIC_VFMSUB231PS:
        case ZYDIS_MNEMONIC_VFMSUB132PD: case ZYDIS_MNEMONIC_VFMSUB213PD: case ZYDIS_MNEMONIC_VFMSUB231PD:
        case ZYDIS_MNEMONIC_VFNMADD132SS: case ZYDIS_MNEMONIC_VFNMADD213SS: case ZYDIS_MNEMONIC_VFNMADD231SS:
        case ZYDIS_MNEMONIC_VFNMADD132SD: case ZYDIS_MNEMONIC_VFNMADD213SD: case ZYDIS_MNEMONIC_VFNMADD231SD:
        case ZYDIS_MNEMONIC_VFNMADD132PS: case ZYDIS_MNEMONIC_VFNMADD213PS: case ZYDIS_MNEMONIC_VFNMADD231PS:
        case ZYDIS_MNEMONIC_VFNMADD132PD: case ZYDIS_MNEMONIC_VFNMADD213PD: case ZYDIS_MNEMONIC_VFNMADD231PD:
        case ZYDIS_MNEMONIC_VFNMSUB132SS: case ZYDIS_MNEMONIC_VFNMSUB213SS: case ZYDIS_MNEMONIC_VFNMSUB231SS:
        case ZYDIS_MNEMONIC_VFNMSUB132SD: case ZYDIS_MNEMONIC_VFNMSUB213SD: case ZYDIS_MNEMONIC_VFNMSUB231SD:
        case ZYDIS_MNEMONIC_VFNMSUB132PS: case ZYDIS_MNEMONIC_VFNMSUB213PS: case ZYDIS_MNEMONIC_VFNMSUB231PS:
        case ZYDIS_MNEMONIC_VFNMSUB132PD: case ZYDIS_MNEMONIC_VFNMSUB213PD: case ZYDIS_MNEMONIC_VFNMSUB231PD:
        case ZYDIS_MNEMONIC_VFMADDSUB132PS: case ZYDIS_MNEMONIC_VFMADDSUB213PS: case ZYDIS_MNEMONIC_VFMADDSUB231PS:
        case ZYDIS_MNEMONIC_VFMADDSUB132PD: case ZYDIS_MNEMONIC_VFMADDSUB213PD: case ZYDIS_MNEMONIC_VFMADDSUB231PD:
        case ZYDIS_MNEMONIC_VFMSUBADD132PS: case ZYDIS_MNEMONIC_VFMSUBADD213PS: case ZYDIS_MNEMONIC_VFMSUBADD231PS:
        case ZYDIS_MNEMONIC_VFMSUBADD132PD: case ZYDIS_MNEMONIC_VFMSUBADD213PD: case ZYDIS_MNEMONIC_VFMSUBADD231PD:
            return true;
        default:
            return false;
    }
}

static bool ext_op0_ro(u16 mnem) {
    return mnem == ZYDIS_MNEMONIC_VUCOMISS || mnem == ZYDIS_MNEMONIC_VUCOMISD ||
           mnem == ZYDIS_MNEMONIC_VCOMISS  || mnem == ZYDIS_MNEMONIC_VCOMISD  ||
           mnem == ZYDIS_MNEMONIC_VPTEST   || mnem == ZYDIS_MNEMONIC_VTESTPS  ||
           mnem == ZYDIS_MNEMONIC_VTESTPD;
}

static void insn_ymm_masks(const Insn *in, uint16_t *yr, uint16_t *yw, uint16_t *vxw) {
    *yr = 0; *yw = 0; *vxw = 0;
    if (in->op != OP_EXT) return;
    const ExtDecoded *e = &in->ext;
    if (e->mnem == ZYDIS_MNEMONIC_VZEROUPPER) {
        *vxw = 0xFFFFu;
        return;
    }
    bool op0_rw = ext_is_fma(e->mnem);
    bool op0_ro = ext_op0_ro(e->mnem);
    for (int k = 0; k < e->op_cnt; k++) {
        if (e->op_type[k] != EXT_OP_VEC) continue;
        if (e->op_bytes[k] == 32) {
            if (k == 0 && !op0_ro) *yw |= (uint16_t)(1u << e->op_reg[k]);
            if (k > 0 || op0_rw || op0_ro) *yr |= (uint16_t)(1u << e->op_reg[k]);
        } else if (e->op_bytes[k] == 16) {
            if (k == 0 && !op0_ro) *vxw |= (uint16_t)(1u << e->op_reg[k]);
        }
    }
}

static void insn_rw_masks(const Insn *in, uint16_t *gr, uint16_t *gw, uint16_t *xr, uint16_t *xw) {
    uint16_t r = 0, w = 0, vr = 0, vw = 0;
    int g_reg = (in->high_reg && in->reg >= 4 && in->reg <= 7) ? (in->reg - 4) : in->reg;
    int g_rm  = (in->high_rm  && in->rm  >= 4 && in->rm  <= 7) ? (in->rm  - 4) : in->rm;
    if (in->memop || in->op == OP_LEA) {
        if (!in->riprel && !in->no_base) r |= (uint16_t)(1u << in->base);
        if (!in->no_index) r |= (uint16_t)(1u << in->index);
    }
    switch (in->op) {
        case OP_NOP: case OP_PREFETCH: case OP_JMP: case OP_JCC: case OP_CLC: case OP_STC: case OP_CMC:
            break;
        case OP_JRCXZ:
            r |= (1u << 1); // RCX
            if (in->sub >= 2) w |= (1u << 1);
            break;
        case OP_LEA:
            w |= (uint16_t)(1u << in->reg);
            if (in->sz < 4) r |= (uint16_t)(1u << in->reg);
            break;
        case OP_MOV:
            if (in->has_imm) {
                if (in->to_reg) {
                    w |= (uint16_t)(1u << g_reg);
                    if (in->sz < 4 || in->high_reg) r |= (uint16_t)(1u << g_reg);
                } else if (in->rm_reg) {
                    w |= (uint16_t)(1u << g_rm);
                    if (in->sz < 4 || in->high_rm) r |= (uint16_t)(1u << g_rm);
                }
            } else if (in->to_reg) {
                w |= (uint16_t)(1u << g_reg);
                if (in->sz < 4 || in->high_reg) r |= (uint16_t)(1u << g_reg);
                if (in->rm_reg) r |= (uint16_t)(1u << g_rm);
            } else {
                r |= (uint16_t)(1u << g_reg);
                if (in->rm_reg) {
                    w |= (uint16_t)(1u << g_rm);
                    if (in->sz < 4 || in->high_rm) r |= (uint16_t)(1u << g_rm);
                }
            }
            break;
        case OP_MOVZX:
        case OP_MOVSX:
            w |= (uint16_t)(1u << in->reg);
            if (in->sz < 4) r |= (uint16_t)(1u << in->reg);
            if (in->rm_reg) r |= (uint16_t)(1u << g_rm);
            break;
        case OP_ALU: {
            bool is_cmp = (in->sub == ALU_CMP || in->sub == ALU_TEST);
            if (in->has_imm) {
                if (in->rm_reg) {
                    r |= (uint16_t)(1u << g_rm);
                    if (!is_cmp) w |= (uint16_t)(1u << g_rm);
                }
            } else if (in->to_reg) {
                r |= (uint16_t)(1u << g_reg);
                if (!is_cmp) w |= (uint16_t)(1u << g_reg);
                if (in->rm_reg) r |= (uint16_t)(1u << g_rm);
            } else {
                r |= (uint16_t)(1u << g_reg);
                if (in->rm_reg) {
                    r |= (uint16_t)(1u << g_rm);
                    if (!is_cmp) w |= (uint16_t)(1u << g_rm);
                }
            }
            break;
        }
        case OP_INCDEC:
        case OP_NEG:
        case OP_NOT:
        case OP_BSWAP:
            if (in->rm_reg) {
                r |= (uint16_t)(1u << g_rm);
                w |= (uint16_t)(1u << g_rm);
            }
            break;
        case OP_SHIFT:
            if (in->by_cl) r |= (1u << 1);
            if (in->rm_reg) {
                r |= (uint16_t)(1u << g_rm);
                w |= (uint16_t)(1u << g_rm);
            }
            break;
        case OP_SHD:
            if (in->by_cl) r |= (1u << 1);
            r |= (uint16_t)(1u << in->reg);
            if (in->rm_reg) {
                r |= (uint16_t)(1u << in->rm);
                w |= (uint16_t)(1u << in->rm);
            }
            break;
        case OP_IMUL:
            if (!in->has_imm) r |= (uint16_t)(1u << in->reg);
            if (in->rm_reg) r |= (uint16_t)(1u << in->rm);
            w |= (uint16_t)(1u << in->reg);
            if (in->sz < 4) r |= (uint16_t)(1u << in->reg);
            break;
        case OP_MUL:
            r |= (1u << 0); // RAX
            w |= (1u << 0);
            if (in->sz > 1) w |= (1u << 2); // RDX
            if (in->rm_reg) r |= (uint16_t)(1u << g_rm);
            break;
        case OP_CMOV:
            r |= (uint16_t)(1u << in->reg);
            w |= (uint16_t)(1u << in->reg);
            if (in->rm_reg) r |= (uint16_t)(1u << in->rm);
            break;
        case OP_SETCC:
            if (in->rm_reg) {
                r |= (uint16_t)(1u << g_rm);
                w |= (uint16_t)(1u << g_rm);
            }
            break;
        case OP_XCHG:
            r |= (uint16_t)(1u << g_reg);
            w |= (uint16_t)(1u << g_reg);
            if (in->rm_reg) {
                r |= (uint16_t)(1u << g_rm);
                w |= (uint16_t)(1u << g_rm);
            }
            break;
        case OP_CBW:
            r |= (1u << 0);
            w |= (1u << 0);
            break;
        case OP_CWD:
            r |= (1u << 0);
            w |= (1u << 2);
            if (in->sz < 4) r |= (1u << 2);
            break;
        case OP_BT:
            if (!in->has_imm) r |= (uint16_t)(1u << in->reg);
            if (in->rm_reg) {
                r |= (uint16_t)(1u << in->rm);
                if (in->sub != 0) w |= (uint16_t)(1u << in->rm);
            }
            break;
        case OP_BSF: case OP_BSR: case OP_TZCNT: case OP_LZCNT: case OP_POPCNT:
            if (in->rm_reg) r |= (uint16_t)(1u << in->rm);
            w |= (uint16_t)(1u << in->reg);
            if (in->op == OP_BSF || in->op == OP_BSR || in->sz < 4)
                r |= (uint16_t)(1u << in->reg);
            break;
        case OP_SSE: {
            u8 opc = in->opc, pfx = in->pfx;
            if (opc == 0x11 || opc == 0x29 || opc == 0x7F || opc == 0xD6) {
                vr |= (uint16_t)(1u << in->reg);
                if (in->rm_reg) {
                    vw |= (uint16_t)(1u << in->rm);
                    if (opc == 0x11 && (pfx == 0xF3 || pfx == 0xF2))
                        vr |= (uint16_t)(1u << in->rm);
                }
            } else if (opc == 0x6E) { // movd/movq xmm, r/m
                vw |= (uint16_t)(1u << in->reg);
                if (in->rm_reg) r |= (uint16_t)(1u << in->rm);
            } else if (opc == 0x7E && pfx == 0x66) { // movd/movq r/m, xmm
                vr |= (uint16_t)(1u << in->reg);
                if (in->rm_reg) w |= (uint16_t)(1u << in->rm);
            } else if (opc == 0x2A) { // cvtsi2ss/sd xmm, r/m
                vr |= (uint16_t)(1u << in->reg);
                vw |= (uint16_t)(1u << in->reg);
                if (in->rm_reg) r |= (uint16_t)(1u << in->rm);
            } else if (opc == 0x2C) { // cvttss2si/sd2si r, xmm/m
                w |= (uint16_t)(1u << in->reg);
                if (in->rm_reg) vr |= (uint16_t)(1u << in->rm);
            } else if (opc == 0x2E || opc == 0x2F) { // ucomis/comis
                vr |= (uint16_t)(1u << in->reg);
                if (in->rm_reg) vr |= (uint16_t)(1u << in->rm);
            } else if (opc == 0x71 || opc == 0x72 || opc == 0x73) { // imm shift on rm
                vr |= (uint16_t)(1u << in->rm);
                vw |= (uint16_t)(1u << in->rm);
            } else if (opc == 0x10 || opc == 0x28 || opc == 0x6F || (opc == 0x7E && pfx == 0xF3)) {
                vw |= (uint16_t)(1u << in->reg);
                if (opc == 0x10 && (pfx == 0xF3 || pfx == 0xF2) && in->rm_reg)
                    vr |= (uint16_t)(1u << in->reg); // reg-reg movss/movsd keeps upper lanes
                if (in->rm_reg) vr |= (uint16_t)(1u << in->rm);
            } else {
                vr |= (uint16_t)(1u << in->reg);
                vw |= (uint16_t)(1u << in->reg);
                if (in->rm_reg) vr |= (uint16_t)(1u << in->rm);
            }
            break;
        }
        case OP_EXT: {
            const ExtDecoded *e = &in->ext;
            bool op0_rw = ext_is_fma(e->mnem);
            bool op0_ro = ext_op0_ro(e->mnem);
            for (int k = 0; k < e->op_cnt; k++) {
                if (e->op_type[k] == EXT_OP_GPR) {
                    if (k == 0 && !op0_ro) w |= (uint16_t)(1u << e->op_reg[k]);
                    if (k > 0 || op0_rw || op0_ro) r |= (uint16_t)(1u << e->op_reg[k]);
                } else if (e->op_type[k] == EXT_OP_VEC) {
                    if (k == 0 && !op0_ro) vw |= (uint16_t)(1u << e->op_reg[k]);
                    if (k > 0 || op0_rw || op0_ro) vr |= (uint16_t)(1u << e->op_reg[k]);
                }
            }
            break;
        }
        default: break;
    }
    *gr = r; *gw = w; *xr = vr; *xw = vw;
}

// Check if instruction is a pure additive update of GPR `reg` by constant `out_delta`
static bool insn_is_const_ptr_bump(const Insn *in, int reg, int64_t *out_delta, bool compat) {
    int ptr_sz = compat ? 4 : 8;
    if (in->sz != ptr_sz) return false;
    if (in->op == OP_ALU && in->rm_reg && in->rm == reg && in->has_imm) {
        if (in->sub == ALU_ADD) { *out_delta = in->imm; return true; }
        if (in->sub == ALU_SUB) { *out_delta = -in->imm; return true; }
    }
    if (in->op == OP_INCDEC && in->rm_reg && in->rm == reg) {
        *out_delta = in->sub == 0 ? 1 : -1;
        return true;
    }
    if (in->op == OP_LEA && in->reg == reg && !in->riprel && !in->no_base &&
        in->base == reg && in->no_index) {
        *out_delta = in->disp;
        return true;
    }
    return false;
}

// Analyze liveness, pointer-IV promotion, and page-chunking safety.
static void analyze_loop(LoopRegion *lr, bool legacy32) {
    lr->compat = tr_compat;
    lr->legacy32 = legacy32;
    int ptr_sz = lr->compat ? 4 : 8;
    uint16_t used_as_base = 0;
    uint16_t bad_for_ptr_iv = 0;

    for (int i = 0; i < lr->count; i++) {
        const Insn *in = &lr->list[i];
        if (in->op == OP_CALL) continue; // cold exit before CALL executes
        uint16_t gr = 0, gw = 0, xr = 0, xw = 0;
        insn_rw_masks(in, &gr, &gw, &xr, &xw);
        lr->gpr_read_mask |= gr;
        lr->gpr_write_mask |= gw;
        lr->xmm_read_mask |= xr;
        lr->xmm_write_mask |= xw;
        uint16_t yr = 0, yw = 0, vxw = 0;
        insn_ymm_masks(in, &yr, &yw, &vxw);
        lr->ymm256_read_mask |= yr;
        lr->ymm256_write_mask |= yw;
        if (in->op == OP_EXT) lr->uses_vex = true;
        if (in->memop) {
            lr->has_mem_ops = true;
            if (insn_writes_mem(in)) lr->has_mem_writes = true;
        }
        if (in->op == OP_JMP && i < lr->count - 1) lr->has_internal_jmp = true;
        if (in->writes) lr->flags_modified = true;

        bool addr_ok = lr->compat ? (!in->addr16) : (!in->addr32 && !in->addr16);
        if (in->memop && !in->riprel && !in->no_base && in->seg == 0 && addr_ok) {
            used_as_base |= (uint16_t)(1u << in->base);
        }
    }

    // Check which memory base GPRs can be promoted to LLVM `ptr` (invariant or pure-bump IV)
    uint16_t cand_ptr_iv = 0;
    uint16_t cand_ptr_base = 0;
    int max_gpr = lr->compat ? 8 : 16;
    for (int r = 0; r < max_gpr; r++) {
        if (!(used_as_base & (1u << r))) continue;
        if (!(lr->gpr_write_mask & (1u << r))) {
            cand_ptr_base |= (uint16_t)(1u << r);
            continue;
        }
        bool ok = true;
        for (int i = 0; i < lr->count && ok; i++) {
            const Insn *in = &lr->list[i];
            uint16_t gr = 0, gw = 0, xr = 0, xw = 0;
            insn_rw_masks(in, &gr, &gw, &xr, &xw);
            if (gw & (1u << r)) {
                int64_t delta = 0;
                if (!insn_is_const_ptr_bump(in, r, &delta, lr->compat))
                    ok = false;
            }
            if (gr & (1u << r)) {
                // Allowed reads of a ptr IV: memory base, its own const bump, or CMP against another reg/imm
                bool only_mem_base = in->memop && !in->riprel && !in->no_base && in->base == r &&
                                     (in->no_index || in->index != r);
                int64_t dummy = 0;
                bool is_bump = insn_is_const_ptr_bump(in, r, &dummy, lr->compat);
                bool is_cmp_p = (in->op == OP_ALU && in->sub == ALU_CMP && in->sz == ptr_sz);
                if (!only_mem_base && !is_bump && !is_cmp_p)
                    ok = false;
                if (only_mem_base) {
                    // Check `r` is not also a non-address operand (e.g., `mov [r], r` or `add r, [r]`)
                    if ((in->op == OP_MOV || in->op == OP_ALU) && !in->has_imm && in->reg == r)
                        ok = false;
                }
            }
        }
        if (ok && !(bad_for_ptr_iv & (1u << r)))
            cand_ptr_iv |= (uint16_t)(1u << r);
    }
    if (!lr->compat) {
        lr->ptr_base_mask = cand_ptr_base;
        lr->ptr_iv_mask = cand_ptr_iv;
    }

    // Scalar-Lane XMM Promotion: promote XMMs used exclusively as scalar f64 or scalar f32
    // inside the loop into native `double`/`float` allocas (eliminates per-iter insertelement
    // and unlocks LLVM 23 SLP auto-vectorization into NEON fmla.2d / fmla.4s!).
    uint16_t all_xmm = lr->xmm_read_mask | lr->xmm_write_mask;
    uint16_t s64_ok = all_xmm, s32_ok = all_xmm, zero_hi = 0;
    // Build basic-block CFG and prove whether inner CFG (excluding outer backedges to bb_0) is acyclic
    int bb_of[T3_MAX_INSNS];
    int bb_start[T3_MAX_INSNS];
    int bb_end[T3_MAX_INSNS];
    int nb = 0;
    for (int i = 0; i < lr->count; i++) {
        if (lr->is_bb_head[i]) {
            if (nb > 0) bb_end[nb - 1] = i - 1;
            bb_start[nb] = i;
            nb++;
        }
        bb_of[i] = nb - 1;
    }
    if (nb > 0) bb_end[nb - 1] = lr->count - 1;

    int bb_succ[T3_MAX_INSNS][2];
    int bb_nsucc[T3_MAX_INSNS];
    bool bb_has_outer_backedge[T3_MAX_INSNS];
    memset(bb_nsucc, 0, (size_t)nb * sizeof(int));
    memset(bb_has_outer_backedge, 0, (size_t)nb * sizeof(bool));
    bool has_inner_backedge = false;
    bool single_bb = (nb <= 1);
    for (int b = 0; b < nb; b++) {
        int ei = bb_end[b];
        const Insn *in = &lr->list[ei];
        if (in->op == OP_CALL) {
            single_bb = false;
            continue; // cold branch CALL terminates BB cleanly via exit_id
        }
        if (in->op == OP_JMP || in->op == OP_JCC || in->op == OP_JRCXZ) {
            if (ei < lr->count - 1) single_bb = false;
            if (lr->tgt_idx[ei] == 0) {
                bb_has_outer_backedge[b] = true;
            } else if (lr->tgt_idx[ei] > 0) {
                int tb = bb_of[lr->tgt_idx[ei]];
                if (lr->tgt_idx[ei] <= ei) has_inner_backedge = true;
                bb_succ[b][bb_nsucc[b]++] = tb;
            }
            if (in->op != OP_JMP && ei + 1 < lr->count && lr->list[ei + 1].rip == in->next && lr->fall_exit_id[ei] < 0) {
                int fb = bb_of[ei + 1];
                if (bb_nsucc[b] == 0 || bb_succ[b][0] != fb)
                    bb_succ[b][bb_nsucc[b]++] = fb;
            }
        } else if (ei + 1 < lr->count && lr->fall_exit_id[ei] < 0) {
            bb_succ[b][bb_nsucc[b]++] = bb_of[ei + 1];
        }
    }
    // 3-color DFS on inner CFG (edges to bb_0 omitted) to catch any inner cycle
    if (nb > 0 && !has_inner_backedge) {
        uint8_t vis[T3_MAX_INSNS];
        int stk[T3_MAX_INSNS];
        int sidx[T3_MAX_INSNS];
        memset(vis, 0, (size_t)nb);
        int sp = 0;
        vis[0] = 1;
        stk[sp] = 0; sidx[sp] = 0; sp++;
        while (sp > 0) {
            int u = stk[sp - 1];
            if (sidx[sp - 1] < bb_nsucc[u]) {
                int v = bb_succ[u][sidx[sp - 1]++];
                if (vis[v] == 1) { has_inner_backedge = true; break; }
                if (vis[v] == 0) {
                    vis[v] = 1;
                    stk[sp] = v; sidx[sp] = 0; sp++;
                }
            } else {
                vis[u] = 2;
                sp--;
            }
        }
    }
    // Compute can_reach_backedge[b] and uncond_bb[b] (must-execute along paths from bb_0 to any outer backedge)
    bool can_reach_back[T3_MAX_INSNS];
    bool uncond_bb[T3_MAX_INSNS];
    memset(can_reach_back, 0, (size_t)nb * sizeof(bool));
    memset(uncond_bb, 0, (size_t)nb * sizeof(bool));
    for (int b = 0; b < nb; b++)
        if (bb_has_outer_backedge[b]) can_reach_back[b] = true;
    bool chg_b = true;
    while (chg_b) {
        chg_b = false;
        for (int b = 0; b < nb; b++) {
            if (can_reach_back[b]) continue;
            for (int k = 0; k < bb_nsucc[b]; k++) {
                if (can_reach_back[bb_succ[b][k]]) {
                    can_reach_back[b] = true;
                    chg_b = true;
                    break;
                }
            }
        }
    }
    if (nb > 0) {
        uncond_bb[0] = true;
        for (int skip_b = 1; skip_b < nb; skip_b++) {
            if (!can_reach_back[skip_b] || has_inner_backedge) continue;
            bool reach[T3_MAX_INSNS];
            int q[T3_MAX_INSNS];
            memset(reach, 0, (size_t)nb * sizeof(bool));
            int qh = 0, qt = 0;
            reach[0] = true; q[qt++] = 0;
            bool escaped_without_skip = false;
            while (qh < qt) {
                int u = q[qh++];
                int eiu = bb_end[u];
                if (bb_has_outer_backedge[u] || lr->exit_id[eiu] >= 0 || lr->fall_exit_id[eiu] >= 0) {
                    escaped_without_skip = true;
                    break;
                }
                for (int k = 0; k < bb_nsucc[u]; k++) {
                    int v = bb_succ[u][k];
                    if (v != skip_b && !reach[v]) {
                        reach[v] = true;
                        q[qt++] = v;
                    }
                }
            }
            if (!escaped_without_skip)
                uncond_bb[skip_b] = true;
        }
    }
    lr->vex128_xmm_write_mask = 0;
    lr->has_vzeroupper_uncond = false;
    lr->has_vzeroupper_cond = false;
    for (int i = 0; i < lr->count; i++) {
        const Insn *in = &lr->list[i];
        if (in->op == OP_EXT) {
            if (in->ext.mnem == ZYDIS_MNEMONIC_VZEROUPPER) {
                if (uncond_bb[bb_of[i]]) lr->has_vzeroupper_uncond = true;
                else lr->has_vzeroupper_cond = true;
            } else {
                uint16_t yr = 0, yw = 0, vxw = 0;
                insn_ymm_masks(in, &yr, &yw, &vxw);
                if (vxw) {
                    if (uncond_bb[bb_of[i]]) {
                        lr->vex128_xmm_write_mask |= vxw;
                    } else {
                        lr->ymm256_write_mask |= vxw;
                        lr->ymm256_read_mask |= vxw;
                    }
                }
            }
        }
    }
    lr->nested_inner_ok = false;
    if (has_inner_backedge && !lr->has_mem_writes) {
        // Safe natural read-only nested inner loop: every inner backward edge span must modify
        // at least one non-RSP/RBP GPR counter/induction reg (never a seqlock spin wait).
        bool all_cycles_progress = true;
        for (int b = 0; b < nb && all_cycles_progress; b++) {
            int ei = bb_end[b];
            const Insn *in = &lr->list[ei];
            if ((in->op == OP_JCC || in->op == OP_JMP || in->op == OP_JRCXZ) && lr->tgt_idx[ei] > 0 && lr->tgt_idx[ei] <= ei) {
                int s0 = lr->tgt_idx[ei];
                bool has_alu_ctr = false;
                for (int j = s0; j <= ei; j++) {
                    const Insn *ij = &lr->list[j];
                    if (ij->op == OP_INCDEC ||
                        (ij->op == OP_ALU && ij->sub != ALU_CMP && ij->sub != ALU_TEST) ||
                        ij->op == OP_SHIFT || ij->op == OP_SHD || ij->op == OP_JRCXZ) {
                        uint16_t gr = 0, gw = 0, xr = 0, xw = 0;
                        insn_rw_masks(ij, &gr, &gw, &xr, &xw);
                        if (gw & ~(uint16_t)((1u << 4) | (1u << 5))) has_alu_ctr = true;
                    }
                }
                if (!has_alu_ctr) all_cycles_progress = false;
            }
        }
        if (all_cycles_progress) lr->nested_inner_ok = true;
    }
    lr->first_avx_at_head = false;
    if (lr->count > 0 && lr->list[0].op == OP_EXT) {
        uint16_t yr0 = 0, yw0 = 0, vx0 = 0;
        insn_ymm_masks(&lr->list[0], &yr0, &yw0, &vx0);
        if ((yr0 | yw0 | vx0) != 0)
            lr->first_avx_at_head = true;
    }
    lr->single_bb = single_bb;
    lr->has_inner_backedge = has_inner_backedge;
    for (int i = 0; i < lr->count; i++) {
        const Insn *in = &lr->list[i];
        uint16_t gr = 0, gw = 0, xr = 0, xw = 0;
        insn_rw_masks(in, &gr, &gw, &xr, &xw);
        uint16_t xt = xr | xw;
        if (!xt) continue;
        bool is_s64 = false, is_s32 = false;
        uint16_t z_dst = 0;
        if (in->op == OP_SSE && in->sub == 0) {
            bool sc_op = (in->opc == 0x10 || in->opc == 0x11 || in->opc == 0x58 || in->opc == 0x59 ||
                          in->opc == 0x5C || in->opc == 0x5E || in->opc == 0x51 || in->opc == 0x5D || in->opc == 0x5F);
            if (sc_op && in->pfx == 0xF2) {
                is_s64 = true;
                if (in->opc == 0x10 && !in->rm_reg) z_dst = (uint16_t)(1u << in->reg);
            } else if (sc_op && in->pfx == 0xF3) {
                is_s32 = true;
                if (in->opc == 0x10 && !in->rm_reg) z_dst = (uint16_t)(1u << in->reg);
            }
        } else if (in->op == OP_EXT) {
            u16 mn = in->ext.mnem;
            bool scalar_3op_diff = (in->ext.op_cnt == 3 && in->ext.op_reg[0] != in->ext.op_reg[1]);
            if (!scalar_3op_diff &&
                (mn == ZYDIS_MNEMONIC_VMOVSD || mn == ZYDIS_MNEMONIC_VADDSD || mn == ZYDIS_MNEMONIC_VSUBSD ||
                 mn == ZYDIS_MNEMONIC_VMULSD || mn == ZYDIS_MNEMONIC_VDIVSD || mn == ZYDIS_MNEMONIC_VUCOMISD ||
                 mn == ZYDIS_MNEMONIC_VFMADD132SD || mn == ZYDIS_MNEMONIC_VFMADD213SD || mn == ZYDIS_MNEMONIC_VFMADD231SD ||
                 mn == ZYDIS_MNEMONIC_VFMSUB132SD || mn == ZYDIS_MNEMONIC_VFMSUB213SD || mn == ZYDIS_MNEMONIC_VFMSUB231SD ||
                 mn == ZYDIS_MNEMONIC_VFNMADD132SD || mn == ZYDIS_MNEMONIC_VFNMADD213SD || mn == ZYDIS_MNEMONIC_VFNMADD231SD)) {
                is_s64 = true;
                if (mn == ZYDIS_MNEMONIC_VMOVSD && in->ext.op_cnt == 2 && in->ext.op_type[1] == EXT_OP_MEM)
                    z_dst = (uint16_t)(1u << in->ext.op_reg[0]);
            } else if (!scalar_3op_diff &&
                       (mn == ZYDIS_MNEMONIC_VMOVSS || mn == ZYDIS_MNEMONIC_VADDSS || mn == ZYDIS_MNEMONIC_VSUBSS ||
                        mn == ZYDIS_MNEMONIC_VMULSS || mn == ZYDIS_MNEMONIC_VDIVSS || mn == ZYDIS_MNEMONIC_VUCOMISS ||
                        mn == ZYDIS_MNEMONIC_VFMADD132SS || mn == ZYDIS_MNEMONIC_VFMADD213SS || mn == ZYDIS_MNEMONIC_VFMADD231SS ||
                        mn == ZYDIS_MNEMONIC_VFMSUB132SS || mn == ZYDIS_MNEMONIC_VFMSUB213SS || mn == ZYDIS_MNEMONIC_VFMSUB231SS ||
                        mn == ZYDIS_MNEMONIC_VFNMADD132SS || mn == ZYDIS_MNEMONIC_VFNMADD213SS || mn == ZYDIS_MNEMONIC_VFNMADD231SS)) {
                is_s32 = true;
                if (mn == ZYDIS_MNEMONIC_VMOVSS && in->ext.op_cnt == 2 && in->ext.op_type[1] == EXT_OP_MEM)
                    z_dst = (uint16_t)(1u << in->ext.op_reg[0]);
            }
        }
        if (is_s64) {
            s32_ok &= (uint16_t)~xt;
            if (z_dst) {
                if (single_bb) zero_hi |= z_dst;
                else s64_ok &= (uint16_t)~z_dst;
            }
        } else if (is_s32) {
            s64_ok &= (uint16_t)~xt;
            if (z_dst) {
                if (single_bb) zero_hi |= z_dst;
                else s32_ok &= (uint16_t)~z_dst;
            }
        } else {
            s64_ok &= (uint16_t)~xt;
            s32_ok &= (uint16_t)~xt;
        }
    }
    lr->xmm_s64_mask = s64_ok;
    lr->xmm_s32_mask = (uint16_t)(s32_ok & ~s64_ok);
    lr->xmm_zero_hi_mask = (uint16_t)(zero_hi & (lr->xmm_s64_mask | lr->xmm_s32_mask));

    // Backward flag liveness over the loop CFG (assume all arithmetic flags live-out at external exits)
    for (int i = 0; i < lr->count; i++) {
        lr->live_flags_before[i] = F_ARITH;
        lr->live_flags_after[i] = F_ARITH;
    }
    bool changed = true;
    while (changed) {
        changed = false;
        for (int i = lr->count - 1; i >= 0; i--) {
            const Insn *in = &lr->list[i];
            uint8_t out_live = 0;
            if (in->op == OP_JMP) {
                out_live = (lr->tgt_idx[i] >= 0) ? lr->live_flags_before[lr->tgt_idx[i]] : F_ARITH;
            } else if (in->op == OP_JCC || in->op == OP_JRCXZ) {
                uint8_t t_live = (lr->tgt_idx[i] >= 0) ? lr->live_flags_before[lr->tgt_idx[i]] : F_ARITH;
                uint8_t f_live = (i + 1 < lr->count && lr->list[i + 1].rip == in->next)
                                     ? lr->live_flags_before[i + 1] : F_ARITH;
                out_live = t_live | f_live;
            } else {
                out_live = (i + 1 < lr->count) ? lr->live_flags_before[i + 1] : F_ARITH;
            }
            // A taken outer backedge can also commit guest state to service an IRQ.
            if (lr->tgt_idx[i] == 0)
                out_live = F_ARITH;
            uint8_t in_live = (uint8_t)((out_live & ~in->writes) | in->reads);
            if (out_live != lr->live_flags_after[i] || in_live != lr->live_flags_before[i]) {
                lr->live_flags_after[i] = out_live;
                lr->live_flags_before[i] = in_live;
                changed = true;
            }
        }
    }
    lr->flags_live_in = (lr->live_flags_before[0] != 0);

    // ---- Analyze Counted Loop, Page-Safe Streams, Stack Fixed Slots, & Strict-Dominance Guarded Mem ----
    lr->chunk_ok = false;
    lr->fixed_mem_ok = false;
    lr->guarded_mem_ok = false;
    lr->stream_cnt = 0;
    lr->fixed_probe_cnt = 0;

    // 1. Identify terminating register loop counter (`dec creg; jnz head`, `add idx, d; cmp idx, lim; jb/jne head`)
    int creg = -1, ckind = 0, lreg = -1;
    int64_t cstep = 0;
    int n_outer_back = 0;
    for (int b = 0; b < nb; b++)
        if (bb_has_outer_backedge[b]) n_outer_back++;

    const Insn *latch = (lr->count >= 1) ? &lr->list[lr->count - 1] : NULL;
    const Insn *prev  = (lr->count >= 2) ? &lr->list[lr->count - 2] : NULL;
    if (n_outer_back == 1 && latch && latch->op == OP_JCC && latch->target == lr->head_rip && latch->cc == 5 /* JNZ */) {
        if (prev->op == OP_INCDEC && prev->sub == 1 && prev->rm_reg && prev->sz == ptr_sz) {
            creg = prev->rm; ckind = 1; cstep = -1;
        } else if (prev->op == OP_ALU && prev->rm_reg && prev->has_imm && prev->sz == ptr_sz &&
                   ((prev->sub == ALU_SUB && prev->imm == 1) || (prev->sub == ALU_ADD && prev->imm == -1))) {
            creg = prev->rm; ckind = 1; cstep = -1;
        }
    }
    if (ckind == 0 && n_outer_back == 1 && lr->count >= 3 && latch->op == OP_JCC &&
        latch->target == lr->head_rip && (latch->cc == 2 /* JB */ || latch->cc == 5 /* JNE */)) {
        const Insn *p2 = &lr->list[lr->count - 3];
        if (prev->op == OP_ALU && prev->sub == ALU_CMP && prev->rm_reg && !prev->has_imm && prev->sz == ptr_sz) {
            int r_lhs = prev->to_reg ? prev->reg : prev->rm;
            int r_rhs = prev->to_reg ? prev->rm  : prev->reg;
            int64_t d = 0;
            if (insn_is_const_ptr_bump(p2, r_lhs, &d, lr->compat) && d > 0 && !(lr->gpr_write_mask & (1u << r_rhs))) {
                creg = r_lhs; lreg = r_rhs; ckind = 2; cstep = d;
            }
        }
    }
    // Multi-backedge counted loop (e.g. if { ... dec rcx; jnz head; } else { ... dec rcx; jnz head; })
    bool multi_back_counted = false;
    if (ckind == 0 && n_outer_back > 1 && !has_inner_backedge) {
        int candidate_reg = -1;
        bool all_dec = true;
        for (int b = 0; b < nb && all_dec; b++) {
            if (!bb_has_outer_backedge[b]) continue;
            int ei = bb_end[b];
            if (ei - bb_start[b] < 1) { all_dec = false; break; }
            const Insn *jl = &lr->list[ei];
            const Insn *dl = &lr->list[ei - 1];
            int r = -1;
            if (jl->op == OP_JCC && jl->target == lr->head_rip && jl->cc == 5) {
                if (dl->op == OP_INCDEC && dl->sub == 1 && dl->rm_reg && dl->sz == ptr_sz)
                    r = dl->rm;
                else if (dl->op == OP_ALU && dl->rm_reg && dl->has_imm && dl->sz == ptr_sz &&
                         ((dl->sub == ALU_SUB && dl->imm == 1) || (dl->sub == ALU_ADD && dl->imm == -1)))
                    r = dl->rm;
            }
            if (r < 0 || (candidate_reg >= 0 && candidate_reg != r)) { all_dec = false; break; }
            candidate_reg = r;
        }
        if (all_dec && candidate_reg >= 0) {
            creg = candidate_reg;
            multi_back_counted = true;
        }
    }

    bool counted_ok = false;
    if (creg >= 0 && !has_inner_backedge) {
        int cwrites = 0;
        for (int i = 0; i < lr->count; i++) {
            uint16_t gr = 0, gw = 0, xr = 0, xw = 0;
            insn_rw_masks(&lr->list[i], &gr, &gw, &xr, &xw);
            if (gw & (1u << creg)) cwrites++;
        }
        if (multi_back_counted)
            counted_ok = (cwrites == n_outer_back);
        else
            counted_ok = (cwrites == 1);
    }

    bool body_reads_entry_flags = false;
    if (counted_ok) {
        uint8_t written_so_far = 0;
        for (int i = 0; i < lr->count; i++) {
            if (lr->is_bb_head[i] && i > 0) written_so_far = 0; // conservative across branch joins
            if (i == 0 && (lr->list[i].reads & ~written_so_far) != 0)
                body_reads_entry_flags = true;
            written_so_far |= lr->list[i].writes;
        }
    }

    // 2. Classify every memory access in the loop:
    //    - Unconditional BB (bb_0 or must-execute post-dom): MUST be linear stream (chunk_ok) or stack slot (fixed_mem_ok).
    //    - Conditional BB (!uncond_bb, strictly guarded by in-loop branch): allowed under guarded_mem_ok when counted_ok.
    if (lr->has_mem_ops && counted_ok && !has_inner_backedge) {
        bool all_uncond_safe = true;
        bool has_guarded_mem = false;
        for (int i = 0; i < lr->count && all_uncond_safe; i++) {
            const Insn *in = &lr->list[i];
            if (!in->memop) continue;
            bool addr_bad = lr->compat ? (in->seg != 0 || in->addr16) : (in->seg != 0 || in->addr32 || in->addr16);
            if (addr_bad) { all_uncond_safe = false; break; }

            if (!uncond_bb[bb_of[i]]) {
                // Strictly inside a guarded conditional branch (`!single_bb`)
                has_guarded_mem = true;
                continue;
            }
            if (in->riprel) {
                all_uncond_safe = false;
                break;
            }
            // Check 2a: Stack-frame invariant base slot (ESP/RSP=4 disp>=0, EBP/RBP=5)
            if (!in->no_base && in->no_index && (in->base == 4 || in->base == 5) &&
                !(lr->gpr_write_mask & (1u << in->base))) {
                int acc_sz = mem_access_bytes(in);
                int64_t d0 = in->disp;
                int64_t d1 = in->disp + acc_sz;
                if (acc_sz > 0 && d0 >= -4095 && d1 <= 4096 && !(in->base == 4 && d0 < 0)) {
                    bool is_wr = insn_writes_mem(in);
                    int fi = -1;
                    for (int k = 0; k < lr->fixed_probe_cnt; k++)
                        if (lr->fixed_probes[k].base_reg == in->base) { fi = k; break; }
                    if (fi < 0) {
                        if (lr->fixed_probe_cnt >= T3_MAX_STREAMS) { all_uncond_safe = false; break; }
                        fi = lr->fixed_probe_cnt++;
                        lr->fixed_probes[fi].base_reg = in->base;
                        lr->fixed_probes[fi].min_disp = d0;
                        lr->fixed_probes[fi].max_end = d1;
                        lr->fixed_probes[fi].is_write = is_wr;
                    } else {
                        if (d0 < lr->fixed_probes[fi].min_disp) lr->fixed_probes[fi].min_disp = d0;
                        if (d1 > lr->fixed_probes[fi].max_end) lr->fixed_probes[fi].max_end = d1;
                        if (is_wr) lr->fixed_probes[fi].is_write = true;
                    }
                    continue;
                }
            }
            // Check 2b: Unconditional linear ptr_iv stream (ckind == 1 && !body_reads_entry_flags)
            if (ckind == 1 && !body_reads_entry_flags && !in->no_base && in->no_index &&
                (cand_ptr_iv & (1u << in->base))) {
                int breg = in->base;
                int64_t stride = 0;
                int64_t disp = in->disp;
                int acc_sz = mem_access_bytes(in);
                bool is_wr = insn_writes_mem(in);
                int bumps = 0;
                int64_t pre_bump = 0;
                bool stream_ok = true;
                for (int j = 0; j < lr->count; j++) {
                    int64_t d = 0;
                    uint16_t gr = 0, gw = 0, xr = 0, xw = 0;
                    insn_rw_masks(&lr->list[j], &gr, &gw, &xr, &xw);
                    if (gw & (1u << breg)) {
                        if (!uncond_bb[bb_of[j]]) { stream_ok = false; break; }
                        if (insn_is_const_ptr_bump(&lr->list[j], breg, &d, lr->compat)) {
                            stride += d;
                            if (j < i) pre_bump += d;
                            bumps++;
                        } else {
                            stream_ok = false;
                            break;
                        }
                    }
                }
                disp += pre_bump;
                if (!stream_ok || bumps == 0 || stride <= 0 || stride > 2048 || disp < 0 || disp + acc_sz > stride) {
                    all_uncond_safe = false;
                    break;
                }
                int si = -1;
                for (int k = 0; k < lr->stream_cnt; k++)
                    if (lr->streams[k].base_reg == breg) { si = k; break; }
                if (si < 0) {
                    if (lr->stream_cnt >= T3_MAX_STREAMS) { all_uncond_safe = false; break; }
                    si = lr->stream_cnt++;
                    lr->streams[si].base_reg = breg;
                    lr->streams[si].stride = stride;
                    lr->streams[si].min_disp = disp;
                    lr->streams[si].max_end = disp + acc_sz;
                    lr->streams[si].is_write = is_wr;
                } else {
                    if (disp < lr->streams[si].min_disp) lr->streams[si].min_disp = disp;
                    if (disp + acc_sz > lr->streams[si].max_end) lr->streams[si].max_end = disp + acc_sz;
                    if (is_wr) lr->streams[si].is_write = true;
                }
            } else {
                all_uncond_safe = false;
            }
        }

        for (int k = 0; k < lr->fixed_probe_cnt && all_uncond_safe; k++) {
            if (lr->fixed_probes[k].max_end - lr->fixed_probes[k].min_disp > 4096)
                all_uncond_safe = false;
        }
        if (all_uncond_safe) {
            if (lr->stream_cnt > 0 && ckind == 1 && !body_reads_entry_flags) {
                lr->chunk_ok = true;
                lr->counter_reg = creg;
                lr->counter_kind = ckind;
                lr->limit_reg = lreg;
                lr->counter_step = cstep;
                lr->first_mem_at_head = lr->list[0].memop;
                if (lr->compat) {
                    uint16_t smask = 0;
                    for (int k = 0; k < lr->stream_cnt; k++)
                        smask |= (uint16_t)(1u << lr->streams[k].base_reg);
                    lr->ptr_iv_mask = smask;
                }
            }
            if (lr->fixed_probe_cnt > 0 && !lr->chunk_ok)
                lr->fixed_mem_ok = true;
            if (has_guarded_mem && !lr->single_bb)
                lr->guarded_mem_ok = true;
        } else {
            lr->stream_cnt = 0;
            lr->fixed_probe_cnt = 0;
        }
    }

    // Check 2c: Must-execute diamond invariant-base probes (e.g. if/else where BOTH arms access `[base+d]`):
    // Guaranteed non-null on iter 0; pre-probing min..max covers all guarded arms on that base safely.
    if (lr->has_mem_ops && !has_inner_backedge && nb >= 3) {
        for (int b = 0; b < nb; b++) {
            if (!uncond_bb[b]) continue;
            int ei = bb_end[b];
            const Insn *jb = &lr->list[ei];
            if (jb->op != OP_JCC || lr->tgt_idx[ei] < 0 || lr->fall_exit_id[ei] >= 0 || ei + 1 >= lr->count)
                continue;
            int tb = bb_of[lr->tgt_idx[ei]];
            int fb = bb_of[ei + 1];
            if (tb == fb || tb == 0 || fb == 0) continue;
            // Collect loop-invariant bases unconditionally read/written in tb AND in fb
            uint16_t t_bases = 0, f_bases = 0;
            for (int j = bb_start[tb]; j <= bb_end[tb]; j++) {
                const Insn *ij = &lr->list[j];
                bool addr_bad = lr->compat ? (ij->seg != 0 || ij->addr16) : (ij->seg != 0 || ij->addr32 || ij->addr16);
                if (ij->memop && !addr_bad && !ij->riprel && !ij->no_base && ij->no_index &&
                    !(lr->gpr_write_mask & (1u << ij->base)) && ij->disp >= -256 && ij->disp <= 256)
                    t_bases |= (uint16_t)(1u << ij->base);
            }
            for (int j = bb_start[fb]; j <= bb_end[fb]; j++) {
                const Insn *ij = &lr->list[j];
                bool addr_bad = lr->compat ? (ij->seg != 0 || ij->addr16) : (ij->seg != 0 || ij->addr32 || ij->addr16);
                if (ij->memop && !addr_bad && !ij->riprel && !ij->no_base && ij->no_index &&
                    !(lr->gpr_write_mask & (1u << ij->base)) && ij->disp >= -256 && ij->disp <= 256)
                    f_bases |= (uint16_t)(1u << ij->base);
            }
            uint16_t both_bases = t_bases & f_bases;
            for (int r = 0; r < max_gpr && both_bases; r++) {
                if (!(both_bases & (1u << r))) continue;
                int64_t min_d = 4096, max_e = -4096;
                bool any_wr = false;
                for (int j = 0; j < lr->count; j++) {
                    const Insn *ij = &lr->list[j];
                    bool addr_bad = lr->compat ? (ij->seg != 0 || ij->addr16) : (ij->seg != 0 || ij->addr32 || ij->addr16);
                    if (ij->memop && !addr_bad && !ij->riprel && !ij->no_base && ij->no_index && ij->base == r) {
                        int asz = mem_access_bytes(ij);
                        if (ij->disp < min_d) min_d = ij->disp;
                        if (ij->disp + asz > max_e) max_e = ij->disp + asz;
                        if (insn_writes_mem(ij)) any_wr = true;
                    }
                }
                if (max_e > min_d && max_e - min_d <= 256 && lr->fixed_probe_cnt < T3_MAX_STREAMS) {
                    int fi = -1;
                    for (int k = 0; k < lr->fixed_probe_cnt; k++)
                        if (lr->fixed_probes[k].base_reg == r) { fi = k; break; }
                    if (fi < 0) {
                        fi = lr->fixed_probe_cnt++;
                        lr->fixed_probes[fi].base_reg = r;
                        lr->fixed_probes[fi].min_disp = min_d;
                        lr->fixed_probes[fi].max_end = max_e;
                        lr->fixed_probes[fi].is_write = any_wr;
                    }
                }
            }
        }
    }

    // Check if ALL conditional memory ops in `!uncond_bb` are strictly covered by probed streams/fixed_probes
    bool all_cond_covered = true;
    bool has_any_guarded = false;
    if (lr->has_mem_ops && !has_inner_backedge) {
        for (int i = 0; i < lr->count; i++) {
            const Insn *in = &lr->list[i];
            if (!in->memop || uncond_bb[bb_of[i]]) continue;
            has_any_guarded = true;
            bool covered = false;
            bool addr_bad = lr->compat ? (in->seg != 0 || in->addr16) : (in->seg != 0 || in->addr32 || in->addr16);
            if (!addr_bad && !in->riprel && !in->no_base && in->no_index) {
                int acc_sz = mem_access_bytes(in);
                int64_t d0 = in->disp, d1 = in->disp + acc_sz;
                for (int k = 0; k < lr->fixed_probe_cnt && !covered; k++) {
                    if (lr->fixed_probes[k].base_reg == in->base &&
                        d0 >= lr->fixed_probes[k].min_disp && d1 <= lr->fixed_probes[k].max_end &&
                        (!insn_writes_mem(in) || lr->fixed_probes[k].is_write))
                        covered = true;
                }
                for (int k = 0; k < lr->stream_cnt && !covered && lr->chunk_ok; k++) {
                    if (lr->streams[k].base_reg == in->base &&
                        d0 >= lr->streams[k].min_disp && d1 <= lr->streams[k].max_end &&
                        (!insn_writes_mem(in) || lr->streams[k].is_write))
                        covered = true;
                }
            }
            if (!covered) { all_cond_covered = false; break; }
        }
    }
    if (lr->has_mem_ops && has_any_guarded && !all_cond_covered) {
        lr->guarded_mem_ok = false;
        lr->chunk_ok = false;
        lr->fixed_mem_ok = false;
        lr->stream_cnt = 0;
        lr->fixed_probe_cnt = 0;
    }

    // Read-Only / Zero-Store Entry-Snapshot Deopt (`T3_DEOPT_RO`):
    // Any read-only loop (`!has_mem_writes`) that genuinely advances at least one memory address
    // (base or index register modified inside the loop — NEVER a loop-invariant spinlock/poll-wait!)
    // and isn't already covered by chunk_ok/fixed_mem_ok runs at full LLVM speed with 0 pre-probes and deopts cleanly on #PF!
    lr->deopt_ro = false;
    if (lr->has_mem_ops && !lr->has_mem_writes && !lr->chunk_ok && !lr->fixed_mem_ok &&
        (!has_inner_backedge || lr->nested_inner_ok)) {
        bool has_varying_mem_addr = false;
        for (int i = 0; i < lr->count; i++) {
            const Insn *in = &lr->list[i];
            if (!in->memop || in->riprel) continue;
            bool base_varies = !in->no_base && ((lr->gpr_write_mask & (1u << in->base)) != 0);
            bool idx_varies  = !in->no_index && ((lr->gpr_write_mask & (1u << in->index)) != 0);
            if (base_varies || idx_varies) {
                has_varying_mem_addr = true;
                break;
            }
        }
        bool has_alu_progress = counted_ok || lr->nested_inner_ok;
        for (int i = 0; i < lr->count && !has_alu_progress; i++) {
            const Insn *in = &lr->list[i];
            if (in->op == OP_INCDEC || in->op == OP_SHIFT || in->op == OP_SHD || in->op == OP_LEA ||
                in->op == OP_JRCXZ || (in->op == OP_ALU && in->sub != ALU_CMP && in->sub != ALU_TEST)) {
                has_alu_progress = true;
            }
        }
        bool has_ptr_chase = (used_as_base & lr->gpr_write_mask) != 0;
        if ((has_varying_mem_addr || counted_ok) && (has_alu_progress || has_ptr_chase))
            lr->deopt_ro = true;
    }

    // Reject if any OP_CALL sits inside an unconditional BB (cannot cold-exit)
    bool has_uncond_call = false;
    for (int i = 0; i < lr->count; i++) {
        if (lr->list[i].op == OP_CALL && uncond_bb[bb_of[i]]) {
            lr->exit_id[i] = -1;
            has_uncond_call = true;
        }
    }
    if (has_uncond_call) {
        lr->chunk_ok = false;
        lr->fixed_mem_ok = false;
        lr->guarded_mem_ok = false;
        lr->deopt_ro = false;
    }

    // LLVM runs the whole body with host temporaries live. Only its outer
    // entry has an exact guest PC. Give long, unchunked loops a regular
    // committed boundary instead of single-stepping to the end of the loop
    // when another CPU sends an interrupt or the VM requests a pause.
    lr->slice_exit = -1;
    if (!lr->chunk_ok && !lr->has_inner_backedge && n_outer_back > 0)
        lr->slice_exit = add_exit(lr, lr->head_rip);

    // ---- Exact Upward-Exposed Live-In Analysis + Direct Register-Passing ABI Plan ----
    uint16_t gpr_li = 0, xmm_li = 0, ymm_li = 0;
    uint16_t gpr_def0 = 0, xmm_def0 = 0, ymm_def0 = 0;
    int b0_end = (nb > 0) ? bb_end[0] : (lr->count - 1);
    for (int i = 0; i < lr->count; i++) {
        const Insn *in = &lr->list[i];
        if (in->op == OP_CALL) continue;
        uint16_t gr = 0, gw = 0, xr = 0, xw = 0;
        insn_rw_masks(in, &gr, &gw, &xr, &xw);
        uint16_t yr = 0, yw = 0, vxw = 0;
        insn_ymm_masks(in, &yr, &yw, &vxw);

        bool self_zero_gpr = (in->op == OP_ALU && in->sub == ALU_XOR && !in->has_imm &&
                              in->rm_reg && in->reg == in->rm && in->sz >= 4);
        if (self_zero_gpr)
            gr &= (uint16_t)~(1u << in->reg);

        bool self_zero_sse = (in->op == OP_SSE && in->sub == 0 && (in->opc == 0x57 || in->opc == 0xEF) &&
                              in->rm_reg && in->reg == in->rm);
        if (self_zero_sse)
            xr &= (uint16_t)~(1u << in->reg);

        bool self_zero_vex = (in->op == OP_EXT &&
                              (in->ext.mnem == ZYDIS_MNEMONIC_VPXOR || in->ext.mnem == ZYDIS_MNEMONIC_VPXORD ||
                               in->ext.mnem == ZYDIS_MNEMONIC_VPXORQ || in->ext.mnem == ZYDIS_MNEMONIC_VXORPS ||
                               in->ext.mnem == ZYDIS_MNEMONIC_VXORPD) &&
                              in->ext.op_cnt == 3 &&
                              in->ext.op_type[1] == EXT_OP_VEC && in->ext.op_type[2] == EXT_OP_VEC &&
                              in->ext.op_reg[1] == in->ext.op_reg[2]);
        if (self_zero_vex) {
            uint16_t zm = (uint16_t)(1u << in->ext.op_reg[1]);
            xr &= (uint16_t)~zm;
            yr &= (uint16_t)~zm;
        }

        gpr_li |= (uint16_t)(gr & ~gpr_def0);
        xmm_li |= (uint16_t)((xr | yr) & ~xmm_def0);
        ymm_li |= (uint16_t)(yr & ~ymm_def0);

        if (i <= b0_end) {
            if (in->sz >= 4 && (in->op == OP_MOV || in->op == OP_MOVZX || in->op == OP_MOVSX ||
                                in->op == OP_LEA || self_zero_gpr ||
                                in->op == OP_POPCNT || in->op == OP_TZCNT || in->op == OP_LZCNT)) {
                gpr_def0 |= gw;
            }
            if (in->op == OP_EXT) {
                u16 mn = in->ext.mnem;
                bool is_vz = (mn == ZYDIS_MNEMONIC_VZEROUPPER);
                bool is_sc_mem = (mn == ZYDIS_MNEMONIC_VMOVSS || mn == ZYDIS_MNEMONIC_VMOVSD) &&
                                 in->ext.op_cnt == 2 && in->ext.op_type[1] == EXT_OP_MEM;
                bool is_sc_partial = (mn == ZYDIS_MNEMONIC_VMOVSS || mn == ZYDIS_MNEMONIC_VMOVSD ||
                                      mn == ZYDIS_MNEMONIC_VADDSS || mn == ZYDIS_MNEMONIC_VSUBSS ||
                                      mn == ZYDIS_MNEMONIC_VMULSS || mn == ZYDIS_MNEMONIC_VDIVSS ||
                                      mn == ZYDIS_MNEMONIC_VMINSS || mn == ZYDIS_MNEMONIC_VMAXSS ||
                                      mn == ZYDIS_MNEMONIC_VSQRTSS || mn == ZYDIS_MNEMONIC_VADDSD ||
                                      mn == ZYDIS_MNEMONIC_VSUBSD || mn == ZYDIS_MNEMONIC_VMULSD ||
                                      mn == ZYDIS_MNEMONIC_VDIVSD || mn == ZYDIS_MNEMONIC_VMINSD ||
                                      mn == ZYDIS_MNEMONIC_VMAXSD || mn == ZYDIS_MNEMONIC_VSQRTSD ||
                                      mn == ZYDIS_MNEMONIC_VFMADD132SS || mn == ZYDIS_MNEMONIC_VFMADD213SS || mn == ZYDIS_MNEMONIC_VFMADD231SS ||
                                      mn == ZYDIS_MNEMONIC_VFMADD132SD || mn == ZYDIS_MNEMONIC_VFMADD213SD || mn == ZYDIS_MNEMONIC_VFMADD231SD) &&
                                     !is_sc_mem;
                uint16_t full_vxw = (is_vz || is_sc_partial) ? 0 : vxw;
                ymm_def0 |= yw | full_vxw;
                xmm_def0 |= yw | full_vxw;
            } else if (in->op == OP_SSE && in->sub == 0) {
                bool full_xmm = self_zero_sse ||
                                ((in->opc == 0x10 || in->opc == 0x28 || in->opc == 0x6F) &&
                                 (in->pfx == 0 || in->pfx == 0x66)) ||
                                ((in->opc == 0x10 && !in->rm_reg) && single_bb);
                if (full_xmm) xmm_def0 |= xw;
            }
        }
    }
    // Any conditionally written reg without guaranteed prior full write in bb_0 must remain live-in
    // so common_exit preserves its entry value on untaken branches.
    gpr_li |= (uint16_t)(lr->gpr_write_mask & ~gpr_def0);
    xmm_li |= (uint16_t)(lr->xmm_write_mask & ~xmm_def0);
    ymm_li |= (uint16_t)(lr->ymm256_write_mask & ~ymm_def0);
    // Scalar XMM ops without zero_hi preserve upper lanes from entry XMM.
    xmm_li |= (uint16_t)((lr->xmm_s64_mask | lr->xmm_s32_mask) & ~lr->xmm_zero_hi_mask);
    // Any YMM slot promoted to <32 x i8> MUST preload entry XMM+YMM_hi if its low 128 XMM was live-in!
    ymm_li |= (uint16_t)(xmm_li & (lr->ymm256_read_mask | lr->ymm256_write_mask));
    if (lr->compat) {
        gpr_li &= 0x00FFu;
        xmm_li &= 0x00FFu;
        ymm_li &= 0x00FFu;
    }
    lr->gpr_live_in_mask = gpr_li;
    lr->xmm_live_in_mask = xmm_li;
    lr->ymm256_live_in_mask = ymm_li;

    lr->n_reg_args = 0;
    uint16_t added_g = 0;
    if (lr->chunk_ok && ((lr->gpr_live_in_mask | lr->gpr_write_mask) & (1u << lr->counter_reg))) {
        lr->reg_args[lr->n_reg_args++] = lr->counter_reg;
        added_g |= (uint16_t)(1u << lr->counter_reg);
    }
    for (int k = 0; k < lr->stream_cnt && lr->n_reg_args < 7; k++) {
        int b = lr->streams[k].base_reg;
        if ((gpr_li & (1u << b)) && !(added_g & (1u << b))) {
            lr->reg_args[lr->n_reg_args++] = b;
            added_g |= (uint16_t)(1u << b);
        }
    }
    for (int r = 0; r < max_gpr && lr->n_reg_args < 7; r++) {
        if ((gpr_li & (1u << r)) && ((lr->ptr_iv_mask | lr->ptr_base_mask) & (1u << r)) && !(added_g & (1u << r))) {
            lr->reg_args[lr->n_reg_args++] = r;
            added_g |= (uint16_t)(1u << r);
        }
    }
    for (int r = 0; r < max_gpr && lr->n_reg_args < 7; r++) {
        if ((gpr_li & (1u << r)) && !(added_g & (1u << r))) {
            lr->reg_args[lr->n_reg_args++] = r;
            added_g |= (uint16_t)(1u << r);
        }
    }

    lr->ret_gpr = -1;
    uint16_t wr_gpr_arch = lr->compat ? (lr->gpr_write_mask & 0x00FFu) : lr->gpr_write_mask;
    if (lr->chunk_ok && (wr_gpr_arch & (1u << lr->counter_reg))) {
        lr->ret_gpr = lr->counter_reg;
    } else if (wr_gpr_arch) {
        for (int r = 0; r < max_gpr; r++) {
            if (wr_gpr_arch & (1u << r)) { lr->ret_gpr = r; break; }
        }
    }

    lr->n_vec_args = 0;
    uint16_t all_ymms_l = lr->ymm256_read_mask | lr->ymm256_write_mask;
    lr->pass_ctx_ymm_hi = (!lr->legacy32 && ((all_ymms_l & 0xFF00u) != 0) && lr->n_reg_args < 7);
    uint16_t all_xmms_l = (lr->xmm_read_mask | lr->xmm_write_mask) & (uint16_t)~all_ymms_l;
    bool uses_fp = (lr->xmm_read_mask | lr->xmm_write_mask | lr->ymm256_read_mask | lr->ymm256_write_mask) != 0 || lr->uses_vex;
    if (uses_fp) {
        for (int x = 0; x < max_gpr && lr->n_vec_args < 8; x++) {
            if ((all_ymms_l & (1u << x)) && (lr->ymm256_live_in_mask & (1u << x))) {
                int vi = lr->n_vec_args++;
                lr->vec_args[vi].reg = (uint8_t)x;
                lr->vec_args[vi].half = 0;
                lr->vec_args[vi].kind = 0;
            }
        }
        for (int x = 0; x < max_gpr && lr->n_vec_args < 8; x++) {
            if ((all_xmms_l & (1u << x)) && (lr->xmm_live_in_mask & (1u << x))) {
                uint8_t kind = 0;
                if ((lr->xmm_s64_mask & (1u << x)) && (lr->xmm_zero_hi_mask & (1u << x))) kind = 1;
                else if ((lr->xmm_s32_mask & (1u << x)) && (lr->xmm_zero_hi_mask & (1u << x))) kind = 2;
                int vi = lr->n_vec_args++;
                lr->vec_args[vi].reg = (uint8_t)x;
                lr->vec_args[vi].half = 0;
                lr->vec_args[vi].kind = kind;
            }
        }
        for (int x = 0; x < 8 && lr->n_vec_args < 8; x++) {
            if ((all_ymms_l & (1u << x)) && (lr->ymm256_live_in_mask & (1u << x))) {
                int vi = lr->n_vec_args++;
                lr->vec_args[vi].reg = (uint8_t)x;
                lr->vec_args[vi].half = 1;
                lr->vec_args[vi].kind = 0;
            }
        }
    }
}

// ---- LLVM 23 SSA IR Emitter ----
typedef struct {
    FILE *fp;
    const LoopRegion *lr;
    int tmp_id;
    bool need_ctpop8;
    bool need_uadd[4], need_sadd[4], need_usub[4], need_ssub[4], need_smul[4];
    bool need_fshl[4], need_fshr[4], need_bswap[4], need_cttz[4], need_ctlz[4], need_ctpop[4];
    bool need_fma_f32, need_fma_f64, need_fma_v4f32, need_fma_v2f64, need_fma_v8f32, need_fma_v4f64;
    bool need_sqrt_f32, need_sqrt_f64, need_sqrt_v4f32, need_sqrt_v2f64, need_sqrt_v8f32, need_sqrt_v4f64;
    bool forbid_abs_or_riprel;
    bool cmp_valid;
    int cmp_sz, cmp_lhs, cmp_rhs;
    bool failed;
    char err[256];
} Emitter;

static int sz_idx(int bytes) { return bytes == 1 ? 0 : bytes == 2 ? 1 : bytes == 4 ? 2 : 3; }
static int sz_bits(int bytes) { return bytes * 8; }
static const char *ity(int bytes) { return bytes == 1 ? "i8" : bytes == 2 ? "i16" : bytes == 4 ? "i32" : "i64"; }
static int nt(Emitter *e) { return ++e->tmp_id; }

static void emit_fail(Emitter *e, const char *msg, uint64_t rip) {
    if (!e->failed) {
        e->failed = true;
        snprintf(e->err, sizeof e->err, "rip=0x%" PRIx64 ": %s", rip, msg);
    }
}

static bool reg_is_ptr_iv(const Emitter *e, int r) {
    return (e->lr->ptr_iv_mask & (1u << r)) != 0;
}

static bool reg_is_ptr_base(const Emitter *e, int r) {
    return (e->lr->ptr_base_mask & (1u << r)) != 0;
}

// Read GPR as i64
static int load_gpr64(Emitter *e, int r) {
    int t = nt(e);
    if (reg_is_ptr_iv(e, r)) {
        int p = nt(e);
        fprintf(e->fp, "  %%t%d = load ptr, ptr %%piv_%d\n", p, r);
        fprintf(e->fp, "  %%t%d = ptrtoint ptr %%t%d to i64\n", t, p);
    } else {
        fprintf(e->fp, "  %%t%d = load i64, ptr %%gpr_%d\n", t, r);
    }
    return t;
}

// Read GPR of width `sz` bytes (handling high 8-bit AH..BH)
static int read_gpr(Emitter *e, int r, int sz, bool high) {
    if (high) {
        int v = load_gpr64(e, r - 4);
        int s = nt(e), t = nt(e);
        fprintf(e->fp, "  %%t%d = lshr i64 %%t%d, 8\n", s, v);
        fprintf(e->fp, "  %%t%d = trunc i64 %%t%d to i8\n", t, s);
        return t;
    }
    int v = load_gpr64(e, r);
    if (sz == 8) return v;
    int t = nt(e);
    fprintf(e->fp, "  %%t%d = trunc i64 %%t%d to %s\n", t, v, ity(sz));
    return t;
}

// Write GPR of width `sz` bytes (x86-64 rule: 32-bit zero-extends to 64-bit; 8/16-bit preserves upper bits)
static void write_gpr(Emitter *e, int r, int sz, bool high, int val_tmp) {
    if (high) {
        int rr = r - 4;
        int cur = load_gpr64(e, rr);
        int clr = nt(e), z = nt(e), sh = nt(e), nw = nt(e);
        fprintf(e->fp, "  %%t%d = and i64 %%t%d, -65281\n", clr, cur); // ~0xFF00
        fprintf(e->fp, "  %%t%d = zext i8 %%t%d to i64\n", z, val_tmp);
        fprintf(e->fp, "  %%t%d = shl i64 %%t%d, 8\n", sh, z);
        fprintf(e->fp, "  %%t%d = or i64 %%t%d, %%t%d\n", nw, clr, sh);
        fprintf(e->fp, "  store i64 %%t%d, ptr %%gpr_%d\n", nw, rr);
        return;
    }
    if (sz == 8) {
        if (reg_is_ptr_iv(e, r)) {
            int p = nt(e);
            fprintf(e->fp, "  %%t%d = inttoptr i64 %%t%d to ptr\n", p, val_tmp);
            fprintf(e->fp, "  store ptr %%t%d, ptr %%piv_%d\n", p, r);
        } else {
            fprintf(e->fp, "  store i64 %%t%d, ptr %%gpr_%d\n", val_tmp, r);
        }
    } else if (sz == 4) {
        int z = nt(e);
        fprintf(e->fp, "  %%t%d = zext i32 %%t%d to i64\n", z, val_tmp);
        if (reg_is_ptr_iv(e, r)) {
            int p = nt(e);
            fprintf(e->fp, "  %%t%d = inttoptr i64 %%t%d to ptr\n", p, z);
            fprintf(e->fp, "  store ptr %%t%d, ptr %%piv_%d\n", p, r);
        } else {
            fprintf(e->fp, "  store i64 %%t%d, ptr %%gpr_%d\n", z, r);
        }
    } else if (sz == 2) {
        int cur = load_gpr64(e, r);
        int clr = nt(e), z = nt(e), nw = nt(e);
        fprintf(e->fp, "  %%t%d = and i64 %%t%d, -65536\n", clr, cur);
        fprintf(e->fp, "  %%t%d = zext i16 %%t%d to i64\n", z, val_tmp);
        fprintf(e->fp, "  %%t%d = or i64 %%t%d, %%t%d\n", nw, clr, z);
        fprintf(e->fp, "  store i64 %%t%d, ptr %%gpr_%d\n", nw, r);
    } else { // sz == 1
        int cur = load_gpr64(e, r);
        int clr = nt(e), z = nt(e), nw = nt(e);
        fprintf(e->fp, "  %%t%d = and i64 %%t%d, -256\n", clr, cur);
        fprintf(e->fp, "  %%t%d = zext i8 %%t%d to i64\n", z, val_tmp);
        fprintf(e->fp, "  %%t%d = or i64 %%t%d, %%t%d\n", nw, clr, z);
        fprintf(e->fp, "  store i64 %%t%d, ptr %%gpr_%d\n", nw, r);
    }
}

// Compute effective address as LLVM `ptr` (using GEP on promoted ptr_base / ptr_iv for LLVM auto-vectorization!)
static int emit_mem_ptr(Emitter *e, const Insn *in) {
    if (in->seg != 0) {
        emit_fail(e, "FS/GS segment override not supported in Tier-3", in->rip);
        return 0;
    }
    if (in->riprel) {
        if (e->forbid_abs_or_riprel) {
            emit_fail(e, "RIP-relative memory operand skipped under ASLR DYNAMIC_BASE", in->rip);
            return 0;
        }
        uint64_t ea = in->next + (uint64_t)in->disp;
        int p = nt(e);
        fprintf(e->fp, "  %%t%d = inttoptr i64 %" PRIu64 " to ptr\n", p, ea);
        return p;
    }
    if (in->no_base && in->no_index && e->forbid_abs_or_riprel) {
        emit_fail(e, "Absolute memory operand skipped under ASLR DYNAMIC_BASE", in->rip);
        return 0;
    }
    // Promoted pointer base or pointer IV fast path -> preserves LLVM pointer provenance!
    bool ptr_fast_ok = e->lr->compat
        ? (!in->no_base && !in->addr16 && in->no_index && reg_is_ptr_iv(e, in->base))
        : (!in->no_base && !in->addr32 && !in->addr16 &&
           (reg_is_ptr_iv(e, in->base) || reg_is_ptr_base(e, in->base)));
    if (ptr_fast_ok) {
        int base_p = nt(e);
        if (reg_is_ptr_iv(e, in->base))
            fprintf(e->fp, "  %%t%d = load ptr, ptr %%piv_%d\n", base_p, in->base);
        else
            fprintf(e->fp, "  %%t%d = load ptr, ptr %%pbase_%d\n", base_p, in->base);

        if (in->no_index && in->disp == 0)
            return base_p;

        int off_t = -1;
        if (!in->no_index) {
            int idx = load_gpr64(e, in->index);
            if (in->scale > 0) {
                int sh = nt(e);
                fprintf(e->fp, "  %%t%d = shl i64 %%t%d, %u\n", sh, idx, in->scale);
                off_t = sh;
            } else {
                off_t = idx;
            }
            if (in->disp != 0) {
                int a = nt(e);
                fprintf(e->fp, "  %%t%d = add i64 %%t%d, %" PRId64 "\n", a, off_t, in->disp);
                off_t = a;
            }
        }
        int gp = nt(e);
        if (off_t >= 0)
            fprintf(e->fp, "  %%t%d = getelementptr i8, ptr %%t%d, i64 %%t%d\n", gp, base_p, off_t);
        else
            fprintf(e->fp, "  %%t%d = getelementptr i8, ptr %%t%d, i64 %" PRId64 "\n", gp, base_p, in->disp);
        return gp;
    }

    // 32-bit effective address (WOW64 compat, Legacy32, or 0x67 override): compute exact 32-bit wrap -> zext to i64 -> inttoptr
    if (in->addr32 || in->addr16 || e->lr->compat) {
        int ea32 = -1;
        if (!in->no_base) {
            ea32 = read_gpr(e, in->base, 4, false);
        }
        if (!in->no_index) {
            int idx = read_gpr(e, in->index, 4, false);
            int sc = idx;
            if (in->scale > 0) {
                sc = nt(e);
                fprintf(e->fp, "  %%t%d = shl i32 %%t%d, %u\n", sc, idx, in->scale);
            }
            if (ea32 >= 0) {
                int sum = nt(e);
                fprintf(e->fp, "  %%t%d = add i32 %%t%d, %%t%d\n", sum, ea32, sc);
                ea32 = sum;
            } else {
                ea32 = sc;
            }
        }
        int32_t d32 = (int32_t)in->disp;
        if (ea32 < 0) {
            ea32 = nt(e);
            fprintf(e->fp, "  %%t%d = add i32 0, %" PRId32 "\n", ea32, d32);
        } else if (d32 != 0) {
            int sum = nt(e);
            fprintf(e->fp, "  %%t%d = add i32 %%t%d, %" PRId32 "\n", sum, ea32, d32);
            ea32 = sum;
        }
        if (in->addr16) {
            int m16 = nt(e);
            fprintf(e->fp, "  %%t%d = and i32 %%t%d, 65535\n", m16, ea32);
            ea32 = m16;
        }
        int ea64 = nt(e);
        fprintf(e->fp, "  %%t%d = zext i32 %%t%d to i64\n", ea64, ea32);
        int p = nt(e);
        fprintf(e->fp, "  %%t%d = inttoptr i64 %%t%d to ptr\n", p, ea64);
        return p;
    }

    // 64-bit fallback: integer arithmetic + inttoptr
    int ea = -1;
    if (!in->no_base) {
        ea = load_gpr64(e, in->base);
    }
    if (!in->no_index) {
        int idx = load_gpr64(e, in->index);
        int sc = idx;
        if (in->scale > 0) {
            sc = nt(e);
            fprintf(e->fp, "  %%t%d = shl i64 %%t%d, %u\n", sc, idx, in->scale);
        }
        if (ea >= 0) {
            int sum = nt(e);
            fprintf(e->fp, "  %%t%d = add i64 %%t%d, %%t%d\n", sum, ea, sc);
            ea = sum;
        } else {
            ea = sc;
        }
    }
    if (ea < 0) {
        ea = nt(e);
        fprintf(e->fp, "  %%t%d = add i64 0, %" PRId64 "\n", ea, in->disp);
    } else if (in->disp != 0) {
        int sum = nt(e);
        fprintf(e->fp, "  %%t%d = add i64 %%t%d, %" PRId64 "\n", sum, ea, in->disp);
        ea = sum;
    }
    int p = nt(e);
    fprintf(e->fp, "  %%t%d = inttoptr i64 %%t%d to ptr\n", p, ea);
    return p;
}

static int emit_lea_i64(Emitter *e, const Insn *in) {
    if (in->riprel) {
        if (e->forbid_abs_or_riprel) {
            emit_fail(e, "RIP-relative LEA skipped under ASLR DYNAMIC_BASE", in->rip);
            return 0;
        }
        int t = nt(e);
        fprintf(e->fp, "  %%t%d = add i64 0, %" PRIu64 "\n", t, in->next + (uint64_t)in->disp);
        return t;
    }
    if (in->addr32 || in->addr16 || e->lr->compat) {
        int ea32 = -1;
        if (!in->no_base) ea32 = read_gpr(e, in->base, 4, false);
        if (!in->no_index) {
            int idx = read_gpr(e, in->index, 4, false);
            int sc = idx;
            if (in->scale > 0) {
                sc = nt(e);
                fprintf(e->fp, "  %%t%d = shl i32 %%t%d, %u\n", sc, idx, in->scale);
            }
            if (ea32 >= 0) {
                int s = nt(e);
                fprintf(e->fp, "  %%t%d = add i32 %%t%d, %%t%d\n", s, ea32, sc);
                ea32 = s;
            } else ea32 = sc;
        }
        int32_t d32 = (int32_t)in->disp;
        if (ea32 < 0) {
            ea32 = nt(e);
            fprintf(e->fp, "  %%t%d = add i32 0, %" PRId32 "\n", ea32, d32);
        } else if (d32 != 0) {
            int s = nt(e);
            fprintf(e->fp, "  %%t%d = add i32 %%t%d, %" PRId32 "\n", s, ea32, d32);
            ea32 = s;
        }
        if (in->addr16) {
            int m16 = nt(e);
            fprintf(e->fp, "  %%t%d = and i32 %%t%d, 65535\n", m16, ea32);
            ea32 = m16;
        }
        int ea64 = nt(e);
        fprintf(e->fp, "  %%t%d = zext i32 %%t%d to i64\n", ea64, ea32);
        return ea64;
    }
    int ea = -1;
    if (!in->no_base) ea = load_gpr64(e, in->base);
    if (!in->no_index) {
        int idx = load_gpr64(e, in->index);
        int sc = idx;
        if (in->scale > 0) {
            sc = nt(e);
            fprintf(e->fp, "  %%t%d = shl i64 %%t%d, %u\n", sc, idx, in->scale);
        }
        if (ea >= 0) {
            int s = nt(e);
            fprintf(e->fp, "  %%t%d = add i64 %%t%d, %%t%d\n", s, ea, sc);
            ea = s;
        } else ea = sc;
    }
    if (ea < 0) {
        ea = nt(e);
        fprintf(e->fp, "  %%t%d = add i64 0, %" PRId64 "\n", ea, in->disp);
    } else if (in->disp != 0) {
        int s = nt(e);
        fprintf(e->fp, "  %%t%d = add i64 %%t%d, %" PRId64 "\n", s, ea, in->disp);
        ea = s;
    }
    return ea;
}

static int read_rm(Emitter *e, const Insn *in, int sz, int *out_ptr) {
    if (in->rm_reg) {
        if (out_ptr) *out_ptr = -1;
        return read_gpr(e, in->rm, sz, in->high_rm);
    }
    int p = emit_mem_ptr(e, in);
    if (out_ptr) *out_ptr = p;
    int v = nt(e);
    bool inv_shared = e->lr->deopt_ro &&
        (in->riprel ||
         ((in->no_base || (in->base != 4 && in->base != 5 && !(e->lr->gpr_write_mask & (1u << in->base)))) &&
          (in->no_index || !(e->lr->gpr_write_mask & (1u << in->index)))));
    fprintf(e->fp, "  %%t%d = load %s%s, ptr %%t%d, align 1\n",
            v, inv_shared ? "volatile " : "", ity(sz), p);
    return v;
}

static void write_rm(Emitter *e, const Insn *in, int sz, int val_tmp, int pre_ptr) {
    if (in->rm_reg) {
        write_gpr(e, in->rm, sz, in->high_rm, val_tmp);
    } else {
        int p = (pre_ptr >= 0) ? pre_ptr : emit_mem_ptr(e, in);
        fprintf(e->fp, "  store %s %%t%d, ptr %%t%d, align 1\n", ity(sz), val_tmp, p);
    }
}

// ---- Exact x86 Flag Helpers (Dead flags skipped via live_after mask; LLVM DCE cleans the rest!) ----
static void emit_set_zsp(Emitter *e, int sz, int res_tmp, uint8_t live) {
    const char *ty = ity(sz);
    if (live & F_Z) {
        int zf = nt(e);
        fprintf(e->fp, "  %%t%d = icmp eq %s %%t%d, 0\n", zf, ty, res_tmp);
        fprintf(e->fp, "  store i1 %%t%d, ptr %%fl_zf\n", zf);
    }
    if (live & F_N) {
        int sf = nt(e);
        fprintf(e->fp, "  %%t%d = icmp slt %s %%t%d, 0\n", sf, ty, res_tmp);
        fprintf(e->fp, "  store i1 %%t%d, ptr %%fl_sf\n", sf);
    }
    if (live & F_P) {
        e->need_ctpop8 = true;
        int lo = res_tmp;
        if (sz > 1) {
            lo = nt(e);
            fprintf(e->fp, "  %%t%d = trunc %s %%t%d to i8\n", lo, ty, res_tmp);
        }
        int pc = nt(e), odd = nt(e), pf = nt(e);
        fprintf(e->fp, "  %%t%d = call i8 @llvm.ctpop.i8(i8 %%t%d)\n", pc, lo);
        fprintf(e->fp, "  %%t%d = trunc i8 %%t%d to i1\n", odd, pc);
        fprintf(e->fp, "  %%t%d = xor i1 %%t%d, true\n", pf, odd);
        fprintf(e->fp, "  store i1 %%t%d, ptr %%fl_pf\n", pf);
    }
}

static void emit_set_af_addsub(Emitter *e, int sz, int a_tmp, int b_tmp, int res_tmp, uint8_t live) {
    if (!(live & F_A)) return;
    const char *ty = ity(sz);
    int x1 = nt(e), x2 = nt(e), m = nt(e), af = nt(e);
    fprintf(e->fp, "  %%t%d = xor %s %%t%d, %%t%d\n", x1, ty, a_tmp, b_tmp);
    fprintf(e->fp, "  %%t%d = xor %s %%t%d, %%t%d\n", x2, ty, x1, res_tmp);
    fprintf(e->fp, "  %%t%d = and %s %%t%d, 16\n", m, ty, x2);
    fprintf(e->fp, "  %%t%d = icmp ne %s %%t%d, 0\n", af, ty, m);
    fprintf(e->fp, "  store i1 %%t%d, ptr %%fl_af\n", af);
}

static int emit_cc(Emitter *e, u8 cc) {
    int r = nt(e);
    if (e->cmp_valid) {
        const char *pred = NULL;
        switch (cc) {
            case 2:  pred = "ult"; break;
            case 3:  pred = "uge"; break;
            case 4:  pred = "eq";  break;
            case 5:  pred = "ne";  break;
            case 6:  pred = "ule"; break;
            case 7:  pred = "ugt"; break;
            case 12: pred = "slt"; break;
            case 13: pred = "sge"; break;
            case 14: pred = "sle"; break;
            case 15: pred = "sgt"; break;
            default: break;
        }
        if (pred) {
            fprintf(e->fp, "  %%t%d = icmp %s %s %%t%d, %%t%d\n",
                    r, pred, ity(e->cmp_sz), e->cmp_lhs, e->cmp_rhs);
            return r;
        }
    }
    switch (cc) {
        case 0: fprintf(e->fp, "  %%t%d = load i1, ptr %%fl_of\n", r); return r;
        case 1: { int v = nt(e); fprintf(e->fp, "  %%t%d = load i1, ptr %%fl_of\n  %%t%d = xor i1 %%t%d, true\n", v, r, v); return r; }
        case 2: fprintf(e->fp, "  %%t%d = load i1, ptr %%fl_cf\n", r); return r;
        case 3: { int v = nt(e); fprintf(e->fp, "  %%t%d = load i1, ptr %%fl_cf\n  %%t%d = xor i1 %%t%d, true\n", v, r, v); return r; }
        case 4: fprintf(e->fp, "  %%t%d = load i1, ptr %%fl_zf\n", r); return r;
        case 5: { int v = nt(e); fprintf(e->fp, "  %%t%d = load i1, ptr %%fl_zf\n  %%t%d = xor i1 %%t%d, true\n", v, r, v); return r; }
        case 6: { int a = nt(e), b = nt(e); fprintf(e->fp, "  %%t%d = load i1, ptr %%fl_cf\n  %%t%d = load i1, ptr %%fl_zf\n  %%t%d = or i1 %%t%d, %%t%d\n", a, b, r, a, b); return r; }
        case 7: { int a = nt(e), b = nt(e), o = nt(e); fprintf(e->fp, "  %%t%d = load i1, ptr %%fl_cf\n  %%t%d = load i1, ptr %%fl_zf\n  %%t%d = or i1 %%t%d, %%t%d\n  %%t%d = xor i1 %%t%d, true\n", a, b, o, a, b, r, o); return r; }
        case 8: fprintf(e->fp, "  %%t%d = load i1, ptr %%fl_sf\n", r); return r;
        case 9: { int v = nt(e); fprintf(e->fp, "  %%t%d = load i1, ptr %%fl_sf\n  %%t%d = xor i1 %%t%d, true\n", v, r, v); return r; }
        case 10: fprintf(e->fp, "  %%t%d = load i1, ptr %%fl_pf\n", r); return r;
        case 11: { int v = nt(e); fprintf(e->fp, "  %%t%d = load i1, ptr %%fl_pf\n  %%t%d = xor i1 %%t%d, true\n", v, r, v); return r; }
        case 12: { int a = nt(e), b = nt(e); fprintf(e->fp, "  %%t%d = load i1, ptr %%fl_sf\n  %%t%d = load i1, ptr %%fl_of\n  %%t%d = xor i1 %%t%d, %%t%d\n", a, b, r, a, b); return r; }
        case 13: { int a = nt(e), b = nt(e), x = nt(e); fprintf(e->fp, "  %%t%d = load i1, ptr %%fl_sf\n  %%t%d = load i1, ptr %%fl_of\n  %%t%d = xor i1 %%t%d, %%t%d\n  %%t%d = xor i1 %%t%d, true\n", a, b, x, a, b, r, x); return r; }
        case 14: { int a = nt(e), b = nt(e), c = nt(e), x = nt(e); fprintf(e->fp, "  %%t%d = load i1, ptr %%fl_sf\n  %%t%d = load i1, ptr %%fl_of\n  %%t%d = load i1, ptr %%fl_zf\n  %%t%d = xor i1 %%t%d, %%t%d\n  %%t%d = or i1 %%t%d, %%t%d\n", a, b, c, x, a, b, r, c, x); return r; }
        case 15: { int a = nt(e), b = nt(e), c = nt(e), x = nt(e), o = nt(e); fprintf(e->fp, "  %%t%d = load i1, ptr %%fl_sf\n  %%t%d = load i1, ptr %%fl_of\n  %%t%d = load i1, ptr %%fl_zf\n  %%t%d = xor i1 %%t%d, %%t%d\n  %%t%d = or i1 %%t%d, %%t%d\n  %%t%d = xor i1 %%t%d, true\n", a, b, c, x, a, b, o, c, x, r, o); return r; }
        default: fprintf(e->fp, "  %%t%d = add i1 false, false\n", r); return r;
    }
}

// ---- Emit ALU op (returns result tmp) ----
static int emit_alu_core(Emitter *e, int sub, int sz, int lhs, int rhs, uint8_t live) {
    const char *ty = ity(sz);
    int si = sz_idx(sz);
    int res = -1;
    switch (sub) {
        case ALU_ADD: {
            if (live & F_C) {
                e->need_uadd[si] = true;
                int ov = nt(e);
                res = nt(e);
                int cf = nt(e);
                fprintf(e->fp, "  %%t%d = call {%s, i1} @llvm.uadd.with.overflow.%s(%s %%t%d, %s %%t%d)\n", ov, ty, ty, ty, lhs, ty, rhs);
                fprintf(e->fp, "  %%t%d = extractvalue {%s, i1} %%t%d, 0\n", res, ty, ov);
                fprintf(e->fp, "  %%t%d = extractvalue {%s, i1} %%t%d, 1\n", cf, ty, ov);
                fprintf(e->fp, "  store i1 %%t%d, ptr %%fl_cf\n", cf);
            } else {
                res = nt(e);
                fprintf(e->fp, "  %%t%d = add %s %%t%d, %%t%d\n", res, ty, lhs, rhs);
            }
            if (live & F_V) {
                e->need_sadd[si] = true;
                int sov = nt(e), of = nt(e);
                fprintf(e->fp, "  %%t%d = call {%s, i1} @llvm.sadd.with.overflow.%s(%s %%t%d, %s %%t%d)\n", sov, ty, ty, ty, lhs, ty, rhs);
                fprintf(e->fp, "  %%t%d = extractvalue {%s, i1} %%t%d, 1\n", of, ty, sov);
                fprintf(e->fp, "  store i1 %%t%d, ptr %%fl_of\n", of);
            }
            emit_set_af_addsub(e, sz, lhs, rhs, res, live);
            emit_set_zsp(e, sz, res, live);
            break;
        }
        case ALU_SUB:
        case ALU_CMP: {
            if (live & F_C) {
                e->need_usub[si] = true;
                int ov = nt(e);
                res = nt(e);
                int cf = nt(e);
                fprintf(e->fp, "  %%t%d = call {%s, i1} @llvm.usub.with.overflow.%s(%s %%t%d, %s %%t%d)\n", ov, ty, ty, ty, lhs, ty, rhs);
                fprintf(e->fp, "  %%t%d = extractvalue {%s, i1} %%t%d, 0\n", res, ty, ov);
                fprintf(e->fp, "  %%t%d = extractvalue {%s, i1} %%t%d, 1\n", cf, ty, ov);
                fprintf(e->fp, "  store i1 %%t%d, ptr %%fl_cf\n", cf);
            } else {
                res = nt(e);
                fprintf(e->fp, "  %%t%d = sub %s %%t%d, %%t%d\n", res, ty, lhs, rhs);
            }
            if (live & F_V) {
                e->need_ssub[si] = true;
                int sov = nt(e), of = nt(e);
                fprintf(e->fp, "  %%t%d = call {%s, i1} @llvm.ssub.with.overflow.%s(%s %%t%d, %s %%t%d)\n", sov, ty, ty, ty, lhs, ty, rhs);
                fprintf(e->fp, "  %%t%d = extractvalue {%s, i1} %%t%d, 1\n", of, ty, sov);
                fprintf(e->fp, "  store i1 %%t%d, ptr %%fl_of\n", of);
            }
            emit_set_af_addsub(e, sz, lhs, rhs, res, live);
            emit_set_zsp(e, sz, res, live);
            break;
        }
        case ALU_ADC:
        case ALU_SBB: {
            bool is_sub = (sub == ALU_SBB);
            int c_in = nt(e), cz = nt(e);
            fprintf(e->fp, "  %%t%d = load i1, ptr %%fl_cf\n", c_in);
            fprintf(e->fp, "  %%t%d = zext i1 %%t%d to %s\n", cz, c_in, ty);
            if (is_sub) { e->need_usub[si] = true; if (live & F_V) e->need_ssub[si] = true; }
            else        { e->need_uadd[si] = true; if (live & F_V) e->need_sadd[si] = true; }
            const char *ufn = is_sub ? "usub" : "uadd";
            const char *sfn = is_sub ? "ssub" : "sadd";
            int o1 = nt(e), r1 = nt(e), c1 = nt(e), o2 = nt(e), c2 = nt(e), cf = nt(e);
            res = nt(e);
            fprintf(e->fp, "  %%t%d = call {%s, i1} @llvm.%s.with.overflow.%s(%s %%t%d, %s %%t%d)\n", o1, ty, ufn, ty, ty, lhs, ty, rhs);
            fprintf(e->fp, "  %%t%d = extractvalue {%s, i1} %%t%d, 0\n", r1, ty, o1);
            fprintf(e->fp, "  %%t%d = extractvalue {%s, i1} %%t%d, 1\n", c1, ty, o1);
            fprintf(e->fp, "  %%t%d = call {%s, i1} @llvm.%s.with.overflow.%s(%s %%t%d, %s %%t%d)\n", o2, ty, ufn, ty, ty, r1, ty, cz);
            fprintf(e->fp, "  %%t%d = extractvalue {%s, i1} %%t%d, 0\n", res, ty, o2);
            fprintf(e->fp, "  %%t%d = extractvalue {%s, i1} %%t%d, 1\n", c2, ty, o2);
            if (live & F_C) {
                fprintf(e->fp, "  %%t%d = or i1 %%t%d, %%t%d\n", cf, c1, c2);
                fprintf(e->fp, "  store i1 %%t%d, ptr %%fl_cf\n", cf);
            }
            if (live & F_V) {
                int s1 = nt(e), sr1 = nt(e), sv1 = nt(e), s2 = nt(e), sv2 = nt(e), of = nt(e);
                fprintf(e->fp, "  %%t%d = call {%s, i1} @llvm.%s.with.overflow.%s(%s %%t%d, %s %%t%d)\n", s1, ty, sfn, ty, ty, lhs, ty, rhs);
                fprintf(e->fp, "  %%t%d = extractvalue {%s, i1} %%t%d, 0\n", sr1, ty, s1);
                fprintf(e->fp, "  %%t%d = extractvalue {%s, i1} %%t%d, 1\n", sv1, ty, s1);
                fprintf(e->fp, "  %%t%d = call {%s, i1} @llvm.%s.with.overflow.%s(%s %%t%d, %s %%t%d)\n", s2, ty, sfn, ty, ty, sr1, ty, cz);
                fprintf(e->fp, "  %%t%d = extractvalue {%s, i1} %%t%d, 1\n", sv2, ty, s2);
                fprintf(e->fp, "  %%t%d = xor i1 %%t%d, %%t%d\n", of, sv1, sv2);
                fprintf(e->fp, "  store i1 %%t%d, ptr %%fl_of\n", of);
            }
            emit_set_af_addsub(e, sz, lhs, rhs, res, live);
            emit_set_zsp(e, sz, res, live);
            break;
        }
        case ALU_AND:
        case ALU_TEST:
        case ALU_OR:
        case ALU_XOR: {
            const char *op = (sub == ALU_OR) ? "or" : (sub == ALU_XOR) ? "xor" : "and";
            res = nt(e);
            fprintf(e->fp, "  %%t%d = %s %s %%t%d, %%t%d\n", res, op, ty, lhs, rhs);
            if (live & F_C) fprintf(e->fp, "  store i1 false, ptr %%fl_cf\n");
            if (live & F_V) fprintf(e->fp, "  store i1 false, ptr %%fl_of\n");
            if (live & F_A) fprintf(e->fp, "  store i1 false, ptr %%fl_af\n");
            emit_set_zsp(e, sz, res, live);
            break;
        }
    }
    return res;
}

// ---- SSE2 / VEX128 / YMM256 Helpers ----
static bool vec_is_ymm_slot(const Emitter *e, int r) {
    return ((e->lr->ymm256_read_mask | e->lr->ymm256_write_mask) & (1u << r)) != 0;
}

static int load_vec(Emitter *e, int r, int vbytes, const char *vty) {
    if (vbytes == 32) {
        int raw = nt(e);
        fprintf(e->fp, "  %%t%d = load <32 x i8>, ptr %%ymm_%d, align 16\n", raw, r);
        if (strcmp(vty, "<32 x i8>") == 0) return raw;
        int bc = nt(e);
        fprintf(e->fp, "  %%t%d = bitcast <32 x i8> %%t%d to %s\n", bc, raw, vty);
        return bc;
    }
    if (vec_is_ymm_slot(e, r)) {
        int raw = nt(e), lo = nt(e);
        fprintf(e->fp, "  %%t%d = load <32 x i8>, ptr %%ymm_%d, align 16\n", raw, r);
        fprintf(e->fp, "  %%t%d = shufflevector <32 x i8> %%t%d, <32 x i8> poison, <16 x i32> <", lo, raw);
        for (int i = 0; i < 16; i++) fprintf(e->fp, "%si32 %d", i ? ", " : "", i);
        fprintf(e->fp, ">\n");
        if (strcmp(vty, "<16 x i8>") == 0) return lo;
        int bc = nt(e);
        fprintf(e->fp, "  %%t%d = bitcast <16 x i8> %%t%d to %s\n", bc, lo, vty);
        return bc;
    }
    int t = nt(e);
    fprintf(e->fp, "  %%t%d = load %s, ptr %%xmm_%d\n", t, vty, r);
    return t;
}

static void store_vec(Emitter *e, int r, int vbytes, const char *vty, int val, bool is_vex) {
    if (vbytes == 32) {
        int raw = val;
        if (strcmp(vty, "<32 x i8>") != 0) {
            raw = nt(e);
            fprintf(e->fp, "  %%t%d = bitcast %s %%t%d to <32 x i8>\n", raw, vty, val);
        }
        fprintf(e->fp, "  store <32 x i8> %%t%d, ptr %%ymm_%d, align 16\n", raw, r);
        return;
    }
    if (vec_is_ymm_slot(e, r)) {
        int v16 = val;
        if (strcmp(vty, "<16 x i8>") != 0) {
            v16 = nt(e);
            fprintf(e->fp, "  %%t%d = bitcast %s %%t%d to <16 x i8>\n", v16, vty, val);
        }
        int comb = nt(e);
        if (is_vex) {
            fprintf(e->fp, "  %%t%d = shufflevector <16 x i8> %%t%d, <16 x i8> zeroinitializer, <32 x i32> <", comb, v16);
        } else {
            int cur = nt(e), hi = nt(e);
            fprintf(e->fp, "  %%t%d = load <32 x i8>, ptr %%ymm_%d, align 16\n", cur, r);
            fprintf(e->fp, "  %%t%d = shufflevector <32 x i8> %%t%d, <32 x i8> poison, <16 x i32> <", hi, cur);
            for (int i = 16; i < 32; i++) fprintf(e->fp, "%si32 %d", i > 16 ? ", " : "", i);
            fprintf(e->fp, ">\n");
            fprintf(e->fp, "  %%t%d = shufflevector <16 x i8> %%t%d, <16 x i8> %%t%d, <32 x i32> <", comb, v16, hi);
        }
        for (int i = 0; i < 32; i++) fprintf(e->fp, "%si32 %d", i ? ", " : "", i);
        fprintf(e->fp, ">\n");
        fprintf(e->fp, "  store <32 x i8> %%t%d, ptr %%ymm_%d, align 16\n", comb, r);
        return;
    }
    fprintf(e->fp, "  store %s %%t%d, ptr %%xmm_%d\n", vty, val, r);
}

static int load_xmm(Emitter *e, int r, const char *vty) {
    return load_vec(e, r, 16, vty);
}

static void store_xmm(Emitter *e, int r, const char *vty, int val) {
    store_vec(e, r, 16, vty, val, false);
}

static bool xmm_is_scalar(const Emitter *e, int r, bool is_f64) {
    return is_f64 ? ((e->lr->xmm_s64_mask & (1u << r)) != 0) : ((e->lr->xmm_s32_mask & (1u << r)) != 0);
}

static int read_xmm_scalar(Emitter *e, int r, bool is_f64) {
    if (xmm_is_scalar(e, r, is_f64)) {
        int t = nt(e);
        fprintf(e->fp, "  %%t%d = load %s, ptr %%xs%d_%d\n", t, is_f64 ? "double" : "float", is_f64 ? 64 : 32, r);
        return t;
    }
    const char *vty = is_f64 ? "<2 x double>" : "<4 x float>";
    int v = load_vec(e, r, 16, vty);
    int el = nt(e);
    fprintf(e->fp, "  %%t%d = extractelement %s %%t%d, i32 0\n", el, vty, v);
    return el;
}

static void write_xmm_scalar_ex(Emitter *e, int r, bool is_f64, int val, bool zero_hi, bool is_vex) {
    if (xmm_is_scalar(e, r, is_f64)) {
        fprintf(e->fp, "  store %s %%t%d, ptr %%xs%d_%d\n", is_f64 ? "double" : "float", val, is_f64 ? 64 : 32, r);
        return;
    }
    const char *sty = is_f64 ? "double" : "float";
    const char *vty = is_f64 ? "<2 x double>" : "<4 x float>";
    int nw = nt(e);
    if (zero_hi) {
        fprintf(e->fp, "  %%t%d = insertelement %s zeroinitializer, %s %%t%d, i32 0\n", nw, vty, sty, val);
    } else {
        int dv = load_vec(e, r, 16, vty);
        fprintf(e->fp, "  %%t%d = insertelement %s %%t%d, %s %%t%d, i32 0\n", nw, vty, dv, sty, val);
    }
    store_vec(e, r, 16, vty, nw, is_vex);
}

static void write_xmm_scalar(Emitter *e, int r, bool is_f64, int val, bool zero_hi) {
    write_xmm_scalar_ex(e, r, is_f64, val, zero_hi, false);
}

static int emit_sse_scalar_op(Emitter *e, const Insn *in, const char *fop, bool is_f64, bool is_minmax, bool is_max) {
    const char *sty = is_f64 ? "double" : "float";
    int ds = read_xmm_scalar(e, in->reg, is_f64);
    int ss;
    if (in->rm_reg) {
        ss = read_xmm_scalar(e, in->rm, is_f64);
    } else {
        int p = emit_mem_ptr(e, in);
        ss = nt(e);
        fprintf(e->fp, "  %%t%d = load %s, ptr %%t%d, align 1\n", ss, sty, p);
    }
    int rs = nt(e);
    if (is_minmax) {
        int cmp = nt(e);
        fprintf(e->fp, "  %%t%d = fcmp %s %s %%t%d, %%t%d\n", cmp, is_max ? "ogt" : "olt", sty, ds, ss);
        fprintf(e->fp, "  %%t%d = select i1 %%t%d, %s %%t%d, %s %%t%d\n", rs, cmp, sty, ds, sty, ss);
    } else if (strcmp(fop, "sqrt") == 0) {
        if (is_f64) e->need_sqrt_f64 = true; else e->need_sqrt_f32 = true;
        fprintf(e->fp, "  %%t%d = call %s @llvm.sqrt.%s(%s %%t%d)\n", rs, sty, is_f64 ? "f64" : "f32", sty, ss);
    } else {
        fprintf(e->fp, "  %%t%d = %s %s %%t%d, %%t%d\n", rs, fop, sty, ds, ss);
    }
    write_xmm_scalar(e, in->reg, is_f64, rs, false);
    return rs;
}

static void emit_sse_packed_fp_op(Emitter *e, const Insn *in, const char *fop, bool is_f64, bool is_minmax, bool is_max) {
    const char *vty = is_f64 ? "<2 x double>" : "<4 x float>";
    int dv = load_xmm(e, in->reg, vty);
    int sv;
    if (in->rm_reg) {
        sv = load_xmm(e, in->rm, vty);
    } else {
        int p = emit_mem_ptr(e, in);
        sv = nt(e);
        fprintf(e->fp, "  %%t%d = load %s, ptr %%t%d, align 1\n", sv, vty, p);
    }
    int rv = nt(e);
    if (is_minmax) {
        const char *cty = is_f64 ? "<2 x i1>" : "<4 x i1>";
        int cmp = nt(e);
        fprintf(e->fp, "  %%t%d = fcmp %s %s %%t%d, %%t%d\n", cmp, is_max ? "ogt" : "olt", vty, dv, sv);
        fprintf(e->fp, "  %%t%d = select %s %%t%d, %s %%t%d, %s %%t%d\n", rv, cty, cmp, vty, dv, vty, sv);
    } else if (strcmp(fop, "sqrt") == 0) {
        if (is_f64) e->need_sqrt_v2f64 = true; else e->need_sqrt_v4f32 = true;
        fprintf(e->fp, "  %%t%d = call %s @llvm.sqrt.%s(%s %%t%d)\n", rv, vty, is_f64 ? "v2f64" : "v4f32", vty, sv);
    } else {
        fprintf(e->fp, "  %%t%d = %s %s %%t%d, %%t%d\n", rv, fop, vty, dv, sv);
    }
    store_xmm(e, in->reg, vty, rv);
}

static void emit_sse_packed_int_op(Emitter *e, const Insn *in, const char *iop, const char *vty) {
    int dv = load_xmm(e, in->reg, vty);
    int sv;
    if (in->rm_reg) {
        sv = load_xmm(e, in->rm, vty);
    } else {
        int p = emit_mem_ptr(e, in);
        sv = nt(e);
        fprintf(e->fp, "  %%t%d = load %s, ptr %%t%d, align 1\n", sv, vty, p);
    }
    int rv = nt(e);
    if (strcmp(iop, "andn") == 0) {
        int inv = nt(e);
        fprintf(e->fp, "  %%t%d = xor %s %%t%d, splat (i32 -1)\n", inv, vty, dv);
        fprintf(e->fp, "  %%t%d = and %s %%t%d, %%t%d\n", rv, vty, inv, sv);
    } else {
        fprintf(e->fp, "  %%t%d = %s %s %%t%d, %%t%d\n", rv, iop, vty, dv, sv);
    }
    store_xmm(e, in->reg, vty, rv);
}

static void emit_ucomis(Emitter *e, bool is_f64, int a_tmp, int b_tmp, uint8_t live) {
    const char *sty = is_f64 ? "double" : "float";
    if (live & F_V) fprintf(e->fp, "  store i1 false, ptr %%fl_of\n");
    if (live & F_N) fprintf(e->fp, "  store i1 false, ptr %%fl_sf\n");
    if (live & F_A) fprintf(e->fp, "  store i1 false, ptr %%fl_af\n");
    if (live & (F_Z | F_P | F_C)) {
        int uno = nt(e);
        fprintf(e->fp, "  %%t%d = fcmp uno %s %%t%d, %%t%d\n", uno, sty, a_tmp, b_tmp);
        if (live & F_P) fprintf(e->fp, "  store i1 %%t%d, ptr %%fl_pf\n", uno);
        if (live & F_Z) {
            int ueq = nt(e);
            fprintf(e->fp, "  %%t%d = fcmp ueq %s %%t%d, %%t%d\n", ueq, sty, a_tmp, b_tmp);
            fprintf(e->fp, "  store i1 %%t%d, ptr %%fl_zf\n", ueq);
        }
        if (live & F_C) {
            int ult = nt(e);
            fprintf(e->fp, "  %%t%d = fcmp ult %s %%t%d, %%t%d\n", ult, sty, a_tmp, b_tmp);
            fprintf(e->fp, "  store i1 %%t%d, ptr %%fl_cf\n", ult);
        }
    }
}

static void emit_sse_insn(Emitter *e, const Insn *in, uint8_t live) {
    u8 opc = in->opc, pfx = in->pfx, sub = in->sub;
    if (sub == 3 && opc == 0x40 && pfx == 0x66) { // pmulld
        emit_sse_packed_int_op(e, in, "mul", "<4 x i32>");
        return;
    }
    if (sub != 0) {
        emit_fail(e, "unsupported SSSE3/SSE4 opcode", in->rip);
        return;
    }
    switch (opc) {
        case 0x10: // movups/movupd/movss/movsd load / reg-reg
            if (pfx == 0xF3 || pfx == 0xF2) {
                bool f64 = (pfx == 0xF2);
                const char *sty = f64 ? "double" : "float";
                if (in->rm_reg) {
                    int el = read_xmm_scalar(e, in->rm, f64);
                    write_xmm_scalar(e, in->reg, f64, el, false);
                } else {
                    int p = emit_mem_ptr(e, in);
                    int el = nt(e);
                    fprintf(e->fp, "  %%t%d = load %s, ptr %%t%d, align 1\n", el, sty, p);
                    write_xmm_scalar(e, in->reg, f64, el, true);
                }
            } else {
                int v;
                if (in->rm_reg) v = load_xmm(e, in->rm, "<4 x i32>");
                else { int p = emit_mem_ptr(e, in); v = nt(e); fprintf(e->fp, "  %%t%d = load <4 x i32>, ptr %%t%d, align 1\n", v, p); }
                store_xmm(e, in->reg, "<4 x i32>", v);
            }
            return;
        case 0x11: // movups/movupd/movss/movsd store / reg-reg
            if (pfx == 0xF3 || pfx == 0xF2) {
                bool f64 = (pfx == 0xF2);
                const char *sty = f64 ? "double" : "float";
                int el = read_xmm_scalar(e, in->reg, f64);
                if (in->rm_reg) {
                    write_xmm_scalar(e, in->rm, f64, el, false);
                } else {
                    int p = emit_mem_ptr(e, in);
                    fprintf(e->fp, "  store %s %%t%d, ptr %%t%d, align 1\n", sty, el, p);
                }
            } else {
                int sv = load_xmm(e, in->reg, "<4 x i32>");
                if (in->rm_reg) store_xmm(e, in->rm, "<4 x i32>", sv);
                else { int p = emit_mem_ptr(e, in); fprintf(e->fp, "  store <4 x i32> %%t%d, ptr %%t%d, align 1\n", sv, p); }
            }
            return;
        case 0x28: case 0x6F: {
            int v;
            if (in->rm_reg) v = load_xmm(e, in->rm, "<4 x i32>");
            else { int p = emit_mem_ptr(e, in); v = nt(e); fprintf(e->fp, "  %%t%d = load <4 x i32>, ptr %%t%d, align 1\n", v, p); }
            store_xmm(e, in->reg, "<4 x i32>", v);
            return;
        }
        case 0x29: case 0x7F: {
            int sv = load_xmm(e, in->reg, "<4 x i32>");
            if (in->rm_reg) store_xmm(e, in->rm, "<4 x i32>", sv);
            else { int p = emit_mem_ptr(e, in); fprintf(e->fp, "  store <4 x i32> %%t%d, ptr %%t%d, align 1\n", sv, p); }
            return;
        }
        case 0x58: case 0x59: case 0x5C: case 0x5E: case 0x51: case 0x5D: case 0x5F: {
            const char *fop = opc == 0x58 ? "fadd" : opc == 0x59 ? "fmul" : opc == 0x5C ? "fsub" :
                              opc == 0x5E ? "fdiv" : opc == 0x51 ? "sqrt" : "minmax";
            bool mm = (opc == 0x5D || opc == 0x5F), is_max = (opc == 0x5F);
            if (pfx == 0xF3) emit_sse_scalar_op(e, in, fop, false, mm, is_max);
            else if (pfx == 0xF2) emit_sse_scalar_op(e, in, fop, true, mm, is_max);
            else emit_sse_packed_fp_op(e, in, fop, pfx == 0x66, mm, is_max);
            return;
        }
        case 0x54: case 0xDB: emit_sse_packed_int_op(e, in, "and", "<4 x i32>"); return;
        case 0x55: case 0xDF: emit_sse_packed_int_op(e, in, "andn", "<4 x i32>"); return;
        case 0x56: case 0xEB: emit_sse_packed_int_op(e, in, "or", "<4 x i32>"); return;
        case 0x57: case 0xEF: emit_sse_packed_int_op(e, in, "xor", "<4 x i32>"); return;
        case 0xFC: emit_sse_packed_int_op(e, in, "add", "<16 x i8>"); return;
        case 0xFD: emit_sse_packed_int_op(e, in, "add", "<8 x i16>"); return;
        case 0xFE: emit_sse_packed_int_op(e, in, "add", "<4 x i32>"); return;
        case 0xD4: emit_sse_packed_int_op(e, in, "add", "<2 x i64>"); return;
        case 0xF8: emit_sse_packed_int_op(e, in, "sub", "<16 x i8>"); return;
        case 0xF9: emit_sse_packed_int_op(e, in, "sub", "<8 x i16>"); return;
        case 0xFA: emit_sse_packed_int_op(e, in, "sub", "<4 x i32>"); return;
        case 0xFB: emit_sse_packed_int_op(e, in, "sub", "<2 x i64>"); return;
        case 0xD5: emit_sse_packed_int_op(e, in, "mul", "<8 x i16>"); return;
        case 0x2E: case 0x2F: { // ucomis / comis
            bool f64 = (pfx == 0x66);
            const char *sty = f64 ? "double" : "float";
            const char *vty = f64 ? "<2 x double>" : "<4 x float>";
            int dv = load_xmm(e, in->reg, vty);
            int ds = nt(e);
            fprintf(e->fp, "  %%t%d = extractelement %s %%t%d, i32 0\n", ds, vty, dv);
            int ss = nt(e);
            if (in->rm_reg) {
                int sv = load_xmm(e, in->rm, vty);
                fprintf(e->fp, "  %%t%d = extractelement %s %%t%d, i32 0\n", ss, vty, sv);
            } else {
                int p = emit_mem_ptr(e, in);
                fprintf(e->fp, "  %%t%d = load %s, ptr %%t%d, align 1\n", ss, sty, p);
            }
            emit_ucomis(e, f64, ds, ss, live);
            return;
        }
        case 0x6E: { // movd/movq xmm, r/m
            int s = (in->sz == 8) ? 8 : 4;
            int v = read_rm(e, in, s, NULL);
            int nw = nt(e);
            if (s == 8) fprintf(e->fp, "  %%t%d = insertelement <2 x i64> zeroinitializer, i64 %%t%d, i32 0\n", nw, v);
            else        fprintf(e->fp, "  %%t%d = insertelement <4 x i32> zeroinitializer, i32 %%t%d, i32 0\n", nw, v);
            store_xmm(e, in->reg, s == 8 ? "<2 x i64>" : "<4 x i32>", nw);
            return;
        }
        case 0x7E:
            if (pfx == 0xF3) { // movq xmm, xmm/m64
                int el = nt(e);
                if (in->rm_reg) {
                    int sv = load_xmm(e, in->rm, "<2 x i64>");
                    fprintf(e->fp, "  %%t%d = extractelement <2 x i64> %%t%d, i32 0\n", el, sv);
                } else {
                    int p = emit_mem_ptr(e, in);
                    fprintf(e->fp, "  %%t%d = load i64, ptr %%t%d, align 1\n", el, p);
                }
                int nw = nt(e);
                fprintf(e->fp, "  %%t%d = insertelement <2 x i64> zeroinitializer, i64 %%t%d, i32 0\n", nw, el);
                store_xmm(e, in->reg, "<2 x i64>", nw);
            } else { // movd/movq r/m, xmm
                int s = (in->sz == 8) ? 8 : 4;
                int sv = load_xmm(e, in->reg, s == 8 ? "<2 x i64>" : "<4 x i32>");
                int el = nt(e);
                fprintf(e->fp, "  %%t%d = extractelement %s %%t%d, i32 0\n", el, s == 8 ? "<2 x i64>" : "<4 x i32>", sv);
                write_rm(e, in, s, el, -1);
            }
            return;
        case 0xD6: { // movq xmm/m64, xmm
            int sv = load_xmm(e, in->reg, "<2 x i64>");
            int el = nt(e);
            fprintf(e->fp, "  %%t%d = extractelement <2 x i64> %%t%d, i32 0\n", el, sv);
            if (in->rm_reg) {
                int nw = nt(e);
                fprintf(e->fp, "  %%t%d = insertelement <2 x i64> zeroinitializer, i64 %%t%d, i32 0\n", nw, el);
                store_xmm(e, in->rm, "<2 x i64>", nw);
            } else {
                int p = emit_mem_ptr(e, in);
                fprintf(e->fp, "  store i64 %%t%d, ptr %%t%d, align 1\n", el, p);
            }
            return;
        }
        case 0x2A: { // cvtsi2ss/sd
            bool f64 = (pfx == 0xF2);
            int s = (in->sz == 8) ? 8 : 4;
            int iv = read_rm(e, in, s, NULL);
            int fv = nt(e);
            fprintf(e->fp, "  %%t%d = sitofp %s %%t%d to %s\n", fv, ity(s), iv, f64 ? "double" : "float");
            const char *vty = f64 ? "<2 x double>" : "<4 x float>";
            int dv = load_xmm(e, in->reg, vty);
            int nw = nt(e);
            fprintf(e->fp, "  %%t%d = insertelement %s %%t%d, %s %%t%d, i32 0\n", nw, vty, dv, f64 ? "double" : "float", fv);
            store_xmm(e, in->reg, vty, nw);
            return;
        }
        case 0x5A: { // cvtss2sd / cvtsd2ss
            bool s2d = (pfx == 0xF3);
            const char *sty_in = s2d ? "float" : "double";
            const char *sty_out = s2d ? "double" : "float";
            const char *vty_in = s2d ? "<4 x float>" : "<2 x double>";
            const char *vty_out = s2d ? "<2 x double>" : "<4 x float>";
            int el = nt(e);
            if (in->rm_reg) {
                int sv = load_xmm(e, in->rm, vty_in);
                fprintf(e->fp, "  %%t%d = extractelement %s %%t%d, i32 0\n", el, vty_in, sv);
            } else {
                int p = emit_mem_ptr(e, in);
                fprintf(e->fp, "  %%t%d = load %s, ptr %%t%d, align 1\n", el, sty_in, p);
            }
            int cv = nt(e);
            fprintf(e->fp, "  %%t%d = %s %s %%t%d to %s\n", cv, s2d ? "fpext" : "fptrunc", sty_in, el, sty_out);
            int dv = load_xmm(e, in->reg, vty_out);
            int nw = nt(e);
            fprintf(e->fp, "  %%t%d = insertelement %s %%t%d, %s %%t%d, i32 0\n", nw, vty_out, dv, sty_out, cv);
            store_xmm(e, in->reg, vty_out, nw);
            return;
        }
        case 0x70: { // pshufd (0x66)
            if (pfx != 0x66) { emit_fail(e, "unsupported 0F 70 prefix", in->rip); return; }
            int sv;
            if (in->rm_reg) sv = load_xmm(e, in->rm, "<4 x i32>");
            else { int p = emit_mem_ptr(e, in); sv = nt(e); fprintf(e->fp, "  %%t%d = load <4 x i32>, ptr %%t%d, align 1\n", sv, p); }
            int m = (int)(in->imm & 0xFF);
            int rv = nt(e);
            fprintf(e->fp, "  %%t%d = shufflevector <4 x i32> %%t%d, <4 x i32> poison, <4 x i32> <i32 %d, i32 %d, i32 %d, i32 %d>\n",
                    rv, sv, m & 3, (m >> 2) & 3, (m >> 4) & 3, (m >> 6) & 3);
            store_xmm(e, in->reg, "<4 x i32>", rv);
            return;
        }
        default:
            emit_fail(e, "unsupported OP_SSE opcode", in->rip);
            return;
    }
}

// ---- VEX128 / YMM256 / FMA / BMI (`OP_EXT`) Emitter ----
static int ext_load_vec_ex(Emitter *e, const Insn *in, int op_i, int vbytes, const char *vty, bool scalar, bool f64) {
    const ExtDecoded *ex = &in->ext;
    const char *sty = f64 ? "double" : "float";
    if (ex->op_type[op_i] == EXT_OP_VEC) {
        if (scalar) return read_xmm_scalar(e, ex->op_reg[op_i], f64);
        return load_vec(e, ex->op_reg[op_i], vbytes, vty);
    }
    int p = emit_mem_ptr(e, in);
    int v = nt(e);
    fprintf(e->fp, "  %%t%d = load %s, ptr %%t%d, align 1\n", v, scalar ? sty : vty, p);
    return v;
}

static bool classify_fma(u16 mnem, int *kind, int *ord, bool *f64, bool *scalar) {
    // kind: 0=fmadd, 1=fmsub, 2=fnmadd, 3=fnmsub, 4=fmaddsub, 5=fmsubadd
    // ord:  0=132, 1=213, 2=231
    switch (mnem) {
        #define FMA_CASE(K, O, F, S, M) case ZYDIS_MNEMONIC_##M: *kind = (K); *ord = (O); *f64 = (F); *scalar = (S); return true;
        #define FMA_GROUP(K, PFX) \
            FMA_CASE(K, 0, false, true,  PFX##132SS) FMA_CASE(K, 1, false, true,  PFX##213SS) FMA_CASE(K, 2, false, true,  PFX##231SS) \
            FMA_CASE(K, 0, true,  true,  PFX##132SD) FMA_CASE(K, 1, true,  true,  PFX##213SD) FMA_CASE(K, 2, true,  true,  PFX##231SD) \
            FMA_CASE(K, 0, false, false, PFX##132PS) FMA_CASE(K, 1, false, false, PFX##213PS) FMA_CASE(K, 2, false, false, PFX##231PS) \
            FMA_CASE(K, 0, true,  false, PFX##132PD) FMA_CASE(K, 1, true,  false, PFX##213PD) FMA_CASE(K, 2, true,  false, PFX##231PD)
        FMA_GROUP(0, VFMADD)
        FMA_GROUP(1, VFMSUB)
        FMA_GROUP(2, VFNMADD)
        FMA_GROUP(3, VFNMSUB)
        FMA_CASE(4, 0, false, false, VFMADDSUB132PS) FMA_CASE(4, 1, false, false, VFMADDSUB213PS) FMA_CASE(4, 2, false, false, VFMADDSUB231PS)
        FMA_CASE(4, 0, true,  false, VFMADDSUB132PD) FMA_CASE(4, 1, true,  false, VFMADDSUB213PD) FMA_CASE(4, 2, true,  false, VFMADDSUB231PD)
        FMA_CASE(5, 0, false, false, VFMSUBADD132PS) FMA_CASE(5, 1, false, false, VFMSUBADD213PS) FMA_CASE(5, 2, false, false, VFMSUBADD231PS)
        FMA_CASE(5, 0, true,  false, VFMSUBADD132PD) FMA_CASE(5, 1, true,  false, VFMSUBADD213PD) FMA_CASE(5, 2, true,  false, VFMSUBADD231PD)
        #undef FMA_GROUP
        #undef FMA_CASE
        default: return false;
    }
}

static const char *vec_fp_ty(int vbytes, bool f64) {
    if (vbytes == 32) return f64 ? "<4 x double>" : "<8 x float>";
    return f64 ? "<2 x double>" : "<4 x float>";
}

static const char *vec_int_ty(int vbytes, int ebytes) {
    if (vbytes == 32) return ebytes == 1 ? "<32 x i8>" : ebytes == 2 ? "<16 x i16>" : ebytes == 4 ? "<8 x i32>" : "<4 x i64>";
    return ebytes == 1 ? "<16 x i8>" : ebytes == 2 ? "<8 x i16>" : ebytes == 4 ? "<4 x i32>" : "<2 x i64>";
}

static void emit_ext_insn(Emitter *e, const Insn *in, uint8_t live) {
    const ExtDecoded *ex = &in->ext;
    if (in->vsib) {
        emit_fail(e, "VSIB gather/scatter not supported in Tier-3", in->rip);
        return;
    }
    for (int k = 0; k < ex->op_cnt; k++) {
        if (e->lr->legacy32 && ex->op_type[k] == EXT_OP_VEC) {
            emit_fail(e, "VEX vector op disabled in Legacy32 mode", in->rip);
            return;
        }
    }
    int fma_kind = 0, fma_ord = 0;
    bool fma_f64 = false, fma_scalar = false;
    if (classify_fma(ex->mnem, &fma_kind, &fma_ord, &fma_f64, &fma_scalar)) {
        int vbytes = fma_scalar ? 16 : ex->op_bytes[0];
        const char *ty = fma_scalar ? (fma_f64 ? "double" : "float") : vec_fp_ty(vbytes, fma_f64);
        const char *suf = fma_scalar ? (fma_f64 ? "f64" : "f32")
                          : (vbytes == 32 ? (fma_f64 ? "v4f64" : "v8f32") : (fma_f64 ? "v2f64" : "v4f32"));
        if (fma_scalar && !fma_f64) e->need_fma_f32 = true;
        else if (fma_scalar && fma_f64) e->need_fma_f64 = true;
        else if (vbytes == 32 && !fma_f64) e->need_fma_v8f32 = true;
        else if (vbytes == 32 && fma_f64) e->need_fma_v4f64 = true;
        else if (!fma_f64) e->need_fma_v4f32 = true;
        else e->need_fma_v2f64 = true;

        int o0 = fma_scalar ? read_xmm_scalar(e, ex->op_reg[0], fma_f64) : load_vec(e, ex->op_reg[0], vbytes, ty);
        int o1 = ext_load_vec_ex(e, in, 1, vbytes, ty, fma_scalar, fma_f64);
        int o2 = ext_load_vec_ex(e, in, 2, vbytes, ty, fma_scalar, fma_f64);
        int ma, mb, mc;
        if (fma_ord == 0)      { ma = o0; mb = o2; mc = o1; }
        else if (fma_ord == 1) { ma = o1; mb = o0; mc = o2; }
        else                   { ma = o1; mb = o2; mc = o0; }
        if (fma_kind == 4 || fma_kind == 5) {
            int nlanes = vbytes / (fma_f64 ? 8 : 4);
            int nc = nt(e), r_add = nt(e), r_sub = nt(e), res = nt(e);
            fprintf(e->fp, "  %%t%d = fneg %s %%t%d\n", nc, ty, mc);
            fprintf(e->fp, "  %%t%d = call %s @llvm.fma.%s(%s %%t%d, %s %%t%d, %s %%t%d)\n", r_add, ty, suf, ty, ma, ty, mb, ty, mc);
            fprintf(e->fp, "  %%t%d = call %s @llvm.fma.%s(%s %%t%d, %s %%t%d, %s %%t%d)\n", r_sub, ty, suf, ty, ma, ty, mb, ty, nc);
            fprintf(e->fp, "  %%t%d = shufflevector %s %%t%d, %s %%t%d, <%d x i32> <", res, ty, r_sub, ty, r_add, nlanes);
            for (int i = 0; i < nlanes; i++) {
                int src_idx = (fma_kind == 4) ? ((i & 1) ? (nlanes + i) : i) : ((i & 1) ? i : (nlanes + i));
                fprintf(e->fp, "%si32 %d", i ? ", " : "", src_idx);
            }
            fprintf(e->fp, ">\n");
            store_vec(e, ex->op_reg[0], vbytes, ty, res, true);
            return;
        }
        if (fma_kind == 2 || fma_kind == 3) {
            int na = nt(e);
            fprintf(e->fp, "  %%t%d = fneg %s %%t%d\n", na, ty, ma);
            ma = na;
        }
        if (fma_kind == 1 || fma_kind == 3) {
            int nc = nt(e);
            fprintf(e->fp, "  %%t%d = fneg %s %%t%d\n", nc, ty, mc);
            mc = nc;
        }
        int res = nt(e);
        fprintf(e->fp, "  %%t%d = call %s @llvm.fma.%s(%s %%t%d, %s %%t%d, %s %%t%d)\n", res, ty, suf, ty, ma, ty, mb, ty, mc);
        if (fma_scalar) write_xmm_scalar_ex(e, ex->op_reg[0], fma_f64, res, false, true);
        else store_vec(e, ex->op_reg[0], vbytes, ty, res, true);
        return;
    }

    switch (ex->mnem) {
        case ZYDIS_MNEMONIC_VZEROUPPER:
            if (e->lr->has_vzeroupper_cond)
                fprintf(e->fp, "  store i1 true, ptr %%did_vzeroupper\n");
            for (int r = 0; r < 16; r++) {
                if (vec_is_ymm_slot(e, r)) {
                    int lo = load_vec(e, r, 16, "<16 x i8>");
                    store_vec(e, r, 16, "<16 x i8>", lo, true);
                }
            }
            return;
        case ZYDIS_MNEMONIC_VMOVSS:
        case ZYDIS_MNEMONIC_VMOVSD: {
            bool f64 = (ex->mnem == ZYDIS_MNEMONIC_VMOVSD);
            const char *sty = f64 ? "double" : "float";
            const char *vty = f64 ? "<2 x double>" : "<4 x float>";
            if (ex->op_type[0] == EXT_OP_MEM) {
                int el = read_xmm_scalar(e, ex->op_reg[1], f64);
                int p = emit_mem_ptr(e, in);
                fprintf(e->fp, "  store %s %%t%d, ptr %%t%d, align 1\n", sty, el, p);
            } else if (ex->op_cnt == 2 && ex->op_type[1] == EXT_OP_MEM) {
                int p = emit_mem_ptr(e, in);
                int el = nt(e);
                fprintf(e->fp, "  %%t%d = load %s, ptr %%t%d, align 1\n", el, sty, p);
                write_xmm_scalar_ex(e, ex->op_reg[0], f64, el, true, true);
            } else if (ex->op_cnt == 3) {
                int lo = ext_load_vec_ex(e, in, 2, 16, vty, true, f64);
                if (ex->op_reg[0] == ex->op_reg[1] && xmm_is_scalar(e, ex->op_reg[0], f64)) {
                    write_xmm_scalar_ex(e, ex->op_reg[0], f64, lo, false, true);
                } else {
                    int hi = load_vec(e, ex->op_reg[1], 16, vty);
                    int nw = nt(e);
                    fprintf(e->fp, "  %%t%d = insertelement %s %%t%d, %s %%t%d, i32 0\n", nw, vty, hi, sty, lo);
                    store_vec(e, ex->op_reg[0], 16, vty, nw, true);
                }
            } else {
                emit_fail(e, "unsupported VMOVSS/SD form", in->rip);
            }
            return;
        }
        case ZYDIS_MNEMONIC_VMOVD:
        case ZYDIS_MNEMONIC_VMOVQ: {
            bool is_q = (ex->mnem == ZYDIS_MNEMONIC_VMOVQ);
            int esz = is_q ? 8 : 4;
            const char *sty = is_q ? "i64" : "i32";
            const char *vty = is_q ? "<2 x i64>" : "<4 x i32>";
            if (ex->op_type[0] == EXT_OP_VEC) {
                int el = nt(e);
                if (ex->op_type[1] == EXT_OP_GPR) {
                    el = read_gpr(e, ex->op_reg[1], esz, false);
                } else if (ex->op_type[1] == EXT_OP_VEC) {
                    int sv = load_vec(e, ex->op_reg[1], 16, vty);
                    fprintf(e->fp, "  %%t%d = extractelement %s %%t%d, i32 0\n", el, vty, sv);
                } else {
                    int p = emit_mem_ptr(e, in);
                    fprintf(e->fp, "  %%t%d = load %s, ptr %%t%d, align 1\n", el, sty, p);
                }
                int nw = nt(e);
                fprintf(e->fp, "  %%t%d = insertelement %s zeroinitializer, %s %%t%d, i32 0\n", nw, vty, sty, el);
                store_vec(e, ex->op_reg[0], 16, vty, nw, true);
            } else {
                int sv = load_vec(e, ex->op_reg[1], 16, vty);
                int el = nt(e);
                fprintf(e->fp, "  %%t%d = extractelement %s %%t%d, i32 0\n", el, vty, sv);
                if (ex->op_type[0] == EXT_OP_GPR) write_gpr(e, ex->op_reg[0], esz, false, el);
                else { int p = emit_mem_ptr(e, in); fprintf(e->fp, "  store %s %%t%d, ptr %%t%d, align 1\n", sty, el, p); }
            }
            return;
        }
        case ZYDIS_MNEMONIC_VMOVUPS: case ZYDIS_MNEMONIC_VMOVAPS:
        case ZYDIS_MNEMONIC_VMOVUPD: case ZYDIS_MNEMONIC_VMOVAPD:
        case ZYDIS_MNEMONIC_VMOVDQU: case ZYDIS_MNEMONIC_VMOVDQA:
        case ZYDIS_MNEMONIC_VLDDQU: {
            int vbytes = (ex->op_type[0] == EXT_OP_MEM) ? ex->op_bytes[1] : ex->op_bytes[0];
            const char *vty = vec_int_ty(vbytes, 4);
            if (ex->op_type[0] == EXT_OP_MEM) {
                int sv = load_vec(e, ex->op_reg[1], vbytes, vty);
                int p = emit_mem_ptr(e, in);
                fprintf(e->fp, "  store %s %%t%d, ptr %%t%d, align 1\n", vty, sv, p);
            } else {
                int v = ext_load_vec_ex(e, in, 1, vbytes, vty, false, false);
                store_vec(e, ex->op_reg[0], vbytes, vty, v, true);
            }
            return;
        }
        case ZYDIS_MNEMONIC_VMOVDDUP: {
            int vbytes = ex->op_bytes[0];
            if (vbytes == 16) {
                int el = nt(e);
                if (ex->op_type[1] == EXT_OP_VEC) {
                    int sv = load_vec(e, ex->op_reg[1], 16, "<2 x i64>");
                    fprintf(e->fp, "  %%t%d = extractelement <2 x i64> %%t%d, i32 0\n", el, sv);
                } else {
                    int p = emit_mem_ptr(e, in);
                    fprintf(e->fp, "  %%t%d = load i64, ptr %%t%d, align 1\n", el, p);
                }
                int i0 = nt(e), sh = nt(e);
                fprintf(e->fp, "  %%t%d = insertelement <2 x i64> poison, i64 %%t%d, i32 0\n", i0, el);
                fprintf(e->fp, "  %%t%d = shufflevector <2 x i64> %%t%d, <2 x i64> poison, <2 x i32> zeroinitializer\n", sh, i0);
                store_vec(e, ex->op_reg[0], 16, "<2 x i64>", sh, true);
            } else {
                int sv = ext_load_vec_ex(e, in, 1, 32, "<4 x i64>", false, false);
                int sh = nt(e);
                fprintf(e->fp, "  %%t%d = shufflevector <4 x i64> %%t%d, <4 x i64> poison, <4 x i32> <i32 0, i32 0, i32 2, i32 2>\n", sh, sv);
                store_vec(e, ex->op_reg[0], 32, "<4 x i64>", sh, true);
            }
            return;
        }
        case ZYDIS_MNEMONIC_VMOVSLDUP:
        case ZYDIS_MNEMONIC_VMOVSHDUP: {
            int vbytes = ex->op_bytes[0];
            bool hi = (ex->mnem == ZYDIS_MNEMONIC_VMOVSHDUP);
            const char *vty = vec_int_ty(vbytes, 4);
            int sv = ext_load_vec_ex(e, in, 1, vbytes, vty, false, false);
            int sh = nt(e), n = vbytes / 4;
            fprintf(e->fp, "  %%t%d = shufflevector %s %%t%d, %s poison, <%d x i32> <", sh, vty, sv, vty, n);
            for (int i = 0; i < n; i++) {
                int idx = (i & ~1) + (hi ? 1 : 0);
                fprintf(e->fp, "%si32 %d", i ? ", " : "", idx);
            }
            fprintf(e->fp, ">\n");
            store_vec(e, ex->op_reg[0], vbytes, vty, sh, true);
            return;
        }
        case ZYDIS_MNEMONIC_VBROADCASTF128:
        case ZYDIS_MNEMONIC_VBROADCASTI128: {
            int p = emit_mem_ptr(e, in);
            int v = nt(e), sh = nt(e);
            fprintf(e->fp, "  %%t%d = load <4 x i32>, ptr %%t%d, align 1\n", v, p);
            fprintf(e->fp, "  %%t%d = shufflevector <4 x i32> %%t%d, <4 x i32> poison, <8 x i32> <i32 0, i32 1, i32 2, i32 3, i32 0, i32 1, i32 2, i32 3>\n", sh, v);
            store_vec(e, ex->op_reg[0], 32, "<8 x i32>", sh, true);
            return;
        }
        case ZYDIS_MNEMONIC_VBROADCASTSS:
        case ZYDIS_MNEMONIC_VBROADCASTSD:
        case ZYDIS_MNEMONIC_VPBROADCASTB:
        case ZYDIS_MNEMONIC_VPBROADCASTW:
        case ZYDIS_MNEMONIC_VPBROADCASTD:
        case ZYDIS_MNEMONIC_VPBROADCASTQ: {
            int vbytes = ex->op_bytes[0];
            int eb = (ex->mnem == ZYDIS_MNEMONIC_VPBROADCASTB) ? 1 :
                     (ex->mnem == ZYDIS_MNEMONIC_VPBROADCASTW) ? 2 :
                     (ex->mnem == ZYDIS_MNEMONIC_VBROADCASTSD || ex->mnem == ZYDIS_MNEMONIC_VPBROADCASTQ) ? 8 : 4;
            const char *sty = ity(eb);
            const char *vty = vec_int_ty(vbytes, eb);
            int nlanes = vbytes / eb;
            int el = nt(e);
            if (ex->op_type[1] == EXT_OP_VEC) {
                const char *src_vty = vec_int_ty(16, eb);
                int sv = load_vec(e, ex->op_reg[1], 16, src_vty);
                fprintf(e->fp, "  %%t%d = extractelement %s %%t%d, i32 0\n", el, src_vty, sv);
            } else {
                int p = emit_mem_ptr(e, in);
                fprintf(e->fp, "  %%t%d = load %s, ptr %%t%d, align 1\n", el, sty, p);
            }
            int i0 = nt(e), sh = nt(e);
            fprintf(e->fp, "  %%t%d = insertelement %s poison, %s %%t%d, i32 0\n", i0, vty, sty, el);
            fprintf(e->fp, "  %%t%d = shufflevector %s %%t%d, %s poison, <%d x i32> zeroinitializer\n", sh, vty, i0, vty, nlanes);
            store_vec(e, ex->op_reg[0], vbytes, vty, sh, true);
            return;
        }
        case ZYDIS_MNEMONIC_VADDSS: case ZYDIS_MNEMONIC_VSUBSS: case ZYDIS_MNEMONIC_VMULSS: case ZYDIS_MNEMONIC_VDIVSS:
        case ZYDIS_MNEMONIC_VSQRTSS: case ZYDIS_MNEMONIC_VMINSS: case ZYDIS_MNEMONIC_VMAXSS:
        case ZYDIS_MNEMONIC_VADDSD: case ZYDIS_MNEMONIC_VSUBSD: case ZYDIS_MNEMONIC_VMULSD: case ZYDIS_MNEMONIC_VDIVSD:
        case ZYDIS_MNEMONIC_VSQRTSD: case ZYDIS_MNEMONIC_VMINSD: case ZYDIS_MNEMONIC_VMAXSD: {
            bool f64 = (ex->mnem == ZYDIS_MNEMONIC_VADDSD || ex->mnem == ZYDIS_MNEMONIC_VSUBSD ||
                        ex->mnem == ZYDIS_MNEMONIC_VMULSD || ex->mnem == ZYDIS_MNEMONIC_VDIVSD ||
                        ex->mnem == ZYDIS_MNEMONIC_VSQRTSD || ex->mnem == ZYDIS_MNEMONIC_VMINSD ||
                        ex->mnem == ZYDIS_MNEMONIC_VMAXSD);
            bool is_sqrt = (ex->mnem == ZYDIS_MNEMONIC_VSQRTSS || ex->mnem == ZYDIS_MNEMONIC_VSQRTSD);
            bool is_min = (ex->mnem == ZYDIS_MNEMONIC_VMINSS || ex->mnem == ZYDIS_MNEMONIC_VMINSD);
            bool is_max = (ex->mnem == ZYDIS_MNEMONIC_VMAXSS || ex->mnem == ZYDIS_MNEMONIC_VMAXSD);
            const char *fop = (ex->mnem == ZYDIS_MNEMONIC_VADDSS || ex->mnem == ZYDIS_MNEMONIC_VADDSD) ? "fadd" :
                              (ex->mnem == ZYDIS_MNEMONIC_VSUBSS || ex->mnem == ZYDIS_MNEMONIC_VSUBSD) ? "fsub" :
                              (ex->mnem == ZYDIS_MNEMONIC_VMULSS || ex->mnem == ZYDIS_MNEMONIC_VMULSD) ? "fmul" : "fdiv";
            const char *sty = f64 ? "double" : "float";
            const char *vty = f64 ? "<2 x double>" : "<4 x float>";
            int s2 = ext_load_vec_ex(e, in, 2, 16, vty, true, f64);
            int rs = nt(e);
            if (is_sqrt) {
                if (f64) e->need_sqrt_f64 = true; else e->need_sqrt_f32 = true;
                fprintf(e->fp, "  %%t%d = call %s @llvm.sqrt.%s(%s %%t%d)\n", rs, sty, f64 ? "f64" : "f32", sty, s2);
            } else if (is_min || is_max) {
                int s1 = read_xmm_scalar(e, ex->op_reg[1], f64);
                int cmp = nt(e);
                fprintf(e->fp, "  %%t%d = fcmp %s %s %%t%d, %%t%d\n", cmp, is_max ? "ogt" : "olt", sty, s1, s2);
                fprintf(e->fp, "  %%t%d = select i1 %%t%d, %s %%t%d, %s %%t%d\n", rs, cmp, sty, s1, sty, s2);
            } else {
                int s1 = read_xmm_scalar(e, ex->op_reg[1], f64);
                fprintf(e->fp, "  %%t%d = %s %s %%t%d, %%t%d\n", rs, fop, sty, s1, s2);
            }
            if (ex->op_reg[0] == ex->op_reg[1] && xmm_is_scalar(e, ex->op_reg[0], f64)) {
                write_xmm_scalar_ex(e, ex->op_reg[0], f64, rs, false, true);
            } else if (xmm_is_scalar(e, ex->op_reg[0], f64) && (e->lr->xmm_zero_hi_mask & (1u << ex->op_reg[0]))) {
                write_xmm_scalar_ex(e, ex->op_reg[0], f64, rs, true, true);
            } else {
                int v1 = load_vec(e, ex->op_reg[1], 16, vty);
                int nw = nt(e);
                fprintf(e->fp, "  %%t%d = insertelement %s %%t%d, %s %%t%d, i32 0\n", nw, vty, v1, sty, rs);
                store_vec(e, ex->op_reg[0], 16, vty, nw, true);
            }
            return;
        }
        case ZYDIS_MNEMONIC_VADDPS: case ZYDIS_MNEMONIC_VSUBPS: case ZYDIS_MNEMONIC_VMULPS: case ZYDIS_MNEMONIC_VDIVPS:
        case ZYDIS_MNEMONIC_VSQRTPS: case ZYDIS_MNEMONIC_VMINPS: case ZYDIS_MNEMONIC_VMAXPS:
        case ZYDIS_MNEMONIC_VADDPD: case ZYDIS_MNEMONIC_VSUBPD: case ZYDIS_MNEMONIC_VMULPD: case ZYDIS_MNEMONIC_VDIVPD:
        case ZYDIS_MNEMONIC_VSQRTPD: case ZYDIS_MNEMONIC_VMINPD: case ZYDIS_MNEMONIC_VMAXPD: {
            int vbytes = ex->op_bytes[0];
            bool f64 = (ex->mnem == ZYDIS_MNEMONIC_VADDPD || ex->mnem == ZYDIS_MNEMONIC_VSUBPD ||
                        ex->mnem == ZYDIS_MNEMONIC_VMULPD || ex->mnem == ZYDIS_MNEMONIC_VDIVPD ||
                        ex->mnem == ZYDIS_MNEMONIC_VSQRTPD || ex->mnem == ZYDIS_MNEMONIC_VMINPD ||
                        ex->mnem == ZYDIS_MNEMONIC_VMAXPD);
            const char *vty = vec_fp_ty(vbytes, f64);
            if (ex->mnem == ZYDIS_MNEMONIC_VSQRTPS || ex->mnem == ZYDIS_MNEMONIC_VSQRTPD) {
                const char *suf = (vbytes == 32) ? (f64 ? "v4f64" : "v8f32") : (f64 ? "v2f64" : "v4f32");
                if (vbytes == 32 && f64) e->need_sqrt_v4f64 = true;
                else if (vbytes == 32) e->need_sqrt_v8f32 = true;
                else if (f64) e->need_sqrt_v2f64 = true;
                else e->need_sqrt_v4f32 = true;
                int sv = ext_load_vec_ex(e, in, 1, vbytes, vty, false, f64);
                int rv = nt(e);
                fprintf(e->fp, "  %%t%d = call %s @llvm.sqrt.%s(%s %%t%d)\n", rv, vty, suf, vty, sv);
                store_vec(e, ex->op_reg[0], vbytes, vty, rv, true);
                return;
            }
            int v1 = load_vec(e, ex->op_reg[1], vbytes, vty);
            int v2 = ext_load_vec_ex(e, in, 2, vbytes, vty, false, f64);
            int rv = nt(e);
            if (ex->mnem == ZYDIS_MNEMONIC_VMINPS || ex->mnem == ZYDIS_MNEMONIC_VMINPD ||
                ex->mnem == ZYDIS_MNEMONIC_VMAXPS || ex->mnem == ZYDIS_MNEMONIC_VMAXPD) {
                bool is_max = (ex->mnem == ZYDIS_MNEMONIC_VMAXPS || ex->mnem == ZYDIS_MNEMONIC_VMAXPD);
                int nlanes = vbytes / (f64 ? 8 : 4);
                int cmp = nt(e);
                fprintf(e->fp, "  %%t%d = fcmp %s %s %%t%d, %%t%d\n", cmp, is_max ? "ogt" : "olt", vty, v1, v2);
                fprintf(e->fp, "  %%t%d = select <%d x i1> %%t%d, %s %%t%d, %s %%t%d\n", rv, nlanes, cmp, vty, v1, vty, v2);
            } else {
                const char *fop = (ex->mnem == ZYDIS_MNEMONIC_VADDPS || ex->mnem == ZYDIS_MNEMONIC_VADDPD) ? "fadd" :
                                  (ex->mnem == ZYDIS_MNEMONIC_VSUBPS || ex->mnem == ZYDIS_MNEMONIC_VSUBPD) ? "fsub" :
                                  (ex->mnem == ZYDIS_MNEMONIC_VMULPS || ex->mnem == ZYDIS_MNEMONIC_VMULPD) ? "fmul" : "fdiv";
                fprintf(e->fp, "  %%t%d = %s %s %%t%d, %%t%d\n", rv, fop, vty, v1, v2);
            }
            store_vec(e, ex->op_reg[0], vbytes, vty, rv, true);
            return;
        }
        case ZYDIS_MNEMONIC_VXORPS: case ZYDIS_MNEMONIC_VXORPD: case ZYDIS_MNEMONIC_VPXOR:
        case ZYDIS_MNEMONIC_VANDPS: case ZYDIS_MNEMONIC_VANDPD: case ZYDIS_MNEMONIC_VPAND:
        case ZYDIS_MNEMONIC_VORPS:  case ZYDIS_MNEMONIC_VORPD:  case ZYDIS_MNEMONIC_VPOR:
        case ZYDIS_MNEMONIC_VANDNPS: case ZYDIS_MNEMONIC_VANDNPD: case ZYDIS_MNEMONIC_VPANDN:
        case ZYDIS_MNEMONIC_VPADDB: case ZYDIS_MNEMONIC_VPADDW: case ZYDIS_MNEMONIC_VPADDD: case ZYDIS_MNEMONIC_VPADDQ:
        case ZYDIS_MNEMONIC_VPSUBB: case ZYDIS_MNEMONIC_VPSUBW: case ZYDIS_MNEMONIC_VPSUBD: case ZYDIS_MNEMONIC_VPSUBQ:
        case ZYDIS_MNEMONIC_VPMULLW: case ZYDIS_MNEMONIC_VPMULLD: {
            int vbytes = ex->op_bytes[0];
            int eb = (ex->mnem == ZYDIS_MNEMONIC_VPADDB || ex->mnem == ZYDIS_MNEMONIC_VPSUBB) ? 1 :
                     (ex->mnem == ZYDIS_MNEMONIC_VPADDW || ex->mnem == ZYDIS_MNEMONIC_VPSUBW || ex->mnem == ZYDIS_MNEMONIC_VPMULLW) ? 2 :
                     (ex->mnem == ZYDIS_MNEMONIC_VPADDQ || ex->mnem == ZYDIS_MNEMONIC_VPSUBQ) ? 8 : 4;
            const char *vty = vec_int_ty(vbytes, eb);
            bool is_andn = (ex->mnem == ZYDIS_MNEMONIC_VANDNPS || ex->mnem == ZYDIS_MNEMONIC_VANDNPD || ex->mnem == ZYDIS_MNEMONIC_VPANDN);
            const char *op = (ex->mnem == ZYDIS_MNEMONIC_VXORPS || ex->mnem == ZYDIS_MNEMONIC_VXORPD || ex->mnem == ZYDIS_MNEMONIC_VPXOR) ? "xor" :
                             (ex->mnem == ZYDIS_MNEMONIC_VANDPS || ex->mnem == ZYDIS_MNEMONIC_VANDPD || ex->mnem == ZYDIS_MNEMONIC_VPAND) ? "and" :
                             (ex->mnem == ZYDIS_MNEMONIC_VORPS  || ex->mnem == ZYDIS_MNEMONIC_VORPD  || ex->mnem == ZYDIS_MNEMONIC_VPOR)  ? "or" :
                             (ex->mnem == ZYDIS_MNEMONIC_VPSUBB || ex->mnem == ZYDIS_MNEMONIC_VPSUBW || ex->mnem == ZYDIS_MNEMONIC_VPSUBD || ex->mnem == ZYDIS_MNEMONIC_VPSUBQ) ? "sub" :
                             (ex->mnem == ZYDIS_MNEMONIC_VPMULLW || ex->mnem == ZYDIS_MNEMONIC_VPMULLD) ? "mul" : "add";
            int v1 = load_vec(e, ex->op_reg[1], vbytes, vty);
            int v2 = ext_load_vec_ex(e, in, 2, vbytes, vty, false, false);
            int rv = nt(e);
            if (is_andn) {
                int inv = nt(e);
                fprintf(e->fp, "  %%t%d = xor %s %%t%d, splat (i32 -1)\n", inv, vty, v1);
                fprintf(e->fp, "  %%t%d = and %s %%t%d, %%t%d\n", rv, vty, inv, v2);
            } else {
                fprintf(e->fp, "  %%t%d = %s %s %%t%d, %%t%d\n", rv, op, vty, v1, v2);
            }
            store_vec(e, ex->op_reg[0], vbytes, vty, rv, true);
            return;
        }
        case ZYDIS_MNEMONIC_VPMULHW:
        case ZYDIS_MNEMONIC_VPMULHUW: {
            int vbytes = ex->op_bytes[0];
            bool sgn = (ex->mnem == ZYDIS_MNEMONIC_VPMULHW);
            const char *vty = vec_int_ty(vbytes, 2);
            char wbuf[24];
            snprintf(wbuf, sizeof wbuf, "<%d x i32>", vbytes / 2);
            const char *wty = wbuf;
            int v1 = load_vec(e, ex->op_reg[1], vbytes, vty);
            int v2 = ext_load_vec_ex(e, in, 2, vbytes, vty, false, false);
            int w1 = nt(e), w2 = nt(e), prod = nt(e), sh = nt(e), rv = nt(e);
            fprintf(e->fp, "  %%t%d = %s %s %%t%d to %s\n", w1, sgn ? "sext" : "zext", vty, v1, wty);
            fprintf(e->fp, "  %%t%d = %s %s %%t%d to %s\n", w2, sgn ? "sext" : "zext", vty, v2, wty);
            fprintf(e->fp, "  %%t%d = mul %s %%t%d, %%t%d\n", prod, wty, w1, w2);
            fprintf(e->fp, "  %%t%d = lshr %s %%t%d, splat (i32 16)\n", sh, wty, prod);
            fprintf(e->fp, "  %%t%d = trunc %s %%t%d to %s\n", rv, wty, sh, vty);
            store_vec(e, ex->op_reg[0], vbytes, vty, rv, true);
            return;
        }
        case ZYDIS_MNEMONIC_VPMADDWD: {
            int vbytes = ex->op_bytes[0];
            int n16 = vbytes / 2;
            int n32 = vbytes / 4;
            const char *v16 = vec_int_ty(vbytes, 2);
            const char *v32 = vec_int_ty(vbytes, 4);
            char wty[24];
            snprintf(wty, sizeof wty, "<%d x i32>", n16);
            int a = load_vec(e, ex->op_reg[1], vbytes, v16);
            int b = ext_load_vec_ex(e, in, 2, vbytes, v16, false, false);
            int aw = nt(e), bw = nt(e), p = nt(e), ev = nt(e), od = nt(e), rv = nt(e);
            fprintf(e->fp, "  %%t%d = sext %s %%t%d to %s\n", aw, v16, a, wty);
            fprintf(e->fp, "  %%t%d = sext %s %%t%d to %s\n", bw, v16, b, wty);
            fprintf(e->fp, "  %%t%d = mul %s %%t%d, %%t%d\n", p, wty, aw, bw);
            fprintf(e->fp, "  %%t%d = shufflevector %s %%t%d, %s poison, <%d x i32> <", ev, wty, p, wty, n32);
            for (int i = 0; i < n32; i++) fprintf(e->fp, "%si32 %d", i ? ", " : "", i * 2);
            fprintf(e->fp, ">\n");
            fprintf(e->fp, "  %%t%d = shufflevector %s %%t%d, %s poison, <%d x i32> <", od, wty, p, wty, n32);
            for (int i = 0; i < n32; i++) fprintf(e->fp, "%si32 %d", i ? ", " : "", i * 2 + 1);
            fprintf(e->fp, ">\n");
            fprintf(e->fp, "  %%t%d = add %s %%t%d, %%t%d\n", rv, v32, ev, od);
            store_vec(e, ex->op_reg[0], vbytes, v32, rv, true);
            return;
        }
        case ZYDIS_MNEMONIC_VPMULUDQ:
        case ZYDIS_MNEMONIC_VPMULDQ: {
            int vbytes = ex->op_bytes[0];
            bool sgn = (ex->mnem == ZYDIS_MNEMONIC_VPMULDQ);
            const char *v32 = vec_int_ty(vbytes, 4);
            const char *v64 = vec_int_ty(vbytes, 8);
            int n64 = vbytes / 8;
            char half32[24];
            snprintf(half32, sizeof half32, "<%d x i32>", n64);
            int a = load_vec(e, ex->op_reg[1], vbytes, v32);
            int b = ext_load_vec_ex(e, in, 2, vbytes, v32, false, false);
            int ae = nt(e), be = nt(e), ax = nt(e), bx = nt(e), rv = nt(e);
            fprintf(e->fp, "  %%t%d = shufflevector %s %%t%d, %s poison, <%d x i32> <", ae, v32, a, v32, n64);
            for (int i = 0; i < n64; i++) fprintf(e->fp, "%si32 %d", i ? ", " : "", i * 2);
            fprintf(e->fp, ">\n");
            fprintf(e->fp, "  %%t%d = shufflevector %s %%t%d, %s poison, <%d x i32> <", be, v32, b, v32, n64);
            for (int i = 0; i < n64; i++) fprintf(e->fp, "%si32 %d", i ? ", " : "", i * 2);
            fprintf(e->fp, ">\n");
            fprintf(e->fp, "  %%t%d = %s %s %%t%d to %s\n", ax, sgn ? "sext" : "zext", half32, ae, v64);
            fprintf(e->fp, "  %%t%d = %s %s %%t%d to %s\n", bx, sgn ? "sext" : "zext", half32, be, v64);
            fprintf(e->fp, "  %%t%d = mul %s %%t%d, %%t%d\n", rv, v64, ax, bx);
            store_vec(e, ex->op_reg[0], vbytes, v64, rv, true);
            return;
        }
        case ZYDIS_MNEMONIC_VPCMPEQB: case ZYDIS_MNEMONIC_VPCMPEQW: case ZYDIS_MNEMONIC_VPCMPEQD: case ZYDIS_MNEMONIC_VPCMPEQQ:
        case ZYDIS_MNEMONIC_VPCMPGTB: case ZYDIS_MNEMONIC_VPCMPGTW: case ZYDIS_MNEMONIC_VPCMPGTD: case ZYDIS_MNEMONIC_VPCMPGTQ: {
            int vbytes = ex->op_bytes[0];
            bool is_gt = (ex->mnem == ZYDIS_MNEMONIC_VPCMPGTB || ex->mnem == ZYDIS_MNEMONIC_VPCMPGTW ||
                          ex->mnem == ZYDIS_MNEMONIC_VPCMPGTD || ex->mnem == ZYDIS_MNEMONIC_VPCMPGTQ);
            int eb = (ex->mnem == ZYDIS_MNEMONIC_VPCMPEQB || ex->mnem == ZYDIS_MNEMONIC_VPCMPGTB) ? 1 :
                     (ex->mnem == ZYDIS_MNEMONIC_VPCMPEQW || ex->mnem == ZYDIS_MNEMONIC_VPCMPGTW) ? 2 :
                     (ex->mnem == ZYDIS_MNEMONIC_VPCMPEQD || ex->mnem == ZYDIS_MNEMONIC_VPCMPGTD) ? 4 : 8;
            const char *vty = vec_int_ty(vbytes, eb);
            int n = vbytes / eb;
            int a = load_vec(e, ex->op_reg[1], vbytes, vty);
            int b = ext_load_vec_ex(e, in, 2, vbytes, vty, false, false);
            int cmp = nt(e), rv = nt(e);
            fprintf(e->fp, "  %%t%d = icmp %s %s %%t%d, %%t%d\n", cmp, is_gt ? "sgt" : "eq", vty, a, b);
            fprintf(e->fp, "  %%t%d = sext <%d x i1> %%t%d to %s\n", rv, n, cmp, vty);
            store_vec(e, ex->op_reg[0], vbytes, vty, rv, true);
            return;
        }
        case ZYDIS_MNEMONIC_VCMPPS:
        case ZYDIS_MNEMONIC_VCMPPD: {
            int vbytes = ex->op_bytes[0];
            bool f64 = (ex->mnem == ZYDIS_MNEMONIC_VCMPPD);
            int eb = f64 ? 8 : 4;
            int n = vbytes / eb;
            const char *fty = vec_fp_ty(vbytes, f64);
            const char *ity_v = vec_int_ty(vbytes, eb);
            int imm = (int)(in->imm & 0x1F);
            const char *pred = NULL;
            switch (imm) {
                case 0: case 8:  case 16: case 24: pred = (imm & 8) ? "ueq" : "oeq"; break;
                case 1: case 9:  case 17: case 25: pred = "olt"; break;
                case 2: case 10: case 18: case 26: pred = "ole"; break;
                case 3: case 19: pred = "uno"; break;
                case 4: case 12: case 20: case 28: pred = (imm == 12 || imm == 28) ? "one" : "une"; break;
                case 5: case 21: pred = "uge"; break;
                case 6: case 22: pred = "ugt"; break;
                case 7: case 23: pred = "ord"; break;
                case 11: case 27: pred = "false"; break;
                case 13: case 29: pred = "oge"; break;
                case 14: case 30: pred = "ogt"; break;
                case 15: case 31: pred = "true"; break;
                default: pred = "oeq"; break;
            }
            int a = load_vec(e, ex->op_reg[1], vbytes, fty);
            int b = ext_load_vec_ex(e, in, 2, vbytes, fty, false, f64);
            int cmp = nt(e), rv = nt(e);
            fprintf(e->fp, "  %%t%d = fcmp %s %s %%t%d, %%t%d\n", cmp, pred, fty, a, b);
            fprintf(e->fp, "  %%t%d = sext <%d x i1> %%t%d to %s\n", rv, n, cmp, ity_v);
            store_vec(e, ex->op_reg[0], vbytes, ity_v, rv, true);
            return;
        }
        case ZYDIS_MNEMONIC_VPSLLW: case ZYDIS_MNEMONIC_VPSLLD: case ZYDIS_MNEMONIC_VPSLLQ:
        case ZYDIS_MNEMONIC_VPSRLW: case ZYDIS_MNEMONIC_VPSRLD: case ZYDIS_MNEMONIC_VPSRLQ:
        case ZYDIS_MNEMONIC_VPSRAW: case ZYDIS_MNEMONIC_VPSRAD: {
            int vbytes = ex->op_bytes[0];
            int eb = (ex->mnem == ZYDIS_MNEMONIC_VPSLLW || ex->mnem == ZYDIS_MNEMONIC_VPSRLW || ex->mnem == ZYDIS_MNEMONIC_VPSRAW) ? 2 :
                     (ex->mnem == ZYDIS_MNEMONIC_VPSLLQ || ex->mnem == ZYDIS_MNEMONIC_VPSRLQ) ? 8 : 4;
            int bits = eb * 8;
            bool is_shl = (ex->mnem == ZYDIS_MNEMONIC_VPSLLW || ex->mnem == ZYDIS_MNEMONIC_VPSLLD || ex->mnem == ZYDIS_MNEMONIC_VPSLLQ);
            bool is_sra = (ex->mnem == ZYDIS_MNEMONIC_VPSRAW || ex->mnem == ZYDIS_MNEMONIC_VPSRAD);
            const char *sop = is_shl ? "shl" : (is_sra ? "ashr" : "lshr");
            const char *sty = ity(eb);
            const char *vty = vec_int_ty(vbytes, eb);
            int nlanes = vbytes / eb;
            int a = load_vec(e, ex->op_reg[1], vbytes, vty);
            if (ex->op_type[2] == EXT_OP_IMM) {
                uint64_t c = (uint64_t)(uint8_t)in->imm;
                int rv = nt(e);
                if (c >= (uint64_t)bits) {
                    if (is_sra) fprintf(e->fp, "  %%t%d = ashr %s %%t%d, splat (%s %d)\n", rv, vty, a, sty, bits - 1);
                    else fprintf(e->fp, "  %%t%d = xor %s %%t%d, %%t%d\n", rv, vty, a, a);
                } else {
                    fprintf(e->fp, "  %%t%d = %s %s %%t%d, splat (%s %" PRIu64 ")\n", rv, sop, vty, a, sty, c);
                }
                store_vec(e, ex->op_reg[0], vbytes, vty, rv, true);
            } else {
                int cnt64 = nt(e);
                if (ex->op_type[2] == EXT_OP_VEC) {
                    int cv = load_vec(e, ex->op_reg[2], 16, "<2 x i64>");
                    fprintf(e->fp, "  %%t%d = extractelement <2 x i64> %%t%d, i32 0\n", cnt64, cv);
                } else {
                    int p = emit_mem_ptr(e, in);
                    fprintf(e->fp, "  %%t%d = load i64, ptr %%t%d, align 1\n", cnt64, p);
                }
                int ov = nt(e), safe64 = nt(e), c_el = nt(e), i0 = nt(e), cvec = nt(e), sh = nt(e), rv = nt(e);
                fprintf(e->fp, "  %%t%d = icmp uge i64 %%t%d, %d\n", ov, cnt64, bits);
                fprintf(e->fp, "  %%t%d = select i1 %%t%d, i64 0, i64 %%t%d\n", safe64, ov, cnt64);
                fprintf(e->fp, "  %%t%d = trunc i64 %%t%d to %s\n", c_el, safe64, sty);
                fprintf(e->fp, "  %%t%d = insertelement %s poison, %s %%t%d, i32 0\n", i0, vty, sty, c_el);
                fprintf(e->fp, "  %%t%d = shufflevector %s %%t%d, %s poison, <%d x i32> zeroinitializer\n", cvec, vty, i0, vty, nlanes);
                fprintf(e->fp, "  %%t%d = %s %s %%t%d, %%t%d\n", sh, sop, vty, a, cvec);
                if (is_sra) {
                    int sf = nt(e);
                    fprintf(e->fp, "  %%t%d = ashr %s %%t%d, splat (%s %d)\n", sf, vty, a, sty, bits - 1);
                    fprintf(e->fp, "  %%t%d = select i1 %%t%d, %s %%t%d, %s %%t%d\n", rv, ov, vty, sf, vty, sh);
                } else {
                    fprintf(e->fp, "  %%t%d = select i1 %%t%d, %s zeroinitializer, %s %%t%d\n", rv, ov, vty, vty, sh);
                }
                store_vec(e, ex->op_reg[0], vbytes, vty, rv, true);
            }
            return;
        }
        case ZYDIS_MNEMONIC_VPSLLVD: case ZYDIS_MNEMONIC_VPSLLVQ:
        case ZYDIS_MNEMONIC_VPSRLVD: case ZYDIS_MNEMONIC_VPSRLVQ:
        case ZYDIS_MNEMONIC_VPSRAVD: {
            int vbytes = ex->op_bytes[0];
            int eb = (ex->mnem == ZYDIS_MNEMONIC_VPSLLVQ || ex->mnem == ZYDIS_MNEMONIC_VPSRLVQ) ? 8 : 4;
            int bits = eb * 8;
            bool is_shl = (ex->mnem == ZYDIS_MNEMONIC_VPSLLVD || ex->mnem == ZYDIS_MNEMONIC_VPSLLVQ);
            bool is_sra = (ex->mnem == ZYDIS_MNEMONIC_VPSRAVD);
            const char *sop = is_shl ? "shl" : (is_sra ? "ashr" : "lshr");
            const char *sty = ity(eb);
            const char *vty = vec_int_ty(vbytes, eb);
            int nlanes = vbytes / eb;
            int a = load_vec(e, ex->op_reg[1], vbytes, vty);
            int b = ext_load_vec_ex(e, in, 2, vbytes, vty, false, false);
            int ov = nt(e), csafe = nt(e), sh = nt(e), rv = nt(e);
            fprintf(e->fp, "  %%t%d = icmp uge %s %%t%d, splat (%s %d)\n", ov, vty, b, sty, bits);
            fprintf(e->fp, "  %%t%d = select <%d x i1> %%t%d, %s zeroinitializer, %s %%t%d\n", csafe, nlanes, ov, vty, vty, b);
            fprintf(e->fp, "  %%t%d = %s %s %%t%d, %%t%d\n", sh, sop, vty, a, csafe);
            if (is_sra) {
                int sf = nt(e);
                fprintf(e->fp, "  %%t%d = ashr %s %%t%d, splat (%s %d)\n", sf, vty, a, sty, bits - 1);
                fprintf(e->fp, "  %%t%d = select <%d x i1> %%t%d, %s %%t%d, %s %%t%d\n", rv, nlanes, ov, vty, sf, vty, sh);
            } else {
                fprintf(e->fp, "  %%t%d = select <%d x i1> %%t%d, %s zeroinitializer, %s %%t%d\n", rv, nlanes, ov, vty, vty, sh);
            }
            store_vec(e, ex->op_reg[0], vbytes, vty, rv, true);
            return;
        }
        case ZYDIS_MNEMONIC_VPSLLDQ:
        case ZYDIS_MNEMONIC_VPSRLDQ: {
            int vbytes = ex->op_bytes[0];
            bool is_shl = (ex->mnem == ZYDIS_MNEMONIC_VPSLLDQ);
            int c = (int)(uint8_t)in->imm;
            const char *vty = vec_int_ty(vbytes, 1);
            int a = load_vec(e, ex->op_reg[1], vbytes, vty);
            int rv = nt(e);
            if (c >= 16) {
                fprintf(e->fp, "  %%t%d = xor %s %%t%d, %%t%d\n", rv, vty, a, a);
            } else {
                fprintf(e->fp, "  %%t%d = shufflevector %s %%t%d, %s zeroinitializer, <%d x i32> <", rv, vty, a, vty, vbytes);
                for (int i = 0; i < vbytes; i++) {
                    int base = i & ~15;
                    int off = i & 15;
                    int idx;
                    if (is_shl) idx = (off < c) ? vbytes : (base + off - c);
                    else idx = (off + c >= 16) ? vbytes : (base + off + c);
                    fprintf(e->fp, "%si32 %d", i ? ", " : "", idx);
                }
                fprintf(e->fp, ">\n");
            }
            store_vec(e, ex->op_reg[0], vbytes, vty, rv, true);
            return;
        }
        case ZYDIS_MNEMONIC_VCVTDQ2PS:
        case ZYDIS_MNEMONIC_VCVTPS2DQ:
        case ZYDIS_MNEMONIC_VCVTTPS2DQ: {
            int vbytes = ex->op_bytes[0];
            bool to_flt = (ex->mnem == ZYDIS_MNEMONIC_VCVTDQ2PS);
            const char *ity_v = vec_int_ty(vbytes, 4);
            const char *fty_v = vec_fp_ty(vbytes, false);
            int sv = ext_load_vec_ex(e, in, 1, vbytes, to_flt ? ity_v : fty_v, false, false);
            int rv = nt(e);
            if (to_flt) {
                fprintf(e->fp, "  %%t%d = sitofp %s %%t%d to %s\n", rv, ity_v, sv, fty_v);
                store_vec(e, ex->op_reg[0], vbytes, fty_v, rv, true);
            } else {
                fprintf(e->fp, "  %%t%d = fptosi %s %%t%d to %s\n", rv, fty_v, sv, ity_v);
                store_vec(e, ex->op_reg[0], vbytes, ity_v, rv, true);
            }
            return;
        }
        case ZYDIS_MNEMONIC_VCVTPS2PD:
        case ZYDIS_MNEMONIC_VCVTDQ2PD: {
            int dst_bytes = ex->op_bytes[0];
            bool from_int = (ex->mnem == ZYDIS_MNEMONIC_VCVTDQ2PD);
            int nlanes = dst_bytes / 8; // 2 or 4
            const char *dty = vec_fp_ty(dst_bytes, true);
            char sty[24];
            snprintf(sty, sizeof sty, "<%d x %s>", nlanes, from_int ? "i32" : "float");
            int src;
            if (ex->op_type[1] == EXT_OP_VEC) {
                const char *full16 = from_int ? "<4 x i32>" : "<4 x float>";
                int sv = load_vec(e, ex->op_reg[1], 16, full16);
                if (nlanes == 4) {
                    src = sv;
                } else {
                    src = nt(e);
                    fprintf(e->fp, "  %%t%d = shufflevector %s %%t%d, %s poison, <2 x i32> <i32 0, i32 1>\n", src, full16, sv, full16);
                }
            } else {
                int p = emit_mem_ptr(e, in);
                src = nt(e);
                fprintf(e->fp, "  %%t%d = load %s, ptr %%t%d, align 1\n", src, sty, p);
            }
            int rv = nt(e);
            fprintf(e->fp, "  %%t%d = %s %s %%t%d to %s\n", rv, from_int ? "sitofp" : "fpext", sty, src, dty);
            store_vec(e, ex->op_reg[0], dst_bytes, dty, rv, true);
            return;
        }
        case ZYDIS_MNEMONIC_VCVTPD2PS:
        case ZYDIS_MNEMONIC_VCVTTPD2DQ:
        case ZYDIS_MNEMONIC_VCVTPD2DQ: {
            int src_bytes = ex->op_bytes[1];
            bool to_int = (ex->mnem != ZYDIS_MNEMONIC_VCVTPD2PS);
            int nlanes = src_bytes / 8; // 2 or 4
            const char *sty = vec_fp_ty(src_bytes, true);
            char nty[24];
            snprintf(nty, sizeof nty, "<%d x %s>", nlanes, to_int ? "i32" : "float");
            int sv = ext_load_vec_ex(e, in, 1, src_bytes, sty, false, true);
            int cv = nt(e);
            fprintf(e->fp, "  %%t%d = %s %s %%t%d to %s\n", cv, to_int ? "fptosi" : "fptrunc", sty, sv, nty);
            int out = cv;
            const char *out_ty = to_int ? "<4 x i32>" : "<4 x float>";
            if (nlanes == 2) {
                out = nt(e);
                fprintf(e->fp, "  %%t%d = shufflevector %s %%t%d, %s zeroinitializer, <4 x i32> <i32 0, i32 1, i32 2, i32 3>\n", out, nty, cv, nty);
            }
            store_vec(e, ex->op_reg[0], 16, out_ty, out, true);
            return;
        }
        case ZYDIS_MNEMONIC_VEXTRACTF128:
        case ZYDIS_MNEMONIC_VEXTRACTI128: {
            int lane = (int)(in->imm & 1);
            int yv = load_vec(e, ex->op_reg[1], 32, "<32 x i8>");
            int half = nt(e);
            int base = lane ? 16 : 0;
            fprintf(e->fp, "  %%t%d = shufflevector <32 x i8> %%t%d, <32 x i8> poison, <16 x i32> <", half, yv);
            for (int i = 0; i < 16; i++) fprintf(e->fp, "%si32 %d", i ? ", " : "", base + i);
            fprintf(e->fp, ">\n");
            if (ex->op_type[0] == EXT_OP_MEM) {
                int p = emit_mem_ptr(e, in);
                fprintf(e->fp, "  store <16 x i8> %%t%d, ptr %%t%d, align 1\n", half, p);
            } else {
                store_vec(e, ex->op_reg[0], 16, "<16 x i8>", half, true);
            }
            return;
        }
        case ZYDIS_MNEMONIC_VINSERTF128:
        case ZYDIS_MNEMONIC_VINSERTI128: {
            int lane = (int)(in->imm & 1);
            int y1 = load_vec(e, ex->op_reg[1], 32, "<32 x i8>");
            int x2 = ext_load_vec_ex(e, in, 2, 16, "<16 x i8>", false, false);
            int x2w = nt(e), rv = nt(e);
            fprintf(e->fp, "  %%t%d = shufflevector <16 x i8> %%t%d, <16 x i8> poison, <32 x i32> <", x2w, x2);
            for (int i = 0; i < 16; i++) fprintf(e->fp, "%si32 %d", i ? ", " : "", i);
            for (int i = 16; i < 32; i++) fprintf(e->fp, ", i32 0");
            fprintf(e->fp, ">\n");
            fprintf(e->fp, "  %%t%d = shufflevector <32 x i8> %%t%d, <32 x i8> %%t%d, <32 x i32> <", rv, y1, x2w);
            for (int i = 0; i < 32; i++) {
                int idx = (lane == 0) ? (i < 16 ? (32 + i) : i) : (i < 16 ? i : (32 + i - 16));
                fprintf(e->fp, "%si32 %d", i ? ", " : "", idx);
            }
            fprintf(e->fp, ">\n");
            store_vec(e, ex->op_reg[0], 32, "<32 x i8>", rv, true);
            return;
        }
        case ZYDIS_MNEMONIC_VPERM2F128:
        case ZYDIS_MNEMONIC_VPERM2I128: {
            int imm = (int)(in->imm & 0xFF);
            int a = load_vec(e, ex->op_reg[1], 32, "<4 x i64>");
            int b = ext_load_vec_ex(e, in, 2, 32, "<4 x i64>", false, false);
            int sh = nt(e), rv = sh;
            int h0 = (imm & 0x08) ? 0 : (imm & 3);
            int h1 = (imm & 0x80) ? 0 : ((imm >> 4) & 3);
            fprintf(e->fp, "  %%t%d = shufflevector <4 x i64> %%t%d, <4 x i64> %%t%d, <4 x i32> <i32 %d, i32 %d, i32 %d, i32 %d>\n",
                    sh, a, b, h0 * 2, h0 * 2 + 1, h1 * 2, h1 * 2 + 1);
            if (imm & 0x88) {
                rv = nt(e);
                fprintf(e->fp, "  %%t%d = shufflevector <4 x i64> %%t%d, <4 x i64> zeroinitializer, <4 x i32> <i32 %d, i32 %d, i32 %d, i32 %d>\n",
                        rv, sh, (imm & 0x08) ? 4 : 0, (imm & 0x08) ? 4 : 1, (imm & 0x80) ? 4 : 2, (imm & 0x80) ? 4 : 3);
            }
            store_vec(e, ex->op_reg[0], 32, "<4 x i64>", rv, true);
            return;
        }
        case ZYDIS_MNEMONIC_VPERMPD:
        case ZYDIS_MNEMONIC_VPERMQ: {
            int m = (int)(in->imm & 0xFF);
            int sv = ext_load_vec_ex(e, in, 1, 32, "<4 x i64>", false, false);
            int rv = nt(e);
            fprintf(e->fp, "  %%t%d = shufflevector <4 x i64> %%t%d, <4 x i64> poison, <4 x i32> <i32 %d, i32 %d, i32 %d, i32 %d>\n",
                    rv, sv, m & 3, (m >> 2) & 3, (m >> 4) & 3, (m >> 6) & 3);
            store_vec(e, ex->op_reg[0], 32, "<4 x i64>", rv, true);
            return;
        }
        case ZYDIS_MNEMONIC_VPERMD:
        case ZYDIS_MNEMONIC_VPERMPS: {
            int idx_v = load_vec(e, ex->op_reg[1], 32, "<8 x i32>");
            int src_v = ext_load_vec_ex(e, in, 2, 32, "<8 x i32>", false, false);
            int cur = nt(e);
            fprintf(e->fp, "  %%t%d = add <8 x i32> zeroinitializer, zeroinitializer\n", cur);
            for (int i = 0; i < 8; i++) {
                int ie = nt(e), im = nt(e), el = nt(e), nx = nt(e);
                fprintf(e->fp, "  %%t%d = extractelement <8 x i32> %%t%d, i32 %d\n", ie, idx_v, i);
                fprintf(e->fp, "  %%t%d = and i32 %%t%d, 7\n", im, ie);
                fprintf(e->fp, "  %%t%d = extractelement <8 x i32> %%t%d, i32 %%t%d\n", el, src_v, im);
                fprintf(e->fp, "  %%t%d = insertelement <8 x i32> %%t%d, i32 %%t%d, i32 %d\n", nx, cur, el, i);
                cur = nx;
            }
            store_vec(e, ex->op_reg[0], 32, "<8 x i32>", cur, true);
            return;
        }
        case ZYDIS_MNEMONIC_VSHUFPS: {
            int vbytes = ex->op_bytes[0];
            int m = (int)(in->imm & 0xFF);
            const char *vty = vec_int_ty(vbytes, 4);
            int n = vbytes / 4;
            int a = load_vec(e, ex->op_reg[1], vbytes, vty);
            int b = ext_load_vec_ex(e, in, 2, vbytes, vty, false, false);
            int rv = nt(e);
            fprintf(e->fp, "  %%t%d = shufflevector %s %%t%d, %s %%t%d, <%d x i32> <", rv, vty, a, vty, b, n);
            for (int lane = 0; lane < n; lane += 4) {
                fprintf(e->fp, "%si32 %d, i32 %d, i32 %d, i32 %d",
                        lane ? ", " : "",
                        lane + (m & 3), lane + ((m >> 2) & 3),
                        n + lane + ((m >> 4) & 3), n + lane + ((m >> 6) & 3));
            }
            fprintf(e->fp, ">\n");
            store_vec(e, ex->op_reg[0], vbytes, vty, rv, true);
            return;
        }
        case ZYDIS_MNEMONIC_VSHUFPD: {
            int vbytes = ex->op_bytes[0];
            int m = (int)(in->imm & 0xFF);
            const char *vty = vec_int_ty(vbytes, 8);
            int n = vbytes / 8;
            int a = load_vec(e, ex->op_reg[1], vbytes, vty);
            int b = ext_load_vec_ex(e, in, 2, vbytes, vty, false, false);
            int rv = nt(e);
            fprintf(e->fp, "  %%t%d = shufflevector %s %%t%d, %s %%t%d, <%d x i32> <", rv, vty, a, vty, b, n);
            for (int lane = 0; lane < n; lane += 2) {
                int sh = lane; // bit 0..1 for lane 0, bit 2..3 for lane 2
                fprintf(e->fp, "%si32 %d, i32 %d",
                        lane ? ", " : "",
                        lane + ((m >> sh) & 1), n + lane + ((m >> (sh + 1)) & 1));
            }
            fprintf(e->fp, ">\n");
            store_vec(e, ex->op_reg[0], vbytes, vty, rv, true);
            return;
        }
        case ZYDIS_MNEMONIC_VPSHUFD:
        case ZYDIS_MNEMONIC_VPERMILPS:
        case ZYDIS_MNEMONIC_VPERMILPD: {
            int vbytes = ex->op_bytes[0];
            bool is_pd = (ex->mnem == ZYDIS_MNEMONIC_VPERMILPD);
            int eb = is_pd ? 8 : 4;
            const char *vty = vec_int_ty(vbytes, eb);
            int n = vbytes / eb;
            if (ex->mnem == ZYDIS_MNEMONIC_VPERMILPS && ex->op_type[2] != EXT_OP_IMM) {
                int a = load_vec(e, ex->op_reg[1], vbytes, vty);
                int ctl = ext_load_vec_ex(e, in, 2, vbytes, vty, false, false);
                int cur = nt(e);
                fprintf(e->fp, "  %%t%d = add %s zeroinitializer, zeroinitializer\n", cur, vty);
                for (int i = 0; i < n; i++) {
                    int base = i & ~3;
                    int ci = nt(e), cm = nt(e), cidx = nt(e), el = nt(e), nx = nt(e);
                    fprintf(e->fp, "  %%t%d = extractelement %s %%t%d, i32 %d\n", ci, vty, ctl, i);
                    fprintf(e->fp, "  %%t%d = and i32 %%t%d, 3\n", cm, ci);
                    if (base > 0) fprintf(e->fp, "  %%t%d = add i32 %%t%d, %d\n", cidx, cm, base);
                    else cidx = cm;
                    fprintf(e->fp, "  %%t%d = extractelement %s %%t%d, i32 %%t%d\n", el, vty, a, cidx);
                    fprintf(e->fp, "  %%t%d = insertelement %s %%t%d, i32 %%t%d, i32 %d\n", nx, vty, cur, el, i);
                    cur = nx;
                }
                store_vec(e, ex->op_reg[0], vbytes, vty, cur, true);
                return;
            }
            if (is_pd && ex->op_type[2] != EXT_OP_IMM) {
                emit_fail(e, "variable VPERMILPD not supported in Tier-3", in->rip);
                return;
            }
            int m = (int)(in->imm & 0xFF);
            int sv = ext_load_vec_ex(e, in, 1, vbytes, vty, false, false);
            int rv = nt(e);
            fprintf(e->fp, "  %%t%d = shufflevector %s %%t%d, %s poison, <%d x i32> <", rv, vty, sv, vty, n);
            if (is_pd) {
                for (int lane = 0; lane < n; lane += 2) {
                    fprintf(e->fp, "%si32 %d, i32 %d",
                            lane ? ", " : "", lane + ((m >> lane) & 1), lane + ((m >> (lane + 1)) & 1));
                }
            } else {
                for (int lane = 0; lane < n; lane += 4) {
                    fprintf(e->fp, "%si32 %d, i32 %d, i32 %d, i32 %d",
                            lane ? ", " : "", lane + (m & 3), lane + ((m >> 2) & 3), lane + ((m >> 4) & 3), lane + ((m >> 6) & 3));
                }
            }
            fprintf(e->fp, ">\n");
            store_vec(e, ex->op_reg[0], vbytes, vty, rv, true);
            return;
        }
        case ZYDIS_MNEMONIC_VBLENDPS:
        case ZYDIS_MNEMONIC_VBLENDPD:
        case ZYDIS_MNEMONIC_VPBLENDD:
        case ZYDIS_MNEMONIC_VPBLENDW: {
            int vbytes = ex->op_bytes[0];
            int eb = (ex->mnem == ZYDIS_MNEMONIC_VPBLENDW) ? 2 : (ex->mnem == ZYDIS_MNEMONIC_VBLENDPD) ? 8 : 4;
            int n = vbytes / eb;
            const char *vty = vec_int_ty(vbytes, eb);
            int m = (int)(in->imm & 0xFF);
            int a = load_vec(e, ex->op_reg[1], vbytes, vty);
            int b = ext_load_vec_ex(e, in, 2, vbytes, vty, false, false);
            int rv = nt(e);
            fprintf(e->fp, "  %%t%d = shufflevector %s %%t%d, %s %%t%d, <%d x i32> <", rv, vty, a, vty, b, n);
            for (int i = 0; i < n; i++) {
                int bit = (ex->mnem == ZYDIS_MNEMONIC_VPBLENDW) ? (i & 7) : i;
                fprintf(e->fp, "%si32 %d", i ? ", " : "", ((m >> bit) & 1) ? (n + i) : i);
            }
            fprintf(e->fp, ">\n");
            store_vec(e, ex->op_reg[0], vbytes, vty, rv, true);
            return;
        }
        case ZYDIS_MNEMONIC_VBLENDVPS:
        case ZYDIS_MNEMONIC_VBLENDVPD:
        case ZYDIS_MNEMONIC_VPBLENDVB: {
            int vbytes = ex->op_bytes[0];
            int eb = (ex->mnem == ZYDIS_MNEMONIC_VPBLENDVB) ? 1 : (ex->mnem == ZYDIS_MNEMONIC_VBLENDVPD) ? 8 : 4;
            int n = vbytes / eb;
            const char *vty = vec_int_ty(vbytes, eb);
            int a = load_vec(e, ex->op_reg[1], vbytes, vty);
            int b = ext_load_vec_ex(e, in, 2, vbytes, vty, false, false);
            int c = load_vec(e, ex->op_reg[3], vbytes, vty);
            int cmp = nt(e), rv = nt(e);
            fprintf(e->fp, "  %%t%d = icmp slt %s %%t%d, zeroinitializer\n", cmp, vty, c);
            fprintf(e->fp, "  %%t%d = select <%d x i1> %%t%d, %s %%t%d, %s %%t%d\n", rv, n, cmp, vty, b, vty, a);
            store_vec(e, ex->op_reg[0], vbytes, vty, rv, true);
            return;
        }
        case ZYDIS_MNEMONIC_VPUNPCKLBW: case ZYDIS_MNEMONIC_VPUNPCKLWD: case ZYDIS_MNEMONIC_VPUNPCKLDQ: case ZYDIS_MNEMONIC_VPUNPCKLQDQ:
        case ZYDIS_MNEMONIC_VPUNPCKHBW: case ZYDIS_MNEMONIC_VPUNPCKHWD: case ZYDIS_MNEMONIC_VPUNPCKHDQ: case ZYDIS_MNEMONIC_VPUNPCKHQDQ:
        case ZYDIS_MNEMONIC_VUNPCKLPS: case ZYDIS_MNEMONIC_VUNPCKLPD: case ZYDIS_MNEMONIC_VUNPCKHPS: case ZYDIS_MNEMONIC_VUNPCKHPD: {
            int vbytes = ex->op_bytes[0];
            bool is_hi = (ex->mnem == ZYDIS_MNEMONIC_VPUNPCKHBW || ex->mnem == ZYDIS_MNEMONIC_VPUNPCKHWD ||
                          ex->mnem == ZYDIS_MNEMONIC_VPUNPCKHDQ || ex->mnem == ZYDIS_MNEMONIC_VPUNPCKHQDQ ||
                          ex->mnem == ZYDIS_MNEMONIC_VUNPCKHPS  || ex->mnem == ZYDIS_MNEMONIC_VUNPCKHPD);
            int eb = (ex->mnem == ZYDIS_MNEMONIC_VPUNPCKLBW || ex->mnem == ZYDIS_MNEMONIC_VPUNPCKHBW) ? 1 :
                     (ex->mnem == ZYDIS_MNEMONIC_VPUNPCKLWD || ex->mnem == ZYDIS_MNEMONIC_VPUNPCKHWD) ? 2 :
                     (ex->mnem == ZYDIS_MNEMONIC_VPUNPCKLQDQ || ex->mnem == ZYDIS_MNEMONIC_VPUNPCKHQDQ ||
                      ex->mnem == ZYDIS_MNEMONIC_VUNPCKLPD || ex->mnem == ZYDIS_MNEMONIC_VUNPCKHPD) ? 8 : 4;
            const char *vty = vec_int_ty(vbytes, eb);
            int n = vbytes / eb;
            int per_lane = 16 / eb;
            int half_lane = per_lane / 2;
            int a = load_vec(e, ex->op_reg[1], vbytes, vty);
            int b = ext_load_vec_ex(e, in, 2, vbytes, vty, false, false);
            int rv = nt(e);
            fprintf(e->fp, "  %%t%d = shufflevector %s %%t%d, %s %%t%d, <%d x i32> <", rv, vty, a, vty, b, n);
            int first = 1;
            for (int lane = 0; lane < n; lane += per_lane) {
                int base = lane + (is_hi ? half_lane : 0);
                for (int i = 0; i < half_lane; i++) {
                    fprintf(e->fp, "%si32 %d, i32 %d", first ? "" : ", ", base + i, n + base + i);
                    first = 0;
                }
            }
            fprintf(e->fp, ">\n");
            store_vec(e, ex->op_reg[0], vbytes, vty, rv, true);
            return;
        }
        case ZYDIS_MNEMONIC_VPALIGNR: {
            int vbytes = ex->op_bytes[0];
            int imm = (int)(uint8_t)in->imm;
            const char *vty = vec_int_ty(vbytes, 1);
            int a = load_vec(e, ex->op_reg[1], vbytes, vty);
            int b = ext_load_vec_ex(e, in, 2, vbytes, vty, false, false);
            int rv = nt(e);
            fprintf(e->fp, "  %%t%d = shufflevector %s %%t%d, %s %%t%d, <%d x i32> <", rv, vty, b, vty, a, vbytes);
            for (int i = 0; i < vbytes; i++) {
                int base = i & ~15;
                int off = (i & 15) + imm;
                int idx;
                if (off < 16) idx = base + off;
                else if (off < 32) idx = vbytes + base + (off - 16);
                else idx = 0; // handled below with zeroinitializer if needed
                fprintf(e->fp, "%si32 %d", i ? ", " : "", idx);
            }
            fprintf(e->fp, ">\n");
            if (imm > 16) {
                // Zero elements where off >= 32 (or all if imm >= 32)
                int zv = nt(e);
                fprintf(e->fp, "  %%t%d = shufflevector %s %%t%d, %s zeroinitializer, <%d x i32> <", zv, vty, rv, vty, vbytes);
                for (int i = 0; i < vbytes; i++) {
                    int off = (i & 15) + imm;
                    fprintf(e->fp, "%si32 %d", i ? ", " : "", (off >= 32) ? vbytes : i);
                }
                fprintf(e->fp, ">\n");
                rv = zv;
            }
            store_vec(e, ex->op_reg[0], vbytes, vty, rv, true);
            return;
        }
        case ZYDIS_MNEMONIC_VPSHUFB: {
            int vbytes = ex->op_bytes[0];
            const char *vty = vec_int_ty(vbytes, 1);
            int a = load_vec(e, ex->op_reg[1], vbytes, vty);
            int ctl = ext_load_vec_ex(e, in, 2, vbytes, vty, false, false);
            int cur = nt(e);
            fprintf(e->fp, "  %%t%d = add %s zeroinitializer, zeroinitializer\n", cur, vty);
            for (int i = 0; i < vbytes; i++) {
                int base = i & ~15;
                int ci = nt(e), zbit = nt(e), cm = nt(e), c32 = nt(e), cidx = nt(e), el = nt(e), sel = nt(e), nx = nt(e);
                fprintf(e->fp, "  %%t%d = extractelement %s %%t%d, i32 %d\n", ci, vty, ctl, i);
                fprintf(e->fp, "  %%t%d = icmp slt i8 %%t%d, 0\n", zbit, ci);
                fprintf(e->fp, "  %%t%d = and i8 %%t%d, 15\n", cm, ci);
                fprintf(e->fp, "  %%t%d = zext i8 %%t%d to i32\n", c32, cm);
                if (base > 0) fprintf(e->fp, "  %%t%d = add i32 %%t%d, %d\n", cidx, c32, base);
                else cidx = c32;
                fprintf(e->fp, "  %%t%d = extractelement %s %%t%d, i32 %%t%d\n", el, vty, a, cidx);
                fprintf(e->fp, "  %%t%d = select i1 %%t%d, i8 0, i8 %%t%d\n", sel, zbit, el);
                fprintf(e->fp, "  %%t%d = insertelement %s %%t%d, i8 %%t%d, i32 %d\n", nx, vty, cur, sel, i);
                cur = nx;
            }
            store_vec(e, ex->op_reg[0], vbytes, vty, cur, true);
            return;
        }
        case ZYDIS_MNEMONIC_VUCOMISS:
        case ZYDIS_MNEMONIC_VUCOMISD:
        case ZYDIS_MNEMONIC_VCOMISS:
        case ZYDIS_MNEMONIC_VCOMISD: {
            bool f64 = (ex->mnem == ZYDIS_MNEMONIC_VUCOMISD || ex->mnem == ZYDIS_MNEMONIC_VCOMISD);
            int s1 = ext_load_vec_ex(e, in, 0, 16, f64 ? "<2 x double>" : "<4 x float>", true, f64);
            int s2 = ext_load_vec_ex(e, in, 1, 16, f64 ? "<2 x double>" : "<4 x float>", true, f64);
            emit_ucomis(e, f64, s1, s2, live);
            return;
        }
        case ZYDIS_MNEMONIC_RORX:
        case ZYDIS_MNEMONIC_SHLX:
        case ZYDIS_MNEMONIC_SHRX:
        case ZYDIS_MNEMONIC_SARX: {
            int sz = ex->op_bytes[0];
            const char *ty = ity(sz);
            int si = sz_idx(sz);
            int mask = sz == 8 ? 63 : 31;
            int src;
            if (ex->op_type[1] == EXT_OP_GPR) src = read_gpr(e, ex->op_reg[1], sz, false);
            else { int p = emit_mem_ptr(e, in); src = nt(e); fprintf(e->fp, "  %%t%d = load %s, ptr %%t%d, align 1\n", src, ty, p); }
            int cnt;
            if (ex->op_type[2] == EXT_OP_IMM) {
                cnt = nt(e);
                fprintf(e->fp, "  %%t%d = add %s 0, %d\n", cnt, ty, (int)(in->imm & mask));
            } else {
                int c0 = read_gpr(e, ex->op_reg[2], sz, false);
                cnt = nt(e);
                fprintf(e->fp, "  %%t%d = and %s %%t%d, %d\n", cnt, ty, c0, mask);
            }
            int res = nt(e);
            if (ex->mnem == ZYDIS_MNEMONIC_RORX) {
                e->need_fshr[si] = true;
                fprintf(e->fp, "  %%t%d = call %s @llvm.fshr.%s(%s %%t%d, %s %%t%d, %s %%t%d)\n", res, ty, ty, ty, src, ty, src, ty, cnt);
            } else {
                const char *sop = ex->mnem == ZYDIS_MNEMONIC_SHLX ? "shl" : ex->mnem == ZYDIS_MNEMONIC_SHRX ? "lshr" : "ashr";
                fprintf(e->fp, "  %%t%d = %s %s %%t%d, %%t%d\n", res, sop, ty, src, cnt);
            }
            write_gpr(e, ex->op_reg[0], sz, false, res);
            return;
        }
        case ZYDIS_MNEMONIC_ANDN: {
            int sz = ex->op_bytes[0];
            const char *ty = ity(sz);
            int s1 = read_gpr(e, ex->op_reg[1], sz, false);
            int s2;
            if (ex->op_type[2] == EXT_OP_GPR) s2 = read_gpr(e, ex->op_reg[2], sz, false);
            else { int p = emit_mem_ptr(e, in); s2 = nt(e); fprintf(e->fp, "  %%t%d = load %s, ptr %%t%d, align 1\n", s2, ty, p); }
            int inv = nt(e), res = nt(e);
            fprintf(e->fp, "  %%t%d = xor %s %%t%d, -1\n", inv, ty, s1);
            fprintf(e->fp, "  %%t%d = and %s %%t%d, %%t%d\n", res, ty, inv, s2);
            write_gpr(e, ex->op_reg[0], sz, false, res);
            if (live & F_C) fprintf(e->fp, "  store i1 false, ptr %%fl_cf\n");
            if (live & F_V) fprintf(e->fp, "  store i1 false, ptr %%fl_of\n");
            emit_set_zsp(e, sz, res, live & (F_Z | F_N));
            return;
        }
        default:
            emit_fail(e, "unsupported OP_EXT (Zydis) instruction", in->rip);
            return;
    }
}

// ---- Emit a Single x86/x86-64 Instruction ----
static void emit_insn(Emitter *e, int idx) {
    const LoopRegion *lr = e->lr;
    const Insn *in = &lr->list[idx];
    uint8_t live = lr->live_flags_after[idx];
    int sz = in->sz ? in->sz : (lr->compat ? 4 : 8);
    const char *ty = ity(sz);

    // Special Pointer-IV pure constant bump fast path (keeps ptr PHI + GEP clean for LLVM SCEV!)
    for (int r = 0; r < 16; r++) {
        int64_t delta = 0;
        if (reg_is_ptr_iv(e, r) && insn_is_const_ptr_bump(in, r, &delta, lr->compat)) {
            int cur_p = nt(e);
            fprintf(e->fp, "  %%t%d = load ptr, ptr %%piv_%d\n", cur_p, r);
            if (in->writes && (live & in->writes)) {
                int psz = lr->compat ? 4 : 8;
                const char *pty = ity(psz);
                int cur_i64 = nt(e), cur_i = cur_i64, d_t = nt(e);
                fprintf(e->fp, "  %%t%d = ptrtoint ptr %%t%d to i64\n", cur_i64, cur_p);
                if (psz == 4) {
                    cur_i = nt(e);
                    fprintf(e->fp, "  %%t%d = trunc i64 %%t%d to i32\n", cur_i, cur_i64);
                }
                if (in->op == OP_ALU && in->sub == ALU_SUB) {
                    fprintf(e->fp, "  %%t%d = add %s 0, %" PRId64 "\n", d_t, pty, -delta);
                    emit_alu_core(e, ALU_SUB, psz, cur_i, d_t, live & in->writes);
                } else if (in->op == OP_ALU && in->sub == ALU_ADD) {
                    fprintf(e->fp, "  %%t%d = add %s 0, %" PRId64 "\n", d_t, pty, delta);
                    emit_alu_core(e, ALU_ADD, psz, cur_i, d_t, live & in->writes);
                } else if (in->op == OP_INCDEC) {
                    fprintf(e->fp, "  %%t%d = add %s 0, 1\n", d_t, pty);
                    emit_alu_core(e, in->sub == 0 ? ALU_ADD : ALU_SUB, psz, cur_i, d_t, live & in->writes);
                }
            }
            int next_p = nt(e);
            fprintf(e->fp, "  %%t%d = getelementptr i8, ptr %%t%d, i64 %" PRId64 "\n", next_p, cur_p, delta);
            fprintf(e->fp, "  store ptr %%t%d, ptr %%piv_%d\n", next_p, r);
            return;
        }
    }

    switch (in->op) {
        case OP_NOP:
        case OP_PREFETCH:
            return;

        case OP_CLC: fprintf(e->fp, "  store i1 false, ptr %%fl_cf\n"); return;
        case OP_STC: fprintf(e->fp, "  store i1 true, ptr %%fl_cf\n"); return;
        case OP_CMC: {
            int c = nt(e), nc = nt(e);
            fprintf(e->fp, "  %%t%d = load i1, ptr %%fl_cf\n  %%t%d = xor i1 %%t%d, true\n  store i1 %%t%d, ptr %%fl_cf\n", c, nc, c, nc);
            return;
        }

        case OP_LEA: {
            int ea = emit_lea_i64(e, in);
            if (sz == 8) write_gpr(e, in->reg, 8, false, ea);
            else {
                int tr = nt(e);
                fprintf(e->fp, "  %%t%d = trunc i64 %%t%d to %s\n", tr, ea, ty);
                write_gpr(e, in->reg, sz, false, tr);
            }
            return;
        }

        case OP_MOV:
            if (in->has_imm) {
                int iv = nt(e);
                fprintf(e->fp, "  %%t%d = add %s 0, %" PRId64 "\n", iv, ty, in->imm);
                if (in->to_reg) write_gpr(e, in->reg, sz, in->high_reg, iv);
                else write_rm(e, in, sz, iv, -1);
            } else if (in->to_reg) {
                int v = read_rm(e, in, sz, NULL);
                write_gpr(e, in->reg, sz, in->high_reg, v);
            } else {
                int v = read_gpr(e, in->reg, sz, in->high_reg);
                write_rm(e, in, sz, v, -1);
            }
            return;

        case OP_MOVZX:
        case OP_MOVSX: {
            int ssz = in->srcsz;
            int sv = read_rm(e, in, ssz, NULL);
            int dst = sv;
            if (ssz < sz) {
                dst = nt(e);
                fprintf(e->fp, "  %%t%d = %s %s %%t%d to %s\n",
                        dst, in->op == OP_MOVZX ? "zext" : "sext", ity(ssz), sv, ty);
            }
            write_gpr(e, in->reg, sz, false, dst);
            return;
        }

        case OP_ALU: {
            bool is_cmp = (in->sub == ALU_CMP || in->sub == ALU_TEST);
            int lhs, rhs, mem_p = -1;
            if (in->has_imm) {
                lhs = read_rm(e, in, sz, &mem_p);
                rhs = nt(e);
                fprintf(e->fp, "  %%t%d = add %s 0, %" PRId64 "\n", rhs, ty, in->imm);
                int res = emit_alu_core(e, in->sub, sz, lhs, rhs, live);
                if (!is_cmp) write_rm(e, in, sz, res, mem_p);
            } else if (in->to_reg) {
                lhs = read_gpr(e, in->reg, sz, in->high_reg);
                rhs = read_rm(e, in, sz, NULL);
                int res = emit_alu_core(e, in->sub, sz, lhs, rhs, live);
                if (!is_cmp) write_gpr(e, in->reg, sz, in->high_reg, res);
            } else {
                lhs = read_rm(e, in, sz, &mem_p);
                rhs = read_gpr(e, in->reg, sz, in->high_reg);
                int res = emit_alu_core(e, in->sub, sz, lhs, rhs, live);
                if (!is_cmp) write_rm(e, in, sz, res, mem_p);
            }
            if (in->sub == ALU_CMP || in->sub == ALU_SUB) {
                e->cmp_valid = true;
                e->cmp_sz = sz;
                e->cmp_lhs = lhs;
                e->cmp_rhs = rhs;
            }
            return;
        }

        case OP_INCDEC: {
            int mem_p = -1;
            int lhs = read_rm(e, in, sz, &mem_p);
            int one = nt(e);
            fprintf(e->fp, "  %%t%d = add %s 0, 1\n", one, ty);
            // INC/DEC preserve CF! Pass (live & ~F_C).
            int res = emit_alu_core(e, in->sub == 0 ? ALU_ADD : ALU_SUB, sz, lhs, one, (uint8_t)(live & ~F_C));
            write_rm(e, in, sz, res, mem_p);
            return;
        }

        case OP_NEG: {
            int mem_p = -1;
            int a = read_rm(e, in, sz, &mem_p);
            int zero = nt(e);
            fprintf(e->fp, "  %%t%d = add %s 0, 0\n", zero, ty);
            int res = emit_alu_core(e, ALU_SUB, sz, zero, a, live);
            write_rm(e, in, sz, res, mem_p);
            return;
        }

        case OP_NOT: {
            int mem_p = -1;
            int a = read_rm(e, in, sz, &mem_p);
            int res = nt(e);
            fprintf(e->fp, "  %%t%d = xor %s %%t%d, -1\n", res, ty, a);
            write_rm(e, in, sz, res, mem_p);
            return;
        }

        case OP_SHIFT: {
            if (in->sub == SH_RCL || in->sub == SH_RCR) {
                emit_fail(e, "RCL/RCR not supported in Tier-3", in->rip);
                return;
            }
            int mem_p = -1;
            int a = read_rm(e, in, sz, &mem_p);
            int bits = sz_bits(sz);
            int mask = (sz == 8) ? 63 : 31;
            int si = sz_idx(sz);
            if (in->has_imm) {
                int c = (int)(in->imm & mask);
                if (c == 0) return;
                int res = nt(e);
                if (in->sub == SH_SHL || in->sub == SH_SAL) {
                    if (c < bits)
                        fprintf(e->fp, "  %%t%d = shl %s %%t%d, %d\n", res, ty, a, c);
                    else
                        fprintf(e->fp, "  %%t%d = add %s 0, 0\n", res, ty);
                    if (live & (F_C | F_V)) {
                        int cf = nt(e);
                        if (c <= bits) {
                            int sh = nt(e);
                            fprintf(e->fp, "  %%t%d = lshr %s %%t%d, %d\n", sh, ty, a, bits - c);
                            fprintf(e->fp, "  %%t%d = trunc %s %%t%d to i1\n", cf, ty, sh);
                        } else {
                            fprintf(e->fp, "  %%t%d = add i1 false, false\n", cf);
                        }
                        if (live & F_C) fprintf(e->fp, "  store i1 %%t%d, ptr %%fl_cf\n", cf);
                        if ((live & F_V) && c == 1) {
                            int msb = nt(e), of = nt(e);
                            fprintf(e->fp, "  %%t%d = icmp slt %s %%t%d, 0\n  %%t%d = xor i1 %%t%d, %%t%d\n  store i1 %%t%d, ptr %%fl_of\n", msb, ty, res, of, msb, cf, of);
                        }
                    }
                    emit_set_zsp(e, sz, res, live);
                } else if (in->sub == SH_SHR || in->sub == SH_SAR) {
                    if (c < bits)
                        fprintf(e->fp, "  %%t%d = %s %s %%t%d, %d\n", res, in->sub == SH_SAR ? "ashr" : "lshr", ty, a, c);
                    else if (in->sub == SH_SAR)
                        fprintf(e->fp, "  %%t%d = ashr %s %%t%d, %d\n", res, ty, a, bits - 1);
                    else
                        fprintf(e->fp, "  %%t%d = add %s 0, 0\n", res, ty);
                    if (live & F_C) {
                        int cf = nt(e);
                        if (c <= bits) {
                            int sh = nt(e);
                            fprintf(e->fp, "  %%t%d = lshr %s %%t%d, %d\n", sh, ty, a, c - 1);
                            fprintf(e->fp, "  %%t%d = trunc %s %%t%d to i1\n", cf, ty, sh);
                        } else {
                            fprintf(e->fp, "  %%t%d = %s\n", cf, in->sub == SH_SAR ? "icmp slt i8 0, 0" : "add i1 false, false");
                            if (in->sub == SH_SAR) {
                                cf = nt(e);
                                fprintf(e->fp, "  %%t%d = icmp slt %s %%t%d, 0\n", cf, ty, a);
                            }
                        }
                        fprintf(e->fp, "  store i1 %%t%d, ptr %%fl_cf\n", cf);
                    }
                    if ((live & F_V) && c == 1) {
                        if (in->sub == SH_SAR) {
                            fprintf(e->fp, "  store i1 false, ptr %%fl_of\n");
                        } else {
                            int of = nt(e);
                            fprintf(e->fp, "  %%t%d = icmp slt %s %%t%d, 0\n  store i1 %%t%d, ptr %%fl_of\n", of, ty, a, of);
                        }
                    }
                    emit_set_zsp(e, sz, res, live);
                } else { // ROL / ROR
                    int cm = c % bits;
                    if (in->sub == SH_ROL) {
                        e->need_fshl[si] = true;
                        fprintf(e->fp, "  %%t%d = call %s @llvm.fshl.%s(%s %%t%d, %s %%t%d, %s %d)\n", res, ty, ty, ty, a, ty, a, ty, cm);
                        if (live & (F_C | F_V)) {
                            int cf = nt(e);
                            fprintf(e->fp, "  %%t%d = trunc %s %%t%d to i1\n", cf, ty, res);
                            if (live & F_C) fprintf(e->fp, "  store i1 %%t%d, ptr %%fl_cf\n", cf);
                            if ((live & F_V) && c == 1) {
                                int msb = nt(e), of = nt(e);
                                fprintf(e->fp, "  %%t%d = icmp slt %s %%t%d, 0\n  %%t%d = xor i1 %%t%d, %%t%d\n  store i1 %%t%d, ptr %%fl_of\n", msb, ty, res, of, msb, cf, of);
                            }
                        }
                    } else {
                        e->need_fshr[si] = true;
                        fprintf(e->fp, "  %%t%d = call %s @llvm.fshr.%s(%s %%t%d, %s %%t%d, %s %d)\n", res, ty, ty, ty, a, ty, a, ty, cm);
                        if (live & (F_C | F_V)) {
                            int cf = nt(e);
                            fprintf(e->fp, "  %%t%d = icmp slt %s %%t%d, 0\n", cf, ty, res);
                            if (live & F_C) fprintf(e->fp, "  store i1 %%t%d, ptr %%fl_cf\n", cf);
                            if ((live & F_V) && c == 1) {
                                int b2 = nt(e), b2b = nt(e), of = nt(e);
                                fprintf(e->fp, "  %%t%d = lshr %s %%t%d, %d\n  %%t%d = trunc %s %%t%d to i1\n  %%t%d = xor i1 %%t%d, %%t%d\n  store i1 %%t%d, ptr %%fl_of\n",
                                        b2, ty, res, bits - 2, b2b, ty, b2, of, cf, b2b, of);
                            }
                        }
                    }
                }
                write_rm(e, in, sz, res, mem_p);
            } else { // Variable shift by CL
                int cl = read_gpr(e, 1, 1, false);
                int cm_u8 = nt(e), c = nt(e), is0 = nt(e);
                fprintf(e->fp, "  %%t%d = and i8 %%t%d, %d\n", cm_u8, cl, mask);
                if (sz == 1) c = cm_u8;
                else { fprintf(e->fp, "  %%t%d = zext i8 %%t%d to %s\n", c, cm_u8, ty); }
                fprintf(e->fp, "  %%t%d = icmp eq %s %%t%d, 0\n", is0, ty, c);
                int res = nt(e);
                if (in->sub == SH_ROL || in->sub == SH_ROR) {
                    if (in->sub == SH_ROL) {
                        e->need_fshl[si] = true;
                        fprintf(e->fp, "  %%t%d = call %s @llvm.fshl.%s(%s %%t%d, %s %%t%d, %s %%t%d)\n", res, ty, ty, ty, a, ty, a, ty, c);
                    } else {
                        e->need_fshr[si] = true;
                        fprintf(e->fp, "  %%t%d = call %s @llvm.fshr.%s(%s %%t%d, %s %%t%d, %s %%t%d)\n", res, ty, ty, ty, a, ty, a, ty, c);
                    }
                    if (live & F_C) {
                        int old_cf = nt(e), ncf = nt(e), sel_cf = nt(e);
                        fprintf(e->fp, "  %%t%d = load i1, ptr %%fl_cf\n", old_cf);
                        if (in->sub == SH_ROL) fprintf(e->fp, "  %%t%d = trunc %s %%t%d to i1\n", ncf, ty, res);
                        else                   fprintf(e->fp, "  %%t%d = icmp slt %s %%t%d, 0\n", ncf, ty, res);
                        fprintf(e->fp, "  %%t%d = select i1 %%t%d, i1 %%t%d, i1 %%t%d\n  store i1 %%t%d, ptr %%fl_cf\n", sel_cf, is0, old_cf, ncf, sel_cf);
                    }
                } else {
                    const char *sop = (in->sub == SH_SHL || in->sub == SH_SAL) ? "shl" : (in->sub == SH_SAR ? "ashr" : "lshr");
                    // Safe shift amount when sz < 4 (avoid LLVM poison if c >= bits)
                    int c_safe = c;
                    int ov_wide = -1;
                    if (sz < 4) {
                        int cs = nt(e);
                        ov_wide = nt(e);
                        fprintf(e->fp, "  %%t%d = icmp uge %s %%t%d, %d\n", ov_wide, ty, c, bits);
                        fprintf(e->fp, "  %%t%d = select i1 %%t%d, %s 0, %s %%t%d\n", cs, ov_wide, ty, ty, c);
                        c_safe = cs;
                    }
                    int r0 = (ov_wide >= 0) ? nt(e) : res;
                    fprintf(e->fp, "  %%t%d = %s %s %%t%d, %%t%d\n", r0, sop, ty, a, c_safe);
                    if (ov_wide >= 0) {
                        if (in->sub == SH_SAR) {
                            int sfv = nt(e);
                            fprintf(e->fp, "  %%t%d = ashr %s %%t%d, %d\n", sfv, ty, a, bits - 1);
                            fprintf(e->fp, "  %%t%d = select i1 %%t%d, %s %%t%d, %s %%t%d\n", res, ov_wide, ty, sfv, ty, r0);
                        } else {
                            fprintf(e->fp, "  %%t%d = select i1 %%t%d, %s 0, %s %%t%d\n", res, ov_wide, ty, ty, r0);
                        }
                    }
                    if (live & F_Z) {
                        int old_f = nt(e), nf = nt(e), sf = nt(e);
                        fprintf(e->fp, "  %%t%d = load i1, ptr %%fl_zf\n  %%t%d = icmp eq %s %%t%d, 0\n  %%t%d = select i1 %%t%d, i1 %%t%d, i1 %%t%d\n  store i1 %%t%d, ptr %%fl_zf\n",
                                old_f, nf, ty, res, sf, is0, old_f, nf, sf);
                    }
                    if (live & F_N) {
                        int old_f = nt(e), nf = nt(e), sf = nt(e);
                        fprintf(e->fp, "  %%t%d = load i1, ptr %%fl_sf\n  %%t%d = icmp slt %s %%t%d, 0\n  %%t%d = select i1 %%t%d, i1 %%t%d, i1 %%t%d\n  store i1 %%t%d, ptr %%fl_sf\n",
                                old_f, nf, ty, res, sf, is0, old_f, nf, sf);
                    }
                    if (live & F_C) {
                        int old_f = nt(e), cm1 = nt(e), sh = nt(e), ncf = nt(e), sf = nt(e);
                        fprintf(e->fp, "  %%t%d = load i1, ptr %%fl_cf\n", old_f);
                        if (in->sub == SH_SHL || in->sub == SH_SAL)
                            fprintf(e->fp, "  %%t%d = sub %s %d, %%t%d\n", cm1, ty, bits, c_safe);
                        else
                            fprintf(e->fp, "  %%t%d = sub %s %%t%d, 1\n", cm1, ty, c_safe);
                        int safe_cm1 = nt(e);
                        fprintf(e->fp, "  %%t%d = select i1 %%t%d, %s 0, %s %%t%d\n", safe_cm1, is0, ty, ty, cm1);
                        fprintf(e->fp, "  %%t%d = lshr %s %%t%d, %%t%d\n  %%t%d = trunc %s %%t%d to i1\n  %%t%d = select i1 %%t%d, i1 %%t%d, i1 %%t%d\n  store i1 %%t%d, ptr %%fl_cf\n",
                                sh, ty, a, safe_cm1, ncf, ty, sh, sf, is0, old_f, ncf, sf);
                    }
                }
                write_rm(e, in, sz, res, mem_p);
            }
            return;
        }

        case OP_SHD: {
            if (sz != 4 && sz != 8) {
                emit_fail(e, "16-bit SHLD/SHRD not supported in Tier-3", in->rip);
                return;
            }
            int mem_p = -1;
            int dst = read_rm(e, in, sz, &mem_p);
            int src = read_gpr(e, in->reg, sz, false);
            int si = sz_idx(sz);
            int mask = (sz == 8) ? 63 : 31;
            int cnt;
            if (in->has_imm) {
                int c = (int)(in->imm & mask);
                if (c == 0) return;
                cnt = nt(e);
                fprintf(e->fp, "  %%t%d = add %s 0, %d\n", cnt, ty, c);
                int res = nt(e);
                if (in->sub == 0) {
                    e->need_fshl[si] = true;
                    fprintf(e->fp, "  %%t%d = call %s @llvm.fshl.%s(%s %%t%d, %s %%t%d, %s %%t%d)\n",
                            res, ty, ty, ty, dst, ty, src, ty, cnt);
                } else {
                    e->need_fshr[si] = true;
                    fprintf(e->fp, "  %%t%d = call %s @llvm.fshr.%s(%s %%t%d, %s %%t%d, %s %%t%d)\n",
                            res, ty, ty, ty, src, ty, dst, ty, cnt);
                }
                if (live & F_C) {
                    int sh = nt(e), cf = nt(e);
                    int bitpos = (in->sub == 0) ? (sz_bits(sz) - c) : (c - 1);
                    fprintf(e->fp, "  %%t%d = lshr %s %%t%d, %d\n  %%t%d = trunc %s %%t%d to i1\n  store i1 %%t%d, ptr %%fl_cf\n",
                            sh, ty, dst, bitpos, cf, ty, sh, cf);
                }
                emit_set_zsp(e, sz, res, live);
                write_rm(e, in, sz, res, mem_p);
            } else {
                int cl = read_gpr(e, 1, 1, false);
                int cm = nt(e), is0 = nt(e);
                cnt = nt(e);
                fprintf(e->fp, "  %%t%d = and i8 %%t%d, %d\n", cm, cl, mask);
                fprintf(e->fp, "  %%t%d = zext i8 %%t%d to %s\n", cnt, cm, ty);
                fprintf(e->fp, "  %%t%d = icmp eq %s %%t%d, 0\n", is0, ty, cnt);
                int res = nt(e);
                if (in->sub == 0) {
                    e->need_fshl[si] = true;
                    fprintf(e->fp, "  %%t%d = call %s @llvm.fshl.%s(%s %%t%d, %s %%t%d, %s %%t%d)\n",
                            res, ty, ty, ty, dst, ty, src, ty, cnt);
                } else {
                    e->need_fshr[si] = true;
                    fprintf(e->fp, "  %%t%d = call %s @llvm.fshr.%s(%s %%t%d, %s %%t%d, %s %%t%d)\n",
                            res, ty, ty, ty, src, ty, dst, ty, cnt);
                }
                if (live & F_Z) {
                    int ofl = nt(e), nf = nt(e), sf = nt(e);
                    fprintf(e->fp, "  %%t%d = load i1, ptr %%fl_zf\n  %%t%d = icmp eq %s %%t%d, 0\n  %%t%d = select i1 %%t%d, i1 %%t%d, i1 %%t%d\n  store i1 %%t%d, ptr %%fl_zf\n",
                            ofl, nf, ty, res, sf, is0, ofl, nf, sf);
                }
                if (live & F_N) {
                    int ofl = nt(e), nf = nt(e), sf = nt(e);
                    fprintf(e->fp, "  %%t%d = load i1, ptr %%fl_sf\n  %%t%d = icmp slt %s %%t%d, 0\n  %%t%d = select i1 %%t%d, i1 %%t%d, i1 %%t%d\n  store i1 %%t%d, ptr %%fl_sf\n",
                            ofl, nf, ty, res, sf, is0, ofl, nf, sf);
                }
                if (live & F_C) {
                    int ofl = nt(e), bp = nt(e), sbp = nt(e), sh = nt(e), ncf = nt(e), sf = nt(e);
                    fprintf(e->fp, "  %%t%d = load i1, ptr %%fl_cf\n", ofl);
                    if (in->sub == 0)
                        fprintf(e->fp, "  %%t%d = sub %s %d, %%t%d\n", bp, ty, sz_bits(sz), cnt);
                    else
                        fprintf(e->fp, "  %%t%d = sub %s %%t%d, 1\n", bp, ty, cnt);
                    fprintf(e->fp, "  %%t%d = select i1 %%t%d, %s 0, %s %%t%d\n", sbp, is0, ty, ty, bp);
                    fprintf(e->fp, "  %%t%d = lshr %s %%t%d, %%t%d\n  %%t%d = trunc %s %%t%d to i1\n  %%t%d = select i1 %%t%d, i1 %%t%d, i1 %%t%d\n  store i1 %%t%d, ptr %%fl_cf\n",
                            sh, ty, dst, sbp, ncf, ty, sh, sf, is0, ofl, ncf, sf);
                }
                write_rm(e, in, sz, res, mem_p);
            }
            return;
        }

        case OP_BSF:
        case OP_BSR: {
            int si = sz_idx(sz);
            bool is_bsf = (in->op == OP_BSF);
            if (is_bsf) e->need_cttz[si] = true; else e->need_ctlz[si] = true;
            int src = read_rm(e, in, sz, NULL);
            int cur = read_gpr(e, in->reg, sz, false);
            int isz = nt(e), cnt = nt(e), val = cnt, sel = nt(e);
            fprintf(e->fp, "  %%t%d = icmp eq %s %%t%d, 0\n", isz, ty, src);
            fprintf(e->fp, "  %%t%d = call %s @llvm.%s.%s(%s %%t%d, i1 false)\n",
                    cnt, ty, is_bsf ? "cttz" : "ctlz", ty, ty, src);
            if (!is_bsf) {
                val = nt(e);
                fprintf(e->fp, "  %%t%d = sub %s %d, %%t%d\n", val, ty, sz_bits(sz) - 1, cnt);
            }
            fprintf(e->fp, "  %%t%d = select i1 %%t%d, %s %%t%d, %s %%t%d\n", sel, isz, ty, cur, ty, val);
            write_gpr(e, in->reg, sz, false, sel);
            if (live & F_Z) fprintf(e->fp, "  store i1 %%t%d, ptr %%fl_zf\n", isz);
            return;
        }

        case OP_IMUL: {
            int lhs, rhs;
            if (in->has_imm) {
                lhs = read_rm(e, in, sz, NULL);
                rhs = nt(e);
                fprintf(e->fp, "  %%t%d = add %s 0, %" PRId64 "\n", rhs, ty, in->imm);
            } else {
                lhs = read_gpr(e, in->reg, sz, false);
                rhs = read_rm(e, in, sz, NULL);
            }
            int res;
            if (live & (F_C | F_V)) {
                int si = sz_idx(sz);
                e->need_smul[si] = true;
                int ov = nt(e), fl = nt(e);
                res = nt(e);
                fprintf(e->fp, "  %%t%d = call {%s, i1} @llvm.smul.with.overflow.%s(%s %%t%d, %s %%t%d)\n", ov, ty, ty, ty, lhs, ty, rhs);
                fprintf(e->fp, "  %%t%d = extractvalue {%s, i1} %%t%d, 0\n", res, ty, ov);
                fprintf(e->fp, "  %%t%d = extractvalue {%s, i1} %%t%d, 1\n", fl, ty, ov);
                if (live & F_C) fprintf(e->fp, "  store i1 %%t%d, ptr %%fl_cf\n", fl);
                if (live & F_V) fprintf(e->fp, "  store i1 %%t%d, ptr %%fl_of\n", fl);
            } else {
                res = nt(e);
                fprintf(e->fp, "  %%t%d = mul %s %%t%d, %%t%d\n", res, ty, lhs, rhs);
            }
            write_gpr(e, in->reg, sz, false, res);
            return;
        }

        case OP_MUL: {
            bool sgn = (in->sub == 1);
            const char *wty = sz == 1 ? "i16" : sz == 2 ? "i32" : sz == 4 ? "i64" : "i128";
            const char *ext = sgn ? "sext" : "zext";
            int a = read_gpr(e, 0, sz, false);
            int b = read_rm(e, in, sz, NULL);
            int aw = nt(e), bw = nt(e), prod = nt(e), lo = nt(e), hi_sh = nt(e), hi = nt(e);
            fprintf(e->fp, "  %%t%d = %s %s %%t%d to %s\n", aw, ext, ty, a, wty);
            fprintf(e->fp, "  %%t%d = %s %s %%t%d to %s\n", bw, ext, ty, b, wty);
            fprintf(e->fp, "  %%t%d = mul %s %%t%d, %%t%d\n", prod, wty, aw, bw);
            if (sz == 1) {
                write_gpr(e, 0, 2, false, prod);
                lo = nt(e);
                fprintf(e->fp, "  %%t%d = trunc i16 %%t%d to i8\n", lo, prod);
            } else {
                fprintf(e->fp, "  %%t%d = trunc %s %%t%d to %s\n", lo, wty, prod, ty);
                fprintf(e->fp, "  %%t%d = lshr %s %%t%d, %d\n", hi_sh, wty, prod, sz_bits(sz));
                fprintf(e->fp, "  %%t%d = trunc %s %%t%d to %s\n", hi, wty, hi_sh, ty);
                write_gpr(e, 0, sz, false, lo);
                write_gpr(e, 2, sz, false, hi);
            }
            if (live & (F_C | F_V)) {
                int lo_w = nt(e), ov = nt(e);
                fprintf(e->fp, "  %%t%d = %s %s %%t%d to %s\n", lo_w, ext, ty, lo, wty);
                fprintf(e->fp, "  %%t%d = icmp ne %s %%t%d, %%t%d\n", ov, wty, prod, lo_w);
                if (live & F_C) fprintf(e->fp, "  store i1 %%t%d, ptr %%fl_cf\n", ov);
                if (live & F_V) fprintf(e->fp, "  store i1 %%t%d, ptr %%fl_of\n", ov);
            }
            return;
        }

        case OP_CMOV: {
            int cond = emit_cc(e, in->cc);
            int dst = read_gpr(e, in->reg, sz, false);
            int src = read_rm(e, in, sz, NULL);
            int sel = nt(e);
            fprintf(e->fp, "  %%t%d = select i1 %%t%d, %s %%t%d, %s %%t%d\n", sel, cond, ty, src, ty, dst);
            // x86-64: 32-bit CMOVcc ALWAYS zero-extends even when condition is false!
            write_gpr(e, in->reg, sz, false, sel);
            return;
        }

        case OP_SETCC: {
            int cond = emit_cc(e, in->cc);
            int b = nt(e);
            fprintf(e->fp, "  %%t%d = zext i1 %%t%d to i8\n", b, cond);
            write_rm(e, in, 1, b, -1);
            return;
        }

        case OP_XCHG: {
            int mem_p = -1;
            int a = read_gpr(e, in->reg, sz, in->high_reg);
            int b = read_rm(e, in, sz, &mem_p);
            write_gpr(e, in->reg, sz, in->high_reg, b);
            write_rm(e, in, sz, a, mem_p);
            return;
        }

        case OP_BSWAP: {
            int a = read_gpr(e, in->rm, sz, false);
            int res = nt(e);
            e->need_bswap[sz_idx(sz)] = true;
            fprintf(e->fp, "  %%t%d = call %s @llvm.bswap.%s(%s %%t%d)\n", res, ty, ty, ty, a);
            write_gpr(e, in->rm, sz, false, res);
            return;
        }

        case OP_CBW: {
            int ssz = sz / 2;
            int a = read_gpr(e, 0, ssz, false);
            int res = nt(e);
            fprintf(e->fp, "  %%t%d = sext %s %%t%d to %s\n", res, ity(ssz), a, ty);
            write_gpr(e, 0, sz, false, res);
            return;
        }

        case OP_CWD: {
            int a = read_gpr(e, 0, sz, false);
            int res = nt(e);
            fprintf(e->fp, "  %%t%d = ashr %s %%t%d, %d\n", res, ty, a, sz_bits(sz) - 1);
            write_gpr(e, 2, sz, false, res);
            return;
        }

        case OP_POPCNT: {
            int si = sz_idx(sz);
            e->need_ctpop[si] = true;
            int src = read_rm(e, in, sz, NULL);
            int res = nt(e);
            fprintf(e->fp, "  %%t%d = call %s @llvm.ctpop.%s(%s %%t%d)\n", res, ty, ty, ty, src);
            write_gpr(e, in->reg, sz, false, res);
            if (live & F_Z) { int z = nt(e); fprintf(e->fp, "  %%t%d = icmp eq %s %%t%d, 0\n  store i1 %%t%d, ptr %%fl_zf\n", z, ty, src, z); }
            if (live & F_C) fprintf(e->fp, "  store i1 false, ptr %%fl_cf\n");
            if (live & F_V) fprintf(e->fp, "  store i1 false, ptr %%fl_of\n");
            if (live & F_N) fprintf(e->fp, "  store i1 false, ptr %%fl_sf\n");
            if (live & F_P) fprintf(e->fp, "  store i1 false, ptr %%fl_pf\n");
            if (live & F_A) fprintf(e->fp, "  store i1 false, ptr %%fl_af\n");
            return;
        }

        case OP_TZCNT:
        case OP_LZCNT: {
            int si = sz_idx(sz);
            bool is_tz = (in->op == OP_TZCNT);
            if (is_tz) e->need_cttz[si] = true; else e->need_ctlz[si] = true;
            int src = read_rm(e, in, sz, NULL);
            int res = nt(e);
            fprintf(e->fp, "  %%t%d = call %s @llvm.%s.%s(%s %%t%d, i1 false)\n",
                    res, ty, is_tz ? "cttz" : "ctlz", ty, ty, src);
            write_gpr(e, in->reg, sz, false, res);
            if (live & F_C) { int c = nt(e); fprintf(e->fp, "  %%t%d = icmp eq %s %%t%d, 0\n  store i1 %%t%d, ptr %%fl_cf\n", c, ty, src, c); }
            if (live & F_Z) { int z = nt(e); fprintf(e->fp, "  %%t%d = icmp eq %s %%t%d, 0\n  store i1 %%t%d, ptr %%fl_zf\n", z, ty, res, z); }
            return;
        }

        case OP_BT: {
            if (!in->rm_reg) { emit_fail(e, "mem OP_BT not supported in Tier-3", in->rip); return; }
            int a = read_gpr(e, in->rm, sz, false);
            int bit;
            if (in->has_imm) {
                bit = nt(e);
                fprintf(e->fp, "  %%t%d = add %s 0, %d\n", bit, ty, (int)(in->imm & (sz_bits(sz) - 1)));
            } else {
                int b0 = read_gpr(e, in->reg, sz, false);
                bit = nt(e);
                fprintf(e->fp, "  %%t%d = and %s %%t%d, %d\n", bit, ty, b0, sz_bits(sz) - 1);
            }
            if (live & F_C) {
                int sh = nt(e), cf = nt(e);
                fprintf(e->fp, "  %%t%d = lshr %s %%t%d, %%t%d\n  %%t%d = trunc %s %%t%d to i1\n  store i1 %%t%d, ptr %%fl_cf\n",
                        sh, ty, a, bit, cf, ty, sh, cf);
            }
            if (in->sub != 0) {
                int mask = nt(e), res = nt(e);
                fprintf(e->fp, "  %%t%d = shl %s 1, %%t%d\n", mask, ty, bit);
                if (in->sub == 1) fprintf(e->fp, "  %%t%d = or %s %%t%d, %%t%d\n", res, ty, a, mask);
                else if (in->sub == 2) {
                    int inv = nt(e);
                    fprintf(e->fp, "  %%t%d = xor %s %%t%d, -1\n  %%t%d = and %s %%t%d, %%t%d\n", inv, ty, mask, res, ty, a, inv);
                } else fprintf(e->fp, "  %%t%d = xor %s %%t%d, %%t%d\n", res, ty, a, mask);
                write_gpr(e, in->rm, sz, false, res);
            }
            return;
        }

        case OP_SSE:
            emit_sse_insn(e, in, live);
            return;

        case OP_EXT:
            emit_ext_insn(e, in, live);
            return;

        case OP_JMP:
        case OP_JCC:
        case OP_JRCXZ:
            return; // handled by block terminator emission

        default:
            emit_fail(e, "unsupported x86 opcode in Tier-3 lifter", in->rip);
            return;
    }
}

static bool emit_llvm_ir(const LoopRegion *lr, const char *ll_path, bool quiet, bool forbid_abs_or_riprel) {
    // First emit body into an in-memory buffer so we know exact intrinsic declarations to put at top.
    char *body_buf = NULL;
    size_t body_len = 0;
    FILE *mem_fp = open_memstream(&body_buf, &body_len);
    if (!mem_fp) return false;

    Emitter e;
    memset(&e, 0, sizeof e);
    e.fp = mem_fp;
    e.lr = lr;
    e.forbid_abs_or_riprel = forbid_abs_or_riprel;

    int gpr_arg_slot[16];
    for (int r = 0; r < 16; r++) gpr_arg_slot[r] = -1;
    for (int i = 0; i < lr->n_reg_args; i++) gpr_arg_slot[lr->reg_args[i]] = i;

    int vec_lo_slot[16], vec_hi_slot[16];
    for (int x = 0; x < 16; x++) { vec_lo_slot[x] = -1; vec_hi_slot[x] = -1; }
    for (int i = 0; i < lr->n_vec_args; i++) {
        if (lr->vec_args[i].half == 0) vec_lo_slot[lr->vec_args[i].reg] = i;
        else vec_hi_slot[lr->vec_args[i].reg] = i;
    }

    fprintf(mem_fp, "define { i64, i64 } @t3_loop(ptr noalias nocapture %%st");
    for (int i = 0; i < lr->n_reg_args; i++)
        fprintf(mem_fp, ", i64 %%arg_g%d", i);
    if (lr->pass_ctx_ymm_hi)
        fprintf(mem_fp, ", ptr noalias nocapture %%ctx_hi");
    for (int i = 0; i < lr->n_vec_args; i++) {
        const char *vt = (lr->vec_args[i].kind == 1) ? "double" : ((lr->vec_args[i].kind == 2) ? "float" : "<16 x i8>");
        fprintf(mem_fp, ", %s %%arg_v%d", vt, i);
    }
    fprintf(mem_fp, ") #0 {\n");
    fprintf(mem_fp, "entry:\n");

    // 1. Allocas for touched GPRs, ptr_iv, ptr_base, XMMs, YMMs, and flags
    uint16_t all_gprs = lr->gpr_read_mask | lr->gpr_write_mask;
    uint16_t all_ymms = lr->ymm256_read_mask | lr->ymm256_write_mask;
    uint16_t all_xmms = (lr->xmm_read_mask | lr->xmm_write_mask) & (uint16_t)~all_ymms;
    for (int r = 0; r < 16; r++) {
        if (!(all_gprs & (1u << r))) continue;
        if (lr->ptr_iv_mask & (1u << r))
            fprintf(mem_fp, "  %%piv_%d = alloca ptr\n", r);
        else
            fprintf(mem_fp, "  %%gpr_%d = alloca i64\n", r);
        if (lr->ptr_base_mask & (1u << r))
            fprintf(mem_fp, "  %%pbase_%d = alloca ptr\n", r);
    }
    for (int x = 0; x < 16; x++) {
        if (all_ymms & (1u << x)) {
            fprintf(mem_fp, "  %%ymm_%d = alloca <32 x i8>, align 16\n", x);
            continue;
        }
        if (!(all_xmms & (1u << x))) continue;
        if (lr->xmm_s64_mask & (1u << x))
            fprintf(mem_fp, "  %%xs64_%d = alloca double\n", x);
        else if (lr->xmm_s32_mask & (1u << x))
            fprintf(mem_fp, "  %%xs32_%d = alloca float\n", x);
        else
            fprintf(mem_fp, "  %%xmm_%d = alloca <16 x i8>, align 16\n", x);
    }
    fprintf(mem_fp, "  %%fl_cf = alloca i1\n");
    fprintf(mem_fp, "  %%fl_zf = alloca i1\n");
    fprintf(mem_fp, "  %%fl_sf = alloca i1\n");
    fprintf(mem_fp, "  %%fl_of = alloca i1\n");
    fprintf(mem_fp, "  %%fl_pf = alloca i1\n");
    fprintf(mem_fp, "  %%fl_af = alloca i1\n");
    if (lr->has_vzeroupper_cond)
        fprintf(mem_fp, "  %%did_vzeroupper = alloca i1\n  store i1 false, ptr %%did_vzeroupper\n");

    // 2. Load live-in GPRs (directly from %arg_g<i> in x1..x7 when passed, else T3State %st)
    for (int r = 0; r < 16; r++) {
        if (!(all_gprs & (1u << r))) continue;
        if (gpr_arg_slot[r] >= 0) {
            int slot = gpr_arg_slot[r];
            if (lr->ptr_iv_mask & (1u << r)) {
                int p = nt(&e);
                if (lr->compat) {
                    int pv = nt(&e);
                    fprintf(mem_fp, "  %%t%d = and i64 %%arg_g%d, 4294967295\n", pv, slot);
                    fprintf(mem_fp, "  %%t%d = inttoptr i64 %%t%d to ptr\n", p, pv);
                } else {
                    fprintf(mem_fp, "  %%t%d = inttoptr i64 %%arg_g%d to ptr\n", p, slot);
                }
                fprintf(mem_fp, "  store ptr %%t%d, ptr %%piv_%d\n", p, r);
            } else {
                fprintf(mem_fp, "  store i64 %%arg_g%d, ptr %%gpr_%d\n", slot, r);
            }
            if (lr->ptr_base_mask & (1u << r)) {
                int p = nt(&e);
                fprintf(mem_fp, "  %%t%d = inttoptr i64 %%arg_g%d to ptr\n", p, slot);
                fprintf(mem_fp, "  store ptr %%t%d, ptr %%pbase_%d\n", p, r);
            }
        } else if (lr->gpr_live_in_mask & (1u << r)) {
            int gp = nt(&e), v = nt(&e);
            fprintf(mem_fp, "  %%t%d = getelementptr i8, ptr %%st, i64 %d\n", gp, r * 8);
            fprintf(mem_fp, "  %%t%d = load i64, ptr %%t%d, align 8\n", v, gp);
            if (lr->ptr_iv_mask & (1u << r)) {
                int pv = v;
                if (lr->compat) {
                    pv = nt(&e);
                    fprintf(mem_fp, "  %%t%d = and i64 %%t%d, 4294967295\n", pv, v);
                }
                int p = nt(&e);
                fprintf(mem_fp, "  %%t%d = inttoptr i64 %%t%d to ptr\n", p, pv);
                fprintf(mem_fp, "  store ptr %%t%d, ptr %%piv_%d\n", p, r);
            } else {
                fprintf(mem_fp, "  store i64 %%t%d, ptr %%gpr_%d\n", v, r);
            }
            if (lr->ptr_base_mask & (1u << r)) {
                int p = nt(&e);
                fprintf(mem_fp, "  %%t%d = inttoptr i64 %%t%d to ptr\n", p, v);
                fprintf(mem_fp, "  store ptr %%t%d, ptr %%pbase_%d\n", p, r);
            }
        } else {
            if (lr->ptr_iv_mask & (1u << r)) fprintf(mem_fp, "  store ptr null, ptr %%piv_%d\n", r);
            else fprintf(mem_fp, "  store i64 0, ptr %%gpr_%d\n", r);
            if (lr->ptr_base_mask & (1u << r)) fprintf(mem_fp, "  store ptr null, ptr %%pbase_%d\n", r);
        }
    }

    // 3. Load live-in XMMs & YMMs (directly from %arg_v<j> in v0..v7 when passed, else T3State %st)
    int xorig_tmp[16];
    for (int x = 0; x < 16; x++) xorig_tmp[x] = -1;
    for (int x = 0; x < 16; x++) {
        if (all_ymms & (1u << x)) {
            if (!(lr->ymm256_live_in_mask & (1u << x))) {
                fprintf(mem_fp, "  store <32 x i8> zeroinitializer, ptr %%ymm_%d, align 16\n", x);
                continue;
            }
            char vlo_s[32], vhi_s[32];
            if (vec_lo_slot[x] >= 0) {
                snprintf(vlo_s, sizeof vlo_s, "%%arg_v%d", vec_lo_slot[x]);
            } else {
                int gplo = nt(&e), vlo = nt(&e);
                fprintf(mem_fp, "  %%t%d = getelementptr i8, ptr %%st, i64 %d\n", gplo, 128 + x * 16);
                fprintf(mem_fp, "  %%t%d = load <16 x i8>, ptr %%t%d, align 16\n", vlo, gplo);
                snprintf(vlo_s, sizeof vlo_s, "%%t%d", vlo);
            }
            if (vec_hi_slot[x] >= 0) {
                snprintf(vhi_s, sizeof vhi_s, "%%arg_v%d", vec_hi_slot[x]);
            } else {
                int gphi = nt(&e), vhi = nt(&e);
                if (x >= 8 && lr->pass_ctx_ymm_hi) {
                    fprintf(mem_fp, "  %%t%d = getelementptr i8, ptr %%ctx_hi, i64 %d\n", gphi, (x - 8) * 16);
                } else {
                    int off_hi = (x < 8) ? (448 + x * 16) : (-3008 + x * 16);
                    fprintf(mem_fp, "  %%t%d = getelementptr i8, ptr %%st, i64 %d\n", gphi, off_hi);
                }
                fprintf(mem_fp, "  %%t%d = load <16 x i8>, ptr %%t%d, align 16\n", vhi, gphi);
                snprintf(vhi_s, sizeof vhi_s, "%%t%d", vhi);
            }
            int comb = nt(&e);
            fprintf(mem_fp, "  %%t%d = shufflevector <16 x i8> %s, <16 x i8> %s, <32 x i32> <", comb, vlo_s, vhi_s);
            for (int i = 0; i < 32; i++) fprintf(mem_fp, "%si32 %d", i ? ", " : "", i);
            fprintf(mem_fp, ">\n");
            fprintf(mem_fp, "  store <32 x i8> %%t%d, ptr %%ymm_%d, align 16\n", comb, x);
            continue;
        }
        if (!(all_xmms & (1u << x))) continue;
        if (!(lr->xmm_live_in_mask & (1u << x))) {
            if (lr->xmm_s64_mask & (1u << x)) fprintf(mem_fp, "  store double 0.0, ptr %%xs64_%d\n", x);
            else if (lr->xmm_s32_mask & (1u << x)) fprintf(mem_fp, "  store float 0.0, ptr %%xs32_%d\n", x);
            else fprintf(mem_fp, "  store <16 x i8> zeroinitializer, ptr %%xmm_%d, align 16\n", x);
            continue;
        }
        if (vec_lo_slot[x] >= 0) {
            int slot = vec_lo_slot[x];
            uint8_t ak = lr->vec_args[slot].kind;
            if (lr->xmm_s64_mask & (1u << x)) {
                if (ak == 1) {
                    fprintf(mem_fp, "  store double %%arg_v%d, ptr %%xs64_%d\n", slot, x);
                } else {
                    int bc = nt(&e), el = nt(&e);
                    fprintf(mem_fp, "  %%t%d = bitcast <16 x i8> %%arg_v%d to <2 x double>\n", bc, slot);
                    fprintf(mem_fp, "  %%t%d = extractelement <2 x double> %%t%d, i32 0\n", el, bc);
                    fprintf(mem_fp, "  store double %%t%d, ptr %%xs64_%d\n", el, x);
                    xorig_tmp[x] = bc;
                }
            } else if (lr->xmm_s32_mask & (1u << x)) {
                if (ak == 2) {
                    fprintf(mem_fp, "  store float %%arg_v%d, ptr %%xs32_%d\n", slot, x);
                } else {
                    int bc = nt(&e), el = nt(&e);
                    fprintf(mem_fp, "  %%t%d = bitcast <16 x i8> %%arg_v%d to <4 x float>\n", bc, slot);
                    fprintf(mem_fp, "  %%t%d = extractelement <4 x float> %%t%d, i32 0\n", el, bc);
                    fprintf(mem_fp, "  store float %%t%d, ptr %%xs32_%d\n", el, x);
                    xorig_tmp[x] = bc;
                }
            } else {
                fprintf(mem_fp, "  store <16 x i8> %%arg_v%d, ptr %%xmm_%d, align 16\n", slot, x);
            }
            continue;
        }
        if (lr->xmm_s64_mask & (1u << x)) {
            int gp = nt(&e), v = nt(&e), el = nt(&e);
            fprintf(mem_fp, "  %%t%d = getelementptr i8, ptr %%st, i64 %d\n", gp, 128 + x * 16);
            fprintf(mem_fp, "  %%t%d = load <2 x double>, ptr %%t%d, align 16\n", v, gp);
            fprintf(mem_fp, "  %%t%d = extractelement <2 x double> %%t%d, i32 0\n", el, v);
            fprintf(mem_fp, "  store double %%t%d, ptr %%xs64_%d\n", el, x);
            xorig_tmp[x] = v;
        } else if (lr->xmm_s32_mask & (1u << x)) {
            int gp = nt(&e), v = nt(&e), el = nt(&e);
            fprintf(mem_fp, "  %%t%d = getelementptr i8, ptr %%st, i64 %d\n", gp, 128 + x * 16);
            fprintf(mem_fp, "  %%t%d = load <4 x float>, ptr %%t%d, align 16\n", v, gp);
            fprintf(mem_fp, "  %%t%d = extractelement <4 x float> %%t%d, i32 0\n", el, v);
            fprintf(mem_fp, "  store float %%t%d, ptr %%xs32_%d\n", el, x);
            xorig_tmp[x] = v;
        } else {
            int gp = nt(&e), v = nt(&e);
            fprintf(mem_fp, "  %%t%d = getelementptr i8, ptr %%st, i64 %d\n", gp, 128 + x * 16);
            fprintf(mem_fp, "  %%t%d = load <16 x i8>, ptr %%t%d, align 16\n", v, gp);
            fprintf(mem_fp, "  store <16 x i8> %%t%d, ptr %%xmm_%d, align 16\n", v, x);
        }
    }

    // 4. Unpack live-in flags from T3State (nzcv @ +384, pfr @ +392, afr @ +400)
    // Remember HVDBT ABI: ARM64 N=SF(31), Z=ZF(30), C=!CF(29), V=OF(28); PF=even_parity(pfr&0xFF); AF=((afr^pfr)>>4)&1!
    if (lr->flags_live_in || lr->flags_modified) {
        int np = nt(&e), nzcv = nt(&e);
        fprintf(mem_fp, "  %%t%d = getelementptr i8, ptr %%st, i64 384\n", np);
        fprintf(mem_fp, "  %%t%d = load i64, ptr %%t%d, align 8\n", nzcv, np);
        int sf_s = nt(&e), sf = nt(&e), zf_s = nt(&e), zf = nt(&e);
        int cf_s = nt(&e), cf_raw = nt(&e), cf = nt(&e), of_s = nt(&e), of = nt(&e);
        fprintf(mem_fp, "  %%t%d = lshr i64 %%t%d, 31\n  %%t%d = trunc i64 %%t%d to i1\n  store i1 %%t%d, ptr %%fl_sf\n", sf_s, nzcv, sf, sf_s, sf);
        fprintf(mem_fp, "  %%t%d = lshr i64 %%t%d, 30\n  %%t%d = trunc i64 %%t%d to i1\n  store i1 %%t%d, ptr %%fl_zf\n", zf_s, nzcv, zf, zf_s, zf);
        fprintf(mem_fp, "  %%t%d = lshr i64 %%t%d, 29\n  %%t%d = trunc i64 %%t%d to i1\n  %%t%d = xor i1 %%t%d, true\n  store i1 %%t%d, ptr %%fl_cf\n", cf_s, nzcv, cf_raw, cf_s, cf, cf_raw, cf);
        fprintf(mem_fp, "  %%t%d = lshr i64 %%t%d, 28\n  %%t%d = trunc i64 %%t%d to i1\n  store i1 %%t%d, ptr %%fl_of\n", of_s, nzcv, of, of_s, of);

        int pp = nt(&e), pfr = nt(&e), ap = nt(&e), afr = nt(&e);
        fprintf(mem_fp, "  %%t%d = getelementptr i8, ptr %%st, i64 392\n  %%t%d = load i64, ptr %%t%d, align 8\n", pp, pfr, pp);
        fprintf(mem_fp, "  %%t%d = getelementptr i8, ptr %%st, i64 400\n  %%t%d = load i64, ptr %%t%d, align 8\n", ap, afr, ap);
        e.need_ctpop8 = true;
        int plo = nt(&e), ppc = nt(&e), podd = nt(&e), pf = nt(&e);
        fprintf(mem_fp, "  %%t%d = trunc i64 %%t%d to i8\n  %%t%d = call i8 @llvm.ctpop.i8(i8 %%t%d)\n  %%t%d = trunc i8 %%t%d to i1\n  %%t%d = xor i1 %%t%d, true\n  store i1 %%t%d, ptr %%fl_pf\n",
                plo, pfr, ppc, plo, podd, ppc, pf, podd, pf);
        int ax = nt(&e), as = nt(&e), af = nt(&e);
        fprintf(mem_fp, "  %%t%d = xor i64 %%t%d, %%t%d\n  %%t%d = lshr i64 %%t%d, 4\n  %%t%d = trunc i64 %%t%d to i1\n  store i1 %%t%d, ptr %%fl_af\n",
                ax, afr, pfr, as, ax, af, as, af);
    }

    if (lr->slice_exit >= 0) {
        // Independent of all guest registers, including wrapping counters.
        // mem2reg folds this counter into an SSA induction variable.
        int trips = 2048 / lr->count;
        fprintf(mem_fp, "  %%slice_left = alloca i32, align 4\n");
        fprintf(mem_fp, "  store i32 %d, ptr %%slice_left\n", trips > 0 ? trips : 1);
    }
    fprintf(mem_fp, "  br label %%bb_0\n\n");

    // 5. Emit Basic Blocks for the Loop Region
    for (int i = 0; i < lr->count && !e.failed; i++) {
        if (lr->is_bb_head[i]) {
            e.cmp_valid = false;
            if (i > 0) {
                const Insn *prev = &lr->list[i - 1];
                if (prev->op != OP_JMP && prev->op != OP_JCC && prev->op != OP_JRCXZ && prev->op != OP_CALL)
                    fprintf(mem_fp, "  br label %%bb_%d\n\n", i);
            }
            fprintf(mem_fp, "bb_%d:\n", i);
            if (i == 0 && lr->slice_exit >= 0) {
                fprintf(mem_fp, "  %%left = load i32, ptr %%slice_left\n"
                                "  %%more = icmp ne i32 %%left, 0\n"
                                "  br i1 %%more, label %%slice_body, label %%exit_%d\n\n"
                                "slice_body:\n"
                                "  %%next_left = sub i32 %%left, 1\n"
                                "  store i32 %%next_left, ptr %%slice_left\n", lr->slice_exit);
            }
        }
        const Insn *in = &lr->list[i];
        if (in->op == OP_CALL) {
            if (lr->exit_id[i] < 0) {
                emit_fail(&e, "unconditional CALL not allowed in Tier-3", in->rip);
                break;
            }
            fprintf(mem_fp, "  br label %%exit_%d\n\n", lr->exit_id[i]);
            continue;
        }
        if (in->writes != 0)
            e.cmp_valid = false;
        emit_insn(&e, i);
        if (e.failed) break;

        if (in->op == OP_JMP) {
            if (lr->tgt_idx[i] >= 0) fprintf(mem_fp, "  br label %%bb_%d\n\n", lr->tgt_idx[i]);
            else fprintf(mem_fp, "  br label %%exit_%d\n\n", lr->exit_id[i]);
        } else if (in->op == OP_JCC) {
            int cond = emit_cc(&e, in->cc);
            char tlbl[32], flbl[32];
            if (lr->tgt_idx[i] >= 0) snprintf(tlbl, sizeof tlbl, "%%bb_%d", lr->tgt_idx[i]);
            else snprintf(tlbl, sizeof tlbl, "%%exit_%d", lr->exit_id[i]);
            if (lr->fall_exit_id[i] >= 0) snprintf(flbl, sizeof flbl, "%%exit_%d", lr->fall_exit_id[i]);
            else snprintf(flbl, sizeof flbl, "%%bb_%d", i + 1);
            fprintf(mem_fp, "  br i1 %%t%d, label %s, label %s\n\n", cond, tlbl, flbl);
        } else if (in->op == OP_JRCXZ) {
            int csz = (in->sub == 1 || in->addr32 || lr->compat) ? 4 : 8;
            int cnt = read_gpr(&e, 1, csz, false);
            int cond;
            if (in->sub <= 1) {
                cond = nt(&e);
                fprintf(mem_fp, "  %%t%d = icmp eq %s %%t%d, 0\n", cond, ity(csz), cnt);
            } else {
                int dec = nt(&e), nz = nt(&e);
                fprintf(mem_fp, "  %%t%d = sub %s %%t%d, 1\n", dec, ity(csz), cnt);
                write_gpr(&e, 1, csz, false, dec);
                fprintf(mem_fp, "  %%t%d = icmp ne %s %%t%d, 0\n", nz, ity(csz), dec);
                if (in->sub == 2) {
                    cond = nz;
                } else {
                    int zf = nt(&e);
                    fprintf(mem_fp, "  %%t%d = load i1, ptr %%fl_zf\n", zf);
                    int zok = zf;
                    if (in->sub == 4) { zok = nt(&e); fprintf(mem_fp, "  %%t%d = xor i1 %%t%d, true\n", zok, zf); }
                    cond = nt(&e);
                    fprintf(mem_fp, "  %%t%d = and i1 %%t%d, %%t%d\n", cond, nz, zok);
                }
            }
            char tlbl[32], flbl[32];
            if (lr->tgt_idx[i] >= 0) snprintf(tlbl, sizeof tlbl, "%%bb_%d", lr->tgt_idx[i]);
            else snprintf(tlbl, sizeof tlbl, "%%exit_%d", lr->exit_id[i]);
            if (lr->fall_exit_id[i] >= 0) snprintf(flbl, sizeof flbl, "%%exit_%d", lr->fall_exit_id[i]);
            else snprintf(flbl, sizeof flbl, "%%bb_%d", i + 1);
            fprintf(mem_fp, "  br i1 %%t%d, label %s, label %s\n\n", cond, tlbl, flbl);
        } else if (i + 1 == lr->count) {
            fprintf(mem_fp, "  br label %%exit_%d\n\n", lr->fall_exit_id[i]);
        }
    }

    // 6. Common Exit Commit Block (writes back live-out GPRs, XMMs, and exact HVDBT NZCV/PFR/AFR!)
    for (int k = 0; k < lr->exit_cnt; k++) {
        fprintf(mem_fp, "exit_%d:\n", k);
        fprintf(mem_fp, "  br label %%common_exit\n\n");
    }
    fprintf(mem_fp, "common_exit:\n");
    fprintf(mem_fp, "  %%exit_id = phi i32 ");
    for (int k = 0; k < lr->exit_cnt; k++) {
        fprintf(mem_fp, "%s[ %d, %%exit_%d ]", k ? ", " : "", k, k);
    }
    fprintf(mem_fp, "\n");

    for (int r = 0; r < 16; r++) {
        if (!(lr->gpr_write_mask & (1u << r))) continue;
        if (r == lr->ret_gpr) continue;
        int v = load_gpr64(&e, r);
        if (lr->compat && (lr->ptr_iv_mask & (1u << r))) {
            int mv = nt(&e);
            fprintf(mem_fp, "  %%t%d = and i64 %%t%d, 4294967295\n", mv, v);
            v = mv;
        }
        int gp = nt(&e);
        fprintf(mem_fp, "  %%t%d = getelementptr i8, ptr %%st, i64 %d\n", gp, r * 8);
        fprintf(mem_fp, "  store i64 %%t%d, ptr %%t%d, align 8\n", v, gp);
    }
    for (int x = 0; x < 16; x++) {
        if (all_ymms & (1u << x)) {
            uint16_t wr_any = lr->ymm256_write_mask | lr->xmm_write_mask | lr->vex128_xmm_write_mask;
            if (!(wr_any & (1u << x))) continue;
            int y = nt(&e);
            fprintf(mem_fp, "  %%t%d = load <32 x i8>, ptr %%ymm_%d, align 16\n", y, x);
            if ((lr->ymm256_write_mask | lr->xmm_write_mask) & (1u << x)) {
                int lo = nt(&e), gplo = nt(&e);
                fprintf(mem_fp, "  %%t%d = shufflevector <32 x i8> %%t%d, <32 x i8> poison, <16 x i32> <", lo, y);
                for (int i = 0; i < 16; i++) fprintf(mem_fp, "%si32 %d", i ? ", " : "", i);
                fprintf(mem_fp, ">\n");
                fprintf(mem_fp, "  %%t%d = getelementptr i8, ptr %%st, i64 %d\n", gplo, 128 + x * 16);
                fprintf(mem_fp, "  store <16 x i8> %%t%d, ptr %%t%d, align 16\n", lo, gplo);
            }
            if ((lr->ymm256_write_mask | lr->vex128_xmm_write_mask) & (1u << x)) {
                int hi = nt(&e), gphi = nt(&e);
                fprintf(mem_fp, "  %%t%d = shufflevector <32 x i8> %%t%d, <32 x i8> poison, <16 x i32> <", hi, y);
                for (int i = 16; i < 32; i++) fprintf(mem_fp, "%si32 %d", i > 16 ? ", " : "", i);
                fprintf(mem_fp, ">\n");
                if (x >= 8 && lr->pass_ctx_ymm_hi) {
                    fprintf(mem_fp, "  %%t%d = getelementptr i8, ptr %%ctx_hi, i64 %d\n", gphi, (x - 8) * 16);
                } else {
                    int off_hi = (x < 8) ? (448 + x * 16) : (-3008 + x * 16);
                    fprintf(mem_fp, "  %%t%d = getelementptr i8, ptr %%st, i64 %d\n", gphi, off_hi);
                }
                fprintf(mem_fp, "  store <16 x i8> %%t%d, ptr %%t%d, align 16\n", hi, gphi);
            }
            continue;
        }
        if (!(lr->xmm_write_mask & (1u << x))) continue;
        int gp = nt(&e);
        fprintf(mem_fp, "  %%t%d = getelementptr i8, ptr %%st, i64 %d\n", gp, 128 + x * 16);
        if (lr->xmm_s64_mask & (1u << x)) {
            int el = nt(&e), v = nt(&e);
            fprintf(mem_fp, "  %%t%d = load double, ptr %%xs64_%d\n", el, x);
            if (lr->xmm_zero_hi_mask & (1u << x))
                fprintf(mem_fp, "  %%t%d = insertelement <2 x double> zeroinitializer, double %%t%d, i32 0\n", v, el);
            else
                fprintf(mem_fp, "  %%t%d = insertelement <2 x double> %%t%d, double %%t%d, i32 0\n", v, xorig_tmp[x], el);
            fprintf(mem_fp, "  store <2 x double> %%t%d, ptr %%t%d, align 16\n", v, gp);
        } else if (lr->xmm_s32_mask & (1u << x)) {
            int el = nt(&e), v = nt(&e);
            fprintf(mem_fp, "  %%t%d = load float, ptr %%xs32_%d\n", el, x);
            if (lr->xmm_zero_hi_mask & (1u << x))
                fprintf(mem_fp, "  %%t%d = insertelement <4 x float> zeroinitializer, float %%t%d, i32 0\n", v, el);
            else
                fprintf(mem_fp, "  %%t%d = insertelement <4 x float> %%t%d, float %%t%d, i32 0\n", v, xorig_tmp[x], el);
            fprintf(mem_fp, "  store <4 x float> %%t%d, ptr %%t%d, align 16\n", v, gp);
        } else {
            int v = nt(&e);
            fprintf(mem_fp, "  %%t%d = load <16 x i8>, ptr %%xmm_%d, align 16\n", v, x);
            fprintf(mem_fp, "  store <16 x i8> %%t%d, ptr %%t%d, align 16\n", v, gp);
        }
    }
    if (lr->flags_modified) {
        int sf = nt(&e), zf = nt(&e), cf = nt(&e), ncf = nt(&e), of = nt(&e), pf = nt(&e), af = nt(&e);
        fprintf(mem_fp, "  %%t%d = load i1, ptr %%fl_sf\n", sf);
        fprintf(mem_fp, "  %%t%d = load i1, ptr %%fl_zf\n", zf);
        fprintf(mem_fp, "  %%t%d = load i1, ptr %%fl_cf\n", cf);
        fprintf(mem_fp, "  %%t%d = xor i1 %%t%d, true\n", ncf, cf); // ARM64 C = !x86 CF
        fprintf(mem_fp, "  %%t%d = load i1, ptr %%fl_of\n", of);
        fprintf(mem_fp, "  %%t%d = load i1, ptr %%fl_pf\n", pf);
        fprintf(mem_fp, "  %%t%d = load i1, ptr %%fl_af\n", af);

        int z_sf = nt(&e), z_zf = nt(&e), z_cf = nt(&e), z_of = nt(&e);
        int s_sf = nt(&e), s_zf = nt(&e), s_cf = nt(&e), s_of = nt(&e);
        int o1 = nt(&e), o2 = nt(&e), nzcv = nt(&e), np = nt(&e);
        fprintf(mem_fp, "  %%t%d = zext i1 %%t%d to i64\n  %%t%d = shl i64 %%t%d, 31\n", z_sf, sf, s_sf, z_sf);
        fprintf(mem_fp, "  %%t%d = zext i1 %%t%d to i64\n  %%t%d = shl i64 %%t%d, 30\n", z_zf, zf, s_zf, z_zf);
        fprintf(mem_fp, "  %%t%d = zext i1 %%t%d to i64\n  %%t%d = shl i64 %%t%d, 29\n", z_cf, ncf, s_cf, z_cf);
        fprintf(mem_fp, "  %%t%d = zext i1 %%t%d to i64\n  %%t%d = shl i64 %%t%d, 28\n", z_of, of, s_of, z_of);
        fprintf(mem_fp, "  %%t%d = or i64 %%t%d, %%t%d\n  %%t%d = or i64 %%t%d, %%t%d\n  %%t%d = or i64 %%t%d, %%t%d\n",
                o1, s_sf, s_zf, o2, s_cf, s_of, nzcv, o1, o2);
        fprintf(mem_fp, "  %%t%d = getelementptr i8, ptr %%st, i64 384\n  store i64 %%t%d, ptr %%t%d, align 8\n", np, nzcv, np);

        // HVDBT R_PF: 0 => even parity (PF=1), 1 => odd parity (PF=0)
        // HVDBT R_AF: R_PF ^ (AF ? 16 : 0)
        int npf = nt(&e), pfr = nt(&e), afm = nt(&e), afr = nt(&e), pp = nt(&e), ap = nt(&e);
        fprintf(mem_fp, "  %%t%d = xor i1 %%t%d, true\n  %%t%d = zext i1 %%t%d to i64\n", npf, pf, pfr, npf);
        fprintf(mem_fp, "  %%t%d = select i1 %%t%d, i64 16, i64 0\n  %%t%d = xor i64 %%t%d, %%t%d\n", afm, af, afr, pfr, afm);
        fprintf(mem_fp, "  %%t%d = getelementptr i8, ptr %%st, i64 392\n  store i64 %%t%d, ptr %%t%d, align 8\n", pp, pfr, pp);
        fprintf(mem_fp, "  %%t%d = getelementptr i8, ptr %%st, i64 400\n  store i64 %%t%d, ptr %%t%d, align 8\n", ap, afr, ap);
    }
    int ez = nt(&e), r0 = nt(&e), r1 = nt(&e);
    fprintf(mem_fp, "  %%t%d = zext i32 %%exit_id to i64\n", ez);
    if (lr->has_vzeroupper_cond) {
        int dv = nt(&e), vz = nt(&e), ez_vz = nt(&e);
        fprintf(mem_fp, "  %%t%d = load i1, ptr %%did_vzeroupper\n", dv);
        fprintf(mem_fp, "  %%t%d = select i1 %%t%d, i64 1073741824, i64 0\n", vz, dv);
        fprintf(mem_fp, "  %%t%d = or i64 %%t%d, %%t%d\n", ez_vz, ez, vz);
        ez = ez_vz;
    }
    if (lr->ret_gpr >= 0) {
        int rv = load_gpr64(&e, lr->ret_gpr);
        if (lr->compat && (lr->ptr_iv_mask & (1u << lr->ret_gpr))) {
            int mv = nt(&e);
            fprintf(mem_fp, "  %%t%d = and i64 %%t%d, 4294967295\n", mv, rv);
            rv = mv;
        }
        fprintf(mem_fp, "  %%t%d = insertvalue { i64, i64 } poison, i64 %%t%d, 0\n", r0, ez);
        fprintf(mem_fp, "  %%t%d = insertvalue { i64, i64 } %%t%d, i64 %%t%d, 1\n", r1, r0, rv);
    } else {
        fprintf(mem_fp, "  %%t%d = insertvalue { i64, i64 } poison, i64 %%t%d, 0\n", r0, ez);
        fprintf(mem_fp, "  %%t%d = insertvalue { i64, i64 } %%t%d, i64 0, 1\n", r1, r0);
    }
    fprintf(mem_fp, "  ret { i64, i64 } %%t%d\n}\n", r1);
    fclose(mem_fp);

    if (e.failed) {
        if (!quiet)
            fprintf(stderr, "t3_lift: ERROR: %s\n", e.err);
        free(body_buf);
        return false;
    }

    if (!ll_path) {
        free(body_buf);
        return true;
    }

    FILE *out = fopen(ll_path, "w");
    if (!out) { perror("fopen .ll"); free(body_buf); return false; }

    fprintf(out, "; Generated by HVDBT Tier-3 LLVM 23 Lifter (t3_lift)\n");
    fprintf(out, "; head_rip=0x%" PRIx64 " insns=%d exits=%d ptr_iv=0x%x ptr_base=0x%x\n",
            lr->head_rip, lr->count, lr->exit_cnt, lr->ptr_iv_mask, lr->ptr_base_mask);
    fprintf(out, "target datalayout = \"e-m:o-p270:32:32-p271:32:32-p272:64:64-i64:64-i128:128-n32:64-S128-Fn32\"\n");
    fprintf(out, "target triple = \"arm64-apple-macosx14.0.0\"\n\n");

    const char *it[4] = { "i8", "i16", "i32", "i64" };
    if (e.need_ctpop8 || e.need_ctpop[0]) fprintf(out, "declare i8 @llvm.ctpop.i8(i8)\n");
    for (int s = 1; s < 4; s++) if (e.need_ctpop[s]) fprintf(out, "declare %s @llvm.ctpop.%s(%s)\n", it[s], it[s], it[s]);
    for (int s = 0; s < 4; s++) {
        if (e.need_uadd[s])  fprintf(out, "declare {%s, i1} @llvm.uadd.with.overflow.%s(%s, %s)\n", it[s], it[s], it[s], it[s]);
        if (e.need_sadd[s])  fprintf(out, "declare {%s, i1} @llvm.sadd.with.overflow.%s(%s, %s)\n", it[s], it[s], it[s], it[s]);
        if (e.need_usub[s])  fprintf(out, "declare {%s, i1} @llvm.usub.with.overflow.%s(%s, %s)\n", it[s], it[s], it[s], it[s]);
        if (e.need_ssub[s])  fprintf(out, "declare {%s, i1} @llvm.ssub.with.overflow.%s(%s, %s)\n", it[s], it[s], it[s], it[s]);
        if (e.need_smul[s])  fprintf(out, "declare {%s, i1} @llvm.smul.with.overflow.%s(%s, %s)\n", it[s], it[s], it[s], it[s]);
        if (e.need_fshl[s])  fprintf(out, "declare %s @llvm.fshl.%s(%s, %s, %s)\n", it[s], it[s], it[s], it[s], it[s]);
        if (e.need_fshr[s])  fprintf(out, "declare %s @llvm.fshr.%s(%s, %s, %s)\n", it[s], it[s], it[s], it[s], it[s]);
        if (e.need_bswap[s]) fprintf(out, "declare %s @llvm.bswap.%s(%s)\n", it[s], it[s], it[s]);
        if (e.need_cttz[s])  fprintf(out, "declare %s @llvm.cttz.%s(%s, i1 immarg)\n", it[s], it[s], it[s]);
        if (e.need_ctlz[s])  fprintf(out, "declare %s @llvm.ctlz.%s(%s, i1 immarg)\n", it[s], it[s], it[s]);
    }
    if (e.need_fma_f32)    fprintf(out, "declare float @llvm.fma.f32(float, float, float)\n");
    if (e.need_fma_f64)    fprintf(out, "declare double @llvm.fma.f64(double, double, double)\n");
    if (e.need_fma_v4f32)  fprintf(out, "declare <4 x float> @llvm.fma.v4f32(<4 x float>, <4 x float>, <4 x float>)\n");
    if (e.need_fma_v2f64)  fprintf(out, "declare <2 x double> @llvm.fma.v2f64(<2 x double>, <2 x double>, <2 x double>)\n");
    if (e.need_fma_v8f32)  fprintf(out, "declare <8 x float> @llvm.fma.v8f32(<8 x float>, <8 x float>, <8 x float>)\n");
    if (e.need_fma_v4f64)  fprintf(out, "declare <4 x double> @llvm.fma.v4f64(<4 x double>, <4 x double>, <4 x double>)\n");
    if (e.need_sqrt_f32)   fprintf(out, "declare float @llvm.sqrt.f32(float)\n");
    if (e.need_sqrt_f64)   fprintf(out, "declare double @llvm.sqrt.f64(double)\n");
    if (e.need_sqrt_v4f32) fprintf(out, "declare <4 x float> @llvm.sqrt.v4f32(<4 x float>)\n");
    if (e.need_sqrt_v2f64) fprintf(out, "declare <2 x double> @llvm.sqrt.v2f64(<2 x double>)\n");
    if (e.need_sqrt_v8f32) fprintf(out, "declare <8 x float> @llvm.sqrt.v8f32(<8 x float>)\n");
    if (e.need_sqrt_v4f64) fprintf(out, "declare <4 x double> @llvm.sqrt.v4f64(<4 x double>)\n");

    fprintf(out, "\n%s\n", body_buf);
    fprintf(out, "attributes #0 = { nounwind \"no-builtins\" \"frame-pointer\"=\"none\" }\n");
    fclose(out);
    free(body_buf);
    return true;
}

static bool write_meta_json(const LoopRegion *lr, const char *meta_path) {
    uint8_t page[4096];
    if (!img_read_page(lr->page_va, page)) return false;

    FILE *f = fopen(meta_path, "w");
    if (!f) { perror("fopen .meta.json"); return false; }

    fprintf(f, "{\n");
    fprintf(f, "  \"head_rip\": %" PRIu64 ",\n", lr->head_rip);
    fprintf(f, "  \"page_va\": %" PRIu64 ",\n", lr->page_va);
    fprintf(f, "  \"page_offset\": %u,\n", (unsigned)(lr->head_rip & 0xFFFULL));
    fprintf(f, "  \"min_off\": %u,\n", (unsigned)lr->min_off);
    fprintf(f, "  \"span_bytes\": %u,\n", (unsigned)lr->span_bytes);
    fprintf(f, "  \"x86_insn_count\": %d,\n", lr->count);
    fprintf(f, "  \"gpr_read_mask\": %u,\n", (unsigned)lr->gpr_read_mask);
    fprintf(f, "  \"gpr_write_mask\": %u,\n", (unsigned)lr->gpr_write_mask);
    fprintf(f, "  \"gpr_live_in_mask\": %u,\n", (unsigned)lr->gpr_live_in_mask);
    fprintf(f, "  \"xmm_read_mask\": %u,\n", (unsigned)lr->xmm_read_mask);
    fprintf(f, "  \"xmm_write_mask\": %u,\n", (unsigned)lr->xmm_write_mask);
    fprintf(f, "  \"xmm_live_in_mask\": %u,\n", (unsigned)lr->xmm_live_in_mask);
    fprintf(f, "  \"vex128_xmm_write_mask\": %u,\n", (unsigned)lr->vex128_xmm_write_mask);
    fprintf(f, "  \"ymm256_read_mask\": %u,\n", (unsigned)lr->ymm256_read_mask);
    fprintf(f, "  \"ymm256_write_mask\": %u,\n", (unsigned)lr->ymm256_write_mask);
    fprintf(f, "  \"ymm256_live_in_mask\": %u,\n", (unsigned)lr->ymm256_live_in_mask);
    fprintf(f, "  \"reg_args\": [");
    for (int i = 0; i < lr->n_reg_args; i++) fprintf(f, "%s%d", i ? ", " : "", lr->reg_args[i]);
    fprintf(f, "],\n");
    fprintf(f, "  \"vec_args\": [");
    for (int i = 0; i < lr->n_vec_args; i++) {
        const char *ks = (lr->vec_args[i].kind == 1) ? "f64" : ((lr->vec_args[i].kind == 2) ? "f32" : "v16i8");
        fprintf(f, "%s{\"reg\": %u, \"half\": %u, \"kind\": \"%s\"}",
                i ? ", " : "", (unsigned)lr->vec_args[i].reg, (unsigned)lr->vec_args[i].half, ks);
    }
    fprintf(f, "],\n");
    fprintf(f, "  \"ret_gpr\": %d,\n", lr->ret_gpr);
    fprintf(f, "  \"pass_ctx_ymm_hi\": %s,\n", lr->pass_ctx_ymm_hi ? "true" : "false");
    fprintf(f, "  \"ptr_iv_mask\": %u,\n", (unsigned)lr->ptr_iv_mask);
    fprintf(f, "  \"ptr_base_mask\": %u,\n", (unsigned)lr->ptr_base_mask);
    fprintf(f, "  \"uses_vex\": %s,\n", lr->uses_vex ? "true" : "false");
    fprintf(f, "  \"first_avx_at_head\": %s,\n", lr->first_avx_at_head ? "true" : "false");
    fprintf(f, "  \"has_mem_ops\": %s,\n", lr->has_mem_ops ? "true" : "false");
    fprintf(f, "  \"has_internal_jmp\": %s,\n", lr->has_internal_jmp ? "true" : "false");
    fprintf(f, "  \"single_bb\": %s,\n", lr->single_bb ? "true" : "false");
    fprintf(f, "  \"has_inner_backedge\": %s,\n", lr->has_inner_backedge ? "true" : "false");
    fprintf(f, "  \"flags_live_in\": %s,\n", lr->flags_live_in ? "true" : "false");
    fprintf(f, "  \"flags_modified\": %s,\n", lr->flags_modified ? "true" : "false");
    fprintf(f, "  \"compat\": %s,\n", lr->compat ? "true" : "false");
    fprintf(f, "  \"legacy32\": %s,\n", lr->legacy32 ? "true" : "false");
    fprintf(f, "  \"exits\": [");
    for (int i = 0; i < lr->exit_cnt; i++)
        fprintf(f, "%s%" PRIu64, i ? ", " : "", lr->exits[i]);
    fprintf(f, "],\n");
    fprintf(f, "  \"latch_exit_id\": %d,\n", lr->latch_exit_id);
    fprintf(f, "  \"has_mem_writes\": %s,\n", lr->has_mem_writes ? "true" : "false");
    fprintf(f, "  \"has_vzeroupper_uncond\": %s,\n", lr->has_vzeroupper_uncond ? "true" : "false");
    fprintf(f, "  \"has_vzeroupper_cond\": %s,\n", lr->has_vzeroupper_cond ? "true" : "false");
    fprintf(f, "  \"nested_inner_ok\": %s,\n", lr->nested_inner_ok ? "true" : "false");
    fprintf(f, "  \"deopt_ro\": %s,\n", lr->deopt_ro ? "true" : "false");
    fprintf(f, "  \"chunk_ok\": %s,\n", lr->chunk_ok ? "true" : "false");
    fprintf(f, "  \"counter_reg\": %d,\n", lr->counter_reg);
    fprintf(f, "  \"counter_kind\": %d,\n", lr->counter_kind);
    fprintf(f, "  \"first_mem_at_head\": %s,\n", lr->first_mem_at_head ? "true" : "false");
    fprintf(f, "  \"streams\": [");
    for (int k = 0; k < lr->stream_cnt; k++) {
        fprintf(f, "%s{\"base_reg\": %d, \"stride\": %" PRId64 ", \"min_disp\": %" PRId64 ", \"max_end\": %" PRId64 ", \"is_write\": %s}",
                k ? ", " : "", lr->streams[k].base_reg, lr->streams[k].stride,
                lr->streams[k].min_disp, lr->streams[k].max_end,
                lr->streams[k].is_write ? "true" : "false");
    }
    fprintf(f, "],\n");
    fprintf(f, "  \"fixed_mem_ok\": %s,\n", lr->fixed_mem_ok ? "true" : "false");
    fprintf(f, "  \"guarded_mem_ok\": %s,\n", lr->guarded_mem_ok ? "true" : "false");
    fprintf(f, "  \"fixed_probes\": [");
    for (int k = 0; k < lr->fixed_probe_cnt; k++) {
        fprintf(f, "%s{\"base_reg\": %d, \"min_disp\": %" PRId64 ", \"max_end\": %" PRId64 ", \"is_write\": %s}",
                k ? ", " : "", lr->fixed_probes[k].base_reg,
                lr->fixed_probes[k].min_disp, lr->fixed_probes[k].max_end,
                lr->fixed_probes[k].is_write ? "true" : "false");
    }
    fprintf(f, "],\n");
    fprintf(f, "  \"page_hex\": \"");
    for (int i = 0; i < 4096; i++) fprintf(f, "%02x", page[i]);
    fprintf(f, "\"\n}\n");
    fclose(f);
    return true;
}

// ---- Automatic Hot-Loop Scanner for Windows PE32 / PE32+ (--scan-pe) ----
typedef struct {
    uint64_t head_rip;
    int score;
    int insn_count;
    bool chunk_ok;
    bool seed_hit;
} ScanCandidate;

typedef struct {
    uint64_t *keys;
    size_t cap;
    size_t count;
} U64Set;

static void u64set_init(U64Set *s, size_t init_cap) {
    size_t cap = 64;
    while (cap < init_cap) cap <<= 1;
    s->keys = (uint64_t *)calloc(cap, sizeof(uint64_t));
    s->cap = s->keys ? cap : 0;
    s->count = 0;
}

static void u64set_free(U64Set *s) {
    free(s->keys);
    s->keys = NULL;
    s->cap = s->count = 0;
}

static void u64set_add(U64Set *s, uint64_t k) {
    if (k == 0) k = 1;
    if (!s->cap) u64set_init(s, 256);
    if (!s->keys) return;
    if ((s->count + 1) * 10 >= s->cap * 7) {
        size_t ncap = s->cap * 2;
        uint64_t *nk = (uint64_t *)calloc(ncap, sizeof(uint64_t));
        if (!nk) return;
        size_t nmask = ncap - 1;
        for (size_t i = 0; i < s->cap; i++) {
            uint64_t ok = s->keys[i];
            if (!ok) continue;
            size_t h = (size_t)((ok ^ (ok >> 33)) * 0xff51afd7ed558ccdULL) & nmask;
            while (nk[h]) h = (h + 1) & nmask;
            nk[h] = ok;
        }
        free(s->keys);
        s->keys = nk;
        s->cap = ncap;
    }
    size_t mask = s->cap - 1;
    size_t h = (size_t)((k ^ (k >> 33)) * 0xff51afd7ed558ccdULL) & mask;
    while (s->keys[h]) {
        if (s->keys[h] == k) return;
        h = (h + 1) & mask;
    }
    s->keys[h] = k;
    s->count++;
}

static bool u64set_has(const U64Set *s, uint64_t k) {
    if (!s->keys || s->count == 0) return false;
    if (k == 0) k = 1;
    size_t mask = s->cap - 1;
    size_t h = (size_t)((k ^ (k >> 33)) * 0xff51afd7ed558ccdULL) & mask;
    while (s->keys[h]) {
        if (s->keys[h] == k) return true;
        h = (h + 1) & mask;
    }
    return false;
}

static uint64_t seed_loop_key(uint64_t ph, uint16_t off) {
    uint64_t k = ph ^ ((uint64_t)off * 0x9e3779b97f4a7c15ULL);
    return k ? k : 1;
}

typedef struct {
    U64Set t2_loops;
    U64Set t2_pages;
    U64Set t1_pages;
    bool active;
} SeedHints;

static void seed_hints_load(SeedHints *sh, const char *path) {
    memset(sh, 0, sizeof(*sh));
    if (!path || !path[0]) return;
    FILE *f = fopen(path, "r");
    if (!f) return;
    char line[128];
    while (fgets(line, sizeof line, f)) {
        unsigned long long ph = 0;
        unsigned int off = 0;
        if (line[0] == 'L' && sscanf(line + 1, " %llx %x", &ph, &off) == 2) {
            u64set_add(&sh->t2_loops, seed_loop_key((uint64_t)ph, (uint16_t)(off & 0xFFFU)));
            u64set_add(&sh->t2_pages, (uint64_t)ph);
            sh->active = true;
        } else if (line[0] == 'H' && sscanf(line + 1, " %llx", &ph) == 1) {
            u64set_add(&sh->t2_pages, (uint64_t)ph);
            sh->active = true;
        } else if (line[0] == 'P' && sscanf(line + 1, " %llx", &ph) == 1) {
            u64set_add(&sh->t1_pages, (uint64_t)ph);
            sh->active = true;
        }
    }
    fclose(f);
}

static void seed_hints_free(SeedHints *sh) {
    u64set_free(&sh->t2_loops);
    u64set_free(&sh->t2_pages);
    u64set_free(&sh->t1_pages);
    sh->active = false;
}

static int cmp_scan_cand(const void *a, const void *b) {
    const ScanCandidate *ca = (const ScanCandidate *)a;
    const ScanCandidate *cb = (const ScanCandidate *)b;
    if (ca->score != cb->score) return (cb->score > ca->score) ? 1 : -1;
    return (ca->head_rip < cb->head_rip) ? -1 : (ca->head_rip > cb->head_rip) ? 1 : 0;
}

static bool page_is_all_zero(const uint8_t pg[4096]) {
    for (int i = 0; i < 4096; i++)
        if (pg[i] != 0) return false;
    return true;
}

static bool loop_has_real_work(const LoopRegion *lr) {
    for (int i = 0; i < lr->count; i++) {
        switch (lr->list[i].op) {
            case OP_ALU: case OP_IMUL: case OP_MUL: case OP_SHIFT: case OP_SHD:
            case OP_SSE: case OP_EXT: case OP_INCDEC: case OP_MOV: case OP_MOVZX:
            case OP_MOVSX: case OP_CMOV: case OP_LEA: case OP_POPCNT:
            case OP_TZCNT: case OP_LZCNT: case OP_BSWAP: case OP_BSF: case OP_BSR:
            case OP_NEG: case OP_NOT: case OP_XCHG: case OP_SETCC: case OP_BT:
                return true;
            default:
                break;
        }
    }
    return false;
}

static void json_write_escaped(FILE *f, const char *s) {
    fputc('"', f);
    for (const char *p = s; *p; p++) {
        if (*p == '"' || *p == '\\') { fputc('\\', f); fputc(*p, f); }
        else if (*p == '\n') fputs("\\n", f);
        else if (*p == '\r') fputs("\\r", f);
        else if (*p == '\t') fputs("\\t", f);
        else fputc(*p, f);
    }
    fputc('"', f);
}

static bool loop_has_reloc_overlap(const LoopRegion *lr) {
    if (!g_img.pe_filter_reloc_pages || g_img.reloc_range_cnt == 0) return false;
    for (int i = 0; i < lr->count; i++) {
        if (img_range_has_reloc(lr->list[i].rip, lr->list[i].next))
            return true;
    }
    return false;
}

static bool scan_pe_and_lift(const char *pe_path, const char *out_dir, const char *out_manifest,
                             int max_loops, bool legacy32, const char *seed_pages_path) {
    ensure_zydis();
    mkdir(out_dir, 0755);

    SeedHints seeds;
    seed_hints_load(&seeds, seed_pages_path);

    // Collect unique 4KB executable page VAs across all executable PE sections
    size_t page_cap = 256, page_cnt = 0;
    uint64_t *exec_pages = (uint64_t *)malloc(page_cap * sizeof(uint64_t));
    if (!exec_pages) return false;

    for (int s = 0; s < g_img.seg_cnt; s++) {
        const Segment *seg = &g_img.segs[s];
        if (!seg->is_exec || seg->filesize == 0) continue;
        uint64_t p_start = seg->vmaddr & ~0xFFFULL;
        uint64_t p_end = (seg->vmaddr + seg->filesize + 0xFFFULL) & ~0xFFFULL;
        for (uint64_t pv = p_start; pv < p_end; pv += 4096ULL) {
            if (page_cnt == page_cap) {
                page_cap *= 2;
                uint64_t *np = (uint64_t *)realloc(exec_pages, page_cap * sizeof(uint64_t));
                if (!np) { free(exec_pages); return false; }
                exec_pages = np;
            }
            exec_pages[page_cnt++] = pv;
        }
    }
    if (page_cnt > 1) {
        qsort(exec_pages, page_cnt, sizeof(uint64_t), cmp_u64);
        size_t w = 1;
        for (size_t i = 1; i < page_cnt; i++) {
            if (exec_pages[i] != exec_pages[w - 1])
                exec_pages[w++] = exec_pages[i];
        }
        page_cnt = w;
    }

    size_t cand_cap = 128, cand_cnt = 0;
    ScanCandidate *cands = (ScanCandidate *)malloc(cand_cap * sizeof(ScanCandidate));
    if (!cands) { free(exec_pages); return false; }

    size_t scanned_pages = 0, skipped_reloc_pages = 0, raw_candidates = 0;
    size_t seed_pages_matched = 0, cold_pages_decoded = 0;
    RejectStats rej;
    memset(&rej, 0, sizeof rej);
    const size_t cold_page_cap = (seeds.active && page_cnt > 512) ? 192 : (page_cnt > 2048 ? 1024 : page_cnt);
    ZydisDecoder *zdec = tr_compat ? &g_zdec32 : &g_zdec64;
    bool forbid_abs = g_img.pe_filter_reloc_pages;
    uint8_t pg[4096];

    for (size_t pi = 0; pi < page_cnt; pi++) {
        uint64_t page_va = exec_pages[pi];
        if (!img_read_page(page_va, pg) || page_is_all_zero(pg))
            continue;
        uint64_t ph = seeds.active ? aot_hash_page(pg) : 0ULL;
        bool is_seed_t2 = seeds.active && u64set_has(&seeds.t2_pages, ph);
        bool is_seed_t1 = !is_seed_t2 && seeds.active && u64set_has(&seeds.t1_pages, ph);
        if (is_seed_t2 || is_seed_t1) {
            seed_pages_matched++;
        } else {
            if (cold_pages_decoded >= cold_page_cap)
                continue;
            cold_pages_decoded++;
        }
        scanned_pages++;

        uint8_t tried_head[4096];
        memset(tried_head, 0, sizeof tried_head);

        size_t off = 0;
        while (off < 4096) {
            if (pg[off] == 0xCC) { off++; continue; }
            if (pg[off] == 0x00 && off + 1 < 4096 && pg[off + 1] == 0x00) {
                while (off < 4096 && pg[off] == 0x00) off++;
                continue;
            }
            ZydisDecodedInstruction zi;
            ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT];
            ZyanStatus st = ZydisDecoderDecodeFull(zdec, pg + off, (ZyanUSize)(4096 - off), &zi, ops);
            if (!ZYAN_SUCCESS(st) || zi.length == 0) {
                off++;
                continue;
            }
            uint64_t cur_va = page_va + (uint64_t)off;
            if ((zi.meta.category == ZYDIS_CATEGORY_COND_BR || zi.meta.category == ZYDIS_CATEGORY_UNCOND_BR) &&
                zi.operand_count_visible >= 1 &&
                ops[0].type == ZYDIS_OPERAND_TYPE_IMMEDIATE &&
                ops[0].imm.is_relative) {
                ZyanU64 tgt = 0;
                if (ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(&zi, &ops[0], cur_va, &tgt))) {
                    if (tr_compat) tgt &= 0xFFFFFFFFULL;
                    if (tgt >= page_va && tgt < cur_va && (cur_va - tgt) <= 4096ULL) {
                        uint16_t h_off = (uint16_t)(tgt - page_va);
                        if (!tried_head[h_off] && pg[h_off] != 0xCC) {
                            tried_head[h_off] = 1;
                            raw_candidates++;
                            LoopRegion lr;
                            RejectKind rk = REJECT_NONE;
                            if (!decode_loop_region_ex(tgt, &lr, true, &rk)) {
                                rej.counts[rk != REJECT_NONE ? rk : REJECT_NO_BACKEDGE]++;
                            } else if (lr.count < 3) {
                                rej.counts[REJECT_NO_BACKEDGE]++;
                            } else if (lr.count > 600) {
                                rej.counts[REJECT_TOO_BIG]++;
                            } else if (lr.exit_cnt == 0 || find_insn_by_rip(lr.list, lr.count, cur_va) < 0) {
                                rej.counts[REJECT_NO_BACKEDGE]++;
                            } else if (!loop_has_real_work(&lr)) {
                                rej.counts[REJECT_NO_REAL_WORK]++;
                            } else if (loop_has_reloc_overlap(&lr)) {
                                rej.counts[REJECT_RELOC_OVERLAP]++;
                            } else {
                                analyze_loop(&lr, legacy32);
                                bool has_uncond_call = false;
                                if (lr.has_cold_call) {
                                    // Unconditional CALL sets deopt_ro/chunk_ok/fixed/guarded all false when mem, or check explicitly
                                    for (int k = 0; k < lr.count; k++)
                                        if (lr.list[k].op == OP_CALL && lr.exit_id[k] < 0) has_uncond_call = true;
                                }
                                if (lr.has_inner_backedge && !lr.nested_inner_ok) {
                                    rej.counts[REJECT_INNER_BACKEDGE]++;
                                } else if (lr.has_mem_ops && !lr.chunk_ok && !lr.fixed_mem_ok && !lr.guarded_mem_ok && !lr.deopt_ro) {
                                    rej.counts[REJECT_UNSAFE_MEM]++;
                                } else if ((lr.gpr_write_mask | lr.xmm_write_mask | lr.ymm256_write_mask) == 0) {
                                    rej.counts[REJECT_NO_REG_WRITE]++;
                                } else if (has_uncond_call || !emit_llvm_ir(&lr, NULL, true, forbid_abs)) {
                                    bool is_call = has_uncond_call;
                                    for (int k = 0; k < lr.count && !is_call; k++)
                                        if (lr.list[k].op == OP_CALL || lr.list[k].op == OP_RET || lr.list[k].op == OP_SYSCALL)
                                            is_call = true;
                                    rej.counts[is_call ? REJECT_CALL_RET : REJECT_UNSUPPORTED_OP]++;
                                } else {
                                    bool exact_t2_loop = seeds.active && u64set_has(&seeds.t2_loops, seed_loop_key(ph, h_off));
                                    bool seed_hit = exact_t2_loop || is_seed_t2 || is_seed_t1;
                                    bool has_vec = (lr.xmm_read_mask | lr.xmm_write_mask | lr.ymm256_read_mask | lr.ymm256_write_mask) != 0;
                                    int sc = (exact_t2_loop ? 5000 : (is_seed_t2 ? 2000 : (is_seed_t1 ? 500 : 0))) +
                                             (lr.count < 10 && !has_vec ? -400 : 0) +
                                             (lr.chunk_ok ? 250 : 0) +
                                             (lr.deopt_ro && lr.count >= 12 ? 180 : 0) +
                                             (lr.guarded_mem_ok ? 100 : 0) +
                                             (has_vec ? 150 : 0) +
                                             (!lr.single_bb ? 80 : 0) +
                                             (lr.nested_inner_ok ? 80 : 0) +
                                             (lr.count < 128 ? lr.count * 3 : 384);
                                    if (cand_cnt == cand_cap) {
                                        cand_cap *= 2;
                                        ScanCandidate *nc = (ScanCandidate *)realloc(cands, cand_cap * sizeof(ScanCandidate));
                                        if (!nc) break;
                                        cands = nc;
                                    }
                                    cands[cand_cnt++] = (ScanCandidate){
                                        .head_rip = lr.head_rip,
                                        .score = sc,
                                        .insn_count = lr.count,
                                        .chunk_ok = lr.chunk_ok,
                                        .seed_hit = seed_hit,
                                    };
                                }
                            }
                        }
                    }
                }
            }
            off += zi.length;
        }
    }

    if (cand_cnt > 1)
        qsort(cands, cand_cnt, sizeof(ScanCandidate), cmp_scan_cand);

    size_t limit = (max_loops > 0 && (size_t)max_loops < cand_cnt) ? (size_t)max_loops : cand_cnt;

    FILE *mf = fopen(out_manifest, "w");
    if (!mf) {
        perror("fopen manifest");
        free(cands);
        free(exec_pages);
        return false;
    }

    fprintf(mf, "{\n");
    fprintf(mf, "  \"pe\": "); json_write_escaped(mf, pe_path); fprintf(mf, ",\n");
    fprintf(mf, "  \"is_pe64\": %s,\n", g_img.is_pe64 ? "true" : "false");
    fprintf(mf, "  \"compat\": %s,\n", tr_compat ? "true" : "false");
    fprintf(mf, "  \"legacy32\": %s,\n", legacy32 ? "true" : "false");
    fprintf(mf, "  \"dynamic_base\": %s,\n", g_img.pe_dynamic_base ? "true" : "false");
    fprintf(mf, "  \"filter_reloc_pages\": %s,\n", g_img.pe_filter_reloc_pages ? "true" : "false");
    fprintf(mf, "  \"image_base\": %" PRIu64 ",\n", g_img.pe_image_base);
    fprintf(mf, "  \"scanned_pages\": %zu,\n", scanned_pages);
    fprintf(mf, "  \"seed_pages_matched\": %zu,\n", seed_pages_matched);
    fprintf(mf, "  \"skipped_reloc_pages\": %zu,\n", skipped_reloc_pages);
    fprintf(mf, "  \"skipped_reloc_loops\": %zu,\n", rej.counts[REJECT_RELOC_OVERLAP]);
    fprintf(mf, "  \"candidates_found\": %zu,\n", cand_cnt);
    fprintf(mf, "  \"reject_stats\": {\n");
    for (int r = 1; r < REJECT_KIND_COUNT; r++) {
        fprintf(mf, "    \"%s\": %zu%s\n", reject_kind_name((RejectKind)r), rej.counts[r],
                (r + 1 < REJECT_KIND_COUNT) ? "," : "");
    }
    fprintf(mf, "  },\n");
    fprintf(mf, "  \"loops\": [\n");

    size_t lifted = 0, lifted_seed_hits = 0;
    for (size_t i = 0; i < limit; i++) {
        LoopRegion lr;
        if (!decode_loop_region(cands[i].head_rip, &lr, true))
            continue;
        analyze_loop(&lr, legacy32);
        char ll_path[1024], meta_path[1024];
        snprintf(ll_path, sizeof ll_path, "%s/loop_%zu_%" PRIx64 ".ll", out_dir, lifted, lr.head_rip);
        snprintf(meta_path, sizeof meta_path, "%s/loop_%zu_%" PRIx64 ".meta.json", out_dir, lifted, lr.head_rip);
        if (!emit_llvm_ir(&lr, ll_path, true, forbid_abs))
            continue;
        if (!write_meta_json(&lr, meta_path))
            continue;
        if (cands[i].seed_hit) lifted_seed_hits++;
        if (lifted > 0) fprintf(mf, ",\n");
        fprintf(mf, "    {\"head_rip\": %" PRIu64 ", \"page_va\": %" PRIu64 ", \"page_offset\": %u, "
                    "\"x86_insn_count\": %d, \"chunk_ok\": %s, \"compat\": %s, \"legacy32\": %s, "
                    "\"seed_hit\": %s, \"score\": %d, \"ll\": ",
                lr.head_rip, lr.page_va, (unsigned)(lr.head_rip & 0xFFFULL),
                lr.count, lr.chunk_ok ? "true" : "false",
                lr.compat ? "true" : "false", lr.legacy32 ? "true" : "false",
                cands[i].seed_hit ? "true" : "false",
                cands[i].score);
        json_write_escaped(mf, ll_path);
        fprintf(mf, ", \"meta\": ");
        json_write_escaped(mf, meta_path);
        fprintf(mf, "}");
        lifted++;
    }
    fprintf(mf, "\n  ],\n");
    fprintf(mf, "  \"lifted_seed_hits\": %zu,\n", lifted_seed_hits);
    fprintf(mf, "  \"lifted_count\": %zu\n", lifted);
    fprintf(mf, "}\n");
    fclose(mf);

    fprintf(stderr,
            "[t3_lift] scan_pe=%s arch=%s mode=%s dyn_base=%d scanned_pages=%zu seed_pages=%zu raw_cand=%zu liftable=%zu lifted=%zu (seed_hits=%zu) reject={reloc_overlap:%zu inner_backedge:%zu unsafe_mem:%zu call_ret:%zu too_big:%zu unsupported_op:%zu no_backedge:%zu no_reg_write:%zu}\n",
            pe_path, g_img.is_pe64 ? "pe32+" : "pe32",
            legacy32 ? "legacy32" : (tr_compat ? "compat32" : "x64"),
            g_img.pe_dynamic_base ? 1 : 0,
            scanned_pages, seed_pages_matched, raw_candidates, cand_cnt, lifted, lifted_seed_hits,
            rej.counts[REJECT_RELOC_OVERLAP], rej.counts[REJECT_INNER_BACKEDGE], rej.counts[REJECT_UNSAFE_MEM],
            rej.counts[REJECT_CALL_RET], rej.counts[REJECT_TOO_BIG], rej.counts[REJECT_UNSUPPORTED_OP],
            rej.counts[REJECT_NO_BACKEDGE], rej.counts[REJECT_NO_REG_WRITE]);

    seed_hints_free(&seeds);
    free(cands);
    free(exec_pages);
    return true;
}

static void usage(void) {
    fprintf(stderr,
            "Usage:\n"
            "  t3_lift --image <macho> [--sym <name> | --rip <hex>] --out-ll <file.ll> --out-meta <file.json>\n"
            "  t3_lift --raw <bin> --base <hex> --rip <hex> [--compat | --legacy32] --out-ll <file.ll> --out-meta <file.json>\n"
            "  t3_lift --pe <file> --rip <hex> [--compat | --legacy32] [--allow-reloc-pages] --out-ll <file.ll> --out-meta <file.json>\n"
            "  t3_lift --pe <file> --scan-pe [--compat | --legacy32] [--allow-reloc-pages] --max-loops <N> --out-dir <dir> --out-manifest <json>\n");
}

static bool is_core_windows_sys_dll_path(const char *path) {
    if (!path || !path[0]) return false;
    // Check directory path components (System32 / SysWOW64 / WinSxS)
    char lower[1024];
    size_t n = 0;
    for (const char *p = path; *p && n + 1 < sizeof lower; p++) {
        char c = *p;
        if (c == '\\') c = '/';
        else if (c >= 'A' && c <= 'Z') c = (char)(c - 'A' + 'a');
        lower[n++] = c;
    }
    lower[n] = '\0';
    if (strstr(lower, "/windows/system32/") || strstr(lower, "/windows/syswow64/") ||
        strstr(lower, "/windows/winsxs/")) {
        return true;
    }
    const char *base = strrchr(lower, '/');
    base = base ? base + 1 : lower;
    static const char *const k_sys_dlls[] = {
        "ntdll.dll", "kernel32.dll", "kernelbase.dll", "user32.dll",
        "gdi32.dll", "gdi32full.dll", "win32u.dll", "ole32.dll",
        "oleaut32.dll", "ucrtbase.dll", "msvcrt.dll", "advapi32.dll",
        "combase.dll", "sechost.dll", "rpcrt4.dll", "bcrypt.dll",
        "bcryptprimitives.dll", "crypt32.dll", "shell32.dll", "shlwapi.dll",
        "shcore.dll", "ws2_32.dll", "imm32.dll", "setupapi.dll",
        "cfgmgr32.dll", "wintrust.dll", "clbcatq.dll", "powrprof.dll",
        "profapi.dll", "uxtheme.dll", "dwmapi.dll", "comctl32.dll",
    };
    for (size_t i = 0; i < sizeof(k_sys_dlls) / sizeof(k_sys_dlls[0]); i++) {
        if (strcmp(base, k_sys_dlls[i]) == 0)
            return true;
    }
    return false;
}

static bool write_empty_scan_manifest(const char *pe_path, const char *out_dir,
                                      const char *out_manifest, const char *reason,
                                      bool legacy32) {
    mkdir(out_dir, 0755);
    FILE *mf = fopen(out_manifest, "w");
    if (!mf) return false;
    fprintf(mf, "{\n");
    fprintf(mf, "  \"pe\": "); json_write_escaped(mf, pe_path); fprintf(mf, ",\n");
    fprintf(mf, "  \"skipped_reason\": "); json_write_escaped(mf, reason); fprintf(mf, ",\n");
    fprintf(mf, "  \"legacy32\": %s,\n", legacy32 ? "true" : "false");
    fprintf(mf, "  \"scanned_pages\": 0,\n");
    fprintf(mf, "  \"skipped_reloc_pages\": 0,\n");
    fprintf(mf, "  \"skipped_reloc_loops\": 0,\n");
    fprintf(mf, "  \"loops\": [],\n");
    fprintf(mf, "  \"lifted_seed_hits\": 0,\n");
    fprintf(mf, "  \"lifted_count\": 0\n");
    fprintf(mf, "}\n");
    fclose(mf);
    return true;
}

int main(int argc, char **argv) {
    const char *img_path = NULL;
    const char *sym_name = NULL;
    const char *out_ll = NULL;
    const char *out_meta = NULL;
    const char *out_dir = NULL;
    const char *out_manifest = NULL;
    const char *seed_pages_path = NULL;
    bool is_raw = false;
    bool is_pe = false;
    bool scan_pe = false;
    bool allow_reloc_pages = false;
    bool allow_system_dll = false;
    bool cli_compat = false;
    bool cli_legacy32 = false;
    int max_loops = 64;
    uint64_t max_pe_bytes = 32ULL << 20; // 32 MiB cap for --scan-pe (excludes giant CUDA/TensorRT DLLs)
    const char *env_max_mb = getenv("LC_HVDBT_T3_MAX_PE_MB");
    if (env_max_mb && env_max_mb[0]) {
        unsigned long long mb = strtoull(env_max_mb, NULL, 0);
        max_pe_bytes = mb ? (mb << 20) : 0ULL;
    }
    const char *env_allow_sys = getenv("LC_HVDBT_T3_ALLOW_SYS_DLL");
    if (env_allow_sys && !strcmp(env_allow_sys, "1")) allow_system_dll = true;
    uint64_t raw_base = 0;
    uint64_t rip = 0;
    bool have_rip = false;

    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--image") && i + 1 < argc) { img_path = argv[++i]; is_raw = false; is_pe = false; }
        else if (!strcmp(argv[i], "--raw") && i + 1 < argc) { img_path = argv[++i]; is_raw = true; is_pe = false; }
        else if (!strcmp(argv[i], "--pe") && i + 1 < argc) { img_path = argv[++i]; is_pe = true; is_raw = false; }
        else if (!strcmp(argv[i], "--scan-pe")) { scan_pe = true; }
        else if (!strcmp(argv[i], "--allow-reloc-pages")) { allow_reloc_pages = true; }
        else if (!strcmp(argv[i], "--allow-system-dll")) { allow_system_dll = true; }
        else if (!strcmp(argv[i], "--max-pe-mb") && i + 1 < argc) {
            unsigned long long mb = strtoull(argv[++i], NULL, 0);
            max_pe_bytes = mb ? (mb << 20) : 0ULL;
        }
        else if (!strcmp(argv[i], "--compat")) { cli_compat = true; }
        else if (!strcmp(argv[i], "--legacy32")) { cli_legacy32 = true; cli_compat = true; }
        else if (!strcmp(argv[i], "--max-loops") && i + 1 < argc) { max_loops = atoi(argv[++i]); }
        else if (!strcmp(argv[i], "--out-dir") && i + 1 < argc) { out_dir = argv[++i]; }
        else if (!strcmp(argv[i], "--out-manifest") && i + 1 < argc) { out_manifest = argv[++i]; }
        else if (!strcmp(argv[i], "--seed-pages") && i + 1 < argc) { seed_pages_path = argv[++i]; }
        else if (!strcmp(argv[i], "--base") && i + 1 < argc) { raw_base = strtoull(argv[++i], NULL, 0); }
        else if (!strcmp(argv[i], "--sym") && i + 1 < argc) { sym_name = argv[++i]; }
        else if (!strcmp(argv[i], "--rip") && i + 1 < argc) { rip = strtoull(argv[++i], NULL, 0); have_rip = true; }
        else if (!strcmp(argv[i], "--out-ll") && i + 1 < argc) { out_ll = argv[++i]; }
        else if (!strcmp(argv[i], "--out-meta") && i + 1 < argc) { out_meta = argv[++i]; }
        else { usage(); return 2; }
    }

    if (!img_path) { usage(); return 2; }

    x86_decode_init();

    if (is_pe) {
        if (scan_pe) {
            if (!out_dir || !out_manifest) { usage(); return 2; }
            if (!allow_system_dll && is_core_windows_sys_dll_path(img_path)) {
                fprintf(stderr, "[t3_lift] skip_pe=%s reason=system_dll\n", img_path);
                return write_empty_scan_manifest(img_path, out_dir, out_manifest, "system_dll", cli_legacy32) ? 0 : 1;
            }
            struct stat pe_st;
            if (max_pe_bytes > 0 && stat(img_path, &pe_st) == 0 && (uint64_t)pe_st.st_size > max_pe_bytes) {
                fprintf(stderr, "[t3_lift] skip_pe=%s reason=oversized_pe size_mb=%llu cap_mb=%llu\n",
                        img_path, (unsigned long long)((uint64_t)pe_st.st_size >> 20),
                        (unsigned long long)(max_pe_bytes >> 20));
                return write_empty_scan_manifest(img_path, out_dir, out_manifest, "oversized_pe", cli_legacy32) ? 0 : 1;
            }
        }
        if (!load_pe_image(img_path, allow_reloc_pages, cli_legacy32))
            return 1;
        // Auto-select 32-bit for PE32 (0x10B), 64-bit for PE32+ (0x20B) unless explicitly specified.
        bool use_compat = g_img.is_pe64 ? false : true;
        bool use_legacy32 = (!g_img.is_pe64 && cli_legacy32);
        if (!g_img.is_pe64 && cli_compat) use_compat = true;
        tr_compat = use_compat;

        if (scan_pe) {
            if (!out_dir || !out_manifest) { usage(); return 2; }
            return scan_pe_and_lift(img_path, out_dir, out_manifest, max_loops, use_legacy32, seed_pages_path) ? 0 : 1;
        }
        if (!out_ll || !out_meta || !have_rip) { usage(); return 2; }
        LoopRegion lr;
        RejectKind rk = REJECT_NONE;
        if (!decode_loop_region_ex(rip, &lr, false, &rk)) {
            fprintf(stderr, "[t3_lift] REJECT head_rip=0x%" PRIx64 " reason=%s\n", rip, reject_kind_name(rk));
            return 1;
        }
        if (loop_has_reloc_overlap(&lr)) {
            fprintf(stderr, "[t3_lift] REJECT head_rip=0x%" PRIx64 " reason=%s\n", rip, reject_kind_name(REJECT_RELOC_OVERLAP));
            return 1;
        }
        analyze_loop(&lr, use_legacy32);
        if (!emit_llvm_ir(&lr, out_ll, false, g_img.pe_filter_reloc_pages)) {
            fprintf(stderr, "[t3_lift] REJECT head_rip=0x%" PRIx64 " reason=%s\n", rip, reject_kind_name(REJECT_UNSUPPORTED_OP));
            return 1;
        }
        if (!write_meta_json(&lr, out_meta))
            return 1;
        fprintf(stderr, "[t3_lift] OK head_rip=0x%" PRIx64 " mode=%s insns=%d exits=%d ptr_iv=0x%x ptr_base=0x%x chunk_ok=%d guarded_mem_ok=%d streams=%d\n",
                lr.head_rip, use_legacy32 ? "legacy32" : (use_compat ? "compat32" : "x64"),
                lr.count, lr.exit_cnt, lr.ptr_iv_mask, lr.ptr_base_mask,
                lr.chunk_ok ? 1 : 0, lr.guarded_mem_ok ? 1 : 0, lr.stream_cnt);
        return 0;
    }

    if (!out_ll || !out_meta || (!have_rip && !sym_name)) {
        usage();
        return 2;
    }

    tr_compat = cli_compat;
    if (!load_guest_image(img_path, is_raw, raw_base))
        return 1;

    uint64_t head_rip = 0;
    if (have_rip) {
        head_rip = rip;
    } else {
        uint64_t fn_addr = 0;
        if (!lookup_symbol(sym_name, &fn_addr)) {
            fprintf(stderr, "t3_lift: symbol '%s' not found in %s\n", sym_name, img_path);
            return 1;
        }
        if (!find_loop_in_function(fn_addr, &head_rip)) {
            fprintf(stderr, "t3_lift: no clean loop found in function '%s' (0x%" PRIx64 ")\n", sym_name, fn_addr);
            return 1;
        }
    }

    LoopRegion lr;
    RejectKind rk = REJECT_NONE;
    if (!decode_loop_region_ex(head_rip, &lr, false, &rk)) {
        fprintf(stderr, "[t3_lift] REJECT head_rip=0x%" PRIx64 " reason=%s\n", head_rip, reject_kind_name(rk));
        return 1;
    }
    analyze_loop(&lr, cli_legacy32);
    if (!emit_llvm_ir(&lr, out_ll, false, false)) {
        fprintf(stderr, "[t3_lift] REJECT head_rip=0x%" PRIx64 " reason=%s\n", head_rip, reject_kind_name(REJECT_UNSUPPORTED_OP));
        return 1;
    }
    if (!write_meta_json(&lr, out_meta))
        return 1;

    fprintf(stderr, "[t3_lift] OK head_rip=0x%" PRIx64 " mode=%s insns=%d exits=%d ptr_iv=0x%x ptr_base=0x%x chunk_ok=%d guarded_mem_ok=%d streams=%d\n",
            lr.head_rip, cli_legacy32 ? "legacy32" : (cli_compat ? "compat32" : "x64"),
            lr.count, lr.exit_cnt, lr.ptr_iv_mask, lr.ptr_base_mask,
            lr.chunk_ok ? 1 : 0, lr.guarded_mem_ok ? 1 : 0, lr.stream_cnt);
    return 0;
}
