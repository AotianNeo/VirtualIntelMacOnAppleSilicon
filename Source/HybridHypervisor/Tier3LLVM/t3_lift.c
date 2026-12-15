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
    uint64_t *reloc_pages;
    size_t reloc_page_cnt;
    size_t reloc_page_cap;
} GuestImage;

static GuestImage g_img;

static int cmp_u64(const void *a, const void *b) {
    uint64_t xa = *(const uint64_t *)a;
    uint64_t xb = *(const uint64_t *)b;
    return (xa < xb) ? -1 : (xa > xb) ? 1 : 0;
}

static void img_mark_reloc_page(uint64_t page_va) {
    page_va &= ~0xFFFULL;
    if (g_img.reloc_page_cnt == g_img.reloc_page_cap) {
        size_t ncap = g_img.reloc_page_cap ? g_img.reloc_page_cap * 2 : 256;
        uint64_t *np = (uint64_t *)realloc(g_img.reloc_pages, ncap * sizeof(uint64_t));
        if (!np) return;
        g_img.reloc_pages = np;
        g_img.reloc_page_cap = ncap;
    }
    g_img.reloc_pages[g_img.reloc_page_cnt++] = page_va;
}

static void img_finalize_reloc_pages(void) {
    if (g_img.reloc_page_cnt <= 1) return;
    qsort(g_img.reloc_pages, g_img.reloc_page_cnt, sizeof(uint64_t), cmp_u64);
    size_t w = 1;
    for (size_t i = 1; i < g_img.reloc_page_cnt; i++) {
        if (g_img.reloc_pages[i] != g_img.reloc_pages[w - 1])
            g_img.reloc_pages[w++] = g_img.reloc_pages[i];
    }
    g_img.reloc_page_cnt = w;
}

static bool img_page_has_reloc(uint64_t page_va) {
    page_va &= ~0xFFFULL;
    size_t lo = 0, hi = g_img.reloc_page_cnt;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (g_img.reloc_pages[mid] < page_va) lo = mid + 1;
        else hi = mid;
    }
    return lo < g_img.reloc_page_cnt && g_img.reloc_pages[lo] == page_va;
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
                        img_mark_reloc_page(image_base + rva);
                        uint64_t span = (rtype == 10) ? 8ULL : (rtype == 3) ? 4ULL : 2ULL;
                        img_mark_reloc_page(image_base + rva + span - 1ULL);
                        if (rtype == 4 && k + 1U < n_ent) k++; // IMAGE_REL_BASED_HIGHADJ extra word
                    }
                    pos += blk_sz;
                }
                img_finalize_reloc_pages();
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
#define T3_MAX_INSNS 256
#define T3_MAX_EXITS 32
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
    uint16_t xmm_read_mask;
    uint16_t xmm_write_mask;
    bool uses_vex;
    bool has_mem_ops;
    bool has_internal_jmp;
    bool single_bb;
    bool has_inner_backedge;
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
} LoopRegion;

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

// Find the first clean single-page loop header starting from a function entry VA.
static bool find_loop_in_function(uint64_t fn_rip, uint64_t *out_head_rip) {
    uint64_t page = fn_rip & ~0xFFFULL;
    uint64_t page_end = page + 4096ULL;
    Insn seq[512];
    int cnt = 0;
    uint64_t cur = fn_rip;
    while (cur < page_end && cnt < 512) {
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

static bool decode_loop_region(uint64_t head_rip, LoopRegion *lr, bool quiet) {
    memset(lr, 0, sizeof *lr);
    if (tr_compat) head_rip &= 0xFFFFFFFFULL;
    lr->head_rip = head_rip;
    lr->page_va = head_rip & ~0xFFFULL;
    uint64_t page_end = lr->page_va + 4096ULL;

    // Decode linear instruction stream from head_rip until we find the furthest backedge to head_rip.
    Insn raw[T3_MAX_INSNS];
    int raw_cnt = 0;
    uint64_t cur = head_rip;
    int last_backedge = -1;
    while (cur < page_end && raw_cnt < T3_MAX_INSNS) {
        Insn in;
        x86_decode(cur, &in);
        if (in.op == OP_BAD || in.op == OP_UD || in.next <= cur || in.next > page_end)
            break;
        raw[raw_cnt] = in;
        if ((in.op == OP_JCC || in.op == OP_JMP || in.op == OP_JRCXZ) && in.target == head_rip) {
            last_backedge = raw_cnt;
        }
        raw_cnt++;
        // Stop scanning once we hit RET/UD/HLT past a backedge
        if (last_backedge >= 0 && (in.op == OP_RET || in.op == OP_HLT))
            break;
        // Or if we have a clean latch at the end and next instruction is unreachable alignment/epilogue
        if (last_backedge == raw_cnt - 1 && (in.op == OP_JCC || in.op == OP_JMP)) {
            // Check if any forward branch in [0..last_backedge] jumps past raw[last_backedge].next
            bool has_fwd_inside = false;
            for (int k = 0; k < last_backedge; k++) {
                if ((raw[k].op == OP_JCC || raw[k].op == OP_JMP) &&
                    raw[k].target >= raw[last_backedge].next && raw[k].target < page_end) {
                    // Could be an exit or a diamond tail that jumps back to head_rip; scan up to 32 more insns to check
                    has_fwd_inside = true;
                }
            }
            if (!has_fwd_inside)
                break;
        }
        cur = in.next;
        if (last_backedge >= 0 && raw_cnt - last_backedge > 32)
            break;
    }
    if (last_backedge < 0) {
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
        if (in->op == OP_JCC || in->op == OP_JMP || in->op == OP_JRCXZ) {
            int t = find_insn_by_rip(lr->list, lr->count, in->target);
            if (t >= 0) {
                lr->tgt_idx[i] = t;
                lr->is_bb_head[t] = true;
            } else {
                int eid = add_exit(lr, in->target);
                if (eid < 0) return false;
                lr->exit_id[i] = eid;
            }
            if (in->op != OP_JMP) {
                if (i + 1 < lr->count && lr->list[i + 1].rip == in->next) {
                    lr->is_bb_head[i + 1] = true;
                } else {
                    int fid = add_exit(lr, in->next);
                    if (fid < 0) return false;
                    lr->fall_exit_id[i] = fid;
                }
            }
        } else {
            if (i + 1 == lr->count) {
                int fid = add_exit(lr, in->next);
                if (fid < 0) return false;
                lr->fall_exit_id[i] = fid;
            }
        }
    }
    return lr->exit_cnt > 0;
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
            bool op0_rw = false;
            bool op0_ro = false;
            switch (e->mnem) {
                case ZYDIS_MNEMONIC_VFMADD132SS: case ZYDIS_MNEMONIC_VFMADD213SS: case ZYDIS_MNEMONIC_VFMADD231SS:
                case ZYDIS_MNEMONIC_VFMADD132SD: case ZYDIS_MNEMONIC_VFMADD213SD: case ZYDIS_MNEMONIC_VFMADD231SD:
                case ZYDIS_MNEMONIC_VFMADD132PS: case ZYDIS_MNEMONIC_VFMADD213PS: case ZYDIS_MNEMONIC_VFMADD231PS:
                case ZYDIS_MNEMONIC_VFMADD132PD: case ZYDIS_MNEMONIC_VFMADD213PD: case ZYDIS_MNEMONIC_VFMADD231PD:
                case ZYDIS_MNEMONIC_VFMSUB132SS: case ZYDIS_MNEMONIC_VFMSUB213SS: case ZYDIS_MNEMONIC_VFMSUB231SS:
                case ZYDIS_MNEMONIC_VFMSUB132SD: case ZYDIS_MNEMONIC_VFMSUB213SD: case ZYDIS_MNEMONIC_VFMSUB231SD:
                case ZYDIS_MNEMONIC_VFNMADD132SS: case ZYDIS_MNEMONIC_VFNMADD213SS: case ZYDIS_MNEMONIC_VFNMADD231SS:
                case ZYDIS_MNEMONIC_VFNMADD132SD: case ZYDIS_MNEMONIC_VFNMADD213SD: case ZYDIS_MNEMONIC_VFNMADD231SD:
                    op0_rw = true;
                    break;
                case ZYDIS_MNEMONIC_VUCOMISS: case ZYDIS_MNEMONIC_VUCOMISD:
                case ZYDIS_MNEMONIC_VCOMISS:  case ZYDIS_MNEMONIC_VCOMISD:
                    op0_ro = true;
                    break;
                default: break;
            }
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
        uint16_t gr = 0, gw = 0, xr = 0, xw = 0;
        insn_rw_masks(in, &gr, &gw, &xr, &xw);
        lr->gpr_read_mask |= gr;
        lr->gpr_write_mask |= gw;
        lr->xmm_read_mask |= xr;
        lr->xmm_write_mask |= xw;
        if (in->op == OP_EXT) lr->uses_vex = true;
        if (in->memop) lr->has_mem_ops = true;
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
    bool single_bb = true;
    bool has_inner_backedge = false;
    for (int i = 0; i < lr->count; i++) {
        if (i >= 1 && lr->is_bb_head[i])
            single_bb = false;
        if (i < lr->count - 1 &&
            (lr->list[i].op == OP_JMP || lr->list[i].op == OP_JCC || lr->list[i].op == OP_JRCXZ)) {
            single_bb = false;
            if (lr->tgt_idx[i] >= 0 && lr->tgt_idx[i] <= i)
                has_inner_backedge = true;
        }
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
            if (mn == ZYDIS_MNEMONIC_VMOVSD || mn == ZYDIS_MNEMONIC_VADDSD || mn == ZYDIS_MNEMONIC_VSUBSD ||
                mn == ZYDIS_MNEMONIC_VMULSD || mn == ZYDIS_MNEMONIC_VDIVSD || mn == ZYDIS_MNEMONIC_VUCOMISD ||
                mn == ZYDIS_MNEMONIC_VFMADD132SD || mn == ZYDIS_MNEMONIC_VFMADD213SD || mn == ZYDIS_MNEMONIC_VFMADD231SD ||
                mn == ZYDIS_MNEMONIC_VFMSUB132SD || mn == ZYDIS_MNEMONIC_VFMSUB213SD || mn == ZYDIS_MNEMONIC_VFMSUB231SD ||
                mn == ZYDIS_MNEMONIC_VFNMADD132SD || mn == ZYDIS_MNEMONIC_VFNMADD213SD || mn == ZYDIS_MNEMONIC_VFNMADD231SD) {
                is_s64 = true;
                if (mn == ZYDIS_MNEMONIC_VMOVSD && in->ext.op_cnt == 2 && in->ext.op_type[1] == EXT_OP_MEM)
                    z_dst = (uint16_t)(1u << in->ext.op_reg[0]);
            } else if (mn == ZYDIS_MNEMONIC_VMOVSS || mn == ZYDIS_MNEMONIC_VADDSS || mn == ZYDIS_MNEMONIC_VSUBSS ||
                       mn == ZYDIS_MNEMONIC_VMULSS || mn == ZYDIS_MNEMONIC_VDIVSS || mn == ZYDIS_MNEMONIC_VUCOMISS ||
                       mn == ZYDIS_MNEMONIC_VFMADD132SS || mn == ZYDIS_MNEMONIC_VFMADD213SS || mn == ZYDIS_MNEMONIC_VFMADD231SS ||
                       mn == ZYDIS_MNEMONIC_VFMSUB132SS || mn == ZYDIS_MNEMONIC_VFMSUB213SS || mn == ZYDIS_MNEMONIC_VFMSUB231SS ||
                       mn == ZYDIS_MNEMONIC_VFNMADD132SS || mn == ZYDIS_MNEMONIC_VFNMADD213SS || mn == ZYDIS_MNEMONIC_VFNMADD231SS) {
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
            uint8_t in_live = (uint8_t)((out_live & ~in->writes) | in->reads);
            if (out_live != lr->live_flags_after[i] || in_live != lr->live_flags_before[i]) {
                lr->live_flags_after[i] = out_live;
                lr->live_flags_before[i] = in_live;
                changed = true;
            }
        }
    }
    lr->flags_live_in = (lr->live_flags_before[0] != 0);

    // ---- Analyze Counted Linear-Stride Memory Loop for 100% #PF-Safe Page Chunking ----
    // Recognizes single-basic-block loops with a counted latch (`dec r; jnz head` or
    // `add r, -1; jnz head` or `add idx, step; cmp idx, lim; jb/jne head`) and linear ptr_iv streams.
    // Loops with internal conditional branches (!lr->single_bb, e.g. XP ole32.dll 0x7ec1272d
    // `cmp [ecx], 0; je skip; add ax, [edx]`) MUST NOT unconditionally pre-probe guarded streams!
    if (lr->has_mem_ops && lr->count >= 2 && lr->single_bb && !lr->has_internal_jmp) {
        const Insn *latch = &lr->list[lr->count - 1];
        const Insn *prev  = &lr->list[lr->count - 2];
        // Ensure no internal side-exits (only exit is fall-through of latch) so chunking preserves exact exits
        bool single_exit = (lr->exit_cnt == 1 && lr->fall_exit_id[lr->count - 1] == 0);
        for (int i = 0; i < lr->count - 1; i++)
            if (lr->exit_id[i] >= 0 || lr->fall_exit_id[i] >= 0)
                single_exit = false;

        int creg = -1, ckind = 0, lreg = -1;
        int64_t cstep = 0;
        if (single_exit && latch->op == OP_JCC && latch->target == lr->head_rip && latch->cc == 5 /* JNZ */) {
            if (prev->op == OP_INCDEC && prev->sub == 1 && prev->rm_reg && prev->sz == ptr_sz) {
                creg = prev->rm; ckind = 1; cstep = -1;
            } else if (prev->op == OP_ALU && prev->rm_reg && prev->has_imm && prev->sz == ptr_sz &&
                       ((prev->sub == ALU_SUB && prev->imm == 1) || (prev->sub == ALU_ADD && prev->imm == -1))) {
                creg = prev->rm; ckind = 1; cstep = -1;
            }
        }
        // Check `add idx, step; cmp lim, idx / cmp idx, lim; jb/jne head`
        if (ckind == 0 && single_exit && lr->count >= 3 && latch->op == OP_JCC &&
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

        // Verify counter isn't modified anywhere else in the loop and no flags are live across backedge into body
        if (ckind != 0) {
            int cwrites = 0;
            for (int i = 0; i < lr->count; i++) {
                uint16_t gr = 0, gw = 0, xr = 0, xw = 0;
                insn_rw_masks(&lr->list[i], &gr, &gw, &xr, &xw);
                if (gw & (1u << creg)) cwrites++;
            }
            // Check flags are NOT read inside loop body before being written (DEC preserves CF, which is only live-out)
            bool body_reads_entry_flags = false;
            uint8_t written_so_far = 0;
            for (int i = 0; i < lr->count; i++) {
                if ((lr->list[i].reads & ~written_so_far) != 0)
                    body_reads_entry_flags = true;
                written_so_far |= lr->list[i].writes;
            }
            if (cwrites == 1 && !body_reads_entry_flags) {
                // Collect all memory accesses and ensure every one is a linear stream with positive constant stride!
                bool all_linear = true;
                for (int i = 0; i < lr->count && all_linear; i++) {
                    const Insn *in = &lr->list[i];
                    if (!in->memop) continue;
                    bool addr_bad = lr->compat ? (in->seg != 0 || in->addr16) : (in->seg != 0 || in->addr32 || in->addr16);
                    if (addr_bad) { all_linear = false; break; }
                    if (in->riprel) {
                        // RIP-relative data page could demand-fault (#PF) without a page probe.
                        all_linear = false;
                        break;
                    }
                    int breg = -1;
                    int64_t stride = 0;
                    int64_t disp = in->disp;
                    int acc_sz = mem_access_bytes(in);
                    bool is_wr = insn_writes_mem(in);

                    if (!in->no_base && in->no_index && (cand_ptr_iv & (1u << in->base))) {
                        breg = in->base;
                        // Sum all constant bumps to breg in loop, tracking pre-access bumps
                        // so pre-increment loops (`add ptr, 4; mov [ptr]`) cannot escape the probed 4 KiB page!
                        int bumps = 0;
                        int64_t pre_bump = 0;
                        for (int j = 0; j < lr->count; j++) {
                            int64_t d = 0;
                            uint16_t gr = 0, gw = 0, xr = 0, xw = 0;
                            insn_rw_masks(&lr->list[j], &gr, &gw, &xr, &xw);
                            if (gw & (1u << breg)) {
                                if (insn_is_const_ptr_bump(&lr->list[j], breg, &d, lr->compat)) {
                                    stride += d;
                                    if (j < i) pre_bump += d;
                                    bumps++;
                                } else {
                                    all_linear = false;
                                    break;
                                }
                            }
                        }
                        disp += pre_bump;
                        if (bumps == 0 || stride <= 0) all_linear = false;
                    } else if (!in->no_base && !in->no_index && ckind == 2 &&
                               in->index == creg && (cand_ptr_base & (1u << in->base))) {
                        all_linear = false;
                    } else {
                        all_linear = false;
                    }
                    if (!all_linear) break;

                    // Merge into lr->streams[]
                    int si = -1;
                    for (int k = 0; k < lr->stream_cnt; k++)
                        if (lr->streams[k].base_reg == breg) { si = k; break; }
                    if (si < 0) {
                        if (lr->stream_cnt >= T3_MAX_STREAMS) { all_linear = false; break; }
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
                }
                // Require non-negative displacements and access span <= stride for clean page-chunk arithmetic
                for (int k = 0; k < lr->stream_cnt; k++) {
                    if (lr->streams[k].min_disp < 0 || lr->streams[k].max_end > lr->streams[k].stride ||
                        lr->streams[k].stride > 256 || (lr->streams[k].stride & (lr->streams[k].stride - 1)) != 0)
                        all_linear = false;
                }
                if (all_linear && lr->stream_cnt > 0 && ckind == 1 &&
                    lr->single_bb && !lr->has_internal_jmp && lr->exit_cnt == 1) {
                    lr->chunk_ok = true;
                    lr->counter_reg = creg;
                    lr->counter_kind = ckind;
                    lr->limit_reg = lreg;
                    lr->counter_step = cstep;
                    lr->first_mem_at_head = lr->list[0].memop;
                    // In 32-bit mode, promote ONLY page-chunked linear stream bases to ptr_iv (100% wrap-safe & vectorizable!).
                    if (lr->compat) {
                        uint16_t smask = 0;
                        for (int k = 0; k < lr->stream_cnt; k++)
                            smask |= (uint16_t)(1u << lr->streams[k].base_reg);
                        lr->ptr_iv_mask = smask;
                    }
                }
            }
        }
    }

    // ---- Analyze Stack-Frame Fixed-Base Memory Accesses (e.g. 32-bit [ebp-disp], [esp+disp] spills) ----
    // STRICT safety invariant: ONLY permit fixed-address memory ops when:
    //   1) EVERY memory operand uses stack-frame base ESP/RSP (4, disp >= 0) or EBP/RBP (5) — NEVER general
    //      pointers like EDX/EAX (blocks Windows KUSER_SHARED_DATA seqlocks & shared-struct spinlocks!).
    //   2) The loop has a proven single-exit register counter (`dec creg; jnz head` or `sub/add creg, 1/-1; jnz`)
    //      with creg written ONLY at the latch — guarantees termination independent of memory so LLVM -O3 LICM
    //      can NEVER hoist a memory load into an infinite `b #0` loop!
    lr->fixed_mem_ok = false;
    lr->fixed_probe_cnt = 0;
    if (lr->has_mem_ops && !lr->chunk_ok && lr->count >= 2 && !lr->has_inner_backedge) {
        const Insn *latch = &lr->list[lr->count - 1];
        const Insn *prev  = &lr->list[lr->count - 2];
        bool single_exit = (lr->exit_cnt == 1 && lr->fall_exit_id[lr->count - 1] == 0);
        for (int i = 0; i < lr->count - 1 && single_exit; i++)
            if (lr->exit_id[i] >= 0 || lr->fall_exit_id[i] >= 0)
                single_exit = false;
        int fcreg = -1;
        if (single_exit && latch->op == OP_JCC && latch->target == lr->head_rip && latch->cc == 5 /* JNZ */) {
            if (prev->op == OP_INCDEC && prev->sub == 1 && prev->rm_reg && prev->sz == ptr_sz)
                fcreg = prev->rm;
            else if (prev->op == OP_ALU && prev->rm_reg && prev->has_imm && prev->sz == ptr_sz &&
                     ((prev->sub == ALU_SUB && prev->imm == 1) || (prev->sub == ALU_ADD && prev->imm == -1)))
                fcreg = prev->rm;
        }
        bool counted_ok = false;
        if (fcreg >= 0) {
            int fcwrites = 0;
            for (int i = 0; i < lr->count; i++) {
                uint16_t gr = 0, gw = 0, xr = 0, xw = 0;
                insn_rw_masks(&lr->list[i], &gr, &gw, &xr, &xw);
                if (gw & (1u << fcreg)) fcwrites++;
            }
            counted_ok = (fcwrites == 1);
        }
        if (counted_ok) {
            bool all_stack_fixed = true;
            for (int i = 0; i < lr->count && all_stack_fixed; i++) {
                const Insn *in = &lr->list[i];
                if (!in->memop) continue;
                bool addr_bad = lr->compat ? (in->seg != 0 || in->addr16) : (in->seg != 0 || in->addr32 || in->addr16);
                if (addr_bad || in->riprel || in->no_base || !in->no_index) {
                    all_stack_fixed = false;
                    break;
                }
                if (in->base != 4 && in->base != 5) { // Strictly ESP/RSP (4) or EBP/RBP (5)
                    all_stack_fixed = false;
                    break;
                }
                if (lr->gpr_write_mask & (1u << in->base)) {
                    all_stack_fixed = false;
                    break;
                }
                int acc_sz = mem_access_bytes(in);
                int64_t d0 = in->disp;
                int64_t d1 = in->disp + acc_sz;
                if (acc_sz <= 0 || d0 < -4095 || d1 > 4096 || (in->base == 4 && d0 < 0)) {
                    all_stack_fixed = false;
                    break;
                }
                bool is_wr = insn_writes_mem(in);
                int fi = -1;
                for (int k = 0; k < lr->fixed_probe_cnt; k++) {
                    if (lr->fixed_probes[k].base_reg == in->base) { fi = k; break; }
                }
                if (fi < 0) {
                    if (lr->fixed_probe_cnt >= T3_MAX_STREAMS) { all_stack_fixed = false; break; }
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
            }
            for (int k = 0; k < lr->fixed_probe_cnt && all_stack_fixed; k++) {
                if (lr->fixed_probes[k].max_end - lr->fixed_probes[k].min_disp > 4096)
                    all_stack_fixed = false;
            }
            if (all_stack_fixed && lr->fixed_probe_cnt > 0) {
                lr->fixed_mem_ok = true;
            } else {
                lr->fixed_probe_cnt = 0;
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
    bool need_fma_f32, need_fma_f64, need_fma_v4f32, need_fma_v2f64;
    bool need_sqrt_f32, need_sqrt_f64, need_sqrt_v4f32, need_sqrt_v2f64;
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
    fprintf(e->fp, "  %%t%d = load %s, ptr %%t%d, align 1\n", v, ity(sz), p);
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

// ---- SSE2 / VEX128 Helpers ----
static int load_xmm(Emitter *e, int r, const char *vty) {
    int t = nt(e);
    fprintf(e->fp, "  %%t%d = load %s, ptr %%xmm_%d\n", t, vty, r);
    return t;
}

static void store_xmm(Emitter *e, int r, const char *vty, int val) {
    fprintf(e->fp, "  store %s %%t%d, ptr %%xmm_%d\n", vty, val, r);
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
    int v = load_xmm(e, r, vty);
    int el = nt(e);
    fprintf(e->fp, "  %%t%d = extractelement %s %%t%d, i32 0\n", el, vty, v);
    return el;
}

static void write_xmm_scalar(Emitter *e, int r, bool is_f64, int val, bool zero_hi) {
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
        int dv = load_xmm(e, r, vty);
        fprintf(e->fp, "  %%t%d = insertelement %s %%t%d, %s %%t%d, i32 0\n", nw, vty, dv, sty, val);
    }
    store_xmm(e, r, vty, nw);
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

// ---- VEX128 / FMA / BMI (`OP_EXT`) Emitter ----
static int ext_load_vec_or_scalar(Emitter *e, const Insn *in, int op_i, bool scalar, bool f64) {
    const ExtDecoded *ex = &in->ext;
    const char *sty = f64 ? "double" : "float";
    const char *vty = f64 ? "<2 x double>" : "<4 x float>";
    if (ex->op_type[op_i] == EXT_OP_VEC) {
        if (scalar) return read_xmm_scalar(e, ex->op_reg[op_i], f64);
        return load_xmm(e, ex->op_reg[op_i], vty);
    }
    int p = emit_mem_ptr(e, in);
    int v = nt(e);
    fprintf(e->fp, "  %%t%d = load %s, ptr %%t%d, align 1\n", v, scalar ? sty : vty, p);
    return v;
}

static void emit_ext_insn(Emitter *e, const Insn *in, uint8_t live) {
    const ExtDecoded *ex = &in->ext;
    // Reject 256-bit YMM operands cleanly (keep 128-bit XMM ABI 100% self-contained)
    // and reject VEX vector ops in Legacy32 (where x87 resident mode owns v8..v15 and AVX is disabled).
    for (int k = 0; k < ex->op_cnt; k++) {
        if (ex->op_type[k] == EXT_OP_VEC && ex->op_bytes[k] > 16) {
            emit_fail(e, "256-bit YMM op not enabled in Tier-3 XMM lifter", in->rip);
            return;
        }
        if (e->lr->legacy32 && ex->op_type[k] == EXT_OP_VEC) {
            emit_fail(e, "VEX vector op disabled in Legacy32 mode", in->rip);
            return;
        }
    }
    switch (ex->mnem) {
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
                write_xmm_scalar(e, ex->op_reg[0], f64, el, true);
            } else if (ex->op_cnt == 3) {
                int lo = ext_load_vec_or_scalar(e, in, 2, true, f64);
                if (ex->op_reg[0] == ex->op_reg[1] && xmm_is_scalar(e, ex->op_reg[0], f64)) {
                    write_xmm_scalar(e, ex->op_reg[0], f64, lo, false);
                } else {
                    int hi = load_xmm(e, ex->op_reg[1], vty);
                    int nw = nt(e);
                    fprintf(e->fp, "  %%t%d = insertelement %s %%t%d, %s %%t%d, i32 0\n", nw, vty, hi, sty, lo);
                    store_xmm(e, ex->op_reg[0], vty, nw);
                }
            } else {
                emit_fail(e, "unsupported VMOVSS/SD form", in->rip);
            }
            return;
        }
        case ZYDIS_MNEMONIC_VMOVUPS: case ZYDIS_MNEMONIC_VMOVAPS:
        case ZYDIS_MNEMONIC_VMOVUPD: case ZYDIS_MNEMONIC_VMOVAPD:
        case ZYDIS_MNEMONIC_VMOVDQU: case ZYDIS_MNEMONIC_VMOVDQA:
            if (ex->op_type[0] == EXT_OP_MEM) {
                int sv = load_xmm(e, ex->op_reg[1], "<4 x i32>");
                int p = emit_mem_ptr(e, in);
                fprintf(e->fp, "  store <4 x i32> %%t%d, ptr %%t%d, align 1\n", sv, p);
            } else {
                int v;
                if (ex->op_type[1] == EXT_OP_VEC) v = load_xmm(e, ex->op_reg[1], "<4 x i32>");
                else { int p = emit_mem_ptr(e, in); v = nt(e); fprintf(e->fp, "  %%t%d = load <4 x i32>, ptr %%t%d, align 1\n", v, p); }
                store_xmm(e, ex->op_reg[0], "<4 x i32>", v);
            }
            return;
        case ZYDIS_MNEMONIC_VBROADCASTSS: {
            int el = ext_load_vec_or_scalar(e, in, 1, true, false);
            int i0 = nt(e), sh = nt(e);
            fprintf(e->fp, "  %%t%d = insertelement <4 x float> poison, float %%t%d, i32 0\n", i0, el);
            fprintf(e->fp, "  %%t%d = shufflevector <4 x float> %%t%d, <4 x float> poison, <4 x i32> zeroinitializer\n", sh, i0);
            store_xmm(e, ex->op_reg[0], "<4 x float>", sh);
            return;
        }
        case ZYDIS_MNEMONIC_VADDSS: case ZYDIS_MNEMONIC_VSUBSS: case ZYDIS_MNEMONIC_VMULSS: case ZYDIS_MNEMONIC_VDIVSS:
        case ZYDIS_MNEMONIC_VADDSD: case ZYDIS_MNEMONIC_VSUBSD: case ZYDIS_MNEMONIC_VMULSD: case ZYDIS_MNEMONIC_VDIVSD: {
            bool f64 = (ex->mnem == ZYDIS_MNEMONIC_VADDSD || ex->mnem == ZYDIS_MNEMONIC_VSUBSD ||
                        ex->mnem == ZYDIS_MNEMONIC_VMULSD || ex->mnem == ZYDIS_MNEMONIC_VDIVSD);
            const char *fop = (ex->mnem == ZYDIS_MNEMONIC_VADDSS || ex->mnem == ZYDIS_MNEMONIC_VADDSD) ? "fadd" :
                              (ex->mnem == ZYDIS_MNEMONIC_VSUBSS || ex->mnem == ZYDIS_MNEMONIC_VSUBSD) ? "fsub" :
                              (ex->mnem == ZYDIS_MNEMONIC_VMULSS || ex->mnem == ZYDIS_MNEMONIC_VMULSD) ? "fmul" : "fdiv";
            const char *sty = f64 ? "double" : "float";
            const char *vty = f64 ? "<2 x double>" : "<4 x float>";
            int s1 = read_xmm_scalar(e, ex->op_reg[1], f64);
            int s2 = ext_load_vec_or_scalar(e, in, 2, true, f64);
            int rs = nt(e);
            fprintf(e->fp, "  %%t%d = %s %s %%t%d, %%t%d\n", rs, fop, sty, s1, s2);
            if (ex->op_reg[0] == ex->op_reg[1] && xmm_is_scalar(e, ex->op_reg[0], f64)) {
                write_xmm_scalar(e, ex->op_reg[0], f64, rs, false);
            } else if (xmm_is_scalar(e, ex->op_reg[0], f64) && (e->lr->xmm_zero_hi_mask & (1u << ex->op_reg[0]))) {
                write_xmm_scalar(e, ex->op_reg[0], f64, rs, true);
            } else {
                int v1 = load_xmm(e, ex->op_reg[1], vty);
                int nw = nt(e);
                fprintf(e->fp, "  %%t%d = insertelement %s %%t%d, %s %%t%d, i32 0\n", nw, vty, v1, sty, rs);
                store_xmm(e, ex->op_reg[0], vty, nw);
            }
            return;
        }
        case ZYDIS_MNEMONIC_VADDPS: case ZYDIS_MNEMONIC_VSUBPS: case ZYDIS_MNEMONIC_VMULPS: case ZYDIS_MNEMONIC_VDIVPS:
        case ZYDIS_MNEMONIC_VADDPD: case ZYDIS_MNEMONIC_VSUBPD: case ZYDIS_MNEMONIC_VMULPD: case ZYDIS_MNEMONIC_VDIVPD: {
            bool f64 = (ex->mnem == ZYDIS_MNEMONIC_VADDPD || ex->mnem == ZYDIS_MNEMONIC_VSUBPD ||
                        ex->mnem == ZYDIS_MNEMONIC_VMULPD || ex->mnem == ZYDIS_MNEMONIC_VDIVPD);
            const char *fop = (ex->mnem == ZYDIS_MNEMONIC_VADDPS || ex->mnem == ZYDIS_MNEMONIC_VADDPD) ? "fadd" :
                              (ex->mnem == ZYDIS_MNEMONIC_VSUBPS || ex->mnem == ZYDIS_MNEMONIC_VSUBPD) ? "fsub" :
                              (ex->mnem == ZYDIS_MNEMONIC_VMULPS || ex->mnem == ZYDIS_MNEMONIC_VMULPD) ? "fmul" : "fdiv";
            const char *vty = f64 ? "<2 x double>" : "<4 x float>";
            int v1 = load_xmm(e, ex->op_reg[1], vty);
            int v2 = ext_load_vec_or_scalar(e, in, 2, false, f64);
            int rv = nt(e);
            fprintf(e->fp, "  %%t%d = %s %s %%t%d, %%t%d\n", rv, fop, vty, v1, v2);
            store_xmm(e, ex->op_reg[0], vty, rv);
            return;
        }
        case ZYDIS_MNEMONIC_VFMADD132SS: case ZYDIS_MNEMONIC_VFMADD213SS: case ZYDIS_MNEMONIC_VFMADD231SS:
        case ZYDIS_MNEMONIC_VFMADD132SD: case ZYDIS_MNEMONIC_VFMADD213SD: case ZYDIS_MNEMONIC_VFMADD231SD:
        case ZYDIS_MNEMONIC_VFMADD132PS: case ZYDIS_MNEMONIC_VFMADD213PS: case ZYDIS_MNEMONIC_VFMADD231PS:
        case ZYDIS_MNEMONIC_VFMADD132PD: case ZYDIS_MNEMONIC_VFMADD213PD: case ZYDIS_MNEMONIC_VFMADD231PD:
        case ZYDIS_MNEMONIC_VFMSUB132SS: case ZYDIS_MNEMONIC_VFMSUB213SS: case ZYDIS_MNEMONIC_VFMSUB231SS:
        case ZYDIS_MNEMONIC_VFMSUB132SD: case ZYDIS_MNEMONIC_VFMSUB213SD: case ZYDIS_MNEMONIC_VFMSUB231SD:
        case ZYDIS_MNEMONIC_VFNMADD132SS: case ZYDIS_MNEMONIC_VFNMADD213SS: case ZYDIS_MNEMONIC_VFNMADD231SS:
        case ZYDIS_MNEMONIC_VFNMADD132SD: case ZYDIS_MNEMONIC_VFNMADD213SD: case ZYDIS_MNEMONIC_VFNMADD231SD: {
            bool f64 = (ex->mnem == ZYDIS_MNEMONIC_VFMADD132SD || ex->mnem == ZYDIS_MNEMONIC_VFMADD213SD || ex->mnem == ZYDIS_MNEMONIC_VFMADD231SD ||
                        ex->mnem == ZYDIS_MNEMONIC_VFMADD132PD || ex->mnem == ZYDIS_MNEMONIC_VFMADD213PD || ex->mnem == ZYDIS_MNEMONIC_VFMADD231PD ||
                        ex->mnem == ZYDIS_MNEMONIC_VFMSUB132SD || ex->mnem == ZYDIS_MNEMONIC_VFMSUB213SD || ex->mnem == ZYDIS_MNEMONIC_VFMSUB231SD ||
                        ex->mnem == ZYDIS_MNEMONIC_VFNMADD132SD || ex->mnem == ZYDIS_MNEMONIC_VFNMADD213SD || ex->mnem == ZYDIS_MNEMONIC_VFNMADD231SD);
            bool scalar = !(ex->mnem == ZYDIS_MNEMONIC_VFMADD132PS || ex->mnem == ZYDIS_MNEMONIC_VFMADD213PS || ex->mnem == ZYDIS_MNEMONIC_VFMADD231PS ||
                            ex->mnem == ZYDIS_MNEMONIC_VFMADD132PD || ex->mnem == ZYDIS_MNEMONIC_VFMADD213PD || ex->mnem == ZYDIS_MNEMONIC_VFMADD231PD);
            bool neg_prod = (ex->mnem >= ZYDIS_MNEMONIC_VFNMADD132PD && ex->mnem <= ZYDIS_MNEMONIC_VFNMADD231SS);
            bool neg_add  = (ex->mnem >= ZYDIS_MNEMONIC_VFMSUB132PD && ex->mnem <= ZYDIS_MNEMONIC_VFMSUB231SS);
            bool is_132 = (ex->mnem == ZYDIS_MNEMONIC_VFMADD132SS || ex->mnem == ZYDIS_MNEMONIC_VFMADD132SD ||
                           ex->mnem == ZYDIS_MNEMONIC_VFMADD132PS || ex->mnem == ZYDIS_MNEMONIC_VFMADD132PD ||
                           ex->mnem == ZYDIS_MNEMONIC_VFMSUB132SS || ex->mnem == ZYDIS_MNEMONIC_VFMSUB132SD ||
                           ex->mnem == ZYDIS_MNEMONIC_VFNMADD132SS || ex->mnem == ZYDIS_MNEMONIC_VFNMADD132SD);
            bool is_213 = (ex->mnem == ZYDIS_MNEMONIC_VFMADD213SS || ex->mnem == ZYDIS_MNEMONIC_VFMADD213SD ||
                           ex->mnem == ZYDIS_MNEMONIC_VFMADD213PS || ex->mnem == ZYDIS_MNEMONIC_VFMADD213PD ||
                           ex->mnem == ZYDIS_MNEMONIC_VFMSUB213SS || ex->mnem == ZYDIS_MNEMONIC_VFMSUB213SD ||
                           ex->mnem == ZYDIS_MNEMONIC_VFNMADD213SS || ex->mnem == ZYDIS_MNEMONIC_VFNMADD213SD);
            const char *ty = scalar ? (f64 ? "double" : "float") : (f64 ? "<2 x double>" : "<4 x float>");
            const char *vty = f64 ? "<2 x double>" : "<4 x float>";
            const char *suf = scalar ? (f64 ? "f64" : "f32") : (f64 ? "v2f64" : "v4f32");
            if (scalar && !f64) e->need_fma_f32 = true;
            else if (scalar && f64) e->need_fma_f64 = true;
            else if (!scalar && !f64) e->need_fma_v4f32 = true;
            else e->need_fma_v2f64 = true;

            int o0 = scalar ? read_xmm_scalar(e, ex->op_reg[0], f64) : load_xmm(e, ex->op_reg[0], vty);
            int o1 = ext_load_vec_or_scalar(e, in, 1, scalar, f64);
            int o2 = ext_load_vec_or_scalar(e, in, 2, scalar, f64);
            int ma, mb, mc;
            if (is_132)      { ma = o0; mb = o2; mc = o1; }
            else if (is_213) { ma = o1; mb = o0; mc = o2; }
            else             { ma = o1; mb = o2; mc = o0; }
            if (neg_prod) { int na = nt(e); fprintf(e->fp, "  %%t%d = fneg %s %%t%d\n", na, ty, ma); ma = na; }
            if (neg_add)  { int nc = nt(e); fprintf(e->fp, "  %%t%d = fneg %s %%t%d\n", nc, ty, mc); mc = nc; }
            int res = nt(e);
            fprintf(e->fp, "  %%t%d = call %s @llvm.fma.%s(%s %%t%d, %s %%t%d, %s %%t%d)\n", res, ty, suf, ty, ma, ty, mb, ty, mc);
            if (scalar) {
                write_xmm_scalar(e, ex->op_reg[0], f64, res, false);
            } else {
                store_xmm(e, ex->op_reg[0], vty, res);
            }
            return;
        }
        case ZYDIS_MNEMONIC_VXORPS: case ZYDIS_MNEMONIC_VXORPD: case ZYDIS_MNEMONIC_VPXOR:
        case ZYDIS_MNEMONIC_VANDPS: case ZYDIS_MNEMONIC_VANDPD: case ZYDIS_MNEMONIC_VPAND:
        case ZYDIS_MNEMONIC_VORPS:  case ZYDIS_MNEMONIC_VORPD:  case ZYDIS_MNEMONIC_VPOR:
        case ZYDIS_MNEMONIC_VPADDD: case ZYDIS_MNEMONIC_VPADDQ: case ZYDIS_MNEMONIC_VPSUBD: case ZYDIS_MNEMONIC_VPMULLD: {
            const char *vty = (ex->mnem == ZYDIS_MNEMONIC_VPADDQ) ? "<2 x i64>" : "<4 x i32>";
            const char *op = (ex->mnem == ZYDIS_MNEMONIC_VXORPS || ex->mnem == ZYDIS_MNEMONIC_VXORPD || ex->mnem == ZYDIS_MNEMONIC_VPXOR) ? "xor" :
                             (ex->mnem == ZYDIS_MNEMONIC_VANDPS || ex->mnem == ZYDIS_MNEMONIC_VANDPD || ex->mnem == ZYDIS_MNEMONIC_VPAND) ? "and" :
                             (ex->mnem == ZYDIS_MNEMONIC_VORPS  || ex->mnem == ZYDIS_MNEMONIC_VORPD  || ex->mnem == ZYDIS_MNEMONIC_VPOR)  ? "or" :
                             (ex->mnem == ZYDIS_MNEMONIC_VPSUBD) ? "sub" :
                             (ex->mnem == ZYDIS_MNEMONIC_VPMULLD) ? "mul" : "add";
            int v1 = load_xmm(e, ex->op_reg[1], vty);
            int v2;
            if (ex->op_type[2] == EXT_OP_VEC) v2 = load_xmm(e, ex->op_reg[2], vty);
            else { int p = emit_mem_ptr(e, in); v2 = nt(e); fprintf(e->fp, "  %%t%d = load %s, ptr %%t%d, align 1\n", v2, vty, p); }
            int rv = nt(e);
            fprintf(e->fp, "  %%t%d = %s %s %%t%d, %%t%d\n", rv, op, vty, v1, v2);
            store_xmm(e, ex->op_reg[0], vty, rv);
            return;
        }
        case ZYDIS_MNEMONIC_VUCOMISS:
        case ZYDIS_MNEMONIC_VUCOMISD: {
            bool f64 = (ex->mnem == ZYDIS_MNEMONIC_VUCOMISD);
            int s1 = ext_load_vec_or_scalar(e, in, 0, true, f64);
            int s2 = ext_load_vec_or_scalar(e, in, 1, true, f64);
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

    fprintf(mem_fp, "define i32 @t3_loop(ptr noalias nocapture %%st) #0 {\n");
    fprintf(mem_fp, "entry:\n");

    // 1. Allocas for touched GPRs, ptr_iv, ptr_base, XMMs, and flags
    uint16_t all_gprs = lr->gpr_read_mask | lr->gpr_write_mask;
    uint16_t all_xmms = lr->xmm_read_mask | lr->xmm_write_mask;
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

    // 2. Load live-in GPRs from T3State (offset r * 8)
    for (int r = 0; r < 16; r++) {
        if (!(all_gprs & (1u << r))) continue;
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
    }

    // 3. Load live-in XMMs from T3State (offset 128 + x * 16)
    int xorig_tmp[16];
    for (int x = 0; x < 16; x++) xorig_tmp[x] = -1;
    for (int x = 0; x < 16; x++) {
        if (!(all_xmms & (1u << x))) continue;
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

    fprintf(mem_fp, "  br label %%bb_0\n\n");

    // 5. Emit Basic Blocks for the Loop Region
    for (int i = 0; i < lr->count && !e.failed; i++) {
        if (lr->is_bb_head[i]) {
            e.cmp_valid = false;
            if (i > 0) {
                const Insn *prev = &lr->list[i - 1];
                if (prev->op != OP_JMP && prev->op != OP_JCC && prev->op != OP_JRCXZ)
                    fprintf(mem_fp, "  br label %%bb_%d\n\n", i);
            }
            fprintf(mem_fp, "bb_%d:\n", i);
        }
        const Insn *in = &lr->list[i];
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
    fprintf(mem_fp, "  ret i32 %%exit_id\n}\n");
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
    if (e.need_sqrt_f32)   fprintf(out, "declare float @llvm.sqrt.f32(float)\n");
    if (e.need_sqrt_f64)   fprintf(out, "declare double @llvm.sqrt.f64(double)\n");
    if (e.need_sqrt_v4f32) fprintf(out, "declare <4 x float> @llvm.sqrt.v4f32(<4 x float>)\n");
    if (e.need_sqrt_v2f64) fprintf(out, "declare <2 x double> @llvm.sqrt.v2f64(<2 x double>)\n");

    fprintf(out, "\n%s\n", body_buf);
    fprintf(out, "attributes #0 = { nounwind \"no-builtin\" \"frame-pointer\"=\"none\" }\n");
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
    fprintf(f, "  \"xmm_read_mask\": %u,\n", (unsigned)lr->xmm_read_mask);
    fprintf(f, "  \"xmm_write_mask\": %u,\n", (unsigned)lr->xmm_write_mask);
    fprintf(f, "  \"ptr_iv_mask\": %u,\n", (unsigned)lr->ptr_iv_mask);
    fprintf(f, "  \"ptr_base_mask\": %u,\n", (unsigned)lr->ptr_base_mask);
    fprintf(f, "  \"uses_vex\": %s,\n", lr->uses_vex ? "true" : "false");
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
    const size_t cold_page_cap = (seeds.active && page_cnt > 512) ? 192 : (page_cnt > 2048 ? 1024 : page_cnt);
    ZydisDecoder *zdec = tr_compat ? &g_zdec32 : &g_zdec64;
    bool forbid_abs = g_img.pe_filter_reloc_pages;
    uint8_t pg[4096];

    for (size_t pi = 0; pi < page_cnt; pi++) {
        uint64_t page_va = exec_pages[pi];
        if (!img_read_page(page_va, pg) || page_is_all_zero(pg))
            continue;
        if (g_img.pe_filter_reloc_pages && img_page_has_reloc(page_va)) {
            skipped_reloc_pages++;
            continue;
        }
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
            // Skip INT3 (0xCC) or zero padding runs cleanly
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
                    if (tgt >= page_va && tgt < cur_va && (cur_va - tgt) <= 512ULL) {
                        uint16_t h_off = (uint16_t)(tgt - page_va);
                        if (!tried_head[h_off] && pg[h_off] != 0xCC) {
                            tried_head[h_off] = 1;
                            raw_candidates++;
                            LoopRegion lr;
                            if (decode_loop_region(tgt, &lr, true) &&
                                lr.count >= 3 && lr.count <= 128 &&
                                lr.exit_cnt > 0 &&
                                find_insn_by_rip(lr.list, lr.count, cur_va) >= 0 &&
                                loop_has_real_work(&lr)) {
                                analyze_loop(&lr, legacy32);
                                // Hard #PF + spinlock safety invariant: NEVER lift memory-accessing loops
                                // without proven page-safe linear chunking OR counted stack-frame fixed slots,
                                // and require at least one register state write (filters jump-table fake loops).
                                if (lr.has_mem_ops && !lr.chunk_ok && !lr.fixed_mem_ok)
                                    continue;
                                if ((lr.gpr_write_mask | lr.xmm_write_mask) == 0)
                                    continue;
                                if (emit_llvm_ir(&lr, NULL, true, forbid_abs)) {
                                    bool exact_t2_loop = seeds.active && u64set_has(&seeds.t2_loops, seed_loop_key(ph, h_off));
                                    bool seed_hit = exact_t2_loop || is_seed_t2 || is_seed_t1;
                                    int sc = (exact_t2_loop ? 5000 : (is_seed_t2 ? 2000 : (is_seed_t1 ? 500 : 0))) +
                                             (lr.chunk_ok ? 200 : 0) +
                                             ((lr.xmm_read_mask | lr.xmm_write_mask) ? 60 : 0) +
                                             (lr.has_mem_ops ? 30 : 0) +
                                             (lr.count < 64 ? lr.count : 64);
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
    fprintf(mf, "  \"candidates_found\": %zu,\n", cand_cnt);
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
            "[t3_lift] scan_pe=%s arch=%s mode=%s dyn_base=%d scanned_pages=%zu seed_pages=%zu skipped_reloc_pages=%zu raw_cand=%zu liftable=%zu lifted=%zu (seed_hits=%zu)\n",
            pe_path, g_img.is_pe64 ? "pe32+" : "pe32",
            legacy32 ? "legacy32" : (tr_compat ? "compat32" : "x64"),
            g_img.pe_dynamic_base ? 1 : 0,
            scanned_pages, seed_pages_matched, skipped_reloc_pages, raw_candidates, cand_cnt, lifted, lifted_seed_hits);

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
    bool cli_compat = false;
    bool cli_legacy32 = false;
    int max_loops = 64;
    uint64_t raw_base = 0;
    uint64_t rip = 0;
    bool have_rip = false;

    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--image") && i + 1 < argc) { img_path = argv[++i]; is_raw = false; is_pe = false; }
        else if (!strcmp(argv[i], "--raw") && i + 1 < argc) { img_path = argv[++i]; is_raw = true; is_pe = false; }
        else if (!strcmp(argv[i], "--pe") && i + 1 < argc) { img_path = argv[++i]; is_pe = true; is_raw = false; }
        else if (!strcmp(argv[i], "--scan-pe")) { scan_pe = true; }
        else if (!strcmp(argv[i], "--allow-reloc-pages")) { allow_reloc_pages = true; }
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
        if (!decode_loop_region(rip, &lr, false))
            return 1;
        analyze_loop(&lr, use_legacy32);
        if (!emit_llvm_ir(&lr, out_ll, false, false))
            return 1;
        if (!write_meta_json(&lr, out_meta))
            return 1;
        fprintf(stderr, "[t3_lift] OK head_rip=0x%" PRIx64 " mode=%s insns=%d exits=%d ptr_iv=0x%x ptr_base=0x%x chunk_ok=%d streams=%d\n",
                lr.head_rip, use_legacy32 ? "legacy32" : (use_compat ? "compat32" : "x64"),
                lr.count, lr.exit_cnt, lr.ptr_iv_mask, lr.ptr_base_mask, lr.chunk_ok ? 1 : 0, lr.stream_cnt);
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
    if (!decode_loop_region(head_rip, &lr, false))
        return 1;
    analyze_loop(&lr, cli_legacy32);
    if (!emit_llvm_ir(&lr, out_ll, false, false))
        return 1;
    if (!write_meta_json(&lr, out_meta))
        return 1;

    fprintf(stderr, "[t3_lift] OK head_rip=0x%" PRIx64 " mode=%s insns=%d exits=%d ptr_iv=0x%x ptr_base=0x%x chunk_ok=%d streams=%d\n",
            lr.head_rip, cli_legacy32 ? "legacy32" : (cli_compat ? "compat32" : "x64"),
            lr.count, lr.exit_cnt, lr.ptr_iv_mask, lr.ptr_base_mask, lr.chunk_ok ? 1 : 0, lr.stream_cnt);
    return 0;
}
