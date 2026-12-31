// Layout and calling conventions shared by the translator, the EL1 monitor (Monitor/) and the Swift control plane.
#pragma once
#include <stdint.h>
#include <stdbool.h>
#include "note-rescan-profile.h"

// Register pinning for translated code (EL0). x86 rax,rcx,rdx,rbx,rsp,rbp,rsi,rdi,r8-r15 are x0-x15, xmm0-15 are v0-15.
#define YMM_PINNED 8
#define V_YMM_HI 16
#define R_S0 16 // scratch
#define R_S1 17 // scratch
#define R_CTX 18 // EngineCtx, in private memory
#define R_HASH 19 // indirect-branch table of the current view
#define R_AD 20 // scratch, usually an address
#define R_PF 21 // lazy PF: low byte of the last flag-setting result
#define R_S2 22 // scratch
#define R_S3 23 // scratch
#define R_S4 24 // scratch
#define R_AF 25 // lazy AF: bit 4 of (R_AF ^ R_PF)
#define R_RS 26 // shadow return stack pointer of the current view
#define R_GS 27 // x86 GS base
#define R_FS 28 // x86 FS base
#define R_S5 29 // scratch
#define R_LR 30 // scratch, bl/ret pairing

// Private memory. Mapped from PRIV_IPA and in every shadow root at PRIV_VA (non-canonical for x86: bit 47 set, top bits clear).
#define PRIV_IPA 0xF00000000ULL // 60 GB; x86 RAM and device GPAs stay below it
#define PRIV_VA 0xF00000000000ULL
#define PRIV_SIZE (2304ULL << 20) // reserved, touched lazily (2.25 GiB to fit 128K per-view OFF_HASH)

#define OFF_MON_TEXT 0ULL // EL1 rx: vectors, monitor text and rodata
#define OFF_MON_DATA (2ULL << 20) // EL1 rw: monitor data, stack
#define OFF_STUBS (4ULL << 20) // EL0 execute-only: lookup and helper stubs, within bl reach of lower code cache
#define OFF_CC (6ULL << 20) // EL0 execute-only, EL1 rw: translated code (part 0, shared)
#define CC_SIZE (248ULL << 20)
#define OFF_STUBS_HI (OFF_CC + CC_SIZE) // 254 MB: EL0 execute-only stub copy within ±128 MB of upper half of OFF_CC
#define OFF_CTX (784ULL << 20) // EL0 rw: one EngineCtx per vCPU, CTX_SLOT apart. x18 holds this vCPU's
#define MAX_VCPUS 16
#define CTX_SLOT (64ULL << 10)
#define OFF_MON_CPU (OFF_MON_DATA + (1ULL << 20)) // EL1 rw: per vCPU, CTX_SLOT apart too, the monitor's own state and stack
#define OFF_PIC_TABLE (OFF_CTX + (1ULL << 20)) // 785 MB: EL0/EL1 rw, 2 MiB shared polymorphic inline PIC table
#define PIC_TABLE_BYTES (2ULL << 20)
#define PIC_ENTRY_BYTES 16ULL // { uint64_t rip; uint64_t epoch; } (epoch==0 is permanent miss sentinel)
#define PIC_TABLE_ENTRIES (PIC_TABLE_BYTES / PIC_ENTRY_BYTES) // 131,072 16-byte entries
// Page 0 of OFF_PIC_TABLE (slots 0..255 = 4 KiB) stores PicEpochTable { seq, view_epoch[MAX_VIEWS] }.
// Allocatable PIC slots start at PIC_FIRST_SLOT (256 = page 1).
#define PIC_FIRST_SLOT 256U
#define PIC_P0_SLOTS_PER_RING 28672U // Slot 0: [256..28671], Slots 1..3: 28,672 each (114,688 total Part 0)
#define PIC_P1_BASE 114688U          // 16,384 slots [114688..131071] for Part 1 private cache
#define PIC_SLOT_NONE 0xFFFFFFFFU
#define OFF_CTX_END (OFF_CTX + (3ULL << 20))
#define OFF_FEX_L1 (OFF_CTX + (4ULL << 20)) // 788 MB: EL0 rw, per vCPU 64 KB direct-mapped L1 lookup table (x18 + 4 MiB invariant)
#define FEX_L1_ENTRIES 4096ULL
#define FEX_L1_BYTES (FEX_L1_ENTRIES * 16ULL)
#define FEX_L1_MASK ((FEX_L1_ENTRIES - 1ULL) << 4)
#define OFF_FEX_L1_END (OFF_FEX_L1 + (2ULL << 20))
#define OFF_HASH (1024ULL << 20) // EL0 ro, per view: indirect-branch table (1024..1536 MB)
#define HASH_ENTRIES (1ULL << 17)
#define HASH_BYTES (HASH_ENTRIES * 16)
// The region where XNU nests its shared libraries (dyld shared cache), whatever process maps it.
// Snow Leopard..Sierra slide up into 0x7FFFC0000000..0x7FFFFEFFFFFF (2 MB L1 page tables);
// Mojave starts at 0x7FFF00000000, Monterey..Tahoe at 0x7FF800000000 (1 GB L2 directories).
// Stop at 0x7FFFFF000000 so the 64-bit commpage (0x7FFFFFE00000) stays excluded.
#define SHARED_USER_BASE 0x7FF800000000ULL
#define SHARED_USER_END 0x7FFFFF000000ULL
static inline bool engine_shared_user_address(uint64_t rip) {
    return rip >= SHARED_USER_BASE && rip < SHARED_USER_END && (rip & ((1ULL << 30) - 1)) < (1ULL << 30) - 4096;
}
#define SHARED_USER_DIRS 512
// 32-bit shared regions reuse 2MB page tables, not necessarily entire 1GB
// directories. Keep the virtual slot in the identity too: a keeper must map
// this same table at this same address. Put the 11-bit virtual slot in bits
// 51..61 so physical addresses up to 512 GB+ never collide with it.
#define SHARED_COMPAT_TAG (1ULL << 63)
#define SHARED_COMPAT_KERNEL (1ULL << 62)
// 64-bit macOS 10.6-10.12 (Snow Leopard through Sierra) nests the dyld shared
// cache at level 1 (2 MB page tables) rather than level 2 (1 GB directories).
// Tag with bit 61 and carry the 14-bit 2 MB slot offset from SHARED_USER_BASE in bits 44..57.
#define SHARED_USER_PT_TAG (1ULL << 61)
static inline bool engine_shared_user_pt_address(uint64_t rip) {
    return rip >= SHARED_USER_BASE && rip < SHARED_USER_END && (rip & ((1ULL << 21) - 1)) < (1ULL << 21) - 4096;
}
// A 32-bit (compat) domain carries rip bits 21..31 in bits 51..61, so one for code at or above 2 GB (Lion's
// and Snow Leopard's 32-bit system libraries) also has bit 61 set: test the 64-bit 2 MB PT kind with this, never the bit alone.
static inline bool engine_shared_is_user_pt_domain(uint64_t domain) {
    return (domain & (SHARED_COMPAT_TAG | SHARED_USER_PT_TAG)) == SHARED_USER_PT_TAG;
}
static inline uint64_t engine_shared_user_pt_domain(uint64_t rip, uint64_t table) {
    return SHARED_USER_PT_TAG | (((rip - SHARED_USER_BASE) >> 21) << 44) | table;
}
static inline bool engine_shared_compat_address(uint64_t rip) {
    return rip < (1ULL << 32) && (rip & ((1ULL << 21) - 1)) < (1ULL << 21) - 4096;
}
static inline uint64_t engine_shared_compat_domain(uint64_t rip, uint64_t table) {
    return SHARED_COMPAT_TAG | ((rip >> 21) << 51) | table;
}
#define MAX_VIEWS 256 // two or three per x86 address space, and one that goes takes its blocks with it: a desktop has a hundred processes
#define OFF_RSTACKS (OFF_HASH + MAX_VIEWS * HASH_BYTES) // EL0 rw, per vCPU and view: 16 KB guard (unmapped), then a 16 KB shadow return stack (1536..1664 MB)
#define OFF_BLOCKS (792ULL << 20) // EL1 ro: block table (32 MB for shared part 0), then pc maps at 824 MB
#define BLOCKS_MAX (1ULL << 20) // 1,048,576 shared blocks = 32 MB (matches 248 MB p0)
#define BLOCKS_MAX_PRIV (1ULL << 20) // 1,048,576 private blocks = 32 MB
#define OFF_PCMAP (824ULL << 20)
#define PCMAP_BYTES (128ULL << 20) // 33,554,432 PcMap entries per partition
#define OFF_PT (256ULL << 20) // EL1 rw: static hole tables, then the shadow pool
#define PT_STATIC_BYTES (1ULL << 20)
#define SHADOW_POOL_BYTES (255ULL << 20) // after the static tables, up to OFF_SHADOW_META
#define OFF_SHADOW_META (512ULL << 20) // EL1 rw: shadow page descriptors, hash, rmap
#define OFF_PAGEINFO (768ULL << 20) // EL1 rw, one byte per guest page frame (16 MB = 64 GB RAM, covers all < PRIV_IPA)
// The code cache's second part, for blocks of one view: stubs at both ends so ±128 MB B/BL reaches every word, plus its own block/pcmap tables.
#define OFF_STUBS2 (1664ULL << 20)
#define OFF_CC2 (1666ULL << 20)
#define OFF_STUBS2_HI (OFF_CC2 + CC_SIZE) // 1914 MB: stub copy for upper half of OFF_CC2
#define OFF_BLOCKS2 (1916ULL << 20) // 32 MB (1916..1948 MB)
#define OFF_PCMAP2 (1948ULL << 20) // 128 MB (1948..2076 MB < 2304 MB PRIV_SIZE)
#define CC_PART2_WORD ((OFF_CC2 - OFF_CC) / 4)

// Dedicated read-only constant pages, clear of the note summary and translated code.
#define OFF_CONST (1002ULL << 20)
#define OFF_CONST_GF2P8_INV (OFF_CONST + 0x4000ULL)
#define OFF_SHARED_HASH (2080ULL << 20)
#define SHARED_HASH_BITS 22
#define SHARED_HASH_ENTRIES (1ULL << SHARED_HASH_BITS)
#define SHARED_HASH_BYTES (SHARED_HASH_ENTRIES * 32ULL)
// Part 0 (shared kernel + dyld shared cache): 500 MB span (two 250 MB banks, each with 4 MB stubs+islands at its midpoint)
// so every word in [0..250 MB) is within ARM64 +-128 MB b/bl reach of OFF_STUBS and every word in [250..500 MB) is within reach of OFF_STUBS_0B.
#define OFF_FLAG_DEOPT (2208ULL << 20)
#define FLAG_DEOPT_BYTES (32ULL << 20)
#define OFF_FLAG_DEOPT2 (OFF_FLAG_DEOPT + FLAG_DEOPT_BYTES)
#define FLAG_DEOPT_BYTES_1 (16ULL << 20)
_Static_assert(OFF_PCMAP2 + PCMAP_BYTES <= OFF_SHARED_HASH, "shared hash overlaps private PcMap");
_Static_assert(OFF_SHARED_HASH + SHARED_HASH_BYTES <= OFF_FLAG_DEOPT, "shared hash overlaps deopt records");
_Static_assert(OFF_FLAG_DEOPT2 + FLAG_DEOPT_BYTES_1 <= PRIV_SIZE, "deopt storage exceeds private memory");
typedef struct {
    uint64_t rip; // 0 empty, 1 tombstone, else guest rip (atomic release/acquire)
    uint64_t arm; // target ARM VA in Part 0 code cache
    uint64_t key; // shared domain key
    uint64_t seq; // 64-bit seqlock: even = quiescent, odd = writer mutating slot
} SharedHashEntry;
_Static_assert(sizeof(SharedHashEntry) == 32, "shared hash probe stride");
#define TR_BUSY 0xB05B05ULL
#define KEY_PFN_USER 0x60000000u
#define KEY_PFN_COMPAT 0x01000000u
#define KEY_PFN_KERN 0x02000000u
#define KEY_PFN_FP_TRAP 0x04000000u
#define KEY_PFN_LEGACY 0x08000000u
#define KEY_PFN_AVX_OFF 0x10000000u
#define IS_KEY_PFN_USER(k) (((uint32_t)(k) & 0xE0000000u) == KEY_PFN_USER)

// Part 0 4-slot chronological ring-generation layout + mid-cache 4 MiB Tier-2 islands:
//   Slot 0: [0..61 MiB), Slot 1: [61..122 MiB), CC_T2: [122..126 MiB), Slot 2: [126..187 MiB), Slot 3: [187..248 MiB).
//   Every slot word is within ±126 MiB of CC_T2 and ±126 MiB of OFF_STUBS / OFF_STUBS_HI.
#define P0_SLOTS 4U
#define P0_SLOT_BYTES (61ULL << 20)
#define P0_SLOT_WORDS ((uint32_t)(P0_SLOT_BYTES / 4ULL))
#define P0_BLOCKS_PER_SLOT ((uint32_t)(BLOCKS_MAX / P0_SLOTS))
#define P0_PCMAP_PER_SLOT ((uint32_t)((PCMAP_BYTES / sizeof(uint32_t)) / P0_SLOTS))
#define CC_T2_OFF (122ULL << 20)
#define CC_T2_SIZE (4ULL << 20)
#define CC_T2_WORDS ((uint32_t)(CC_T2_SIZE / 4ULL))
#define CC_T2_WORD0 ((uint32_t)(CC_T2_OFF / 4ULL))
#define CC_T2_WORD1 ((uint32_t)(CC_PART2_WORD + CC_T2_WORD0))
#define OFF_BLOCKS_T2 (952ULL << 20) // 512 KiB in unused 952..1024 MiB (EL1 rw): 8192 BlockEntries per partition
#define T2_BLOCKS_MAX 8192U
#define OFF_META_T2 (953ULL << 20) // 1 MiB in unused 953..954 MiB (EL1 rw): 8192 T2TrapMeta (64B) per partition
#define OFF_PCMAP_T2 (954ULL << 20) // 8 MiB in unused 952..1024 MiB (EL1 rw): 1M PcMaps per partition
#define T2_PCMAP_ENTRIES (1U << 20)
#define OFF_SMC_MAX (968ULL << 20)  // 16 MiB EL1 rw: per-frame max translated end offset in 16B chunks (0..255)
#define OFF_SMC_HITS (984ULL << 20) // 16 MiB EL1 rw: per-frame saturating cross-page SMC counter (0..255)
// Lock-free DMA/TCG write notification ring (8192 slots = 32 KiB) + hierarchical summary bitmap (1 bit / 64 frames = 32 KiB).
#define NOTE_RING_CAP 8192U
#define NOTE_RING_MASK (NOTE_RING_CAP - 1U)
#define NOTE_SUMMARY_SHIFT 6U // 1 bit covers 64 guest 4 KiB frames (256 KiB); 1 u64 word covers 4096 frames (16 MiB)
#define NOTE_SUMMARY_WORDS ((16ULL << 20) >> (NOTE_SUMMARY_SHIFT + 6U)) // 4096 u64 words = 32 KiB (covers 64 GiB RAM)
#define OFF_NOTE_RING (1000ULL << 20)
#define OFF_NOTE_SUMMARY (OFF_NOTE_RING + (64ULL << 10))
#define T2_SAMPLE_RING 64U
#define T2_MAX_STK_SLOTS 2U
#define T2_MAX_STK_SLOTS_32 8U
#define T2_MAX_YMM_SLOTS 8U
#define T2_MAX_BORROW_XMM 2U
#define T2_MAX_BORROW_GPR 8U
#define T2_META_FLAG_ACTIVE 1U
#define T2_META_FLAG_COMPAT32 2U
#define T2_META_FLAG_BORROW_GPR 4U
#define T2_META_FLAG_X87_RES 8U

// Per-Tier-2-block trap reconstruction metadata (EL1 rw at OFF_META_T2).
// When EL0 traps inside [body_start_word, body_end_word), Monitor/monitor.c uses this table to flush
// live resident ymm8..15 highs (up to 8 slots across {q24,q25,q29,q31,q26,q30} + borrowed unused XMMs),
// restore any borrowed unused guest XMM registers from EngineCtx.t2_saved_xmm, write back dirty
// promoted stack slots (64-bit: x29/S5, x24/S4; legacy32: x10..x15; WOW64: x10..x15, x8, x9) to guest RAM,
// and THEN restore borrowed WOW64 architectural GPRs (R8..R15) from EngineCtx.t2_saved_gpr.
// If EL0 traps during Preheader stack-slot loads in [pre_restore_word, body_start_word), dirty flushes are
// skipped and only borrowed XMM/GPR registers are restored before trap delivery.
typedef struct {
    uint16_t body_start_word;                 // relative to block arm_off
    uint16_t body_end_word;                   // relative to block arm_off (before epilogue/exit stubs)
    uint16_t pre_restore_word;                // relative to block arm_off (after borrowed saves, before RAM loads)
    uint8_t stk_sz_mask;                      // bit k (0..7): 1 = 8-byte slot, 0 = 4-byte slot
    uint8_t pad0;
    uint8_t ymm_reg[T2_MAX_YMM_SLOTS];        // pool slot s in 0..7: x86 ymm 8..15, or 0 if unused
    uint8_t ymm_vreg[T2_MAX_YMM_SLOTS];       // ARM64 vreg (0..31) backing pool slot s
    uint8_t ymm_wr_mask;                      // bit s (0..7): slot s may be written in loop body (dirty)
    uint8_t stk_cnt;                          // 0..2 (64-bit), 0..6 (legacy32), or 0..8 (WOW64 compat) promoted stack slots
    uint8_t stk_base;                         // x86 base GPR index (4=RSP, 5=RBP)
    uint8_t stk_dirty_mask;                   // bits 0..7: slot k is written in loop body (needs trap writeback)
    uint8_t flags;                            // T2_META_FLAG_ACTIVE | T2_META_FLAG_COMPAT32 | T2_META_FLAG_BORROW_GPR
    uint8_t borrow_cnt;                       // 0..2 borrowed unused guest XMM regs saved in EngineCtx.t2_saved_xmm
    uint8_t borrow_vreg[T2_MAX_BORROW_XMM];   // guest XMM index (0..15) saved in t2_saved_xmm[j]
    uint8_t stk_phys[T2_MAX_STK_SLOTS_32];    // ARM64 GPR index (64-bit: 29/24; legacy32: 10..15; WOW64: 10..15, 8, 9)
    union {
        int64_t d64[T2_MAX_STK_SLOTS];        // signed 64-bit displacement from stk_base
        int16_t d16[T2_MAX_STK_SLOTS_32];     // signed 16-bit displacement (T2_META_FLAG_COMPAT32; [-1024, +1024])
    } stk_disp;
    uint16_t x87_map_off;                     // word offset from block arm_off to u32 x87 state map (T2_META_FLAG_X87_RES)
    uint16_t x87_map_cnt;                     // number of u32 state-map entries ({rel_top:3, occ:8, arm_word:16})
    uint8_t  x87_used_mask;                   // bit r (0..7): relative slot r managed by T2 x87 residency (d-reg in ymm_vreg[r])
    uint8_t  x87_wr_mask;                     // bit r (0..7): relative slot r written/pushed in loop body
    uint16_t x87_pad;                         // reserved (0)
} T2TrapMeta;
_Static_assert(sizeof(T2TrapMeta) == 64, "T2TrapMeta must be 64 bytes");

static inline uint32_t engine_p0_slot_word_base(uint32_t slot) {
    return slot < 2U ? slot * P0_SLOT_WORDS : (CC_T2_WORD0 + CC_T2_WORDS + (slot - 2U) * P0_SLOT_WORDS);
}
static inline int engine_p0_slot_of_word(uint32_t word) {
    if (word < P0_SLOT_WORDS) return 0;
    if (word < P0_SLOT_WORDS * 2U) return 1;
    if (word >= CC_T2_WORD0 + CC_T2_WORDS && word < CC_T2_WORD0 + CC_T2_WORDS + P0_SLOT_WORDS) return 2;
    if (word >= CC_T2_WORD0 + CC_T2_WORDS + P0_SLOT_WORDS && word < CC_T2_WORD0 + CC_T2_WORDS + P0_SLOT_WORDS * 2U) return 3;
    return -1;
}
_Static_assert(CC_T2_OFF + CC_T2_SIZE + 2ULL * P0_SLOT_BYTES <= CC_SIZE, "P0 ring slots + CC_T2 exceed CC_SIZE");
_Static_assert(OFF_BLOCKS_T2 + 2ULL * T2_BLOCKS_MAX * 32ULL <= OFF_META_T2, "OFF_BLOCKS_T2 runs past OFF_META_T2");
_Static_assert(OFF_META_T2 + 2ULL * T2_BLOCKS_MAX * sizeof(T2TrapMeta) <= OFF_PCMAP_T2, "OFF_META_T2 runs past OFF_PCMAP_T2");
_Static_assert(OFF_PCMAP_T2 + 2ULL * T2_PCMAP_ENTRIES * 4ULL <= OFF_SMC_MAX, "OFF_PCMAP_T2 runs past OFF_SMC_MAX");
_Static_assert(OFF_SMC_HITS + (16ULL << 20) <= OFF_NOTE_RING, "OFF_SMC_HITS runs past OFF_NOTE_RING");
_Static_assert((NOTE_RING_CAP & NOTE_RING_MASK) == 0, "NOTE_RING_CAP must be a power of two");
_Static_assert(OFF_NOTE_RING + (uint64_t)NOTE_RING_CAP * sizeof(uint32_t) <= OFF_NOTE_SUMMARY, "OFF_NOTE_RING runs past OFF_NOTE_SUMMARY");
_Static_assert(OFF_NOTE_SUMMARY + (uint64_t)NOTE_SUMMARY_WORDS * sizeof(uint64_t) <= OFF_CONST && OFF_CONST + (2ULL << 20) <= OFF_HASH, "constant table overlap");
_Static_assert(OFF_CTX + MAX_VCPUS * CTX_SLOT <= OFF_PIC_TABLE, "vCPU contexts overlap OFF_PIC_TABLE");
_Static_assert(OFF_PIC_TABLE + PIC_TABLE_BYTES <= OFF_CTX_END, "OFF_PIC_TABLE exceeds OFF_CTX_END");
_Static_assert(OFF_FEX_L1 - OFF_CTX == (4ULL << 20), "OFF_FEX_L1 must remain exactly 4 MiB past OFF_CTX for vectors.s and L1 inline probes");
_Static_assert(OFF_STUBS_HI + (2ULL << 20) <= OFF_PT, "part 0 code cache + high stubs run past OFF_PT");
_Static_assert(OFF_PCMAP + PCMAP_BYTES <= OFF_HASH, "part 0 pcmap runs past OFF_HASH");
_Static_assert(OFF_RSTACKS + MAX_VCPUS * MAX_VIEWS * (32ULL << 10) <= OFF_STUBS2, "return stacks run past OFF_STUBS2");
_Static_assert(OFF_STUBS2_HI + (2ULL << 20) <= OFF_BLOCKS2, "part 1 code cache + high stubs run past OFF_BLOCKS2");
_Static_assert(OFF_BLOCKS2 + BLOCKS_MAX_PRIV * 32ULL <= OFF_PCMAP2, "part 1 blocks run past OFF_PCMAP2");
_Static_assert(OFF_PCMAP2 + PCMAP_BYTES <= PRIV_SIZE, "part 1 pcmap runs past PRIV_SIZE");

// RAM alias, EL1 only: x86 GPA + RAM_ALIAS_VA reaches guest RAM for the monitor's walker.
#define RAM_ALIAS_VA 0xF10000000000ULL

// Stubs at fixed offsets from OFF_STUBS, as laid out in Monitor/vectors.s.
#define STUB_OFF_REP_MOVS 0x200ULL
#define STUB_OFF_REP_MOVS_HEAD 0x240ULL
#define STUB_OFF_REP_STOS 0x280ULL
#define STUB_OFF_REP_STOS_HEAD 0x2C0ULL
#define STUB_OFF_REP_END 0x300ULL
// Experimental page service entries; the original bulk entries above remain the control.
#define STUB_OFF_REP_PAGE_MOVS 0x300ULL
#define STUB_OFF_REP_PAGE_MOVS_HEAD 0x340ULL
#define STUB_OFF_REP_PAGE_STOS 0x380ULL
#define STUB_OFF_REP_PAGE_STOS_HEAD 0x3C0ULL
#define STUB_OFF_REP_PAGE_END 0x400ULL
#define STUB_OFF_FEX_ENTER 0x400ULL
#define STUB_OFF_FEX_EXIT_LINKER 0x5F8ULL
#define STUB_OFF_FEX_EXIT 0x600ULL
#define STUB_OFF_FEX_EXIT_NATIVE 0x690ULL

#define STUB_OFF_X87_START      0x1000ULL
#define STUB_OFF_X87_LOAD_M32   0x1000ULL
#define STUB_OFF_X87_LOAD_M64   0x1100ULL
#define STUB_OFF_X87_STORE      0x1200ULL
#define STUB_OFF_X87_FADD_M32   0x1400ULL
#define STUB_OFF_X87_FMUL_M32   0x15C0ULL
#define STUB_OFF_X87_FSUB_M32   0x1780ULL
#define STUB_OFF_X87_FSUBR_M32  0x1940ULL
#define STUB_OFF_X87_FDIV_M32   0x1B00ULL
#define STUB_OFF_X87_FDIVR_M32  0x1CC0ULL
#define STUB_OFF_X87_FADD_M64   0x1E80ULL
#define STUB_OFF_X87_FMUL_M64   0x2040ULL
#define STUB_OFF_X87_FSUB_M64   0x2200ULL
#define STUB_OFF_X87_FSUBR_M64  0x23C0ULL
#define STUB_OFF_X87_FDIV_M64   0x2580ULL
#define STUB_OFF_X87_FDIVR_M64  0x2740ULL
#define STUB_OFF_X87_FADD_REG   0x2900ULL
#define STUB_OFF_X87_FMUL_REG   0x2B80ULL
#define STUB_OFF_X87_FSUB_REG   0x2E00ULL
#define STUB_OFF_X87_FSUBR_REG  0x3080ULL
#define STUB_OFF_X87_FDIV_REG   0x3300ULL
#define STUB_OFF_X87_FDIVR_REG  0x3580ULL
#define STUB_OFF_X87_CMP_MEM    0x3800ULL
#define STUB_OFF_X87_CMP_REG    0x3A00ULL
#define STUB_OFF_X87_REG_SIMPLE 0x3C80ULL
#define STUB_OFF_X87_FSQRT      0x4000ULL
#define STUB_OFF_X87_FILD32     0x41C0ULL
#define STUB_OFF_X87_FNSTSW     0x4240ULL
#define STUB_OFF_X87_FIST32     0x4280ULL
#define STUB_OFF_X87_FRNDINT    0x4480ULL
#define STUB_OFF_X87_FLDCW      0x4640ULL
#define STUB_OFF_X87_FNSTCW     0x4740ULL
#define STUB_OFF_X87_FWAIT      0x4780ULL
#define STUB_OFF_X87_LDMXCSR    0x47C0ULL
#define STUB_OFF_X87_STMXCSR    0x4900ULL
#define STUB_OFF_X87_FIST64     0x4940ULL
#define STUB_OFF_X87_FCOMI      0x4B40ULL
#define STUB_OFF_X87_FILD_EX    0x4DC0ULL
#define STUB_OFF_X87_MISC       0x4E80ULL
#define STUB_OFF_X87_TRANS_CONSTS 0x5100ULL
#define STUB_OFF_X87_FSIN       0x5400ULL
#define STUB_OFF_X87_FCOS       0x5780ULL
#define STUB_OFF_X87_FSINCOS    0x5B00ULL
#define STUB_OFF_X87_FPTAN      0x5E80ULL
#define STUB_OFF_X87_FPATAN     0x6280ULL
#define STUB_OFF_X87_F2XM1      0x6700ULL
#define STUB_OFF_X87_FYL2X      0x6980ULL
#define STUB_OFF_X87_FYL2XP1    0x6D80ULL
#define STUB_OFF_X87_FSCALE     0x7100ULL
#define STUB_OFF_X87_END        0x7a00ULL
#define STUBS_RESERVED_BYTES    0x8000ULL

#define RSTACK_BYTES (16ULL << 10)
#define RSTACK_SLOT (32ULL << 10)
static inline uint64_t engine_off_rstacks(uint32_t cpu) { return OFF_RSTACKS + (uint64_t)cpu * MAX_VIEWS * RSTACK_SLOT; }

// Page info bits, one byte per GPA frame, owned by the monitor.
#define PI_CODE 1 // blocks were translated from this frame
#define PI_PT 2 // a shadow page tracks this frame as a guest page table
#define PI_RAM 4 // RAM, as opposed to a device hole
#define PI_DIRECT 8 // device memory mapped straight into the VM: shadows may point at it, and nothing else about RAM holds
#define PI_NOTE 16 // pending DMA/TCG write notification in note_ring / overflow scan
#define PI_HOT_SMC 32 // frame hit repeated cross-page SMC: stays writable (no PI_CODE), blocks verify guest bytes at entry

// svc immediates from translated code and stubs. Translator requests come first, then x86 events and helpers.
// SVC_X87 literal bit. For faultable stores, the emitter records the
// saved instruction and operand addresses after writing guest memory.
#define X87_DEFER_MEM_ENV (1u << 19)

enum {
    SVC_DIRECT = 1, // literal target follows: fall through or jump stub. ELR points at the literal.
    SVC_JCC, // as above, a third word holds the distance back to the b.cond
    SVC_CALL, // as SVC_DIRECT, x30-4 is the bl site
    SVC_LOOKUP_MISS, // x16 target, x30 return
    SVC_DEAD, // this block was invalidated; ELR-4 finds it
    SVC_STOP, // literal: u32 stop reason index
    SVC_SINGLE_DONE, // end of a one-off single-instruction block, literal target follows
    SVC_FEX_LINK, // FEX direct branch lazy linker: ELR points to 4 movz/movk words
    SVC_PIC_FILL, // Polymorphic/monomorphic inline PIC one-time way fill: x16 target, ELR points to 4 u32 meta words (off_br, off_gate, pic_slot, is_call)
    SVC_SMC_STALE, // PI_HOT_SMC entry byte/CRC mismatch: ELR points to u64 entry_rip; kills only this stale block and re-translates
    SVC_STOP_CHECK = 15,
    // x86 events
    SVC_SYSCALL = 16, // x16 next rip
    SVC_SYSRET,
    SVC_IRET,
    SVC_INT, // x16 next rip, x17 vector
    SVC_INT3,
    SVC_UD2, // architectural UD2 (0F 0B): unconditional #UD delivered directly in EL1
    SVC_UD, // #UD at this instruction, literal rip (hybrid mode delegates oracle to TCG)
    SVC_DE, // #DE
    SVC_GP0, // #GP(0)
    SVC_HLT,
    SVC_CPUID,
    SVC_RDTSC,
    SVC_RDTSCP,
    SVC_RDMSR,
    SVC_WRMSR,
    SVC_CLI,
    SVC_STI,
    SVC_POPF, // x16 value, x17 next rsp
    SVC_MOV_CR_READ, // x16 cr number, result in x16
    SVC_MOV_CR_WRITE, // x16 cr number, x17 value
    SVC_INVLPG, // x16 va
    SVC_INVPCID,
    SVC_WBINVD,
    SVC_LGDT, // x16 base, x17 limit
    SVC_LIDT,
    SVC_SGDT, // result x16 base, x17 limit
    SVC_SIDT,
    SVC_LTR, // x16 selector
    SVC_STR, // result x16
    SVC_LLDT,
    SVC_SLDT,
    SVC_VERR, // x16 selector, updates ZF in SPSR
    SVC_VERW, // x16 selector, updates ZF in SPSR
    SVC_MOV_SEG_WRITE, // x16 segment index, x17 selector
    SVC_MOV_SEG_READ, // x16 segment index, result x16
    SVC_IN, // x16 port, x17 size, result x16
    SVC_OUT, // x16 port, x17 size, x22 value
    SVC_SWAPGS,
    SVC_LDMXCSR, // x16 value
    SVC_STMXCSR, // result x16
    SVC_FXSAVE, // x16 address of 512-byte buffer, already probed writable
    SVC_FXRSTOR,
    SVC_MFENCE_UNUSED,
    SVC_CLTS,
    SVC_SYSENTER,
    SVC_SYSEXIT, // x16 1 with REX.W
    SVC_FAR, // x16 offset, x17 selector, x22 kind (0 retf, 1 call, 2 jmp) | operand size << 8 | retf's immediate << 16
    SVC_X87, // literal: u32 op, u64 rip. x20 the effective address, x16 and x17 a value loaded. Stores: x16 and x17 the value, x23 the state word to commit after it
    // Helpers: operands in x16, x17, x22, x23. Results as documented in monitor.c. Flags come back in x22 (nzcv), x23 (pf), x24 (aux).
    SVC_H_SHIFT = 64, // narrow and rotate-through-carry shifts: x16 value, x17 count, x22 kind|size<<8. x16 result
    SVC_H_SHD, // shld/shrd: x16 dst, x17 src, x22 count, x23 size|isright<<8. x16 result
    SVC_H_MUL, // mul/imul narrow: x16 a, x17 b, x22 size|signed<<8. x16 low, x17 high
    SVC_H_DIV, // x16 low, x17 high, x22 divisor, x23 size|signed<<8. x16 quotient, x17 remainder
    SVC_H_BITSCAN_UNUSED,
    SVC_H_PCMPISTRI, // x16, x17 the first operand, x22, x23 the second, x24 imm8. x16 the index, x22 to x24 flags as data
    SVC_H_RMWFLAGS_UNUSED,
    SVC_REP_PAGE = 71, // internal only: exact page-REP stub head; x17=32/element bytes
    SVC_LSL = 72, // x16 selector, returns 32-bit limit in x16 and updates ZF in SPSR
    SVC_MOV_DR_READ = 73, // x16 dr number (0..7), result in x16
    SVC_MOV_DR_WRITE = 74, // x16 dr number (0..7), x17 value
    SVC_AVX_MODE = 75, // x16: 0=set avx_active=0 (VZEROALL), 1=set avx_active=1 (256-bit VEX write), 2=XSETBV sync
    SVC_NM = 76, // #NM (vector 7) at rip_here(c->elr - 4)
    SVC_SIMD_TRAP = 77, // MMX/SSE/AES/SHA/LDMXCSR/STMXCSR under FP_TRAP: CR0.EM=1 -> #UD, else #NM
    SVC_AVX_TRAP = 78, // VEX vector ops under FP_TRAP: CR0.TS=1 -> #NM, else #UD
    SVC_RDRAND = 79, // x16: 0=RDRAND 1=RDSEED, x17: operand size (2,4,8); returns value in x16, updates flags (CF=0/1, rest=0)
    SVC_RDPID = 80, // returns IA32_TSC_AUX (32-bit zero-extended) in x16 without touching flags
    SVC_XGETBV1 = 81, // ECX=1 XGETBV: checks CPUID.(0DH,1):EAX[2] (#GP(0) if absent) and returns XCR0 in EAX:EDX
    SVC_VM3D_HWVSYNC = 82, // EL0 Split-R/X vm3dmp HW-IRQ VSync trap; literal u64 guest RIP follows
    SVC_X87_FLUSH_D = 83,
    SVC_LAR = 84,
    SVC_XSAVE = 85,
    SVC_XRSTOR = 86,
    SVC_XSETBV = 87,
};

// Opt-in metadata for SVC_H_SHIFT only. The semantic kind is bits 0..2 and
// operand bytes are bits 8..15; profiling must never become part of the width.
#define SHIFT_HELPER_PROFILE_MEM (1ULL << 16)
#define SHIFT_HELPER_PROFILE_CL (1ULL << 17)
#define SHIFT_HELPER_PROFILE_MARK (1ULL << 18)
#define SHIFT_HELPER_PROFILE_BUCKETS 256

// Hypervisor calls from monitor to host: hvc #code, arguments and results in EngineCtx.req.
enum {
    HC_NONE = 0,
    HC_TRANSLATE, // req.a[0] view, a[1] rip, a[2] site VA or 0, a[3] link kind (svc number) or 0, a[4] 1 for single instruction
                  // result r[0] arm, r[1] nonzero if fetch fault at VA r[1]-1. Host reports frames used in r[2], r[3] (GPA|1 or 0)
    HC_SMC, // a[0] gpa: invalidate frame
    HC_VIEW_INVALIDATE_VA, // a[0] view, a[1] va: invalidate blocks at this page in the view
    HC_STOP, // a[0] reason code, a[1] x86 rip, a[2..4] detail
    HC_SYSCALL, // user-mode shim (no IDT model): regs in ctx
    HC_MMIO, // a[0] gpa, a[1] size, a[2] is write, a[3] value. r[0] read value
    HC_PORT, // a[0] port, a[1] size, a[2] is write, a[3] value. r[0] read value
    HC_RDMSR, // a[0] msr. r[0] value, r[1] 1 if unhandled (#GP)
    HC_WRMSR, // a[0] msr, a[1] value. r[1] 1 if unhandled
    HC_CPUID, // a[0] leaf, a[1] subleaf. r[0..3] eax,ebx,ecx,edx
    HC_HLT, // guest halted with interrupts possibly enabled. Host returns when an interrupt may be pending.
    HC_IRQ, // refresh the host IRQ line; a[0] allows acknowledging a Hybrid vector. r[0] vector or -1
    HC_APIC_EOI, // a[0] vector: EOI of a level-triggered vector, for the host's IO-APIC
    HC_APIC_ICR, // a[0] icr: an IPI the monitor cannot finish itself
    HC_BOUNDARY, // a[0] x86 rip: the vCPU stopped at an instruction boundary on request. r[0] rip to continue at
    HC_VIEW_DROP, // a[0] view, being reused for another address space
    HC_DEBUG, // a[0] a[1] printable
    HC_NOTE, // hybrid, for the tally. a[0] 1 process syscall (a[1] next rip), 2 wait4 returning (a[1] rip, a[2] status pointer), 3 user fault (a[1] rip, a[2] vector, a[3] error)
    HC_FALLBACK, // layout as HC_STOP. The host runs this x86 instruction elsewhere and sets the state; r[0] is the rip to continue at
    HC_YIELD, // a lock has been held a long time: let the host run something else
    HC_PARK, // out of the code cache for a moment, in case another vCPU is resetting it
    HC_VIEW_FORGET, // a[0] view: empty its lookup table, as a slot above a shared directory changed
    HC_CALL_TAIL, // a[0] a cross-key call/jump site, a[1] its x86 target: use a view lookup without repeatedly entering the monitor
    HC_CODE_FETCH_RETRY, // a[0] ARM pc, a[1] x86 block entry or 0, a[2] this vCPU's retry count (only the first few are reported)
    HC_APIC_TPR, // a[0] new TPR (bits 7:4): hybrid mode fast-path for CR8/TPR writes without TCG fallback
    HC_VMPORT, // a[0] port (0x5658), a[1] size, a[2] is write; syncs RAX/RCX/RDX/RBX/RBP/RSI/RDI directly with QEMU vmport (r[1]=1 handled, r[0]=EAX)
    HC_IPI_KICK, // a[0] bitmask of target vCPUs in engine needing batched hv_vcpus_exit (0 BQL); a[1] bitmask of targets off-engine needing TCG wake
    HC_RDRAND, // a[0] operand size (2,4,8); r[0] CSPRNG value, r[1] 1 on success (CF=1) or 0 on failure (CF=0)
    HC_VM3D_HWVSYNC, // a[0] view, a[1] hook rip, a[5] cr3 -> r[0] target_rip (0=fallback single-step), r[1] push_rs_zero
    HC_APIC_KICK,
    HC_VIEW_INVALIDATE_BATCH,
};

// Stop reasons for HC_STOP.
enum {
    STOP_GUEST_HALT = 0,
    STOP_UNTRANSLATED, // a[2]: index into the translator's reason list
    STOP_MONITOR_FAULT, // exception taken while in the monitor. a[2] esr, a[3] far, a[4] elr
    STOP_UNSUPPORTED, // a[2]: pointer-free reason code, see monitor.c
    STOP_TRIPLE_FAULT,
    STOP_GUEST_FAULT_NO_IDT, // user-mode shim: x86 exception with no IDT model. a[2] vector, a[3] error code, a[4] cr2
    STOP_SHADOW_FULL,
    STOP_FALLBACK, // hybrid only, a[2]: why, FB_*
};

// Why a hybrid engine hands an instruction to the host although it could have decoded it. The state these belong to lives in QEMU's CPU.
enum {
    FB_UD, // the decoder knows no such instruction; only the host's CPU model can say whether it exists
    FB_HLT,
    FB_FX, // fxsave or fxrstor on a device or tracked frame, with an unmasked MXCSR, or under CR4 and EFER settings the monitor leaves to QEMU
    FB_CR8, // the TPR is in QEMU's APIC
    FB_RDMSR, // a[3] msr
    FB_WRMSR, // a[3] msr
    FB_FETCH_NOT_RAM, // a[3] gpa
    FB_CLTS, // only with LC_HVDBT_CLTS_TCG=1, to compare
    FB_VMPORT, // the VMware backdoor port: its device model reads and writes the CPU's registers, which only TCG's CPU can show it
    FB_X87, // an x87 operation with an exception unmasked or pending, a[3] its opcode: only TCG raises #MF
    FB_DR, // debug register write or mapping activating a watchpoint or mapped execution breakpoint
};

// What the kernel model just did, for a person reading the tally: delivery, iret, syscall, sysret, CR3 writes, oldest overwritten. Hybrid only.
typedef struct {
    uint64_t rip, a, cr3; // a: error code, iret target, or the CR3 value written
    uint32_t kind, vector; // kind: 'E' event delivered, 'I' iret (vector: target CS), 'C' CR3 write, 'S' syscall, 'R' sysret
} EngineEvent;
#define EVENT_RING 128

// Why translated blocks die, for the tally.
enum { KILL_STORE, KILL_NOTE, KILL_PT_LEAF, KILL_PT_TABLE, KILL_PT_FLOOD, KILL_RECLAIM, KILL_VIEW_DROP, KILL_DEVICE_MOVED, KILL_KINDS };

typedef struct {
    uint64_t x[31]; // +0: x0-x30, saved on every monitor entry
    uint64_t elr; // +248
    uint64_t spsr; // +256
    uint64_t esr; // +264
    uint64_t far; // +272
    // Read and written by translated code. Offsets are used in stubs; keep them fixed.
    int64_t df; // +280: +1 or -1
    uint64_t kernel_gs_base; // +288
    uint64_t rs_top; // +296: reset value for R_RS in the current view
    uint64_t rflags_sys; // +304: every RFLAGS bit except CF PF AF ZF SF OF DF. Bit 1 always set
    union {
        uint64_t rsvd_el0[3];
        struct {
            uint32_t x87_fast, x87_fast_pad; // +312, guard bits for EL0 x87 stubs
            uint32_t seg_fast_mask, seg_fast_pad;
            uint64_t l1_cache_va;
        };
    };

    // Host request block.
    uint64_t req_a[6]; // +344
    uint64_t req_r[4];

    // Monitor-owned x86 system state; the host may read it stopped.
    uint64_t cr0, cr2, cr3, cr4, efer;
    uint64_t star, lstar, cstar, sfmask;
    uint64_t gdtr_base, idtr_base;
    uint32_t gdtr_limit, idtr_limit;
    uint16_t tr, ldtr, seg_sel[6]; // es cs ss ds fs gs
    uint64_t tss_base;
    uint32_t tss_limit;
    uint32_t cpl;
    uint32_t mxcsr; // control bits; status bits live in FPSR
    uint32_t view; // current view index
    uint32_t model_kernel; // 0 user-mode shim: syscall and faults go to the host. 1 full x86 kernel model.
    uint32_t vcpu_count; // in the first context: how many this VM runs. Set before any of them starts
    uint64_t irq_shadow_rip; // interrupts wait until the instruction at this rip has run: the sti shadow
    uint32_t irq_pending; // host or in-VM APIC has an interrupt ready
    uint32_t halted;
    uint32_t stepping; // walking to an x86 boundary with the software step
    uint32_t pool_limit; // shadow pool pages, 0 for all of them; tests shrink it
    uint32_t tr_flushed; // the translator reset the code cache; every return stack is stale
    uint64_t shared_dirs[SHARED_USER_DIRS]; // witnessed 64-bit directories or tagged 32-bit table/virtual-slot identities
    uint32_t shared_dir_count;
    uint32_t share_user; // 0: LC_HVDBT_NO_SHARE, or not hybrid
    uint32_t direct_flush; // device memory left the VM: shadows may still point at it, drop them before running on
    // x87 and MMX state, by physical register. mm holds the significands, and translated code loads and stores them.
    uint64_t mm[8];
    uint16_t fp_exp[8]; // sign and exponent
    // One word, so that an x87 store commits with one ARM store once its memory operand is written. MMX writes the first two bytes alone.
    uint8_t fp_top;
    uint8_t fp_tags; // bit set: register in use, as FXSAVE's abridged tag
    uint16_t fsw; // the TOP bits stay zero, TOP is fp_top
    uint16_t fcw, fop, fcs, fds;
    uint64_t fip, fdp;
    uint32_t compat; // CS.L clear: 32-bit user code. In this state the low eight GPRs always have their top halves clear, and the view is a separate one
    uint32_t seg_bad; // user eligibility in bits0–5, supervisor in8–13; see compat_segments.h
    uint64_t ldt_base;
    uint32_t ldt_limit, mon_fp_mode; // mon_fp_mode: MON_FP_* bits read directly by vectors.s/EL0
    uint64_t sysenter_cs, sysenter_esp, sysenter_eip;
    uint64_t ram_size;
    uint64_t kernel_view_tag;

    // Virtual local APIC. The host sets bits in apic_host_irr atomically from any thread and raises the IRQ line.
    uint64_t apic_base, hybrid_apic_page;
    uint32_t apic_enabled, apic_id, apic_tpr, apic_ldr, apic_dfr, apic_svr, apic_icr_lo, apic_icr_hi;
    uint32_t apic_lvt_timer, apic_lvt[5], apic_tmict, apic_tdcr, apic_timer_shift, stop_requested;
    uint32_t apic_irr[8], apic_isr[8], apic_tmr[8], apic_host_irr[8], apic_host_level[8];
    uint64_t apic_deadline_cnt, apic_timer_start_cnt, apic_tsc_deadline;
    uint64_t stat_apic_timer, stat_ipi_self;

    // Blocks, published by the host.
    uint64_t block_count, block_count_private; // the code cache's two parts: see "code cache" in translate.c
    uint64_t tsc_offset;

    // Statistics, read by the host.
    uint64_t stat_svc[128];
    uint64_t stat_fills, stat_dirty, stat_pf_delivered, stat_pt_writes, stat_pt_writes_zap, stat_pt_step, stat_smc,
        stat_mon_wait, stat_mon_hold[6], stat_irq, stat_steps, stat_hlt_polled, stat_cr3, stat_iret, stat_syscall, stat_mmio, stat_mmio_vm, stat_view_evictions, stat_pt_unshadow, stat_pool_reclaim;

    // Hybrid mode: QEMU's TCG owns everything the engine does not, and takes single instructions back through HC_FALLBACK.
    uint32_t hybrid;
    uint32_t irq_line; // set from any thread: QEMU's APIC may have an interrupt. Level, not edge: stays set while IF is clear.
    uint32_t resume_mxcsr;
    uint32_t clts_on_host;
    uint64_t tsc_ns_offset, tsc_num, tsc_den; // TSC = ns + ns * num / den + tsc_offset; see tsc_counter_offset below.
    // Frames written behind the monitor's back (DMA, TCG), holding code or page tables. Many producers, consumed in the monitor.
    uint32_t note_head, note_tail, note_overflow, apic_irr_prio;
    uint32_t note_ring[256]; // frame + 1
    uint64_t stat_note_code, stat_note_pt, stat_nm, stat_pt_stale, stat_links_here, stat_stack_deepest;
    uint64_t stat_vector[256], vector_last_rip[256], vector_last_err[256], vector_last_cr3[256]; // every delivery, software int and #GP included
    uint64_t event_next;
    EngineEvent events[EVENT_RING];
    uint64_t user_pf_next;
    EngineEvent user_pf[32]; // user page faults: rip, a is CR2, vector is the error code. What a process that dies of a signal touched last
    // Opt-in observations only, appended to preserve every existing assembly/emitter offset. Per-vCPU, not c0 aggregates.
    uint32_t profile_mmu_observations, pad_mmu_observations;
    uint64_t stat_mmu_counter_hz;
    uint64_t stat_mmu_first_walk_calls, stat_mmu_first_walk_samples, stat_mmu_first_walk_ticks;
    uint64_t stat_mmu_locked_rewalk_calls, stat_mmu_locked_rewalk_samples, stat_mmu_locked_rewalk_ticks;
    // Indices: plain32, plain64, LSE32, LSE64. Compare operand-width values observed before/after; no store is skipped.
    uint64_t stat_mmu_store_observed[4], stat_mmu_store_unchanged[4];
    // Per-vCPU count-only census: cause(threshold/inactive/both)*2 + keeper; X marks reason*4 + keeper*2 + valid.
    uint64_t stat_mmu_flood_decisions[6], stat_mmu_xmark_zaps[KILL_KINDS * 4];
    // Experimental/default off. State is per-vCPU; counters do not imply elapsed time or saved body kills.
    uint32_t keeper_inactive_guard, pad_keeper_inactive_guard;
    uint64_t stat_keeper_inactive_suppressed, stat_keeper_inactive_threshold_fallbacks;
    // Opt-in, per-vCPU helper-entry counts, not retired instructions or time.
    // Index: ((((kind*4 + log2(bytes))*2 + memory)*2 + CL)*2 + masked_zero).
    // masked_zero tests the x86 31/63 mask, before a rotate's further modulo.
    uint32_t profile_shift_helpers, pad_shift_helpers;
    uint64_t stat_shift_helpers_unclassified;
    uint64_t stat_shift_helpers[SHIFT_HELPER_PROFILE_BUCKETS];
    // Experimental/default off. Append only: preserve all earlier emitter/assembly offsets.
    // Exchanges/equal/changed count stores; leaf/xmark skips count nonempty shadow mirrors, not saved bodies or time.
    uint32_t pte_same64, pad_pte_same64;
    uint64_t stat_pte_same64_exchanges, stat_pte_same64_equal, stat_pte_same64_changed;
    uint64_t stat_pte_same64_leaf_skips, stat_pte_same64_xmark_skips;
    uint64_t stat_rep_page_prefixes, stat_rep_page_bytes; // per-vCPU positive commits only; no invocation/decline inference
    // Add the HVF virtual-counter offset BEFORE converting to nanoseconds.
    // Splitting the conversion into two rounded terms differs from QEMU.
    uint64_t tsc_counter_offset;
    // Opt-in helper-entry census, not retired instructions/time. Append only.
    // 0..63: memory esc*8+reg;64..575: register esc*64+(ModRM&63);576:FWAIT.
    uint32_t profile_x87_helpers, pad_x87_helpers;
    uint64_t stat_x87_helpers_unclassified, stat_x87_helpers[577];
    // Enabled only with the existing explicit MMU-observation diagnostic.
    // Append only: preserve earlier assembly/emitter offsets and slot size.
    EngineNoteRescanRing note_rescans;
    // vCPU zero publishes the VM's effective FPCR.NEP before translating.
    uint32_t fpcr_merges_scalar;
    // Code publication generation: the host translator stores a new value in
    // every vCPU's slot after writing code and before publishing a lookup for it.
    // code_synced is the last value this vCPU saw before executing ISB in
    // stub_lookup. A hit runs code another thread wrote, and on Apple M3 (H15)
    // cores only this vCPU's own ISB discards instructions fetched before that write.
    uint64_t code_gen __attribute__((aligned(8)));
    uint64_t code_synced;
    // Extreme Fast x87 shadow IEEE-754 double cache: bit p of fp_d_valid means fp_d[p] is authoritative.
    // Lazy-flushed back to mm[p]/fp_exp[p] on SVC_X87, FXSAVE, HC_FALLBACK, and HC_BOUNDARY.
    uint64_t fp_d_valid;
    uint64_t fp_d[8];
    uint64_t xcr0;
    uint32_t avx_active, pad_avx_active; // L2 AVX state: 1 when any YMM upper 128-bit register may be non-zero
    uint64_t ymm_hi[16][2] __attribute__((aligned(16)));
    uint64_t cpuid0_cached;
    uint64_t cpuid0_eax_ebx;
    uint64_t cpuid0_ecx_edx;
    uint32_t mon_irq_taken;
    uint32_t pad_mon_irq_taken;
    // Hybrid EL1 fast paths (LAPIC deferred edge-EOI, HPET main counter, platform MSRs). Append-only.
    uint32_t hybrid_apic_vapic;
    uint32_t hybrid_eoi_pending;
    uint64_t hybrid_apic_base_msr;
    uint64_t msr_core_thread_count;
    // VM-wide HPET counter calibration in c0 (seqlock: even = stable, odd = updating). Read-only in EL1.
    uint32_t hpet_fast_seq;
    uint32_t hpet_fast_enabled;
    int64_t hpet_fast_offset_ns;
    uint64_t hpet_fast_expire_ns;
    uint64_t hpet_fast_floor_tick;
    // Part 0 ring-generation block counts + Tier-2 hot-loop tables & IRQ sampling ring. Append-only.
    uint32_t p0_ring_active;
    uint32_t p0_ring_pad;
    uint64_t p0_slot_block_count[P0_SLOTS];
    uint64_t p0_slot_gen[P0_SLOTS];
    uint64_t t2_block_count[2];
    uint32_t t2_sample_head;
    uint32_t t2_sample_pad;
    uint64_t t2_sample_ring[T2_SAMPLE_RING];
    // Stage-1 huge pages (2 MiB L2 Block + 64 KiB PTE_CONT). Append-only.
    uint32_t hugepages_disabled; // bit 0: disable 2 MiB L2 block, bit 1: disable 64 KiB PTE_CONT
    uint32_t hugepages_pad;
    uint64_t stat_hp_2m_fills;
    uint64_t stat_hp_2m_splits;
    uint64_t stat_hp_64k_fills;
    uint64_t stat_hp_64k_breaks;
    // Opt-in EL1 exact CNTVCT_EL0 time slicing (LC_HVDBT_PROFILE). Append-only.
    uint32_t profile_el1_ticks;
    uint32_t profile_el1_pad;
    uint64_t stat_el1_sync_svc_ticks;
    uint64_t stat_el1_sync_dabt_ticks;
    uint64_t stat_el1_irq_ticks;
    uint64_t stat_el1_hvc_ticks;
    // Dynamic HVF-exposed ARM64 ISA capabilities (ISA_FEAT_*), probed in EL1 mon_init on vCPU 0. Append-only.
    uint32_t isa_features;
    uint32_t isa_features_pad;
    // Per-vCPU active view PIC epoch (always >= 2; shared view_epoch[] lives in page 0 of OFF_PIC_TABLE). Append-only.
    uint64_t pic_epoch;
    // Fine-grained shadow PT lock ablation switch (LC_HVDBT_GLOBAL_MON_LOCK=1 forces legacy global mon_lock). Append-only.
    uint32_t global_mon_lock;
    // Opt-in user-mode JIT Fast Path 1/2/3 & PI_HOT_SMC (LC_HVDBT_HOT_SMC=1; default 0 avoids Chrome V8 p1 churn).
    uint32_t opt_hot_smc;
    // Tier-2 borrowed unused guest XMM save area (saved in Preheader, restored on exit or trap). Append-only.
    uint64_t t2_saved_xmm[T2_MAX_BORROW_XMM][2] __attribute__((aligned(16)));
    // Hybrid lockless Fast-IPI state (Fixed edge-triggered IPIs bypass QEMU BQL). Append-only.
    uint32_t hybrid_in_engine;       // 1 while inside engine_run(); cleared with SEQ_CST under BQL before draining IRR
    uint32_t hybrid_hlt_polling;     // 1 while spinning inside EL1 SVC_HLT poll loop (0-VM-exit wake target)
    uint32_t hybrid_apic_active;     // 1 when QEMU LAPIC is SW-enabled in xAPIC mode (no x2APIC)
    uint32_t hybrid_apic_id;         // Mirrored QEMU apic->id (8-bit physical ID)
    uint32_t hybrid_apic_ldr;        // Mirrored QEMU apic->log_dest (8-bit logical dest)
    uint32_t hybrid_apic_dfr;        // Mirrored QEMU apic->dest_mode (0xf=flat, 0x0=cluster)
    uint32_t hybrid_fast_irr_prio;   // Highest priority (vec & 0xf0) across fast-IPI apic_host_irr|apic_irr
    uint32_t hybrid_xp_smp;          // XP family (x86 and x64), replaces padding without moving fields
    uint64_t stat_fast_ipi_el1;      // Fast IPIs delivered purely in EL1 with 0 VM exits
    uint64_t stat_fast_ipi_kick;     // Fast IPIs delivered via lockless batched HC_IPI_KICK
    // Architectural debug registers DR0..DR7. Append-only to preserve all earlier assembly/emitter offsets.
    uint64_t dr[8];
    // Tier-2 borrowed architectural GPR save area for WOW64 long-mode compat (saved in Preheader, restored on exit/trap). Append-only.
    uint64_t t2_saved_gpr[T2_MAX_BORROW_GPR];
    // VM-wide ACPI PM Timer fast-read calibration in c0 (seqlock: even = stable, odd = updating; port == 0 disables). Append-only.
    uint32_t pmtmr_fast_seq;
    uint32_t pmtmr_fast_port;
    int64_t pmtmr_fast_offset_ns;
    uint64_t pmtmr_fast_expire_ns;
    uint64_t pmtmr_fast_floor_tick;
    // Architectural vulnerability immunity & speculation control MSRs (EL1 fast path, 0 TCG fallback). Append-only.
    uint64_t msr_arch_capabilities;
    uint64_t msr_spec_ctrl;
    // Tier-2 x87 cross-backedge residency saved guest FPSR (restored on exit stubs & t2_sync_on_trap). Append-only.
    uint64_t t2_saved_fpsr;
    // Acknowledged hardware IRQ vector + 1 that EL1 could not deliver (e.g. legacy32 task/16-bit gate
    // or non-flat CS/SS) and is handed to the host on HC_FALLBACK. 0 = none. Append-only.
    uint32_t fallback_irq;
    uint32_t pad_fallback_irq;
    // Hyper-V SynIC SINT AutoEOI vector bitmaps (append-only, preserving all fixed offsets).
    uint32_t apic_auto_eoi[8];
    uint32_t apic_host_auto_eoi[8] __attribute__((aligned(8)));
    // Non-zero when the VM advertises AVX/VEX support (options.tzcntLzcnt); monitor separates views when AVX is disabled.
    uint32_t avx_cap, avx_cap_pad;
    // Non-zero when HC_BOUNDARY exited from SVC_HLT: holds the post-HLT RIP so QEMU can retire HLT cleanly.
    uint64_t hlt_boundary_next_rip;
    // Higher-level (L1/L2/L3) PT write classification & fast-path telemetry. Append-only.
    uint64_t stat_pt_high_class[3][7];
    uint64_t stat_pt_sw_lockfree;
    uint64_t stat_view_forget_skip;
    // Translation-layer DSE compatibility mode (0 = off, 1 = whitelist, 2 = permissive). Append-only.
    uint32_t dse_compat_mode;
    uint32_t pad_dse_compat;
    // Host-selected x87 precision/perf mode (X87_MODE_ACCURATE/BALANCED/FAST) and resident-32-bit disable switch. Append-only.
    uint32_t x87_mode;
    uint32_t x87_res_disabled;
    // Serializes tryPostVector classification against apic_merge_host() and IRR acceptance. Append-only.
    uint32_t apic_irr_lock;
    uint32_t pad_apic_irr_lock;
    // Keep hot scaled loads below 32 KiB. The FEX register frame starts at +32768.
    uint64_t seg_fast_desc[6];
    uint64_t tsc_aux;
    uint64_t x87_turbo_tmp[6];
    uint32_t apic_irr_pending, host_kick_pending;
    uint64_t irq_ack_gen;
    uint64_t hv_stimer_deadline_cnt;
    uint32_t shared_slot_active, shared_slot_key[32];
    uint32_t kern_pml4_active, kern_pml4_idx[4], kern_pml4_key[4];
    uint8_t reserved_to_fex[72];
    uint8_t fex_scratch[16384];
    uint64_t aes_key_scratch[9][2] __attribute__((aligned(16)));
    uint32_t shared_pt_epoch, shared_pt_pad;
    uint64_t shared_pt_cache[256];
    uint64_t rdrand_buf[64];
    uint32_t rdrand_left, nobody_home_flood_writes;
    uint32_t apic_x2apic, apic_id_x2;
    uint64_t high_direct_base[4], high_direct_end[4];
#define INV_BATCH_MAX 64u
    uint32_t inv_count, inv_pad;
    uint64_t inv_va[INV_BATCH_MAX], inv_meta[INV_BATCH_MAX];
    // EL1 monitor timing profile, sampled only when profile_el1 != 0 (LC_HVDBT_TALLY / VAG_HVDBT_TALLY):
    // counter ticks in mon_sync by SVC number, by data-abort kind (0 PT store, 1 shadow fill, 2 device, 3 other),
    // mon_irq ticks, and shadow fills by VA region (0 user private, 1 shared, 2 kernel, 3 user <4GB).
    uint32_t profile_el1, pad_profile_el1;
    uint64_t prof_svc_ticks[128], prof_abort_ticks[4], prof_abort_n[4], prof_irq_ticks, prof_irq_n;
    uint64_t prof_fill_kind[4];
    // Lockless EL1 direct-mode Hyper-V STIMER0..3 handoff staging (synced in hvdbt_get_state under BQL).
    uint64_t hv_stimer_handoff_cfg[4];
    uint64_t hv_stimer_handoff_cnt[4];
    uint32_t hv_stimer_handoff_mask, hv_stimer_handoff_pad;
    // Lockless host->EL1 Hyper-V STIMER0..3 adoption staging (populated by engine_apic_sync_from_host).
    uint64_t hv_stimer_adopt_cfg[4];
    uint64_t hv_stimer_adopt_cnt[4];
    uint32_t hv_stimer_adopt_mask, hv_stimer_adopt_pad;
    // Lockless host->EL1 SynIC SIMP/SINT snapshot and bidirectional STIMER pending-message handoff.
    uint64_t hv_synic_simp;
    uint64_t hv_synic_sint[16];
    uint32_t hv_synic_valid;
    uint32_t hv_stimer_handoff_pending_mask;
    uint64_t hv_stimer_handoff_pending_exp[4];
    uint32_t hv_stimer_adopt_pending_mask;
    uint32_t hv_stimer_adopt_pending_pad;
    uint64_t hv_stimer_adopt_pending_exp[4];
    uint32_t rmap_limit; // reverse map nodes, 0 for all of them; tests shrink it. Append-only.
    uint32_t rmap_limit_pad;
    uint64_t stat_rmap_reclaim; // times that old views went because the reverse map ran low
} EngineCtx;
// Stored in page 0 (4 KiB) of OFF_PIC_TABLE (shared EL0/EL1/Host rw).
typedef struct {
    uint64_t seq;
    uint64_t view_epoch[MAX_VIEWS];
} PicEpochTable;
_Static_assert(sizeof(PicEpochTable) <= (PIC_FIRST_SLOT * PIC_ENTRY_BYTES),
               "PicEpochTable must fit inside page 0 of OFF_PIC_TABLE");
// Dynamic HVF-exposed ARM64 ISA feature bits (probed from EL1 ID registers in mon_init on vCPU 0).
#define ISA_FEAT_DP   (1U << 0) // ID_AA64ISAR0_EL1.DP [47:44] >= 1 (SDOT/UDOT; Apple M1+)
#define ISA_FEAT_I8MM (1U << 1) // ID_AA64ISAR1_EL1.I8MM [55:52] >= 1 (USDOT/SUDOT; Apple M4/M5+)
_Static_assert((__builtin_offsetof(EngineCtx, pic_epoch) & 7ULL) == 0 &&
               __builtin_offsetof(EngineCtx, pic_epoch) < 32768ULL,
               "EngineCtx.pic_epoch must fit 8B-aligned unsigned LDR immediate");
_Static_assert((__builtin_offsetof(EngineCtx, t2_saved_xmm) & 15ULL) == 0 &&
               __builtin_offsetof(EngineCtx, t2_saved_xmm) < 32768ULL,
               "EngineCtx.t2_saved_xmm must be 16B-aligned and fit unsigned 128-bit LDR/STR immediate");
_Static_assert((__builtin_offsetof(EngineCtx, t2_saved_gpr) & 7ULL) == 0 &&
               __builtin_offsetof(EngineCtx, t2_saved_gpr) + T2_MAX_BORROW_GPR * 8ULL <= 32768ULL,
               "EngineCtx.t2_saved_gpr must be 8B-aligned and fit unsigned 64-bit LDR/STR immediate");
_Static_assert((__builtin_offsetof(EngineCtx, t2_saved_fpsr) & 7ULL) == 0 &&
               __builtin_offsetof(EngineCtx, t2_saved_fpsr) < 32768ULL,
               "EngineCtx.t2_saved_fpsr must be 8B-aligned and fit unsigned 64-bit LDR/STR immediate");
_Static_assert(__builtin_offsetof(EngineCtx, x87_mode) == 32384ULL &&
               __builtin_offsetof(EngineCtx, x87_res_disabled) == 32388ULL,
               "EngineCtx.x87_mode/x87_res_disabled offsets must remain append-only at 32384/32388");
_Static_assert(__builtin_offsetof(EngineCtx, fex_scratch) == 32768, "EngineCtx must stay below the +32 KB per-vCPU scratch region");
_Static_assert(sizeof(EngineCtx) <= CTX_SLOT, "EngineCtx must fit its existing per-vCPU slot");
#define X87_MODE_ACCURATE 0U
#define X87_MODE_BALANCED 1U
#define X87_MODE_FAST     2U
// Resident-x87 w9 layout: [31:16]=fcw, [15:8]=flags (no bit 15 fast_all_d), [7:0]=fp_d_valid.
#define X87_W9_CR0_OK      (1U << 8)  // !(cr0 & 0xC)
#define X87_W9_FP64_STRICT (1U << 9)  // (fcw & 0x0F3F) == 0x023F (masked, RC=0 RNE, PC=2 53-bit)
#define X87_W9_RC03_MASKED (1U << 10) // (fcw & 0x003F) == 0x003F && RC in {0, 3}
#define X87_W9_PC023_RC03  (1U << 12) // (fcw & 0x003F) == 0x003F && RC in {0, 3} && PC in {0, 2, 3}
#define X87_W9_MASKED      (1U << 13) // (fcw & 0x003F) == 0x003F
#define X87_MODE_STRICT X87_MODE_ACCURATE
#define MON_FP_RES_X87_BIT 1
#define MON_FP_RELOAD_X87_BIT 3
#define X87_FAST_ALL_D (1u << 15)
#define MON_FP_AVX_YMM    (1U << 0) // (cr4 & OSXSAVE) && (xcr0 & 4) && avx_active -> v16..v23 hold ymm0..7_hi
#define MON_FP_RES_X87    (1U << 1) // compat (legacy32 or WOW64): d8..d15=fp_d[0..7], w8={fsw,fp_tags,fp_top}, w9={fcw,flags,fp_d_valid}
#define MON_FP_MMX_RES    (1U << 2) // reserved for MMX d16..d23 residency when AVX is inactive in legacy32
#define MON_FP_RELOAD_X87 (1U << 3) // EL1 touched fp_d or q8..q15; reload d8..d15 in _mon_enter_guest

// Monitor/vectors.s reads these from x18 with fixed offsets.
#define CTX_X87_FAST_OFFSET 312
#define CTX_X87_MODE_OFFSET 32384
#define CTX_MM_OFFSET 4704
#define CTX_FP_EXP_OFFSET 4768
#define CTX_FP_TOP_OFFSET 4784
#define CTX_MXCSR_OFFSET 544
#define CTX_HYBRID_OFFSET 6416
#define CTX_VCPU_COUNT_OFFSET 556
#define CTX_L1_CACHE_OFFSET 328
#define CTX_CR0_OFFSET 416
#define CTX_CR4_OFFSET 440
#define CTX_FP_TOP_WORD_OFFSET 4784
#define CTX_FCW_OFFSET 4788
#define CTX_MON_FP_MODE_OFFSET 4836
#define CTX_CODE_GEN_OFFSET 30680
#define CTX_CODE_SYNCED_OFFSET 30688
#define CTX_FP_D_VALID_OFFSET 30696
#define CTX_FP_D_OFFSET 30704
#define CTX_AVX_ACTIVE_OFFSET 30776
#define CTX_YMM_HI_OFFSET 30784
_Static_assert(__builtin_offsetof(EngineCtx, cr0) == CTX_CR0_OFFSET, "update CTX_CR0 in Monitor/vectors.s");
_Static_assert(__builtin_offsetof(EngineCtx, cr4) == CTX_CR4_OFFSET, "update CTX_CR4_OFFSET in engine_abi.h");
_Static_assert(__builtin_offsetof(EngineCtx, fp_top) == CTX_FP_TOP_WORD_OFFSET, "update CTX_FP_TOP_WORD in Monitor/vectors.s");
_Static_assert(__builtin_offsetof(EngineCtx, fcw) == CTX_FCW_OFFSET, "update CTX_FCW in Monitor/vectors.s");
_Static_assert(__builtin_offsetof(EngineCtx, mon_fp_mode) == CTX_MON_FP_MODE_OFFSET, "update CTX_MON_FP_MODE in Monitor/vectors.s");
_Static_assert(__builtin_offsetof(EngineCtx, code_gen) == CTX_CODE_GEN_OFFSET, "update CTX_CODE_GEN in Monitor/vectors.s");
_Static_assert(__builtin_offsetof(EngineCtx, code_synced) == CTX_CODE_SYNCED_OFFSET, "update CTX_CODE_SYNCED in Monitor/vectors.s");
_Static_assert(__builtin_offsetof(EngineCtx, fp_d_valid) == CTX_FP_D_VALID_OFFSET, "update CTX_FP_D_VALID in Monitor/vectors.s");
_Static_assert(__builtin_offsetof(EngineCtx, fp_d) == CTX_FP_D_OFFSET, "update CTX_FP_D in Monitor/vectors.s");
_Static_assert(__builtin_offsetof(EngineCtx, avx_active) == CTX_AVX_ACTIVE_OFFSET, "update CTX_AVX_ACTIVE in Monitor/vectors.s");
_Static_assert(__builtin_offsetof(EngineCtx, ymm_hi) == CTX_YMM_HI_OFFSET, "update CTX_YMM_HI in Monitor/vectors.s");

_Static_assert(__builtin_offsetof(EngineCtx, x87_fast) == CTX_X87_FAST_OFFSET, "check x87_fast offset");
_Static_assert(__builtin_offsetof(EngineCtx, x87_mode) == CTX_X87_MODE_OFFSET, "check x87_mode offset");
_Static_assert(__builtin_offsetof(EngineCtx, mm) == CTX_MM_OFFSET, "check mm offset");
_Static_assert(__builtin_offsetof(EngineCtx, fp_exp) == CTX_FP_EXP_OFFSET, "check fp_exp offset");
_Static_assert(__builtin_offsetof(EngineCtx, fp_top) == CTX_FP_TOP_OFFSET, "check fp_top offset");
_Static_assert(__builtin_offsetof(EngineCtx, mxcsr) == CTX_MXCSR_OFFSET, "check mxcsr offset");
_Static_assert(__builtin_offsetof(EngineCtx, hybrid) == CTX_HYBRID_OFFSET, "check hybrid offset");
_Static_assert(__builtin_offsetof(EngineCtx, vcpu_count) == CTX_VCPU_COUNT_OFFSET, "check vcpu_count offset");
_Static_assert(__builtin_offsetof(EngineCtx, l1_cache_va) == CTX_L1_CACHE_OFFSET, "check l1_cache_va offset");
#define CTX_SHARED_SLOT_ACTIVE_OFFSET 32528
_Static_assert(__builtin_offsetof(EngineCtx, shared_slot_active) == CTX_SHARED_SLOT_ACTIVE_OFFSET, "check shared_slot_active offset");
#define CTX_SHARED_SLOT_KEY_OFFSET 32532
_Static_assert(__builtin_offsetof(EngineCtx, shared_slot_key) == CTX_SHARED_SLOT_KEY_OFFSET, "check shared_slot_key offset");
#define CTX_KERN_PML4_ACTIVE_OFFSET 32660
_Static_assert(__builtin_offsetof(EngineCtx, kern_pml4_active) == CTX_KERN_PML4_ACTIVE_OFFSET, "check kern_pml4_active offset");
#define CTX_KERN_PML4_IDX_OFFSET 32664
_Static_assert(__builtin_offsetof(EngineCtx, kern_pml4_idx) == CTX_KERN_PML4_IDX_OFFSET, "check kern_pml4_idx offset");
#define CTX_KERN_PML4_KEY_OFFSET 32680
_Static_assert(__builtin_offsetof(EngineCtx, kern_pml4_key) == CTX_KERN_PML4_KEY_OFFSET, "check kern_pml4_key offset");
#define CTX_SHARED_PT_EPOCH_OFFSET 49296
_Static_assert(__builtin_offsetof(EngineCtx, shared_pt_epoch) == CTX_SHARED_PT_EPOCH_OFFSET, "check shared_pt_epoch offset");
#define CTX_SHARED_PT_CACHE_OFFSET 49304
_Static_assert(__builtin_offsetof(EngineCtx, shared_pt_cache) == CTX_SHARED_PT_CACHE_OFFSET, "check shared_pt_cache offset");
// Block table, one entry per translated block, ordered by arm_off because the code cache only grows.
typedef struct {
    uint64_t rip;
    uint32_t arm_off; // words from the code cache base
    uint32_t arm_words;
    uint32_t map_off; // index of the first PcMap in the map array
    uint32_t map_count;
    uint32_t key, pad; // a view, or a shared domain: links stay within one
} BlockEntry;

// One x86 instruction boundary inside a block.
typedef struct {
    uint16_t arm_word;
    uint16_t rip_off; // signed displacement from block RIP, including backward folded calls
} PcMap;

enum {
    FDEOPT_LOGIC       = 1,  // AND/OR/XOR: result in dst; CF=0, OF=0, AF=0, ZF/SF/PF from dst
    FDEOPT_ADD         = 2,  // ADD: old = new - s
    FDEOPT_SUB         = 3,  // SUB: old = new + s
    FDEOPT_INC         = 4,  // INC: old = new - 1, preserves CF from c->spsr
    FDEOPT_DEC         = 5,  // DEC: old = new + 1, preserves CF from c->spsr
    FDEOPT_CONST_EQ    = 6,  // CMP/TEST+JNE fallthrough: ZF=1, PF=1, SF=CF=OF=AF=0
    FDEOPT_SHL         = 7,  // SHL/SAL $imm (1..bits-1): old in R_PF (FDEOPT_F_OLD_PF) or src
    FDEOPT_SHR         = 8,  // SHR $imm (1..bits-1)
    FDEOPT_SAR         = 9,  // SAR $imm (1..bits-1)
    FDEOPT_IMUL_NO_OVF = 10, // IMUL proven not to overflow: CF=0, OF=0, preserves N/Z/PF/AF
    FDEOPT_IMUL        = 11, // IMUL dst, src, imm (dst != src): CF=OF=signed overflow, preserves N/Z/PF/AF
    FDEOPT_MMX_SPILL   = 12, // Deferred MMX store: c->mm[dst&7] = d28, c->fp_exp[dst&7] = 0xFFFF
    FDEOPT_SHL_CL      = 13, // SHL/SAL %cl: old in R_PF (FDEOPT_F_OLD_PF), count in src (low bits)
    FDEOPT_SHR_CL      = 14, // SHR %cl
    FDEOPT_SAR_CL      = 15, // SAR %cl
    FDEOPT_ROL         = 16, // ROL $imm (1..bits-1): result in dst, preserves SF/ZF/PF/AF (+ OF if n!=1)
    FDEOPT_ROR         = 17, // ROR $imm (1..bits-1): result in dst, preserves SF/ZF/PF/AF (+ OF if n!=1)
};
#define FDEOPT_F_IMM    1u
#define FDEOPT_F_MEMVAL 0x02u // result kept in R_PF (x21), untouched by safe middle insns
#define FDEOPT_F_OLD_PF 0x04u // pre-op operand kept in R_PF (x21) for standalone shifts
#define FDEOPT_F_CF0    0x08u // preceding op cleared CF=0 (for INC/DEC)
#define FDEOPT_F_CMP    0x10u // CMP (with FDEOPT_SUB) / TEST (with FDEOPT_LOGIC): dst was not written
#define FDEOPT_REG_PF   16u   // sentinel register encoding: read snapshot from c->x[R_PF]
#define FDEOPT_REG_AF   17u   // sentinel register encoding: read snapshot from c->x[R_AF]

// Deferred flag reconstruction entry keyed by [arm_lo, arm_hi) word offsets from BlockEntry.arm_off.
typedef struct {
    uint16_t arm_lo;
    uint16_t arm_hi;
    uint8_t  op;
    uint8_t  sz;
    uint8_t  dst;
    uint8_t  src;
    uint8_t  flags;
    uint8_t  pad[3];
    int32_t  imm;
} FlagDeopt;

// ---- Hyper-V Enlightenments shared block (OFF_MON_DATA + 0x81000, 16 KiB) ----
// Shared across Monitor/monitor.c (EL1), CEngine/api_atomics.c, Engine.swift, and Tally.swift.
#define HV_SHARED_OFF (OFF_MON_DATA + 0x81000ULL)
#define HV_SHARED_SIZE 16384u
#define HV_SHARED_MAGIC 0x4856454E4C494748ULL // "HVENLIGH"
#define HV_SHARED_VERSION 1u

#define HV_FEAT_VP_RUNTIME        (1u << 0)
#define HV_FEAT_TIME_REF_COUNT    (1u << 1)
#define HV_FEAT_SYNIC             (1u << 2)
#define HV_FEAT_SYNTIMERS         (1u << 3)
#define HV_FEAT_APIC_ACCESS       (1u << 4)
#define HV_FEAT_HYPERCALL         (1u << 5)
#define HV_FEAT_VP_INDEX          (1u << 6)
#define HV_FEAT_REFERENCE_TSC     (1u << 9)
#define HV_FEAT_ACCESS_FREQ_MSRS  (1u << 11)
#define HV_FEAT_STIMER_DIRECT_EDX (1u << 19)

typedef struct {
    uint64_t apic_assist_msr;
    uint64_t stat_msr_time_ref;
    uint64_t stat_msr_ref_tsc_w;
    uint64_t stat_msr_eoi;
    uint64_t stat_msr_eoi_fast;
    uint64_t stat_msr_tpr_r;
    uint64_t stat_msr_tpr_w;
    uint64_t stat_msr_icr_r;
    uint64_t stat_msr_icr_w;
    uint64_t stat_msr_apic_assist_w;
    uint64_t stat_msr_vp_index;
    uint64_t stat_msr_guest_os_id_w;
    uint64_t stat_msr_hypercall_w;
    uint64_t stat_hc_spinwait;
    uint64_t stat_hc_flush_space;
    uint64_t stat_hc_flush_list;
    uint64_t stat_hc_flush_space_ex;
    uint64_t stat_hc_flush_list_ex;
    uint64_t stat_hc_flush_gva_reps;
    uint64_t stat_hc_unknown;
    uint64_t last_unknown_code;
    uint64_t pending_apic_assist_val;
    uint32_t pending_apic_assist;
    uint32_t pad_u32;
    uint64_t pad_u64;
} HvCpuShared __attribute__((aligned(64)));

typedef struct {
    uint64_t handoff_cfg[4];
    uint64_t handoff_cnt[4];
    uint64_t handoff_pending_exp[4];
    uint64_t adopt_cfg[4];
    uint64_t adopt_cnt[4];
    uint64_t adopt_pending_exp[4];
    uint64_t synic_simp;
    uint64_t synic_sint[16];
    uint32_t handoff_mask;
    uint32_t handoff_pending_mask;
    uint32_t adopt_mask;
    uint32_t adopt_pending_mask;
    uint32_t synic_valid;
    uint32_t pad_u32;
    uint64_t handoff_next_exp_ns[4];
    uint64_t adopt_next_exp_ns[4];
    uint32_t handoff_next_exp_mask;
    uint32_t adopt_next_exp_mask;
    uint32_t pad_align[6]; // 448 bytes (7 cache lines)
} HvStimerHandoff __attribute__((aligned(64)));

typedef struct {
    uint64_t magic;
    uint32_t version;
    uint32_t enabled;
    uint32_t feat_eax;
    uint32_t feat_edx;
    uint32_t enlighten_eax;
    uint32_t spinlock_attempts;
    uint64_t guest_os_id;
    uint64_t hypercall_msr;
    uint64_t ref_tsc_msr;
    uint32_t tsc_seq;
    uint32_t fast_stimer_ctl; // bit 0: EL1 direct-mode/msg-mode STIMER enabled; bits 31:1: VM reset generation
    HvCpuShared cpu[MAX_VCPUS];
    // Partition-wide host->EL1 sync mailbox (host writes under gate.hvSyncLock; EL1 drains under mon_lock).
    uint64_t part_sync_seq;
    uint64_t part_sync_done_gen;
    uint64_t part_sync_gen_os_id;
    uint64_t part_sync_gen_hypercall;
    uint64_t part_sync_gen_ref_tsc;
    uint64_t pending_guest_os_id;
    uint64_t pending_hypercall_msr;
    uint64_t pending_ref_tsc_msr;
    uint64_t part_sync_gen_os_id_zero; // latest seq where host wrote guest_os_id == 0 (preserves mandatory hypercall disable across 0->nonzero coalescing)
    uint64_t part_sync_gen_hc_nonzero_os; // latest seq where host wrote hypercall_msr while effective guest_os_id != 0
    // Per-vCPU STIMER0..3 & SynIC handoff/adoption mailbox (keeps EngineCtx small).
    HvStimerHandoff stimer_handoff[MAX_VCPUS];
} HvSharedBlock;

_Static_assert(sizeof(HvCpuShared) == 192, "HvCpuShared must be 192 bytes (3 cache lines) to match Swift");
_Static_assert(__builtin_offsetof(HvSharedBlock, cpu) == 64, "HvSharedBlock.cpu offset must be 64 to match Swift");
_Static_assert(sizeof(HvSharedBlock) <= HV_SHARED_SIZE, "HvSharedBlock must fit within 16 KiB reservation");
_Static_assert(HV_SHARED_OFF + HV_SHARED_SIZE <= OFF_MON_CPU, "HvSharedBlock overlaps OFF_MON_CPU");
