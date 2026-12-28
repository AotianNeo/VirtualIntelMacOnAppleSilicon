// Zydis v4.1.1-backed Intel-SDM-exact instruction length, #UD, and cross-page truncation probe.
#include <stddef.h>
#include <Zydis.h>
#include "tr_internal.h"

static _Thread_local ZydisDecoder zydis_dec64, zydis_dec32;
#if !defined(ZYDIS_DISABLE_FORMATTER) && !defined(ZYDIS_MINIMAL_MODE)
static _Thread_local ZydisFormatter zydis_fmt;
#endif
static _Thread_local bool zydis_inited;

static void ensure_zydis(void) {
    if (__builtin_expect(zydis_inited, 1))
        return;
    ZydisDecoderInit(&zydis_dec64, ZYDIS_MACHINE_MODE_LONG_64, ZYDIS_STACK_WIDTH_64);
    ZydisDecoderInit(&zydis_dec32, ZYDIS_MACHINE_MODE_LONG_COMPAT_32, ZYDIS_STACK_WIDTH_32);
#if !defined(ZYDIS_DISABLE_FORMATTER) && !defined(ZYDIS_MINIMAL_MODE)
    ZydisFormatterInit(&zydis_fmt, ZYDIS_FORMATTER_STYLE_INTEL);
#endif
    zydis_inited = true;
}

// Returns:
//   1..15 : valid x86 instruction byte length (<= avail)
//  -1     : truncated instruction (ZYDIS_STATUS_NO_MORE_DATA; needs more bytes across page boundary)
//   0     : invalid / #UD encoding or invalid input
int x86_zydis_insn_len(const u8 *b, int avail, bool compat, bool *out_is_ud) {
    if (out_is_ud)
        *out_is_ud = false;
    if (!b || avail <= 0)
        return 0;
    ensure_zydis();
    ZydisDecodedInstruction zi;
    const ZydisDecoder *dec = compat ? &zydis_dec32 : &zydis_dec64;
    ZyanStatus st = ZydisDecoderDecodeInstruction(dec, ZYAN_NULL, b, (ZyanUSize)avail, &zi);
    if (st == ZYDIS_STATUS_NO_MORE_DATA)
        return -1;
    if (!ZYAN_SUCCESS(st) || zi.length == 0 || zi.length > 15 || zi.length > (u8)avail)
        return 0;
    if (out_is_ud && (zi.mnemonic == ZYDIS_MNEMONIC_UD0 ||
                      zi.mnemonic == ZYDIS_MNEMONIC_UD1 ||
                      zi.mnemonic == ZYDIS_MNEMONIC_UD2)) {
        *out_is_ud = true;
    }
    return (int)zi.length;
}

int x86_zydis_format_insn(u64 rip, const u8 *b, int avail, bool compat, char *out, size_t out_sz) {
#if defined(ZYDIS_DISABLE_FORMATTER) || defined(ZYDIS_MINIMAL_MODE)
    (void)rip; (void)b; (void)avail; (void)compat; (void)out; (void)out_sz;
    return 0;
#else
    if (!b || avail <= 0 || !out || out_sz == 0)
        return 0;
    ensure_zydis();
    ZydisDecodedInstruction zi;
    ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT];
    const ZydisDecoder *dec = compat ? &zydis_dec32 : &zydis_dec64;
    ZyanStatus st = ZydisDecoderDecodeFull(dec, b, (ZyanUSize)avail, &zi, ops);
    if (!ZYAN_SUCCESS(st) || zi.length == 0)
        return 0;
    if (!ZYAN_SUCCESS(ZydisFormatterFormatInstruction(&zydis_fmt, &zi, ops, zi.operand_count_visible,
                                                      out, out_sz, rip, ZYAN_NULL))) {
        return 0;
    }
    return (int)zi.length;
#endif
}

void x86_zydis_register(void) {
    // Decoder calls are wired at link time through Chimera's emit_ext.c.
    // Keep the upstream eager initialization API for standalone harnesses.
    ensure_zydis();
}
