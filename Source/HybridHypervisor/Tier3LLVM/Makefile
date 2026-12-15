# Offline Tier-3 LLVM 23 Optimizer for HVDBT (x86/x86-64 -> LLVM SSA IR -> opt -O3 -> llc AArch64 -> HVDBT AOT)
CC      := xcrun clang
CENGINE := ../Sources/CEngine
OUT     ?= ../.build/tier3

CFLAGS  := -O2 -std=c11 -Wall -Wextra -Wno-unused-function -Wno-unused-parameter \
           -I$(CENGINE) -I$(CENGINE)/include -I$(CENGINE)/third_party/zydis

.PHONY: all clean

all: $(OUT)/t3_lift $(OUT)/t3_aot_inject

$(OUT):
	mkdir -p $(OUT)

$(OUT)/zydis.o: $(CENGINE)/third_party/zydis/Zydis.c | $(OUT)
	$(CC) -O2 -std=c11 -w -I$(CENGINE)/third_party/zydis -c $< -o $@

$(OUT)/x86_decode.o: $(CENGINE)/x86_decode.c $(CENGINE)/tr_internal.h $(CENGINE)/include/engine_abi.h | $(OUT)
	$(CC) $(CFLAGS) -w -c $< -o $@

$(OUT)/aot_cache.o: $(CENGINE)/aot_cache.c $(CENGINE)/aot_cache.h $(CENGINE)/include/engine_abi.h | $(OUT)
	$(CC) $(CFLAGS) -w -c $< -o $@

$(OUT)/t3_lift: t3_lift.c $(OUT)/x86_decode.o $(OUT)/zydis.o $(OUT)/aot_cache.o $(CENGINE)/tr_internal.h $(CENGINE)/aot_cache.h | $(OUT)
	$(CC) $(CFLAGS) $< $(OUT)/x86_decode.o $(OUT)/zydis.o $(OUT)/aot_cache.o -lpthread -o $@

$(OUT)/t3_aot_inject: t3_aot_inject.c $(OUT)/aot_cache.o $(CENGINE)/aot_cache.h $(CENGINE)/include/engine_abi.h | $(OUT)
	$(CC) $(CFLAGS) $< $(OUT)/aot_cache.o -lpthread -o $@

clean:
	rm -rf $(OUT)
