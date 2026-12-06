// Guest regression test (Windows x64) for register-key aesenc/aesdec: each must leave xmm_d architectural at the next x86
// boundary, because the vCPU can exit there (interrupt, preemption, fault). The engine once deferred the round-key xor of
// `aesdec xmm_d, xmm_k` to the next AESD on xmm_d; an exit in between lost it and the first blocks of an 8-way batch came out
// wrong. Windows' cng.sys runs exactly this loop, so file pages it decrypted were corrupted (and Windows crashed).
//
// aes-round-key-exit SECONDS [THREADS] runs that loop - 8 blocks in xmm4..xmm11, round keys through xmm0, the last round key
// xor tweak as aesdeclast's memory operand, in place, 128 bytes per iteration - on every CPU and checks each result against a
// reference made at start. It prints a BAD line per wrong 16-byte block, then a summary; exit status 1 on any.
// Build: x86_64-w64-mingw32-gcc -O2 -o aes-round-key-exit.exe aes-round-key-exit.c
// Run in a Windows guest with more threads than vCPUs, e.g. `aes-round-key-exit 150 4` on 2 vCPUs. Before the fix: about
// 130000 bad blocks in 150 s on an M2; after: none in 17 million iterations.
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>

#define BYTES (64 * 1024)
#define ROUNDS 14 // AES-256: 14 rounds, keys 0..14

static uint8_t keys[(ROUNDS + 1) * 16] __attribute__((aligned(16)));
static uint8_t cipher[BYTES] __attribute__((aligned(16)));
static uint8_t reference[BYTES] __attribute__((aligned(16)));
static double seconds;
static volatile LONG64 total_iters, total_bad;

// one 128-byte chunk at p, in place; last points at 8 x 16 bytes (last round key xor each block's tweak)
static void decrypt_chunk(uint8_t *p, const uint8_t *last) {
    __asm__ volatile(
        "movdqu (%0), %%xmm4\n movdqu 16(%0), %%xmm5\n movdqu 32(%0), %%xmm6\n movdqu 48(%0), %%xmm7\n"
        "movdqu 64(%0), %%xmm8\n movdqu 80(%0), %%xmm9\n movdqu 96(%0), %%xmm10\n movdqu 112(%0), %%xmm11\n"
        "movdqu (%1), %%xmm0\n"
        "pxor %%xmm0, %%xmm4\n pxor %%xmm0, %%xmm5\n pxor %%xmm0, %%xmm6\n pxor %%xmm0, %%xmm7\n"
        "pxor %%xmm0, %%xmm8\n pxor %%xmm0, %%xmm9\n pxor %%xmm0, %%xmm10\n pxor %%xmm0, %%xmm11\n"
        "lea 16(%1), %%r11\n"
        "1:\n movdqu (%%r11), %%xmm0\n add $16, %%r11\n"
        "aesdec %%xmm0, %%xmm4\n aesdec %%xmm0, %%xmm5\n aesdec %%xmm0, %%xmm6\n aesdec %%xmm0, %%xmm7\n"
        "aesdec %%xmm0, %%xmm8\n aesdec %%xmm0, %%xmm9\n aesdec %%xmm0, %%xmm10\n aesdec %%xmm0, %%xmm11\n"
        "cmp %2, %%r11\n jb 1b\n"
        "aesdeclast (%3), %%xmm4\n movdqu %%xmm4, (%0)\n aesdeclast 16(%3), %%xmm5\n movdqu %%xmm5, 16(%0)\n"
        "aesdeclast 32(%3), %%xmm6\n movdqu %%xmm6, 32(%0)\n aesdeclast 48(%3), %%xmm7\n movdqu %%xmm7, 48(%0)\n"
        "aesdeclast 64(%3), %%xmm8\n movdqu %%xmm8, 64(%0)\n aesdeclast 80(%3), %%xmm9\n movdqu %%xmm9, 80(%0)\n"
        "aesdeclast 96(%3), %%xmm10\n movdqu %%xmm10, 96(%0)\n aesdeclast 112(%3), %%xmm11\n movdqu %%xmm11, 112(%0)\n"
        :
        : "r"(p), "r"(keys), "r"(keys + ROUNDS * 16), "r"(last)
        : "r11", "xmm0", "xmm4", "xmm5", "xmm6", "xmm7", "xmm8", "xmm9", "xmm10", "xmm11", "memory", "cc");
}

static void decrypt_all(uint8_t *buf) {
    for (int off = 0; off < BYTES; off += 128)
        decrypt_chunk(buf + off, cipher + ((off / 128) % 64) * 128); // varied per-chunk "last key xor tweak"
}

static DWORD WINAPI worker(LPVOID arg) {
    int id = (int)(intptr_t)arg;
    uint8_t *buf = _aligned_malloc(BYTES, 4096);
    ULONGLONG end = GetTickCount64() + (ULONGLONG)(seconds * 1000);
    LONG64 iters = 0;
    while (GetTickCount64() < end) {
        memcpy(buf, cipher, BYTES);
        decrypt_all(buf);
        iters++;
        if (memcmp(buf, reference, BYTES)) {
            for (int b = 0; b < BYTES; b += 16) {
                if (memcmp(buf + b, reference + b, 16)) {
                    printf("BAD thread %d iteration %lld block +0x%05x got ", id, (long long)iters, b);
                    for (int k = 0; k < 16; k++) printf("%02x", buf[b + k]);
                    printf(" want ");
                    for (int k = 0; k < 16; k++) printf("%02x", reference[b + k]);
                    printf("\n");
                    InterlockedIncrement64(&total_bad);
                }
            }
            fflush(stdout);
        }
    }
    InterlockedAdd64(&total_iters, iters);
    _aligned_free(buf);
    return 0;
}

int main(int argc, char **argv) {
    seconds = argc > 1 ? atof(argv[1]) : 60;
    SYSTEM_INFO si;
    GetSystemInfo(&si);
    int threads = argc > 2 ? atoi(argv[2]) : (int)si.dwNumberOfProcessors;
    uint64_t x = 0x9E3779B97F4A7C15ULL;
    for (size_t i = 0; i < sizeof keys; i++) { x ^= x << 13; x ^= x >> 7; x ^= x << 17; keys[i] = (uint8_t)x; }
    for (size_t i = 0; i < sizeof cipher; i++) { x ^= x << 13; x ^= x >> 7; x ^= x << 17; cipher[i] = (uint8_t)x; }
    // the reference: three single-threaded runs that must agree
    static uint8_t r2[BYTES] __attribute__((aligned(16))), r3[BYTES] __attribute__((aligned(16)));
    memcpy(reference, cipher, BYTES); decrypt_all(reference);
    memcpy(r2, cipher, BYTES); decrypt_all(r2);
    memcpy(r3, cipher, BYTES); decrypt_all(r3);
    if (memcmp(reference, r2, BYTES) || memcmp(reference, r3, BYTES)) {
        printf("reference runs disagree\n");
        return 2;
    }
    HANDLE h[64];
    if (threads > 64) threads = 64;
    for (int t = 0; t < threads; t++) h[t] = CreateThread(NULL, 0, worker, (LPVOID)(intptr_t)t, 0, NULL);
    WaitForMultipleObjects(threads, h, TRUE, INFINITE);
    printf("aes-round-key-exit: %d threads, %.0f s, %lld iterations (%lld MB decrypted), %lld bad blocks\n", threads, seconds,
           (long long)total_iters, (long long)(total_iters * (BYTES / 1024) / 1024), (long long)total_bad);
    return total_bad ? 1 : 0;
}
