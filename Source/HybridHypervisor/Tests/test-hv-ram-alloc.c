/*
 * Apple Silicon, macOS 12.1 or newer. From Source/HybridHypervisor/Tests:
 *
 *   clang -arch arm64 -mmacosx-version-min=12.1 -O2 -Wall -Wextra -Werror \
 *     test-hv-ram-alloc.c -framework Hypervisor -o /tmp/test-hv-ram-alloc
 *   codesign --force --sign - --entitlements ../Engine.entitlements /tmp/test-hv-ram-alloc
 *   /tmp/test-hv-ram-alloc
 *
 * The guard probes deliberately fault in forked children.
 */
#include <Hypervisor/Hypervisor.h>
#include <mach/mach.h>
#include <mach/mach_vm.h>
#include <signal.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(expr) do {                                                       \
    if (!(expr)) {                                                             \
        fprintf(stderr, "FAIL %s:%d: %s\n", __func__, __LINE__, #expr);        \
        exit(EXIT_FAILURE);                                                    \
    }                                                                          \
} while (0)

static const size_t huge = 2ULL << 20;
static size_t guard;
static unsigned allocations, deallocations, mprotect_calls, error_reports;
static void *last_base;
static size_t last_size;
static bool fail_allocate, fail_deallocate, fail_guard;
static bool force_offset_active;
static size_t force_offset_mod;
static void *forced_backing;
static size_t forced_backing_size;

static void record_error_report(const char *fmt, ...)
{
    va_list ap;

    error_reports++;
    va_start(ap, fmt);
    (void)vsnprintf(NULL, 0, fmt, ap);
    va_end(ap);
}

/* Record the actual framework arguments, including calls from void free(). */
static hv_return_t record_allocate(void **base, size_t size,
                                   hv_allocate_flags_t flags)
{
    if (fail_allocate) {
        *base = NULL;
        return HV_NO_RESOURCES;
    }

    if (force_offset_active) {
        void *backing = NULL;
        const size_t backing_size = size + huge;
        hv_return_t rc = hv_vm_allocate(&backing, backing_size, flags);

        CHECK(rc == HV_SUCCESS && backing != NULL);
        const size_t cur_mod = (uintptr_t)backing % huge;
        const size_t delta = (force_offset_mod + huge - cur_mod) % huge;
        void *shifted = (uint8_t *)backing + delta;

        CHECK(((uintptr_t)shifted % huge) == force_offset_mod);
        forced_backing = backing;
        forced_backing_size = backing_size;
        allocations++;
        last_base = shifted;
        last_size = size;
        *base = shifted;
        return HV_SUCCESS;
    }

    hv_return_t rc = hv_vm_allocate(base, size, flags);

    allocations++;
    CHECK(rc == HV_SUCCESS);
    last_base = *base;
    last_size = size;
    return rc;
}

static hv_return_t record_deallocate(void *base, size_t size)
{
    deallocations++;
    CHECK(base == last_base && size == last_size);

    void *real_base = base;
    size_t real_size = size;
    if (forced_backing) {
        real_base = forced_backing;
        real_size = forced_backing_size;
        forced_backing = NULL;
        forced_backing_size = 0;
    }

    hv_return_t rc = hv_vm_deallocate(real_base, real_size);
    CHECK(rc == HV_SUCCESS);
    return fail_deallocate ? HV_ERROR : rc;
}

static int protect_guard(void *addr, size_t size, int prot)
{
    mprotect_calls++;
    CHECK(size == guard && prot == PROT_NONE);
    return fail_guard ? -1 : mprotect(addr, size, prot);
}

/* Compile the real allocator with only its small QEMU interface supplied. */
typedef struct RAMBlockAllocator {
    void *(*alloc)(size_t, uint64_t *, void **, size_t *);
    void (*free)(void *, size_t, void *, size_t);
} RAMBlockAllocator;

#define HVDBT_RAM_ALLOC_TEST
#define qemu_real_host_page_size() ((size_t)getpagesize())
#define QEMU_IS_ALIGNED(n, m) (((n) % (m)) == 0)
#define QEMU_ALIGN_UP(n, m) (((n) + (m) - 1) / (m) * (m))
#define error_report(...) record_error_report(__VA_ARGS__)
#define hv_vm_allocate record_allocate
#define hv_vm_deallocate record_deallocate
#define mprotect protect_guard
#include "../../vendor/qemu/target/i386/tcg/system/hvdbt.c"
#undef mprotect
#undef hv_vm_allocate
#undef hv_vm_deallocate
#undef error_report

typedef struct {
    const RAMBlockAllocator *host_allocator;
    void *ptr;
    size_t size;
    void *raw_base;
    size_t raw_size;
} Block;

static const RAMBlockAllocator *ram_block_allocator = &hvdbt_ram_allocator;

static void check_guard(void *ptr, size_t size, bool probe)
{
    mach_vm_address_t addr = (uintptr_t)ptr + size;
    const mach_vm_address_t expected = addr;
    mach_vm_size_t length = 0;
    vm_region_basic_info_data_64_t info;
    mach_msg_type_number_t count = VM_REGION_BASIC_INFO_COUNT_64;
    mach_port_t object = MACH_PORT_NULL;

    CHECK(mach_vm_region(mach_task_self(), &addr, &length,
                         VM_REGION_BASIC_INFO_COUNT_64, (vm_region_info_t)&info,
                         &count, &object) == KERN_SUCCESS);
    if (object != MACH_PORT_NULL) {
        CHECK(mach_port_deallocate(mach_task_self(), object) == KERN_SUCCESS);
    }
    CHECK(addr == expected && length >= guard);
    CHECK(info.protection == VM_PROT_NONE);
    if (probe) {
        pid_t child = fork();
        CHECK(child >= 0);
        if (child == 0) {
            (void)((volatile uint8_t *)ptr)[size];
            _exit(1);
        }
        int status;
        CHECK(waitpid(child, &status, 0) == child);
        CHECK(WIFSIGNALED(status));
        CHECK(WTERMSIG(status) == SIGBUS || WTERMSIG(status) == SIGSEGV);
    }
}

static Block allocate_block(size_t size, bool want_2m, bool probe)
{
    Block b = { .host_allocator = ram_block_allocator, .size = size };
    uint64_t alignment = 0;
    unsigned before = allocations;

    b.ptr = b.host_allocator->alloc(size, &alignment, &b.raw_base, &b.raw_size);
    CHECK(allocations == before + 1);
    CHECK(b.ptr && b.raw_base && b.raw_base == last_base);
    CHECK(b.raw_size == last_size);
    CHECK(b.raw_size == size + (want_2m ? huge : 0) + guard);
    CHECK(alignment == (want_2m ? huge : guard));
    CHECK((uintptr_t)b.ptr % alignment == 0);
    CHECK((uintptr_t)b.ptr >= (uintptr_t)b.raw_base);
    CHECK((uintptr_t)b.ptr - (uintptr_t)b.raw_base <= b.raw_size - size - guard);
    if (!want_2m) {
        CHECK(b.ptr == b.raw_base);
    }

    volatile uint8_t *p = b.ptr;
    CHECK(p[0] == 0 && p[size - 1] == 0);
    p[0] = 0xa5;
    p[size - 1] = 0x5a;
    CHECK(p[0] == 0xa5 && p[size - 1] == 0x5a);
    check_guard(b.ptr, size, probe);
    return b;
}

static void free_block(Block b)
{
    unsigned before = deallocations;

    last_base = b.raw_base;
    last_size = b.raw_size;
    b.host_allocator->free(b.ptr, b.size, b.raw_base, b.raw_size);
    CHECK(deallocations == before + 1);
}

static void test_large(void)
{
    const size_t sizes[] = { huge, 2 * huge, huge + guard };
    enum { count = sizeof(sizes) / sizeof(sizes[0]) };
    Block blocks[2 * count];
    size_t shifted = 0;

    CHECK(unsetenv("LC_HVDBT_NO_HUGEPAGES") == 0);
    /* Keep all six mappings live to observe real kernel placement behavior. */
    for (size_t i = 0; i < 2 * count; i++) {
        blocks[i] = allocate_block(sizes[i % count], true, true);
        shifted += (uintptr_t)blocks[i].raw_base % huge != 0;
    }
    for (size_t i = 0; i < 2 * count; i++) {
        free_block(blocks[i]);
    }
    printf("PASS large blocks and guard faults (%zu/%zu unaligned kernel bases)\n",
           shifted, (size_t)(2 * count));
}

static void test_controlled_offsets(void)
{
    const size_t offsets[] = {
        0, guard, 2 * guard, huge / 2, huge - 2 * guard, huge - guard,
    };
    const size_t sizes[] = { huge, huge + guard };

    CHECK(unsetenv("LC_HVDBT_NO_HUGEPAGES") == 0);
    force_offset_active = true;
    for (size_t s = 0; s < sizeof(sizes) / sizeof(sizes[0]); s++) {
        for (size_t i = 0; i < sizeof(offsets) / sizeof(offsets[0]); i++) {
            force_offset_mod = offsets[i];
            Block b = allocate_block(sizes[s], true, false);
            const size_t expected_shift =
                offsets[i] == 0 ? 0 : (huge - offsets[i]);

            CHECK((uintptr_t)b.ptr - (uintptr_t)b.raw_base == expected_shift);
            free_block(b);
        }
    }
    force_offset_active = false;
    printf("PASS deterministic raw-base alignment offsets (%zu cases)\n",
           (sizeof(sizes) / sizeof(sizes[0])) *
           (sizeof(offsets) / sizeof(offsets[0])));
}

static void test_environment(void)
{
    CHECK(setenv("LC_HVDBT_NO_HUGEPAGES", "1", 1) == 0);
    free_block(allocate_block(2 * huge, false, false));
    CHECK(setenv("LC_HVDBT_NO_HUGEPAGES", "0", 1) == 0);
    free_block(allocate_block(2 * huge, true, false));
    CHECK(setenv("LC_HVDBT_NO_HUGEPAGES", "10", 1) == 0);
    free_block(allocate_block(2 * huge, true, false));
    CHECK(unsetenv("LC_HVDBT_NO_HUGEPAGES") == 0);
    puts("PASS only LC_HVDBT_NO_HUGEPAGES=1 disables alignment");
}

static void test_small(void)
{
    free_block(allocate_block(guard, false, false));
    free_block(allocate_block(64 * 1024, false, false));
    free_block(allocate_block(huge - guard, false, false));
    puts("PASS small blocks");
}

static void test_invalid(void)
{
    const size_t invalid[] = {
        0, 1, guard / 2, guard + 1, SIZE_MAX, SIZE_MAX - guard + 1,
        SIZE_MAX - huge, SIZE_MAX - huge + 1,
    };
    uint64_t alignment;
    void *base;
    size_t total;
    unsigned before = allocations;
    unsigned prot_before = mprotect_calls;
    unsigned errs_before = error_reports;

    for (size_t i = 0; i < sizeof(invalid) / sizeof(invalid[0]); i++) {
        CHECK(!hvdbt_ram_alloc(invalid[i], &alignment, &base, &total));
    }
    if (guard == 16384) {
        CHECK(!hvdbt_ram_alloc(huge + 4096, &alignment, &base, &total));
    }
    CHECK(!hvdbt_ram_alloc(guard, NULL, &base, &total));
    CHECK(!hvdbt_ram_alloc(guard, &alignment, NULL, &total));
    CHECK(!hvdbt_ram_alloc(guard, &alignment, &base, NULL));
    CHECK(allocations == before);
    CHECK(mprotect_calls == prot_before);
    CHECK(error_reports == errs_before);
    puts("PASS invalid inputs rejected before allocation");

    /* Framework allocation refusal returns NULL cleanly without guard/free. */
    unsigned freed = deallocations;
    fail_allocate = true;
    CHECK(!hvdbt_ram_alloc(huge, &alignment, &base, &total));
    fail_allocate = false;
    CHECK(allocations == before && deallocations == freed);
    CHECK(mprotect_calls == prot_before && error_reports == errs_before);
    puts("PASS hv_vm_allocate failure falls back cleanly");

    /* Guard mprotect failure releases the entire allocation. */
    fail_guard = true;
    CHECK(!hvdbt_ram_alloc(huge, &alignment, &base, &total));
    fail_guard = false;
    CHECK(allocations == before + 1 && deallocations == freed + 1);
    CHECK(error_reports == errs_before);

    /* Rollback deallocation failure logs via error_report(). */
    fail_guard = true;
    fail_deallocate = true;
    CHECK(!hvdbt_ram_alloc(huge, &alignment, &base, &total));
    fail_deallocate = false;
    fail_guard = false;
    CHECK(allocations == before + 2 && deallocations == freed + 2);
    CHECK(error_reports == errs_before + 1);
    puts("PASS guard setup failure rollback and dealloc error logging");
}

static void test_free(void)
{
    Block b = allocate_block(huge, true, false);
    unsigned before = deallocations;
    unsigned errs_before = error_reports;

    hvdbt_ram_free(b.ptr, b.size, NULL, b.raw_size);
    hvdbt_ram_free(b.ptr, b.size, b.raw_base, 0);
    CHECK(deallocations == before && error_reports == errs_before);

    /* Inject hv_vm_deallocate failure to verify error_report() in free path. */
    fail_deallocate = true;
    free_block(b);
    fail_deallocate = false;
    CHECK(error_reports == errs_before + 1);

    /* Callback-level check: saved allocator pointer remains usable if global clears. */
    Block b2 = allocate_block(huge, true, false);
    ram_block_allocator = NULL;
    free_block(b2);
    CHECK(error_reports == errs_before + 1);
    puts("PASS no-op frees, dealloc error logging, and saved-allocator callback");
}

int main(void)
{
    guard = getpagesize();
    CHECK(guard > 0 && guard == vm_page_size);
    test_large();
    test_controlled_offsets();
    test_environment();
    test_small();
    test_invalid();
    test_free();
    CHECK(allocations == deallocations);
    printf("PASS %u Hypervisor allocations and deallocations, %zu-byte pages\n",
           allocations, guard);
    return 0;
}
