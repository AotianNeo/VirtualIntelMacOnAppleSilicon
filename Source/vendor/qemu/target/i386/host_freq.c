/*
 * Host CPU frequency discovery and async IOReport APERF/MPERF telemetry
 *
 * Provides Apple Silicon (M1-M5+) startup P/Super-core max MHz detection via
 * IORegistry (pmgr voltage-states*) and lockless, zero-timer, zero-blocking
 * on-demand IOReport dynamic frequency mapping into IA32_MPERF (0xE7),
 * IA32_APERF (0xE8), and IA32_PERF_STATUS (0x198).
 *
 * Copyright (c) 2026 Virtual Intel Mac contributors
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "qemu/osdep.h"
#include "host_freq.h"

#include <pthread.h>
#include <stdatomic.h>

#if defined(__APPLE__) && defined(__aarch64__) && !defined(CONFIG_USER_ONLY)
#include <CoreFoundation/CoreFoundation.h>
#include <IOKit/IOKitLib.h>
#include <ctype.h>
#include <dispatch/dispatch.h>
#include <dlfcn.h>
#include <sys/sysctl.h>
#include <time.h>

#define HOST_FREQ_DEFAULT_MHZ        3500u
#define HOST_FREQ_MIN_VALID_MHZ      300u
#define HOST_FREQ_MAX_VALID_MHZ      10000u
#define HOST_FREQ_SAMPLE_INTERVAL_NS (150ULL * 1000ULL * 1000ULL)
#define HOST_FREQ_MAX_TABLES         32
#define HOST_FREQ_MAX_STATES         64
#define HOST_FREQ_MAX_CHANS          128

typedef struct __IOReportSubscriptionRef *IOReportSubscriptionRef;
typedef CFDictionaryRef (*IOReportCopyChannelsInGroupFn)(CFStringRef, CFStringRef,
                                                          uint64_t, uint64_t, uint64_t);
typedef IOReportSubscriptionRef (*IOReportCreateSubscriptionFn)(void *,
                                                                CFMutableDictionaryRef,
                                                                CFMutableDictionaryRef *,
                                                                uint64_t, CFTypeRef);
typedef CFDictionaryRef (*IOReportCreateSamplesFn)(IOReportSubscriptionRef,
                                                   CFMutableDictionaryRef, CFTypeRef);
typedef CFDictionaryRef (*IOReportCreateSamplesDeltaFn)(CFDictionaryRef,
                                                        CFDictionaryRef, CFTypeRef);
typedef CFStringRef (*IOReportChannelGetSubGroupFn)(CFDictionaryRef);
typedef CFStringRef (*IOReportChannelGetChannelNameFn)(CFDictionaryRef);
typedef int (*IOReportStateGetCountFn)(CFDictionaryRef);
typedef CFStringRef (*IOReportStateGetNameForIndexFn)(CFDictionaryRef, int);
typedef int64_t (*IOReportStateGetResidencyFn)(CFDictionaryRef, int);

typedef struct {
    char name[64];
    bool is_sram;
    uint32_t count;
    uint32_t freqs_mhz[HOST_FREQ_MAX_STATES];
    uint32_t min_mhz;
    uint32_t max_mhz;
} HostVoltageTable;

typedef struct {
    int tier;       /* 0=PCPU (Super/P-core), 1=MCPU, 2=ECPU */
    int index;      /* numeric suffix for deterministic ordering */
    uint32_t mhz;
    uint32_t floor_mhz;
    uint64_t active_res;
} HostCoreSample;

typedef struct {
    _Atomic uint64_t seq;
    uint64_t base_cntvct;
    uint64_t cntfrq;
    uint64_t base_mperf;
    uint64_t base_aperf[X86_HOST_FREQ_MAX_VCPUS];
    uint32_t live_mhz[X86_HOST_FREQ_MAX_VCPUS];
    uint32_t global_live_mhz;
    uint32_t min_mhz;
    uint32_t max_mhz;

    /* Per-vCPU software reset biases for WRMSR 0xE7 / 0xE8 (lockless). */
    _Atomic uint64_t mperf_bias[X86_HOST_FREQ_MAX_VCPUS];
    _Atomic uint64_t aperf_bias[X86_HOST_FREQ_MAX_VCPUS];

    /* Coalesced single-shot async dispatch state (never creates a timer). */
    _Atomic uint64_t last_req_ns;
    _Atomic int inflight;

    bool ioreport_ready;
    dispatch_queue_t queue;
    void *ioreport_lib;
    IOReportCreateSamplesFn fn_create_samples;
    IOReportCreateSamplesDeltaFn fn_create_delta;
    IOReportChannelGetSubGroupFn fn_get_subgroup;
    IOReportChannelGetChannelNameFn fn_get_ch_name;
    IOReportStateGetCountFn fn_state_count;
    IOReportStateGetNameForIndexFn fn_state_name;
    IOReportStateGetResidencyFn fn_state_residency;
    IOReportSubscriptionRef sub;
    CFMutableDictionaryRef sub_channels;
    CFDictionaryRef prev_sample;

    HostVoltageTable tables[HOST_FREQ_MAX_TABLES];
    uint32_t num_tables;
    int pcpu_table_idx;
    int ecpu_table_idx;
    int mcpu_table_idx;
} HostFreqState;

static HostFreqState g_hf;
static pthread_once_t g_hf_once = PTHREAD_ONCE_INIT;

static inline uint64_t read_cntvct(void)
{
    uint64_t v;
    __asm__ volatile("mrs %0, cntvct_el0" : "=r"(v));
    return v;
}

static inline uint64_t read_cntfrq(void)
{
    uint64_t f;
    __asm__ volatile("mrs %0, cntfrq_el0" : "=r"(f));
    return f ? f : 24000000ULL;
}

static inline uint64_t monotonic_ns(void)
{
    return clock_gettime_nsec_np(CLOCK_UPTIME_RAW);
}

static inline uint32_t clamp_mhz(uint32_t mhz, uint32_t lo, uint32_t hi)
{
    if (mhz < lo) {
        return lo;
    }
    if (mhz > hi) {
        return hi;
    }
    return mhz;
}

static inline int clamp_vcpu_slot(int vcpu_index)
{
    if (vcpu_index < 0) {
        return 0;
    }
    if (vcpu_index >= X86_HOST_FREQ_MAX_VCPUS) {
        return vcpu_index % X86_HOST_FREQ_MAX_VCPUS;
    }
    return vcpu_index;
}

static inline uint64_t scale_cnt_cycles(uint64_t delta_cnt, uint32_t mhz,
                                        uint64_t cntfrq)
{
    if (!delta_cnt || !mhz || !cntfrq) {
        return 0;
    }
    return (uint64_t)(((__uint128_t)delta_cnt * ((uint64_t)mhz * 1000000ULL)) /
                      cntfrq);
}

static uint32_t normalize_pmgr_freq_mhz(uint32_t raw)
{
    uint32_t mhz;

    /* M1-M4 store Hz (> 100M); M5+ exceeds 4.29GHz so stores kHz (100k..15M). */
    if (raw >= 100000000U) {
        mhz = (raw + 500000U) / 1000000U;
    } else if (raw >= 100000U && raw <= 15000000U) {
        mhz = (raw + 500U) / 1000U;
    } else {
        return 0;
    }
    if (mhz < HOST_FREQ_MIN_VALID_MHZ || mhz > HOST_FREQ_MAX_VALID_MHZ) {
        return 0;
    }
    return mhz;
}

static int find_table_by_name(const char *name)
{
    for (uint32_t i = 0; i < g_hf.num_tables; i++) {
        if (strcmp(g_hf.tables[i].name, name) == 0) {
            return (int)i;
        }
    }
    return -1;
}

static bool is_gpu_states9_name(const char *name)
{
    return strcmp(name, "voltage-states9-sram") == 0 ||
           strcmp(name, "voltage-states9") == 0;
}

static int find_best_table_for_count(int tier, uint32_t active_count)
{
    int preferred = -1;

    if (tier == 0) {
        preferred = g_hf.pcpu_table_idx;
    } else if (tier == 1) {
        preferred = g_hf.mcpu_table_idx;
    } else {
        preferred = g_hf.ecpu_table_idx;
    }
    if (preferred >= 0 && g_hf.tables[preferred].count == active_count) {
        return preferred;
    }

    int best = -1;
    for (uint32_t i = 0; i < g_hf.num_tables; i++) {
        const HostVoltageTable *t = &g_hf.tables[i];
        if (t->count != active_count || is_gpu_states9_name(t->name)) {
            continue;
        }
        if (best < 0 ||
            (t->is_sram && !g_hf.tables[best].is_sram) ||
            (t->is_sram == g_hf.tables[best].is_sram &&
             ((tier == 2 && t->max_mhz < g_hf.tables[best].max_mhz) ||
              (tier != 2 && t->max_mhz > g_hf.tables[best].max_mhz)))) {
            best = (int)i;
        }
    }
    if (best >= 0) {
        return best;
    }
    return preferred >= 0 ? preferred : g_hf.pcpu_table_idx;
}

static void probe_pmgr_tables(void)
{
    g_hf.pcpu_table_idx = -1;
    g_hf.ecpu_table_idx = -1;
    g_hf.mcpu_table_idx = -1;

    CFMutableDictionaryRef match = IOServiceMatching("AppleARMIODevice");
    if (!match) {
        return;
    }
    io_iterator_t it = 0;
    if (IOServiceGetMatchingServices(0, match, &it) != KERN_SUCCESS) {
        return;
    }

    io_object_t obj;
    while ((obj = IOIteratorNext(it)) != 0) {
        char name[128] = { 0 };
        if (IORegistryEntryGetName(obj, name) == KERN_SUCCESS &&
            strcmp(name, "pmgr") == 0) {
            CFMutableDictionaryRef props = NULL;
            if (IORegistryEntryCreateCFProperties(obj, &props, kCFAllocatorDefault,
                                                  0) == KERN_SUCCESS && props) {
                CFIndex cnt = CFDictionaryGetCount(props);
                if (cnt > 0) {
                    const void **keys = g_new0(const void *, cnt);
                    const void **vals = g_new0(const void *, cnt);
                    CFDictionaryGetKeysAndValues(props, keys, vals);
                    for (CFIndex i = 0; i < cnt &&
                         g_hf.num_tables < HOST_FREQ_MAX_TABLES; i++) {
                        if (CFGetTypeID(keys[i]) != CFStringGetTypeID() ||
                            CFGetTypeID(vals[i]) != CFDataGetTypeID()) {
                            continue;
                        }
                        char kbuf[64];
                        if (!CFStringGetCString((CFStringRef)keys[i], kbuf,
                                                sizeof(kbuf),
                                                kCFStringEncodingUTF8)) {
                            continue;
                        }
                        if (strncmp(kbuf, "voltage-states", 14) != 0) {
                            continue;
                        }
                        CFDataRef data = (CFDataRef)vals[i];
                        CFIndex len = CFDataGetLength(data);
                        const uint32_t *u =
                            (const uint32_t *)CFDataGetBytePtr(data);
                        CFIndex pairs = len / 8;
                        if (pairs <= 0) {
                            continue;
                        }
                        HostVoltageTable tbl = { 0 };
                        snprintf(tbl.name, sizeof(tbl.name), "%s", kbuf);
                        tbl.is_sram = strstr(kbuf, "-sram") != NULL;
                        tbl.min_mhz = UINT32_MAX;
                        for (CFIndex p = 0; p < pairs &&
                             tbl.count < HOST_FREQ_MAX_STATES; p++) {
                            uint32_t mhz = normalize_pmgr_freq_mhz(u[p * 2]);
                            if (mhz == 0) {
                                continue;
                            }
                            tbl.freqs_mhz[tbl.count++] = mhz;
                            if (mhz < tbl.min_mhz) {
                                tbl.min_mhz = mhz;
                            }
                            if (mhz > tbl.max_mhz) {
                                tbl.max_mhz = mhz;
                            }
                        }
                        if (tbl.count > 0 && tbl.max_mhz > 0) {
                            g_hf.tables[g_hf.num_tables++] = tbl;
                        }
                    }
                    g_free(keys);
                    g_free(vals);
                }
                CFRelease(props);
            }
        }
        IOObjectRelease(obj);
    }
    IOObjectRelease(it);

    int idx = find_table_by_name("voltage-states5-sram");
    if (idx < 0) {
        idx = find_table_by_name("voltage-states5");
    }
    if (idx < 0) {
        for (uint32_t i = 0; i < g_hf.num_tables; i++) {
            const HostVoltageTable *t = &g_hf.tables[i];
            if (is_gpu_states9_name(t->name)) {
                continue;
            }
            if (idx < 0 || t->max_mhz > g_hf.tables[idx].max_mhz) {
                idx = (int)i;
            }
        }
        if (idx < 0) {
            idx = find_table_by_name("voltage-states9-sram");
            if (idx < 0) {
                idx = find_table_by_name("voltage-states9");
            }
        }
    }
    g_hf.pcpu_table_idx = idx;

    idx = find_table_by_name("voltage-states1-sram");
    if (idx < 0) {
        idx = find_table_by_name("voltage-states1");
    }
    g_hf.ecpu_table_idx = idx;

    idx = find_table_by_name("voltage-states22-sram");
    if (idx < 0) {
        idx = find_table_by_name("voltage-states23-sram");
    }
    g_hf.mcpu_table_idx = idx;
}

static uint32_t probe_sysctl_max_mhz(void)
{
    uint64_t freq_hz = 0;
    size_t sz = sizeof(freq_hz);
    if (sysctlbyname("hw.cpufrequency_max", &freq_hz, &sz, NULL, 0) == 0 ||
        sysctlbyname("hw.cpufrequency", &freq_hz, &sz, NULL, 0) == 0) {
        uint32_t mhz = (uint32_t)((freq_hz + 500000ULL) / 1000000ULL);
        if (mhz >= HOST_FREQ_MIN_VALID_MHZ && mhz <= HOST_FREQ_MAX_VALID_MHZ) {
            return mhz;
        }
    }
    return 0;
}

static void init_ioreport(void)
{
    const char *disable = getenv("VIM_HOST_FREQ_DISABLE_IOREPORT");
    if (disable && strcmp(disable, "1") == 0) {
        return;
    }

    void *lib = dlopen("/usr/lib/libIOReport.dylib", RTLD_LAZY);
    if (!lib) {
        return;
    }

    IOReportCopyChannelsInGroupFn fn_copy =
        (IOReportCopyChannelsInGroupFn)dlsym(lib, "IOReportCopyChannelsInGroup");
    IOReportCreateSubscriptionFn fn_sub =
        (IOReportCreateSubscriptionFn)dlsym(lib, "IOReportCreateSubscription");
    g_hf.fn_create_samples =
        (IOReportCreateSamplesFn)dlsym(lib, "IOReportCreateSamples");
    g_hf.fn_create_delta =
        (IOReportCreateSamplesDeltaFn)dlsym(lib, "IOReportCreateSamplesDelta");
    g_hf.fn_get_subgroup =
        (IOReportChannelGetSubGroupFn)dlsym(lib, "IOReportChannelGetSubGroup");
    g_hf.fn_get_ch_name =
        (IOReportChannelGetChannelNameFn)dlsym(lib, "IOReportChannelGetChannelName");
    g_hf.fn_state_count =
        (IOReportStateGetCountFn)dlsym(lib, "IOReportStateGetCount");
    g_hf.fn_state_name =
        (IOReportStateGetNameForIndexFn)dlsym(lib, "IOReportStateGetNameForIndex");
    g_hf.fn_state_residency =
        (IOReportStateGetResidencyFn)dlsym(lib, "IOReportStateGetResidency");

    if (!fn_copy || !fn_sub || !g_hf.fn_create_samples ||
        !g_hf.fn_create_delta || !g_hf.fn_get_subgroup ||
        !g_hf.fn_get_ch_name || !g_hf.fn_state_count ||
        !g_hf.fn_state_name || !g_hf.fn_state_residency) {
        dlclose(lib);
        return;
    }

    CFDictionaryRef chans = fn_copy(CFSTR("CPU Stats"), NULL, 0, 0, 0);
    if (!chans) {
        dlclose(lib);
        return;
    }
    CFMutableDictionaryRef mut =
        CFDictionaryCreateMutableCopy(kCFAllocatorDefault, 0, chans);
    CFRelease(chans);
    if (!mut) {
        dlclose(lib);
        return;
    }

    CFMutableDictionaryRef sub_chans = NULL;
    IOReportSubscriptionRef sub = fn_sub(NULL, mut, &sub_chans, 0, NULL);
    CFRelease(mut);
    if (!sub || !sub_chans) {
        if (sub_chans) {
            CFRelease(sub_chans);
        }
        dlclose(lib);
        return;
    }

    g_hf.prev_sample = g_hf.fn_create_samples(sub, sub_chans, NULL);
    if (!g_hf.prev_sample) {
        CFRelease(sub_chans);
        dlclose(lib);
        return;
    }

    g_hf.queue = dispatch_queue_create("com.qemu.host_freq",
                                       DISPATCH_QUEUE_SERIAL);
    if (!g_hf.queue) {
        CFRelease(g_hf.prev_sample);
        g_hf.prev_sample = NULL;
        CFRelease(sub_chans);
        dlclose(lib);
        return;
    }
    g_hf.ioreport_lib = lib;
    g_hf.sub = sub;
    g_hf.sub_channels = sub_chans;
    g_hf.ioreport_ready = true;
}

static bool is_idle_state_name(const char *sn)
{
    return !sn[0] || strcmp(sn, "OFF") == 0 || strcmp(sn, "DOWN") == 0 ||
           strcmp(sn, "IDLE") == 0 || strcmp(sn, "NON_IDLE") == 0 ||
           strstr(sn, "IDLE") != NULL;
}

static bool classify_channel(const char *cn, int *tier_out, int *idx_out)
{
    const char *digits = NULL;
    if (strncmp(cn, "PCPU", 4) == 0) {
        *tier_out = 0;
        digits = cn + 4;
    } else if (strncmp(cn, "MCPU", 4) == 0) {
        *tier_out = 1;
        digits = cn + 4;
    } else if (strncmp(cn, "ECPU", 4) == 0) {
        *tier_out = 2;
        digits = cn + 4;
    } else {
        return false;
    }
    if (strstr(cn, "_IDLE") != NULL || strstr(cn, "CPM") != NULL) {
        return false;
    }
    *idx_out = (*digits && isdigit((unsigned char)*digits)) ? atoi(digits) : 0;
    return true;
}

static int compare_core_samples(const void *a, const void *b)
{
    const HostCoreSample *ca = (const HostCoreSample *)a;
    const HostCoreSample *cb = (const HostCoreSample *)b;
    if (ca->tier != cb->tier) {
        return ca->tier < cb->tier ? -1 : 1;
    }
    if (ca->index != cb->index) {
        return ca->index < cb->index ? -1 : 1;
    }
    return 0;
}

static uint32_t parse_literal_state_mhz(const char *sn)
{
    if (!isdigit((unsigned char)sn[0])) {
        return 0;
    }
    char *end = NULL;
    unsigned long v = strtoul(sn, &end, 10);
    if (end == sn) {
        return 0;
    }
    if (v >= HOST_FREQ_MIN_VALID_MHZ && v <= HOST_FREQ_MAX_VALID_MHZ) {
        return (uint32_t)v;
    }
    return 0;
}

static uint32_t resolve_state_mhz(const char *sn, int active_pos, int n_active,
                                  bool has_p0, const HostVoltageTable *tbl)
{
    uint32_t lit = parse_literal_state_mhz(sn);
    if (lit > 0) {
        return lit;
    }
    if (!tbl || tbl->count == 0) {
        return g_hf.max_mhz;
    }

    uint32_t idx = (uint32_t)active_pos;
    if (sn[0] == 'V' && isdigit((unsigned char)sn[1])) {
        idx = (uint32_t)strtoul(sn + 1, NULL, 10);
    } else if (sn[0] == 'P' && isdigit((unsigned char)sn[1])) {
        unsigned long p = strtoul(sn + 1, NULL, 10);
        if (has_p0 && p < (unsigned long)n_active) {
            idx = (uint32_t)((n_active - 1) - (int)p);
        } else if (!has_p0 && p >= 1 && p <= (unsigned long)n_active) {
            idx = (uint32_t)(n_active - (int)p);
        }
    }

    if (idx < tbl->count) {
        return tbl->freqs_mhz[idx];
    }
    if (n_active > 1 && tbl->count > 1) {
        uint32_t scaled = (uint32_t)(((uint64_t)active_pos * (tbl->count - 1)) /
                                     (uint32_t)(n_active - 1));
        return tbl->freqs_mhz[scaled < tbl->count ? scaled : tbl->count - 1];
    }
    return tbl->freqs_mhz[tbl->count - 1];
}

static size_t collect_samples_from_subgroup(CFArrayRef arr, const char *target_sg,
                                            HostCoreSample *out, size_t max_out)
{
    CFIndex n = CFArrayGetCount(arr);
    size_t count = 0;

    for (CFIndex i = 0; i < n && count < max_out; i++) {
        CFDictionaryRef ch = (CFDictionaryRef)CFArrayGetValueAtIndex(arr, i);
        CFStringRef sg_cf = g_hf.fn_get_subgroup(ch);
        CFStringRef cn_cf = g_hf.fn_get_ch_name(ch);
        if (!sg_cf || !cn_cf) {
            continue;
        }
        char sg[64], cn[64];
        if (!CFStringGetCString(sg_cf, sg, sizeof(sg), kCFStringEncodingUTF8) ||
            !CFStringGetCString(cn_cf, cn, sizeof(cn), kCFStringEncodingUTF8)) {
            continue;
        }
        if (strcmp(sg, target_sg) != 0) {
            continue;
        }
        int tier = 0, cidx = 0;
        if (!classify_channel(cn, &tier, &cidx)) {
            continue;
        }

        int sc = g_hf.fn_state_count(ch);
        if (sc <= 0 || sc > HOST_FREQ_MAX_STATES) {
            continue;
        }

        int active_indices[HOST_FREQ_MAX_STATES];
        char active_names[HOST_FREQ_MAX_STATES][32];
        int n_active = 0;
        bool has_p0 = false;

        for (int s = 0; s < sc; s++) {
            CFStringRef sn_cf = g_hf.fn_state_name(ch, s);
            char sn[32] = { 0 };
            if (sn_cf) {
                CFStringGetCString(sn_cf, sn, sizeof(sn), kCFStringEncodingUTF8);
            }
            if (is_idle_state_name(sn)) {
                continue;
            }
            if (strcmp(sn, "P0") == 0) {
                has_p0 = true;
            }
            active_indices[n_active] = s;
            snprintf(active_names[n_active], sizeof(active_names[n_active]),
                     "%s", sn);
            n_active++;
        }
        if (n_active <= 0) {
            continue;
        }

        int tbl_idx = find_best_table_for_count(tier, (uint32_t)n_active);
        const HostVoltageTable *tbl =
            (tbl_idx >= 0) ? &g_hf.tables[tbl_idx] : NULL;

        uint64_t active_sum = 0;
        uint64_t weighted_sum = 0;
        for (int k = 0; k < n_active; k++) {
            int64_t res = g_hf.fn_state_residency(ch, active_indices[k]);
            if (res <= 0) {
                continue;
            }
            uint32_t smhz = resolve_state_mhz(active_names[k], k, n_active,
                                              has_p0, tbl);
            active_sum += (uint64_t)res;
            weighted_sum += (uint64_t)res * smhz;
        }

        uint32_t floor_mhz = tbl && tbl->count > 0 ? tbl->min_mhz : g_hf.min_mhz;
        floor_mhz = clamp_mhz(floor_mhz, g_hf.min_mhz, g_hf.max_mhz);
        uint32_t core_mhz = floor_mhz;
        if (active_sum > 0) {
            uint64_t avg = (weighted_sum + active_sum / 2) / active_sum;
            core_mhz = clamp_mhz((uint32_t)avg, g_hf.min_mhz, g_hf.max_mhz);
        }

        out[count++] = (HostCoreSample) {
            .tier = tier,
            .index = cidx,
            .mhz = core_mhz,
            .floor_mhz = floor_mhz,
            .active_res = active_sum,
        };
    }

    return count;
}

static void commit_live_mhz(const uint32_t *new_live, uint32_t new_global)
{
    atomic_fetch_add_explicit(&g_hf.seq, 1ULL, memory_order_acq_rel);

    uint64_t now_cnt = read_cntvct();
    uint64_t delta_cnt = now_cnt > g_hf.base_cntvct
        ? now_cnt - g_hf.base_cntvct : 0;

    g_hf.base_mperf += scale_cnt_cycles(delta_cnt, g_hf.max_mhz, g_hf.cntfrq);
    for (int i = 0; i < X86_HOST_FREQ_MAX_VCPUS; i++) {
        g_hf.base_aperf[i] +=
            scale_cnt_cycles(delta_cnt, g_hf.live_mhz[i], g_hf.cntfrq);
        g_hf.live_mhz[i] = new_live[i];
    }
    g_hf.base_cntvct = now_cnt;
    g_hf.global_live_mhz = new_global;

    atomic_fetch_add_explicit(&g_hf.seq, 1ULL, memory_order_release);
}

static void host_freq_async_sample_cb(void *ctx)
{
    (void)ctx;

    if (!g_hf.ioreport_ready || !g_hf.prev_sample) {
        goto out_clear;
    }

    CFDictionaryRef cur =
        g_hf.fn_create_samples(g_hf.sub, g_hf.sub_channels, NULL);
    if (!cur) {
        goto out_clear;
    }

    CFDictionaryRef delta = g_hf.fn_create_delta(g_hf.prev_sample, cur, NULL);
    CFRelease(g_hf.prev_sample);
    g_hf.prev_sample = cur;
    if (!delta) {
        goto out_clear;
    }

    CFArrayRef arr =
        (CFArrayRef)CFDictionaryGetValue(delta, CFSTR("IOReportChannels"));
    if (!arr || CFGetTypeID(arr) != CFArrayGetTypeID()) {
        CFRelease(delta);
        goto out_clear;
    }

    HostCoreSample samples[HOST_FREQ_MAX_CHANS];
    size_t n = collect_samples_from_subgroup(arr, "CPU Core Performance States",
                                             samples, ARRAY_SIZE(samples));
    if (n == 0) {
        n = collect_samples_from_subgroup(arr, "CPU Complex Performance States",
                                          samples, ARRAY_SIZE(samples));
    }
    CFRelease(delta);

    if (n == 0) {
        goto out_clear;
    }

    qsort(samples, n, sizeof(samples[0]), compare_core_samples);

    uint64_t p_res = 0, p_weighted = 0;
    uint64_t all_res = 0, all_weighted = 0;
    for (size_t i = 0; i < n; i++) {
        if (samples[i].active_res == 0) {
            continue;
        }
        all_res += samples[i].active_res;
        all_weighted += samples[i].active_res * samples[i].mhz;
        if (samples[i].tier == 0) {
            p_res += samples[i].active_res;
            p_weighted += samples[i].active_res * samples[i].mhz;
        }
    }

    if (all_res == 0) {
        /* Zero active telemetry in window: keep existing baseline safely. */
        goto out_clear;
    }

    uint64_t g_avg = p_res > 0
        ? (p_weighted + p_res / 2) / p_res
        : (all_weighted + all_res / 2) / all_res;
    uint32_t new_global = clamp_mhz((uint32_t)g_avg, g_hf.min_mhz, g_hf.max_mhz);

    uint32_t new_live[X86_HOST_FREQ_MAX_VCPUS];
    for (int i = 0; i < X86_HOST_FREQ_MAX_VCPUS; i++) {
        if ((size_t)i < n) {
            new_live[i] = samples[i].active_res > 0
                ? samples[i].mhz
                : samples[i].floor_mhz;
        } else {
            new_live[i] = new_global;
        }
    }

    commit_live_mhz(new_live, new_global);

out_clear:
    atomic_store_explicit(&g_hf.inflight, 0, memory_order_release);
}

static void maybe_trigger_async_sample(void)
{
    if (!g_hf.ioreport_ready) {
        return;
    }
    uint64_t now_ns = monotonic_ns();
    uint64_t prev_ns =
        atomic_load_explicit(&g_hf.last_req_ns, memory_order_relaxed);
    if (now_ns <= prev_ns ||
        (now_ns - prev_ns) < HOST_FREQ_SAMPLE_INTERVAL_NS) {
        return;
    }
    if (atomic_exchange_explicit(&g_hf.inflight, 1, memory_order_acq_rel) != 0) {
        return;
    }
    atomic_store_explicit(&g_hf.last_req_ns, now_ns, memory_order_relaxed);
    dispatch_async_f(g_hf.queue, NULL, host_freq_async_sample_cb);
}

static void read_counters_snapshot(int slot, uint64_t *mperf_out,
                                   uint64_t *aperf_out, uint32_t *live_mhz_out)
{
    uint64_t s;
    uint64_t now_cnt, base_cnt, base_mperf, base_aperf;
    uint32_t live_mhz, max_mhz;

    for (;;) {
        s = atomic_load_explicit(&g_hf.seq, memory_order_acquire);
        if (s & 1ULL) {
            __asm__ volatile("yield");
            continue;
        }
        now_cnt = read_cntvct();
        base_cnt = g_hf.base_cntvct;
        base_mperf = g_hf.base_mperf;
        base_aperf = g_hf.base_aperf[slot];
        live_mhz = g_hf.live_mhz[slot];
        max_mhz = g_hf.max_mhz;
        atomic_thread_fence(memory_order_acquire);
        if (atomic_load_explicit(&g_hf.seq, memory_order_relaxed) == s) {
            break;
        }
    }

    uint64_t delta_cnt = now_cnt > base_cnt ? now_cnt - base_cnt : 0;
    *mperf_out = base_mperf + scale_cnt_cycles(delta_cnt, max_mhz, g_hf.cntfrq);
    *aperf_out = base_aperf + scale_cnt_cycles(delta_cnt, live_mhz, g_hf.cntfrq);
    *live_mhz_out = live_mhz;
}

static void host_freq_init_once(void)
{
    g_hf.cntfrq = read_cntfrq();
    g_hf.base_cntvct = read_cntvct();

    probe_pmgr_tables();

    uint32_t max_mhz = 0;
    if (g_hf.pcpu_table_idx >= 0) {
        max_mhz = g_hf.tables[g_hf.pcpu_table_idx].max_mhz;
    }
    if (max_mhz == 0) {
        max_mhz = probe_sysctl_max_mhz();
    }
    if (max_mhz == 0) {
        max_mhz = HOST_FREQ_DEFAULT_MHZ;
    }

    uint32_t min_mhz = max_mhz;
    const int cpu_tables[3] = {
        g_hf.pcpu_table_idx, g_hf.mcpu_table_idx, g_hf.ecpu_table_idx
    };
    for (int i = 0; i < 3; i++) {
        int ti = cpu_tables[i];
        if (ti >= 0 && g_hf.tables[ti].min_mhz > 0 &&
            g_hf.tables[ti].min_mhz < min_mhz) {
            min_mhz = g_hf.tables[ti].min_mhz;
        }
    }
    if (min_mhz > max_mhz) {
        min_mhz = max_mhz;
    }

    g_hf.min_mhz = min_mhz;
    g_hf.max_mhz = max_mhz;
    g_hf.global_live_mhz = max_mhz;
    for (int i = 0; i < X86_HOST_FREQ_MAX_VCPUS; i++) {
        g_hf.live_mhz[i] = max_mhz;
    }

    init_ioreport();
    atomic_store_explicit(&g_hf.last_req_ns, monotonic_ns(),
                          memory_order_relaxed);
}

void x86_host_freq_init(void)
{
    pthread_once(&g_hf_once, host_freq_init_once);
}

uint32_t x86_host_freq_max_mhz(void)
{
    x86_host_freq_init();
    return g_hf.max_mhz;
}

uint32_t x86_host_freq_min_mhz(void)
{
    x86_host_freq_init();
    return g_hf.min_mhz;
}

uint32_t x86_host_freq_live_mhz(int vcpu_index)
{
    x86_host_freq_init();
    int slot = clamp_vcpu_slot(vcpu_index);
    uint64_t mperf, aperf;
    uint32_t live;
    read_counters_snapshot(slot, &mperf, &aperf, &live);
    return live;
}

void x86_host_freq_get_cpuid16(uint32_t *base_mhz, uint32_t *max_mhz)
{
    x86_host_freq_init();
    if (base_mhz) {
        *base_mhz = g_hf.max_mhz;
    }
    if (max_mhz) {
        *max_mhz = g_hf.max_mhz;
    }
}

uint64_t x86_host_freq_read_mperf(int vcpu_index)
{
    x86_host_freq_init();
    maybe_trigger_async_sample();
    int slot = clamp_vcpu_slot(vcpu_index);
    uint64_t mperf, aperf;
    uint32_t live;
    read_counters_snapshot(slot, &mperf, &aperf, &live);
    uint64_t bias =
        atomic_load_explicit(&g_hf.mperf_bias[slot], memory_order_relaxed);
    return mperf - bias;
}

uint64_t x86_host_freq_read_aperf(int vcpu_index)
{
    x86_host_freq_init();
    maybe_trigger_async_sample();
    int slot = clamp_vcpu_slot(vcpu_index);
    uint64_t mperf, aperf;
    uint32_t live;
    read_counters_snapshot(slot, &mperf, &aperf, &live);
    uint64_t bias =
        atomic_load_explicit(&g_hf.aperf_bias[slot], memory_order_relaxed);
    return aperf - bias;
}

uint64_t x86_host_freq_read_perf_status(int vcpu_index)
{
    x86_host_freq_init();
    maybe_trigger_async_sample();
    int slot = clamp_vcpu_slot(vcpu_index);
    uint64_t mperf, aperf;
    uint32_t live;
    read_counters_snapshot(slot, &mperf, &aperf, &live);
    uint32_t ratio = (live + 50u) / 100u;
    return ((uint64_t)(ratio & 0xffu)) << 8;
}

void x86_host_freq_write_mperf(int vcpu_index, uint64_t val)
{
    x86_host_freq_init();
    int slot = clamp_vcpu_slot(vcpu_index);
    uint64_t mperf, aperf;
    uint32_t live;
    read_counters_snapshot(slot, &mperf, &aperf, &live);
    atomic_store_explicit(&g_hf.mperf_bias[slot], mperf - val,
                          memory_order_relaxed);
}

void x86_host_freq_write_aperf(int vcpu_index, uint64_t val)
{
    x86_host_freq_init();
    int slot = clamp_vcpu_slot(vcpu_index);
    uint64_t mperf, aperf;
    uint32_t live;
    read_counters_snapshot(slot, &mperf, &aperf, &live);
    atomic_store_explicit(&g_hf.aperf_bias[slot], aperf - val,
                          memory_order_relaxed);
}

bool x86_host_freq_is_degraded(void)
{
    x86_host_freq_init();
    return !g_hf.ioreport_ready;
}

#else

#include <time.h>

static _Atomic uint64_t g_stub_mperf_bias[X86_HOST_FREQ_MAX_VCPUS];
static _Atomic uint64_t g_stub_aperf_bias[X86_HOST_FREQ_MAX_VCPUS];

static inline int stub_slot(int vcpu_index)
{
    return vcpu_index < 0 ? 0 : (vcpu_index % X86_HOST_FREQ_MAX_VCPUS);
}

static uint64_t stub_cycles(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    uint64_t ns = (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
    return (ns * 2000ULL) / 1000ULL;
}

void x86_host_freq_init(void) { }
uint32_t x86_host_freq_max_mhz(void) { return 0; }
uint32_t x86_host_freq_min_mhz(void) { return 0; }
uint32_t x86_host_freq_live_mhz(int vcpu_index) { (void)vcpu_index; return 0; }
void x86_host_freq_get_cpuid16(uint32_t *base_mhz, uint32_t *max_mhz)
{
    if (base_mhz) {
        *base_mhz = 0;
    }
    if (max_mhz) {
        *max_mhz = 0;
    }
}

uint64_t x86_host_freq_read_mperf(int vcpu_index)
{
    int s = stub_slot(vcpu_index);
    return stub_cycles() - atomic_load_explicit(&g_stub_mperf_bias[s],
                                                memory_order_relaxed);
}

uint64_t x86_host_freq_read_aperf(int vcpu_index)
{
    int s = stub_slot(vcpu_index);
    return stub_cycles() - atomic_load_explicit(&g_stub_aperf_bias[s],
                                                memory_order_relaxed);
}

uint64_t x86_host_freq_read_perf_status(int vcpu_index)
{
    (void)vcpu_index;
    return 1000ULL | (4ULL << 40);
}

void x86_host_freq_write_mperf(int vcpu_index, uint64_t val)
{
    int s = stub_slot(vcpu_index);
    atomic_store_explicit(&g_stub_mperf_bias[s], stub_cycles() - val,
                          memory_order_relaxed);
}

void x86_host_freq_write_aperf(int vcpu_index, uint64_t val)
{
    int s = stub_slot(vcpu_index);
    atomic_store_explicit(&g_stub_aperf_bias[s], stub_cycles() - val,
                          memory_order_relaxed);
}

bool x86_host_freq_is_degraded(void) { return true; }

#endif

static uint32_t hf_gcd_u32(uint32_t a, uint32_t b)
{
    while (b != 0) {
        uint32_t t = a % b;
        a = b;
        b = t;
    }
    return a ? a : 1u;
}

uint32_t x86_host_freq_tsc_khz(int64_t user_tsc_khz)
{
    if (user_tsc_khz > 0) {
        return (uint32_t)user_tsc_khz;
    }
    uint32_t max_mhz = x86_host_freq_max_mhz();
    if (max_mhz >= 1000u && max_mhz <= 10000u) {
        return max_mhz * 1000u;
    }
    return 1000000u;
}

void x86_host_freq_get_cpuid15(int64_t user_tsc_khz, uint32_t *eax,
                               uint32_t *ebx, uint32_t *ecx, uint32_t *edx)
{
    if (user_tsc_khz > 0) {
        uint64_t hz = (uint64_t)user_tsc_khz * 1000ULL;
        if (hz <= UINT32_MAX) {
            *eax = 1u;
            *ebx = 1u;
            *ecx = (uint32_t)hz;
            *edx = 0u;
        } else {
            *eax = 1u;
            *ebx = (uint32_t)user_tsc_khz;
            *ecx = 1000u;
            *edx = 0u;
        }
        return;
    }

    uint32_t max_mhz = x86_host_freq_max_mhz();
    if (max_mhz >= 1000u && max_mhz <= 10000u) {
        /* 24 MHz crystal matches Intel Alder Lake & Apple Silicon cntfrq_el0
         * and avoids uint32 ECX overflow above 4.29 GHz. */
        uint32_t g = hf_gcd_u32(max_mhz, 24u);
        *eax = 24u / g;
        *ebx = max_mhz / g;
        *ecx = 24000000u;
        *edx = 0u;
        return;
    }

    *eax = 1u;
    *ebx = 1u;
    *ecx = 1000000000u;
    *edx = 0u;
}

uint64_t x86_host_freq_read_platform_info(void)
{
    uint32_t max_mhz = x86_host_freq_max_mhz();
    if (max_mhz == 0) {
        return 0;
    }
    uint32_t min_mhz = x86_host_freq_min_mhz();
    uint32_t max_ratio = ((max_mhz + 50u) / 100u) & 0xffu;
    uint32_t min_ratio = min_mhz ? (((min_mhz + 50u) / 100u) & 0xffu) : max_ratio;
    return ((uint64_t)max_ratio << 8) | ((uint64_t)min_ratio << 40);
}
