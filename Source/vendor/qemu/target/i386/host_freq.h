/*
 * Host CPU frequency discovery and async IOReport APERF/MPERF telemetry
 *
 * Copyright (c) 2026 Virtual Intel Mac contributors
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#ifndef I386_HOST_FREQ_H
#define I386_HOST_FREQ_H

#include <stdbool.h>
#include <stdint.h>

#define X86_HOST_FREQ_MAX_VCPUS 64

void x86_host_freq_init(void);
uint32_t x86_host_freq_max_mhz(void);
uint32_t x86_host_freq_min_mhz(void);
uint32_t x86_host_freq_live_mhz(int vcpu_index);
void x86_host_freq_get_cpuid16(uint32_t *base_mhz, uint32_t *max_mhz);
uint32_t x86_host_freq_tsc_khz(int64_t user_tsc_khz);
void x86_host_freq_get_cpuid15(int64_t user_tsc_khz, uint32_t *eax,
                               uint32_t *ebx, uint32_t *ecx, uint32_t *edx);
uint64_t x86_host_freq_read_platform_info(void);

uint64_t x86_host_freq_read_mperf(int vcpu_index);
uint64_t x86_host_freq_read_aperf(int vcpu_index);
uint64_t x86_host_freq_read_perf_status(int vcpu_index);
void x86_host_freq_write_mperf(int vcpu_index, uint64_t val);
void x86_host_freq_write_aperf(int vcpu_index, uint64_t val);

bool x86_host_freq_is_degraded(void);

#endif /* I386_HOST_FREQ_H */
