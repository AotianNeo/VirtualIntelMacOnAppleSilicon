/*
 *  i386 CPUID, CPU class, definitions, models: system-only code
 *
 *  Copyright (c) 2003 Fabrice Bellard
 *
 * This library is free software; you can redistribute it and/or
 * modify it under the terms of the GNU Lesser General Public
 * License as published by the Free Software Foundation; either
 * version 2.1 of the License, or (at your option) any later version.
 *
 * This library is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * Lesser General Public License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public
 * License along with this library; if not, see <http://www.gnu.org/licenses/>.
 */

#include "qemu/osdep.h"
#include "qemu/error-report.h"
#include "system/kvm.h"
#include "cpu.h"
#include "qapi/error.h"
#include "qapi/qapi-visit-run-state.h"
#include "qobject/qdict.h"
#include "qapi/qobject-input-visitor.h"
#include "qom/qom-qobject.h"
#include "qapi/qapi-commands-machine.h"
#include "qemu/timer.h"
#include "qemu/main-loop.h"
#include "qemu/rcu.h"
#include "accel/tcg/handoff.h"
#include "exec/translation-block.h"
#include "system/cpu-timers.h"
#include "system/memory.h"
#include "system/address-spaces.h"
#include "system/physmem.h"
#include "hw/i386/apic.h"
#include "kvm/hyperv-proto.h"

#include "cpu-internal.h"

/* Return a QDict containing keys for all properties that can be included
 * in static expansion of CPU models. All properties set by x86_cpu_load_model()
 * must be included in the dictionary.
 */
static QDict *x86_cpu_static_props(void)
{
    FeatureWord w;
    int i;
    static const char *props[] = {
        "min-level",
        "min-xlevel",
        "family",
        "model",
        "stepping",
        "model-id",
        "vendor",
        "lmce",
        NULL,
    };
    static QDict *d;

    if (d) {
        return d;
    }

    d = qdict_new();
    for (i = 0; props[i]; i++) {
        qdict_put_null(d, props[i]);
    }

    for (w = 0; w < FEATURE_WORDS; w++) {
        FeatureWordInfo *fi = &feature_word_info[w];
        int bit;
        for (bit = 0; bit < 64; bit++) {
            if (!fi->feat_names[bit]) {
                continue;
            }
            qdict_put_null(d, fi->feat_names[bit]);
        }
    }

    return d;
}

/* Add an entry to @props dict, with the value for property. */
static void x86_cpu_expand_prop(X86CPU *cpu, QDict *props, const char *prop)
{
    QObject *value = object_property_get_qobject(OBJECT(cpu), prop,
                                                 &error_abort);

    qdict_put_obj(props, prop, value);
}

/* Convert CPU model data from X86CPU object to a property dictionary
 * that can recreate exactly the same CPU model.
 */
static void x86_cpu_to_dict(X86CPU *cpu, QDict *props)
{
    QDict *sprops = x86_cpu_static_props();
    const QDictEntry *e;

    for (e = qdict_first(sprops); e; e = qdict_next(sprops, e)) {
        const char *prop = qdict_entry_key(e);
        x86_cpu_expand_prop(cpu, props, prop);
    }
}

/* Convert CPU model data from X86CPU object to a property dictionary
 * that can recreate exactly the same CPU model, including every
 * writable QOM property.
 */
static void x86_cpu_to_dict_full(X86CPU *cpu, QDict *props)
{
    ObjectPropertyIterator iter;
    ObjectProperty *prop;

    object_property_iter_init(&iter, OBJECT(cpu));
    while ((prop = object_property_iter_next(&iter))) {
        /* skip read-only or write-only properties */
        if (!prop->get || !prop->set) {
            continue;
        }

        /* "hotplugged" is the only property that is configurable
         * on the command-line but will be set differently on CPUs
         * created using "-cpu ... -smp ..." and by CPUs created
         * on the fly by x86_cpu_from_model() for querying. Skip it.
         */
        if (!strcmp(prop->name, "hotplugged")) {
            continue;
        }
        x86_cpu_expand_prop(cpu, props, prop->name);
    }
}

static void object_apply_props(Object *obj, QObject *props,
                               const char *props_arg_name, Error **errp)
{
    Visitor *visitor;
    QDict *qdict;
    const QDictEntry *prop;

    visitor = qobject_input_visitor_new(props);
    if (!visit_start_struct(visitor, props_arg_name, NULL, 0, errp)) {
        visit_free(visitor);
        return;
    }

    qdict = qobject_to(QDict, props);
    for (prop = qdict_first(qdict); prop; prop = qdict_next(qdict, prop)) {
        if (!object_property_set(obj, qdict_entry_key(prop),
                                 visitor, errp)) {
            goto out;
        }
    }

    visit_check_struct(visitor, errp);
out:
    visit_end_struct(visitor, NULL);
    visit_free(visitor);
}

/* Create X86CPU object according to model+props specification */
static X86CPU *x86_cpu_from_model(const char *model, QObject *props,
                                  const char *props_arg_name, Error **errp)
{
    X86CPU *xc = NULL;
    X86CPUClass *xcc;
    Error *err = NULL;

    xcc = X86_CPU_CLASS(cpu_class_by_name(TYPE_X86_CPU, model));
    if (xcc == NULL) {
        error_setg(&err, "CPU model '%s' not found", model);
        goto out;
    }

    xc = X86_CPU(object_new_with_class(OBJECT_CLASS(xcc)));
    if (props) {
        object_apply_props(OBJECT(xc), props, props_arg_name, &err);
        if (err) {
            goto out;
        }
    }

    x86_cpu_expand_features(xc, &err);
    if (err) {
        goto out;
    }

out:
    if (err) {
        error_propagate(errp, err);
        object_unref(OBJECT(xc));
        xc = NULL;
    }
    return xc;
}

CpuModelExpansionInfo *
qmp_query_cpu_model_expansion(CpuModelExpansionType type,
                                                      CpuModelInfo *model,
                                                      Error **errp)
{
    X86CPU *xc = NULL;
    Error *err = NULL;
    CpuModelExpansionInfo *ret = g_new0(CpuModelExpansionInfo, 1);
    QDict *props = NULL;
    const char *base_name;

    xc = x86_cpu_from_model(model->name, model->props, "model.props", &err);
    if (err) {
        goto out;
    }

    props = qdict_new();
    ret->model = g_new0(CpuModelInfo, 1);
    ret->model->props = QOBJECT(props);

    switch (type) {
    case CPU_MODEL_EXPANSION_TYPE_STATIC:
        /* Static expansion will be based on "base" only */
        base_name = "base";
        x86_cpu_to_dict(xc, props);
    break;
    case CPU_MODEL_EXPANSION_TYPE_FULL:
        /* As we don't return every single property, full expansion needs
         * to keep the original model name+props, and add extra
         * properties on top of that.
         */
        base_name = model->name;
        x86_cpu_to_dict_full(xc, props);
    break;
    default:
        error_setg(&err, "Unsupported expansion type");
        goto out;
    }

    x86_cpu_to_dict(xc, props);

    ret->model->name = g_strdup(base_name);

out:
    object_unref(OBJECT(xc));
    if (err) {
        error_propagate(errp, err);
        qapi_free_CpuModelExpansionInfo(ret);
        ret = NULL;
    }
    return ret;
}

void cpu_clear_apic_feature(CPUX86State *env)
{
    env->features[FEAT_1_EDX] &= ~CPUID_APIC;
}

void cpu_set_apic_feature(CPUX86State *env)
{
    env->features[FEAT_1_EDX] |= CPUID_APIC;
}

bool cpu_has_x2apic_feature(CPUX86State *env)
{
    return env->features[FEAT_1_ECX] & CPUID_EXT_X2APIC;
}

bool cpu_is_bsp(X86CPU *cpu)
{
    return cpu_get_apic_base(cpu->apic_state) & MSR_IA32_APICBASE_BSP;
}

/* TODO: remove me, when reset over QOM tree is implemented */
void x86_cpu_machine_reset_cb(void *opaque)
{
    X86CPU *cpu = opaque;
    cpu_reset(CPU(cpu));
}

GuestPanicInformation *x86_cpu_get_crash_info(CPUState *cs)
{
    X86CPU *cpu = X86_CPU(cs);
    CPUX86State *env = &cpu->env;
    GuestPanicInformation *panic_info = NULL;

#ifdef CONFIG_KVM
    if (kvm_enabled()) {
        struct kvm_run *run = cs->kvm_run;

        if (run->exit_reason == KVM_EXIT_SYSTEM_EVENT &&
            run->system_event.type == KVM_SYSTEM_EVENT_SEV_TERM) {
            panic_info = g_new0(GuestPanicInformation, 1);

            panic_info->type = GUEST_PANIC_INFORMATION_TYPE_SEV;
            /* There should always be one data item, otherwise use zeroes.  */
            if (run->system_event.ndata > 0) {
                panic_info->u.sev.set = (run->system_event.data[0] >> 12) & 0xf;
                panic_info->u.sev.code = (run->system_event.data[0] >> 16) & 0xff;
            } else {
                warn_report("Hypervisor did not provide any data for SEV-ES termination");
            }
        }
    } else
#endif

    if (hyperv_feat_enabled(cpu, HYPERV_FEAT_CRASH)) {
        panic_info = g_new0(GuestPanicInformation, 1);

        panic_info->type = GUEST_PANIC_INFORMATION_TYPE_HYPER_V;

        assert(HV_CRASH_PARAMS >= 5);
        panic_info->u.hyper_v.arg1 = env->msr_hv_crash_params[0];
        panic_info->u.hyper_v.arg2 = env->msr_hv_crash_params[1];
        panic_info->u.hyper_v.arg3 = env->msr_hv_crash_params[2];
        panic_info->u.hyper_v.arg4 = env->msr_hv_crash_params[3];
        panic_info->u.hyper_v.arg5 = env->msr_hv_crash_params[4];
    }

    return panic_info;
}
void x86_cpu_get_crash_info_qom(Object *obj, Visitor *v,
                                const char *name, void *opaque,
                                Error **errp)
{
    CPUState *cs = CPU(obj);
    GuestPanicInformation *panic_info;

    if (!cs->crash_occurred) {
        error_setg(errp, "No crash occurred");
        return;
    }

    panic_info = x86_cpu_get_crash_info(cs);
    if (panic_info == NULL) {
        error_setg(errp, "No crash information");
        return;
    }

    visit_type_GuestPanicInformation(v, "crash-information", &panic_info,
                                     errp);
    qapi_free_GuestPanicInformation(panic_info);
}

uint64_t cpu_x86_get_msr_core_thread_count(X86CPU *cpu)
{
    CPUX86State *env = &cpu->env;
    uint64_t val;

    val = x86_threads_per_pkg(&env->topo_info);  /* thread count, bits 15..0 */
    val |= x86_cores_per_pkg(&env->topo_info) << 16; /* core count, bits 31..16 */

    return val;
}

#define HV_STIMER_CFG_ENABLE       (1ULL << 0)
#define HV_STIMER_CFG_PERIODIC     (1ULL << 1)
#define HV_STIMER_CFG_LAZY         (1ULL << 2)
#define HV_STIMER_CFG_AUTOENABLE   (1ULL << 3)
#define HV_STIMER_CFG_DIRECT_MODE  (1ULL << 12)
#define HV_STIMER_CFG_VALID_MASK   0x000FFFFFULL

static void x86_hv_stimer_cb(void *opaque);

static QEMUTimer *x86_hv_stimer_ensure_timer(X86CPU *cpu, int idx)
{
    X86HvStimer *st = &cpu->hv_stimers[idx];
    if (!st->qtimer) {
        st->cpu = cpu;
        st->index = idx;
        st->qtimer = timer_new_ns(QEMU_CLOCK_VIRTUAL, x86_hv_stimer_cb, st);
    }
    return st->qtimer;
}

static void x86_hv_stimer_disarm(X86CPU *cpu, int idx)
{
    X86HvStimer *st = &cpu->hv_stimers[idx];
    st->next_exp_ns = 0;
    st->pending_exp_time = 0;
    st->msg_pending = false;
    cpu->hv_stimer_due_mask &= ~(1u << idx);
    if (st->qtimer) {
        timer_del(st->qtimer);
    }
}

static inline uint64_t x86_hv_ref_now_ns(void)
{
    int64_t t = cpu_get_ticks();
    return t > 0 ? (uint64_t)t : 0ULL;
}

static bool x86_hv_stimer_try_post_sint_bql(X86CPU *cpu, int idx,
                                            uint64_t hv_now_ns,
                                            uint64_t exp_time)
{
    QEMU_BUILD_BUG_ON(offsetof(struct hyperv_message_header, message_type) != 0);
    QEMU_BUILD_BUG_ON(offsetof(struct hyperv_message_header, payload_size) != 4);
    QEMU_BUILD_BUG_ON(offsetof(struct hyperv_message_header, message_flags) != 5);
    QEMU_BUILD_BUG_ON(offsetof(struct hyperv_message_header, sender) != 8);
    QEMU_BUILD_BUG_ON(sizeof(struct hyperv_message_header) != 16);
    QEMU_BUILD_BUG_ON(sizeof(struct hyperv_message) != 256);

    CPUX86State *env = &cpu->env;
    uint64_t cfg = env->msr_hv_stimer_config[idx];
    uint32_t sint = (uint32_t)((cfg >> 16) & 0xFu);

    /*
     * Match Linux KVM (synic_deliver_msg) and Windows hal.dll (HalpHvTimerInitialize):
     * Windows 8/8.1/10 hal.dll configures SIMP + SINT3 + STIMER0 during early boot
     * without ever setting HV_X64_MSR_SCONTROL (which remains 0 at reset). Only
     * require SIMP.Enable and SINTx unmasked for STIMER message delivery.
     */
    if (!(env->msr_hv_synic_msg_page & HV_SIMP_ENABLE)) {
        return false;
    }
    uint64_t sint_val = env->msr_hv_synic_sint[sint];
    if (sint_val & HV_SINT_MASKED) {
        return false;
    }
    int vec = (int)(sint_val & HV_SINT_VECTOR_MASK);
    bool auto_eoi = (sint_val & HV_SINT_AUTO_EOI) != 0;
    hwaddr slot_gpa = (env->msr_hv_synic_msg_page & ~0xFFFULL) +
                      (hwaddr)sint * sizeof(struct hyperv_message);

    bool other_pending = false;
    for (int j = 0; j < HV_STIMER_COUNT; j++) {
        if (j != idx && cpu->hv_stimers[j].msg_pending &&
            !(env->msr_hv_stimer_config[j] & HV_STIMER_CFG_DIRECT_MODE) &&
            ((env->msr_hv_stimer_config[j] >> 16) & 0xFu) == sint) {
            other_pending = true;
            break;
        }
    }

    /*
     * x86_hv_stimer_cb() executes on qemu_main concurrently with the guest vCPU
     * thread running EL0 translated code (no BQL). A non-atomic read-modify-write
     * of struct hyperv_message_header races with the guest's SynIC ISR clearing
     * message_type=0 and checking message_flags==0, overwriting message_type back
     * to HV_MESSAGE_TIMER_EXPIRED after the guest skips HV_X64_MSR_EOM and
     * permanently deadlocking one-shot STIMER0.
     *
     * Operate directly on coherent host RAM with 64-bit SEQ_CST CAS on bytes 0..7
     * (message_type | payload_size | message_flags | reserved):
     * - Busy slot: CAS sets HV_MESSAGE_FLAG_PENDING ONLY if message_type is still
     *   non-zero at the atomic instant PENDING becomes visible; if the guest just
     *   cleared message_type to 0, CAS fails and we immediately deliver.
     * - Free slot: write sender + timer payload (bytes 8..39) FIRST, then publish
     *   message_type + payload_size + flags LAST via SEQ_CST 64-bit CAS.
     */
    bool posted = false;
    bool marked_pending = false;
    {
        RCU_READ_LOCK_GUARD();
        hwaddr xlat = 0;
        hwaddr plen = sizeof(struct hyperv_message);
        MemoryRegion *mr = address_space_translate(&address_space_memory,
                                                   slot_gpa, &xlat, &plen,
                                                   true, MEMTXATTRS_UNSPECIFIED);
        if (!mr || !memory_region_is_ram(mr) || mr->readonly ||
            memory_region_is_romd(mr) || plen < sizeof(struct hyperv_message)) {
            return false;
        }
        uint8_t *slot = (uint8_t *)memory_region_get_ram_ptr(mr) + xlat;
        if (((uintptr_t)slot & 7u) != 0) {
            return false;
        }
        uint64_t *hdr64 = (uint64_t *)slot;
        const uint64_t pending_bit = (uint64_t)HV_MESSAGE_FLAG_PENDING << 40;
        for (;;) {
            uint64_t cur = __atomic_load_n(hdr64, __ATOMIC_SEQ_CST);
            if ((uint32_t)cur != HV_MESSAGE_NONE) {
                if (cur & pending_bit) {
                    break;
                }
                uint64_t want = cur | pending_bit;
                if (__atomic_compare_exchange_n(hdr64, &cur, want, false,
                                                __ATOMIC_SEQ_CST,
                                                __ATOMIC_SEQ_CST)) {
                    marked_pending = true;
                    break;
                }
                continue;
            }
            uint64_t sender = 0;
            uint32_t timer_index = (uint32_t)idx;
            uint32_t reserved = 0;
            uint64_t delivery_time = hv_now_ns / 100ULL;
            memcpy(slot + 8, &sender, sizeof(sender));
            memcpy(slot + 16, &timer_index, sizeof(timer_index));
            memcpy(slot + 20, &reserved, sizeof(reserved));
            memcpy(slot + 24, &exp_time, sizeof(exp_time));
            memcpy(slot + 32, &delivery_time, sizeof(delivery_time));
            uint64_t new_hdr = (uint64_t)HV_MESSAGE_TIMER_EXPIRED |
                               (24ULL << 32) |
                               (other_pending ? pending_bit : 0ULL);
            if (__atomic_compare_exchange_n(hdr64, &cur, new_hdr, false,
                                            __ATOMIC_SEQ_CST,
                                            __ATOMIC_SEQ_CST)) {
                posted = true;
                break;
            }
        }
        if (posted) {
            ram_addr_t raddr = memory_region_get_ram_addr(mr) + xlat;
            memory_region_set_dirty(mr, xlat, 40);
            if (tcg_enabled()) {
                tb_invalidate_phys_range(CPU(cpu), raddr, raddr + 40 - 1);
            }
            if (tcg_handoff && tcg_handoff->note_write) {
                tcg_handoff->note_write(raddr, 40, false);
            }
        } else if (marked_pending) {
            ram_addr_t raddr = memory_region_get_ram_addr(mr) + xlat;
            memory_region_set_dirty(mr, xlat, sizeof(struct hyperv_message_header));
            if (tcg_enabled()) {
                tb_invalidate_phys_range(CPU(cpu), raddr,
                                         raddr + sizeof(struct hyperv_message_header) - 1);
            }
            if (tcg_handoff && tcg_handoff->note_write) {
                tcg_handoff->note_write(raddr, sizeof(struct hyperv_message_header), false);
            }
        }
    }

    if (!posted) {
        return false;
    }
    if (vec >= 16 && cpu->apic_state) {
        apic_deliver_sint_irq(cpu->apic_state, vec, auto_eoi);
    }
    return true;
}

static void x86_hv_stimer_drain_pending_bql(X86CPU *cpu)
{
    uint64_t hv_now_ns = x86_hv_ref_now_ns();
    for (int i = 0; i < HV_STIMER_COUNT; i++) {
        X86HvStimer *st = &cpu->hv_stimers[i];
        if (!st->msg_pending) {
            continue;
        }
        uint64_t exp_time = st->pending_exp_time
            ? st->pending_exp_time : cpu->env.msr_hv_stimer_count[i];
        if (x86_hv_stimer_try_post_sint_bql(cpu, i, hv_now_ns, exp_time)) {
            st->msg_pending = false;
            st->pending_exp_time = 0;
        }
    }
}

static void x86_hv_stimer_deliver_bql(X86CPU *cpu, int idx, uint64_t now_ns)
{
    CPUX86State *env = &cpu->env;
    X86HvStimer *st = &cpu->hv_stimers[idx];
    uint64_t cfg = env->msr_hv_stimer_config[idx];
    uint64_t count_snapshot = env->msr_hv_stimer_count[idx];

    if (!(cfg & HV_STIMER_CFG_ENABLE)) {
        return;
    }

    if (cfg & HV_STIMER_CFG_PERIODIC) {
        uint64_t count = MAX(count_snapshot, 500ULL);
        __uint128_t p128 = (__uint128_t)count * 100ULL;
        uint64_t period_ns = p128 > (uint64_t)(INT64_MAX / 4)
                             ? (uint64_t)(INT64_MAX / 4) : (uint64_t)p128;
        uint64_t next_ns = st->next_exp_ns + period_ns;
        if (next_ns <= now_ns) {
            uint64_t behind = now_ns - st->next_exp_ns;
            uint64_t skips = (behind / period_ns) + 1ULL;
            next_ns = st->next_exp_ns + skips * period_ns;
        }
        if (next_ns > (uint64_t)(INT64_MAX - 1000LL)) {
            next_ns = (uint64_t)(INT64_MAX - 1000LL);
        }
        st->next_exp_ns = next_ns;
        timer_mod_ns(x86_hv_stimer_ensure_timer(cpu, idx),
                     (int64_t)(next_ns + 100ULL));
    } else {
        /* TLFS: one-shot synthetic timers clear Enable upon expiration. */
        env->msr_hv_stimer_config[idx] &= ~HV_STIMER_CFG_ENABLE;
        x86_hv_stimer_disarm(cpu, idx);
    }

    if (cfg & HV_STIMER_CFG_DIRECT_MODE) {
        int vec = (int)((cfg >> 4) & 0xFFu);
        if (vec >= 16 && cpu->apic_state) {
            apic_deliver_edge_irq(cpu->apic_state, vec);
        }
    } else {
        uint64_t hv_now_ns = x86_hv_ref_now_ns();
        uint64_t exp_time = (cfg & HV_STIMER_CFG_PERIODIC)
            ? (hv_now_ns / 100ULL) : count_snapshot;
        if (!x86_hv_stimer_try_post_sint_bql(cpu, idx, hv_now_ns, exp_time)) {
            st->msg_pending = true;
            st->pending_exp_time = exp_time;
        } else {
            st->msg_pending = false;
            st->pending_exp_time = 0;
        }
    }
}

static void x86_hv_stimer_process_on_vcpu(CPUState *cs, run_on_cpu_data data)
{
    X86CPU *cpu = X86_CPU(cs);
    CPUX86State *env = &cpu->env;
    cpu->hv_stimer_work_queued = false;
    uint32_t mask = cpu->hv_stimer_due_mask;
    cpu->hv_stimer_due_mask = 0;
    if (!mask) {
        return;
    }
    uint64_t vclk_now_ns = (uint64_t)MAX(0LL, qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL));
    for (int i = 0; i < HV_STIMER_COUNT; i++) {
        if (mask & (1u << i)) {
            x86_hv_stimer_deliver_bql(cpu, i, vclk_now_ns);
        }
    }
    /*
     * If HVDBT exited SVC_HLT via HC_BOUNDARY to run this vCPU work item,
     * env->eip still points at the HLT instruction so non-IRQ boundaries do not
     * spuriously wake HLT. Once a SynIC interrupt is pending with IF=1, retire
     * HLT to the following instruction before TCG/HVDBT delivers the vector.
     */
    if (cpu->hv_hlt_next_rip &&
        env->eip == cpu->hv_hlt_rip &&
        (env->eflags & IF_MASK) &&
        cpu_test_interrupt(cs, CPU_INTERRUPT_HARD)) {
        bool lma = (env->efer & MSR_EFER_LMA) != 0;
        env->eip = lma ? cpu->hv_hlt_next_rip : (uint32_t)cpu->hv_hlt_next_rip;
        cpu->hv_hlt_rip = 0;
        cpu->hv_hlt_next_rip = 0;
    }
}

static void x86_hv_stimer_cb(void *opaque)
{
    X86HvStimer *st = opaque;
    if (!st || !st->cpu) {
        return;
    }
    X86CPU *cpu = st->cpu;
    int idx = st->index;
    uint64_t vclk_now_ns = (uint64_t)MAX(0LL, qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL));
    uint64_t cfg = cpu->env.msr_hv_stimer_config[idx];
    if (!(cfg & HV_STIMER_CFG_ENABLE)) {
        return;
    }
    if (!(cfg & HV_STIMER_CFG_PERIODIC)) {
        /* Guard against slight NTP slew between CLOCK_MONOTONIC (QEMU_CLOCK_VIRTUAL)
         * and CLOCK_UPTIME_RAW (cpu_get_ticks / HV_MSR_TIME_REF_COUNT): never deliver
         * a one-shot STIMER before its absolute deadline in the Hyper-V reference clock. */
        uint64_t hv_now_ns = x86_hv_ref_now_ns();
        if (st->next_exp_ns > hv_now_ns) {
            uint64_t delta_ns = st->next_exp_ns - hv_now_ns;
            uint64_t fire_ns = (delta_ns > (uint64_t)(INT64_MAX - 1000LL) - vclk_now_ns)
                               ? (uint64_t)(INT64_MAX - 1000LL)
                               : (vclk_now_ns + delta_ns);
            timer_mod_ns(x86_hv_stimer_ensure_timer(cpu, idx),
                         (int64_t)(fire_ns + 100ULL));
            return;
        }
    }
    if (cfg & HV_STIMER_CFG_DIRECT_MODE) {
        x86_hv_stimer_deliver_bql(cpu, idx, vclk_now_ns);
        return;
    }
    /*
     * Message-mode STIMER writes to the guest's SIMP page. Windows hal.dll
     * (HalpHvTimerAcknowledgeInterrupt) clears message_type=0 then reads
     * message_flags with no MFENCE/LOCK between them, assuming hypervisor SIMP
     * writes never run concurrently with the target vCPU (matching Hyper-V and
     * KVM KVM_REQ_HV_STIMER). Defer delivery onto the target vCPU thread via
     * async_run_on_cpu() so the vCPU is stopped at an exact x86 boundary.
     */
    cpu->hv_stimer_due_mask |= (1u << idx);
    if (!cpu->hv_stimer_work_queued) {
        cpu->hv_stimer_work_queued = true;
        async_run_on_cpu(CPU(cpu), x86_hv_stimer_process_on_vcpu, RUN_ON_CPU_NULL);
    }
}

static void x86_hv_stimer_arm_bql(X86CPU *cpu, int idx)
{
    CPUX86State *env = &cpu->env;
    X86HvStimer *st = &cpu->hv_stimers[idx];
    uint64_t cfg = env->msr_hv_stimer_config[idx];
    uint64_t count = env->msr_hv_stimer_count[idx];

    if (!(cfg & HV_STIMER_CFG_ENABLE) || count == 0) {
        if (count == 0) {
            env->msr_hv_stimer_config[idx] &= ~HV_STIMER_CFG_ENABLE;
        }
        x86_hv_stimer_disarm(cpu, idx);
        return;
    }
    st->msg_pending = false;
    st->pending_exp_time = 0;
    cpu->hv_stimer_due_mask &= ~(1u << idx);

    uint64_t vclk_now_ns = (uint64_t)MAX(0LL, qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL));
    if (cfg & HV_STIMER_CFG_PERIODIC) {
        uint64_t period_ticks = MAX(count, 500ULL);
        __uint128_t p128 = (__uint128_t)period_ticks * 100ULL;
        uint64_t period_ns = p128 > (uint64_t)(INT64_MAX / 4)
                             ? (uint64_t)(INT64_MAX / 4) : (uint64_t)p128;
        uint64_t exp_ns = vclk_now_ns + period_ns;
        if (exp_ns > (uint64_t)(INT64_MAX - 1000LL)) {
            exp_ns = (uint64_t)(INT64_MAX - 1000LL);
        }
        st->next_exp_ns = exp_ns;
        timer_mod_ns(x86_hv_stimer_ensure_timer(cpu, idx),
                     (int64_t)(exp_ns + 100ULL));
    } else {
        /* One-shot STIMER count is absolute in Hyper-V partition reference time (100ns units
         * backed by cpu_get_ticks() / CLOCK_UPTIME_RAW). Compute the relative delta in that
         * clock domain before arming QEMU_CLOCK_VIRTUAL so macOS sleep/NTP drift never causes
         * exp_ns <= now_ns immediate-expiry storms. */
        uint64_t hv_now_ns = x86_hv_ref_now_ns();
        __uint128_t t128 = (__uint128_t)count * 100ULL;
        uint64_t exp_ns = t128 > (uint64_t)(INT64_MAX - 1000LL)
                          ? (uint64_t)(INT64_MAX - 1000LL) : (uint64_t)t128;
        if (exp_ns <= hv_now_ns) {
            x86_hv_stimer_deliver_bql(cpu, idx, vclk_now_ns);
        } else {
            uint64_t delta_ns = exp_ns - hv_now_ns;
            uint64_t fire_ns = (delta_ns > (uint64_t)(INT64_MAX - 1000LL) - vclk_now_ns)
                               ? (uint64_t)(INT64_MAX - 1000LL)
                               : (vclk_now_ns + delta_ns);
            st->next_exp_ns = exp_ns;
            timer_mod_ns(x86_hv_stimer_ensure_timer(cpu, idx),
                         (int64_t)(fire_ns + 100ULL));
        }
    }
}

void x86_hv_synic_reset(X86CPU *cpu)
{
    CPUX86State *env = &cpu->env;
    env->msr_hv_synic_control = 0;
    env->msr_hv_synic_evt_page = 0;
    env->msr_hv_synic_msg_page = 0;
    for (int i = 0; i < HV_SINT_COUNT; i++) {
        env->msr_hv_synic_sint[i] = HV_SINT_MASKED;
    }
    for (int i = 0; i < HV_STIMER_COUNT; i++) {
        env->msr_hv_stimer_config[i] = 0;
        env->msr_hv_stimer_count[i] = 0;
        x86_hv_stimer_disarm(cpu, i);
    }
    cpu->hv_stimer_due_mask = 0;
    cpu->hv_hlt_rip = 0;
    cpu->hv_hlt_next_rip = 0;
}

void x86_hv_synic_unrealize(X86CPU *cpu)
{
    for (int i = 0; i < HV_STIMER_COUNT; i++) {
        if (cpu->hv_stimers[i].qtimer) {
            timer_free(cpu->hv_stimers[i].qtimer);
            cpu->hv_stimers[i].qtimer = NULL;
        }
        cpu->hv_stimers[i].next_exp_ns = 0;
        cpu->hv_stimers[i].pending_exp_time = 0;
        cpu->hv_stimers[i].msg_pending = false;
    }
    cpu->hv_stimer_due_mask = 0;
    cpu->hv_hlt_rip = 0;
    cpu->hv_hlt_next_rip = 0;
}

bool x86_hv_synic_msr_read_bql(X86CPU *cpu, uint32_t msr, uint64_t *val_out)
{
    CPUX86State *env = &cpu->env;
    bool has_synic = hyperv_feat_enabled(cpu, HYPERV_FEAT_SYNIC) ||
                     hyperv_feat_enabled(cpu, HYPERV_FEAT_STIMER);
    bool has_stimer = hyperv_feat_enabled(cpu, HYPERV_FEAT_STIMER);

    switch (msr) {
    case HV_X64_MSR_SCONTROL:
        if (!has_synic) {
            return false;
        }
        *val_out = env->msr_hv_synic_control;
        return true;
    case HV_X64_MSR_SVERSION:
        if (!has_synic) {
            return false;
        }
        *val_out = HV_SYNIC_VERSION;
        return true;
    case HV_X64_MSR_SIEFP:
        if (!has_synic) {
            return false;
        }
        *val_out = env->msr_hv_synic_evt_page;
        return true;
    case HV_X64_MSR_SIMP:
        if (!has_synic) {
            return false;
        }
        *val_out = env->msr_hv_synic_msg_page;
        return true;
    case HV_X64_MSR_EOM:
        if (!has_synic) {
            return false;
        }
        *val_out = 0;
        return true;
    case HV_X64_MSR_SINT0 ... HV_X64_MSR_SINT15:
        if (!has_synic) {
            return false;
        }
        *val_out = env->msr_hv_synic_sint[msr - HV_X64_MSR_SINT0];
        return true;
    case HV_X64_MSR_STIMER0_CONFIG:
    case HV_X64_MSR_STIMER1_CONFIG:
    case HV_X64_MSR_STIMER2_CONFIG:
    case HV_X64_MSR_STIMER3_CONFIG:
        if (!has_stimer) {
            return false;
        }
        *val_out = env->msr_hv_stimer_config[(msr - HV_X64_MSR_STIMER0_CONFIG) / 2];
        return true;
    case HV_X64_MSR_STIMER0_COUNT:
    case HV_X64_MSR_STIMER1_COUNT:
    case HV_X64_MSR_STIMER2_COUNT:
    case HV_X64_MSR_STIMER3_COUNT:
        if (!has_stimer) {
            return false;
        }
        *val_out = env->msr_hv_stimer_count[(msr - HV_X64_MSR_STIMER0_COUNT) / 2];
        return true;
    default:
        return false;
    }
}

bool x86_hv_synic_msr_write_bql(X86CPU *cpu, uint32_t msr, uint64_t val)
{
    CPUX86State *env = &cpu->env;
    bool has_synic = hyperv_feat_enabled(cpu, HYPERV_FEAT_SYNIC) ||
                     hyperv_feat_enabled(cpu, HYPERV_FEAT_STIMER);
    bool has_stimer = hyperv_feat_enabled(cpu, HYPERV_FEAT_STIMER);

    switch (msr) {
    case HV_X64_MSR_SCONTROL:
        if (!has_synic) {
            return false;
        }
        env->msr_hv_synic_control = val;
        if (val & HV_SYNIC_ENABLE) {
            x86_hv_stimer_drain_pending_bql(cpu);
        }
        return true;
    case HV_X64_MSR_SIEFP: {
        if (!has_synic) {
            return false;
        }
        uint64_t old = env->msr_hv_synic_evt_page;
        env->msr_hv_synic_evt_page = val;
        if ((val & HV_SIEFP_ENABLE) &&
            (!(old & HV_SIEFP_ENABLE) || ((old ^ val) & ~0xFFFULL))) {
            uint8_t zero_page[4096] = { 0 };
            address_space_write(&address_space_memory, val & ~0xFFFULL,
                                MEMTXATTRS_UNSPECIFIED, zero_page,
                                sizeof(zero_page));
        }
        return true;
    }
    case HV_X64_MSR_SIMP: {
        if (!has_synic) {
            return false;
        }
        uint64_t old = env->msr_hv_synic_msg_page;
        env->msr_hv_synic_msg_page = val;
        if ((val & HV_SIMP_ENABLE) &&
            (!(old & HV_SIMP_ENABLE) || ((old ^ val) & ~0xFFFULL))) {
            uint8_t zero_page[4096] = { 0 };
            address_space_write(&address_space_memory, val & ~0xFFFULL,
                                MEMTXATTRS_UNSPECIFIED, zero_page,
                                sizeof(zero_page));
        }
        if (val & HV_SIMP_ENABLE) {
            x86_hv_stimer_drain_pending_bql(cpu);
        }
        return true;
    }
    case HV_X64_MSR_EOM: {
        if (!has_synic) {
            return false;
        }
        /* TLFS 11.8.3: the value written to HV_X64_MSR_EOM is ignored. */
        x86_hv_stimer_drain_pending_bql(cpu);
        return true;
    }
    case HV_X64_MSR_SINT0 ... HV_X64_MSR_SINT15:
        if (!has_synic) {
            return false;
        }
        if (!(val & HV_SINT_MASKED) && (val & HV_SINT_VECTOR_MASK) < 16) {
            return false;
        }
        env->msr_hv_synic_sint[msr - HV_X64_MSR_SINT0] = val;
        if (!(val & HV_SINT_MASKED)) {
            x86_hv_stimer_drain_pending_bql(cpu);
        }
        return true;
    case HV_X64_MSR_STIMER0_CONFIG:
    case HV_X64_MSR_STIMER1_CONFIG:
    case HV_X64_MSR_STIMER2_CONFIG:
    case HV_X64_MSR_STIMER3_CONFIG: {
        if (!has_stimer) {
            return false;
        }
        if ((val & HV_STIMER_CFG_DIRECT_MODE) &&
            !hyperv_feat_enabled(cpu, HYPERV_FEAT_STIMER_DIRECT)) {
            return false;
        }
        int idx = (int)((msr - HV_X64_MSR_STIMER0_CONFIG) / 2);
        env->msr_hv_stimer_config[idx] = val & HV_STIMER_CFG_VALID_MASK;
        if (val & HV_STIMER_CFG_ENABLE) {
            x86_hv_stimer_arm_bql(cpu, idx);
        } else {
            x86_hv_stimer_disarm(cpu, idx);
        }
        return true;
    }
    case HV_X64_MSR_STIMER0_COUNT:
    case HV_X64_MSR_STIMER1_COUNT:
    case HV_X64_MSR_STIMER2_COUNT:
    case HV_X64_MSR_STIMER3_COUNT: {
        if (!has_stimer) {
            return false;
        }
        int idx = (int)((msr - HV_X64_MSR_STIMER0_COUNT) / 2);
        env->msr_hv_stimer_count[idx] = val;
        if (val == 0) {
            env->msr_hv_stimer_config[idx] &= ~HV_STIMER_CFG_ENABLE;
            x86_hv_stimer_disarm(cpu, idx);
        } else {
            if (env->msr_hv_stimer_config[idx] & HV_STIMER_CFG_AUTOENABLE) {
                env->msr_hv_stimer_config[idx] |= HV_STIMER_CFG_ENABLE;
            }
            if (env->msr_hv_stimer_config[idx] & HV_STIMER_CFG_ENABLE) {
                x86_hv_stimer_arm_bql(cpu, idx);
            }
        }
        return true;
    }
    default:
        return false;
    }
}

void x86_hv_stimer_restore_bql(X86CPU *cpu, int idx, uint64_t cfg, uint64_t cnt)
{
    if (idx < 0 || idx >= HV_STIMER_COUNT ||
        !hyperv_feat_enabled(cpu, HYPERV_FEAT_STIMER)) {
        return;
    }
    uint32_t cfg_msr = HV_X64_MSR_STIMER0_CONFIG + (uint32_t)idx * 2u;
    uint32_t cnt_msr = HV_X64_MSR_STIMER0_COUNT + (uint32_t)idx * 2u;
    x86_hv_synic_msr_write_bql(cpu, cfg_msr,
                               cfg & ~(HV_STIMER_CFG_ENABLE |
                                       HV_STIMER_CFG_AUTOENABLE));
    x86_hv_synic_msr_write_bql(cpu, cnt_msr, cnt);
    x86_hv_synic_msr_write_bql(cpu, cfg_msr, cfg);
}
