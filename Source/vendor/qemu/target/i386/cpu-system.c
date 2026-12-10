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
    st->msg_pending = false;
    if (st->qtimer) {
        timer_del(st->qtimer);
    }
}

static inline uint64_t x86_hv_ref_now_ns(void)
{
    int64_t t = cpu_get_ticks();
    return t > 0 ? (uint64_t)t : 0ULL;
}

static bool x86_hv_stimer_try_post_sint_bql(X86CPU *cpu, int idx, uint64_t hv_now_ns)
{
    CPUX86State *env = &cpu->env;
    uint64_t cfg = env->msr_hv_stimer_config[idx];
    uint32_t sint = (uint32_t)((cfg >> 16) & 0xFu);

    if (!(env->msr_hv_synic_msg_page & HV_SIMP_ENABLE)) {
        return true;
    }
    uint64_t sint_val = env->msr_hv_synic_sint[sint];
    if (sint_val & HV_SINT_MASKED) {
        return false;
    }
    int vec = (int)(sint_val & HV_SINT_VECTOR_MASK);
    hwaddr slot_gpa = (env->msr_hv_synic_msg_page & ~0xFFFULL) +
                      (hwaddr)sint * sizeof(struct hyperv_message);
    struct hyperv_message_header cur_hdr;
    memset(&cur_hdr, 0, sizeof(cur_hdr));
    address_space_read(&address_space_memory, slot_gpa,
                       MEMTXATTRS_UNSPECIFIED, &cur_hdr, sizeof(cur_hdr));
    if (cur_hdr.message_type != HV_MESSAGE_NONE) {
        if (!(cur_hdr.message_flags & HV_MESSAGE_FLAG_PENDING)) {
            cur_hdr.message_flags |= HV_MESSAGE_FLAG_PENDING;
            address_space_write(&address_space_memory, slot_gpa,
                                MEMTXATTRS_UNSPECIFIED, &cur_hdr,
                                sizeof(cur_hdr));
        }
        return false;
    }

    struct {
        struct hyperv_message_header hdr;
        uint32_t timer_index;
        uint32_t reserved;
        uint64_t expiration_time;
        uint64_t delivery_time;
    } QEMU_PACKED msg = { 0 };
    msg.hdr.message_type = HV_MESSAGE_TIMER_EXPIRED;
    msg.hdr.payload_size = 24;
    msg.timer_index = (uint32_t)idx;
    msg.expiration_time = env->msr_hv_stimer_count[idx];
    msg.delivery_time = hv_now_ns / 100ULL;
    address_space_write(&address_space_memory, slot_gpa,
                        MEMTXATTRS_UNSPECIFIED, &msg, sizeof(msg));
    if (vec >= 16 && cpu->apic_state) {
        apic_hvdbt_inject_edge_irq(cpu->apic_state, vec);
    }
    return true;
}

static void x86_hv_stimer_deliver_bql(X86CPU *cpu, int idx, uint64_t now_ns)
{
    CPUX86State *env = &cpu->env;
    X86HvStimer *st = &cpu->hv_stimers[idx];
    uint64_t cfg = env->msr_hv_stimer_config[idx];

    if (!(cfg & HV_STIMER_CFG_ENABLE)) {
        return;
    }

    if (cfg & HV_STIMER_CFG_PERIODIC) {
        uint64_t count = MAX(env->msr_hv_stimer_count[idx], 500ULL);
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
            apic_hvdbt_inject_edge_irq(cpu->apic_state, vec);
        }
    } else {
        if (!x86_hv_stimer_try_post_sint_bql(cpu, idx, x86_hv_ref_now_ns())) {
            st->msg_pending = true;
        }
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
    if ((cfg & HV_STIMER_CFG_ENABLE) && !(cfg & HV_STIMER_CFG_PERIODIC)) {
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
    x86_hv_stimer_deliver_bql(cpu, idx, vclk_now_ns);
}

static void x86_hv_stimer_arm_bql(X86CPU *cpu, int idx)
{
    CPUX86State *env = &cpu->env;
    X86HvStimer *st = &cpu->hv_stimers[idx];
    uint64_t cfg = env->msr_hv_stimer_config[idx];
    uint64_t count = env->msr_hv_stimer_count[idx];

    if (!(cfg & HV_STIMER_CFG_ENABLE) || count == 0) {
        x86_hv_stimer_disarm(cpu, idx);
        return;
    }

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
}

void x86_hv_synic_unrealize(X86CPU *cpu)
{
    for (int i = 0; i < HV_STIMER_COUNT; i++) {
        if (cpu->hv_stimers[i].qtimer) {
            timer_free(cpu->hv_stimers[i].qtimer);
            cpu->hv_stimers[i].qtimer = NULL;
        }
        cpu->hv_stimers[i].next_exp_ns = 0;
    }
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
        return true;
    }
    case HV_X64_MSR_EOM: {
        if (!has_synic || val != 0) {
            return false;
        }
        uint64_t hv_now_ns = x86_hv_ref_now_ns();
        for (int i = 0; i < HV_STIMER_COUNT; i++) {
            if (cpu->hv_stimers[i].msg_pending) {
                if (x86_hv_stimer_try_post_sint_bql(cpu, i, hv_now_ns)) {
                    cpu->hv_stimers[i].msg_pending = false;
                }
            }
        }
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
