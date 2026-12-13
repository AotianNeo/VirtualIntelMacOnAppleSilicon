/*
 *  x86 misc helpers - system code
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
#include "qemu/main-loop.h"
#include "cpu.h"
#include "host_freq.h"
#include "exec/helper-proto.h"
#include "accel/tcg/cpu-ldst.h"
#include "accel/tcg/cpu-loop.h"
#include "system/address-spaces.h"
#include "system/memory.h"
#include "exec/cputlb.h"
#include "tcg/helper-tcg.h"
#include "hw/i386/apic.h"
#include "hw/i386/apic_internal.h"
#include "system/cpu-timers.h"
#include "system/tcg.h"
#include "accel/tcg/handoff.h"
#include "hw/hyperv/hyperv-proto.h"
#include "kvm/hyperv-proto.h"

#define HVCALL_FLUSH_VIRTUAL_ADDRESS_SPACE    0x0002u
#define HVCALL_FLUSH_VIRTUAL_ADDRESS_LIST     0x0003u
#define HVCALL_NOTIFY_LONG_SPIN_WAIT          0x0008u
#define HVCALL_FLUSH_VIRTUAL_ADDRESS_SPACE_EX 0x0013u
#define HVCALL_FLUSH_VIRTUAL_ADDRESS_LIST_EX  0x0014u

static inline bool tcg_hv_active(X86CPU *cpu)
{
    return tcg_enabled() &&
           (cpu->hyperv_features != 0 ||
            cpu->hyperv_spinlock_attempts != HYPERV_SPINLOCK_NEVER_NOTIFY);
}

static inline bool cpu_has_spec_ctrl_msr(CPUX86State *env)
{
    return (env->features[FEAT_7_0_EDX] &
            (CPUID_7_0_EDX_SPEC_CTRL | CPUID_7_0_EDX_STIBP |
             CPUID_7_0_EDX_SPEC_CTRL_SSBD)) ||
           (env->features[FEAT_8000_0008_EBX] &
            (CPUID_8000_0008_EBX_IBRS | CPUID_8000_0008_EBX_STIBP |
             CPUID_8000_0008_EBX_AMD_SSBD | CPUID_8000_0008_EBX_AMD_PSFD));
}

static inline bool cpu_has_pred_cmd_msr(CPUX86State *env)
{
    return (env->features[FEAT_7_0_EDX] & CPUID_7_0_EDX_SPEC_CTRL) ||
           (env->features[FEAT_8000_0008_EBX] & CPUID_8000_0008_EBX_IBPB) ||
           (env->features[FEAT_8000_0021_EAX] & CPUID_8000_0021_EAX_SBPB);
}

void helper_outb(CPUX86State *env, uint32_t port, uint32_t data)
{
    address_space_stb(&address_space_io, port, data,
                      cpu_get_mem_attrs(env), NULL);
}

target_ulong helper_inb(CPUX86State *env, uint32_t port)
{
    return address_space_ldub(&address_space_io, port,
                              cpu_get_mem_attrs(env), NULL);
}

void helper_outw(CPUX86State *env, uint32_t port, uint32_t data)
{
    address_space_stw_le(&address_space_io, port, data,
                         cpu_get_mem_attrs(env), NULL);
}

target_ulong helper_inw(CPUX86State *env, uint32_t port)
{
    return address_space_lduw_le(&address_space_io, port,
                                 cpu_get_mem_attrs(env), NULL);
}

void helper_outl(CPUX86State *env, uint32_t port, uint32_t data)
{
    address_space_stl_le(&address_space_io, port, data,
                         cpu_get_mem_attrs(env), NULL);
}

target_ulong helper_inl(CPUX86State *env, uint32_t port)
{
    return address_space_ldl_le(&address_space_io, port,
                                cpu_get_mem_attrs(env), NULL);
}

target_ulong helper_read_cr8(CPUX86State *env)
{
    if (!(env->hflags2 & HF2_VINTR_MASK)) {
        return cpu_get_apic_tpr(env_archcpu(env)->apic_state);
    } else {
        return env->int_ctl & V_TPR_MASK;
    }
}

void helper_write_crN(CPUX86State *env, int reg, target_ulong t0)
{
    switch (reg) {
    case 0:
        if ((env->cr[4] & CR4_PCIDE_MASK) && !(t0 & CR0_PG_MASK)) {
            raise_exception_ra(env, EXCP0D_GPF, GETPC());
        }
        /*
        * If we reach this point, the CR0 write intercept is disabled.
        * But we could still exit if the hypervisor has requested the selective
        * intercept for bits other than TS and MP
        */
        if (cpu_svm_has_intercept(env, SVM_EXIT_CR0_SEL_WRITE) &&
            ((env->cr[0] ^ t0) & ~(CR0_TS_MASK | CR0_MP_MASK))) {
            cpu_vmexit(env, SVM_EXIT_CR0_SEL_WRITE, 0, GETPC());
        }
        cpu_x86_update_cr0(env, t0);
        break;
    case 3:
        if ((env->efer & MSR_EFER_LMA) &&
                (t0 & ((~0ULL) << env_archcpu(env)->phys_bits) &
                 ~((env->cr[4] & CR4_PCIDE_MASK) ? (1ULL << 63) : 0))) {
            raise_exception_ra(env, EXCP0D_GPF, GETPC());
        }
        if (!(env->efer & MSR_EFER_LMA)) {
            t0 &= 0xffffffffUL;
        }
        cpu_x86_update_cr3(env, t0);
        break;
    case 4:
        if (t0 & cr4_reserved_bits(env)) {
            raise_exception_ra(env, EXCP0D_GPF, GETPC());
        }
        if ((t0 & CR4_PCIDE_MASK) &&
            (!(env->efer & MSR_EFER_LMA) ||
             (!(env->cr[4] & CR4_PCIDE_MASK) && (env->cr[3] & 0xfff)))) {
            raise_exception_ra(env, EXCP0D_GPF, GETPC());
        }
        if (((t0 ^ env->cr[4]) & CR4_LA57_MASK) &&
            (env->hflags & HF_CS64_MASK)) {
            raise_exception_ra(env, EXCP0D_GPF, GETPC());
        }
        cpu_x86_update_cr4(env, t0);
        break;
    case 8:
        if (!(env->hflags2 & HF2_VINTR_MASK)) {
            bql_lock();
            cpu_set_apic_tpr(env_archcpu(env)->apic_state, t0);
            bql_unlock();
        }
        env->int_ctl = (env->int_ctl & ~V_TPR_MASK) | (t0 & V_TPR_MASK);

        CPUState *cs = env_cpu(env);
        if (ctl_has_irq(env)) {
            cpu_interrupt(cs, CPU_INTERRUPT_VIRQ);
        } else {
            cpu_reset_interrupt(cs, CPU_INTERRUPT_VIRQ);
        }
        break;
    default:
        env->cr[reg] = t0;
        break;
    }
}

/* Out-of-line so helper_wrmsr keeps a small stack frame on macOS arm64.
 * A >=4 KiB local buffer inside helper_wrmsr makes Apple Clang emit a prologue
 * call to ___chkstk_darwin, clobbering x30 (LR) before GETPC() is evaluated. */
static G_GNUC_NO_INLINE void write_hv_hypercall_page(hwaddr gpa)
{
    static const uint8_t vmcall_stub[4] = { 0x0f, 0x01, 0xc1, 0xc3 };
    uint8_t page[4096];

    memset(page, 0, sizeof(page));
    memcpy(page, vmcall_stub, sizeof(vmcall_stub));
    bql_lock();
    address_space_write(&address_space_memory, gpa,
                        MEMTXATTRS_UNSPECIFIED, page, sizeof(page));
    bql_unlock();
}

void helper_wrmsr(CPUX86State *env)
{
    uint64_t val;
    CPUState *cs = env_cpu(env);

    cpu_svm_check_intercept_param(env, SVM_EXIT_MSR, 1, GETPC());

    val = ((uint32_t)env->regs[R_EAX]) |
        ((uint64_t)((uint32_t)env->regs[R_EDX]) << 32);

    switch ((uint32_t)env->regs[R_ECX]) {
    case MSR_IA32_MPERF:
        x86_host_freq_write_mperf(env_cpu(env)->cpu_index, val);
        break;
    case MSR_IA32_APERF:
        x86_host_freq_write_aperf(env_cpu(env)->cpu_index, val);
        break;
    case MSR_IA32_SYSENTER_CS:
        env->sysenter_cs = val & 0xffff;
        break;
    case MSR_IA32_SYSENTER_ESP:
        env->sysenter_esp = val;
        break;
    case MSR_IA32_SYSENTER_EIP:
        env->sysenter_eip = val;
        break;
    case MSR_IA32_APICBASE: {
        int ret;

        if (val & MSR_IA32_APICBASE_RESERVED) {
            goto error;
        }

        ret = cpu_set_apic_base(env_archcpu(env)->apic_state, val);
        if (ret < 0) {
            goto error;
        }
        break;
    }
    case MSR_EFER:
        {
            uint64_t update_mask;

            update_mask = 0;
            if (env->features[FEAT_8000_0001_EDX] & CPUID_EXT2_SYSCALL) {
                update_mask |= MSR_EFER_SCE;
            }
            if (env->features[FEAT_8000_0001_EDX] & CPUID_EXT2_LM) {
                update_mask |= MSR_EFER_LME;
            }
            if (env->features[FEAT_8000_0001_EDX] & CPUID_EXT2_FFXSR) {
                update_mask |= MSR_EFER_FFXSR;
            }
            if (env->features[FEAT_8000_0001_EDX] & CPUID_EXT2_NX) {
                update_mask |= MSR_EFER_NXE;
            }
            if (env->features[FEAT_8000_0001_ECX] & CPUID_EXT3_SVM) {
                if ((val & MSR_EFER_SVME) &&
                    (env->msr_vm_cr & MSR_VM_CR_SVMDIS)) {
                    goto error;
                }
                update_mask |= MSR_EFER_SVME;
            }
            if (env->features[FEAT_8000_0021_EAX] &
                CPUID_8000_0021_EAX_AUTO_IBRS) {
                update_mask |= MSR_EFER_AUTOIBRS;
            }
            cpu_load_efer(env, (env->efer & ~update_mask) |
                          (val & update_mask));
        }
        break;
    case MSR_STAR:
        env->star = val;
        break;
    case MSR_PAT:
        env->pat = val;
        break;
    case MSR_IA32_PKRS:
        if (val & 0xFFFFFFFF00000000ull) {
            goto error;
        }
        env->pkrs = val;
        tlb_flush(cs);
        break;
    case MSR_VM_HSAVE_PA:
        if (val & (0xfff | ((~0ULL) << env_archcpu(env)->phys_bits))) {
            goto error;
        }
        env->vm_hsave = val;
        break;
    case MSR_VM_CR: {
        const uint64_t vm_cr_valid = MSR_VM_CR_DPD | MSR_VM_CR_R_INIT |
            MSR_VM_CR_DIS_A20M | MSR_VM_CR_LOCK | MSR_VM_CR_SVMDIS;
        if (val & ~vm_cr_valid) {
            goto error;
        }
        if (env->msr_vm_cr & MSR_VM_CR_LOCK) {
            const uint64_t locked_bits = MSR_VM_CR_LOCK | MSR_VM_CR_SVMDIS;
            env->msr_vm_cr = (env->msr_vm_cr & locked_bits) |
                             (val & ~locked_bits);
        } else {
            env->msr_vm_cr = val;
        }
        break;
    }
    case MSR_F10H_DECFG:
        env->msr_decfg = val;
        break;
    case MSR_K7_HWCR:
        env->msr_hwcr = val;
        break;
    case MSR_AMD64_TSC_RATIO:
        env->amd_tsc_scale_msr = val;
        break;
    case MSR_VIRT_SSBD:
        env->virt_ssbd = val & 1ULL;
        break;
#ifdef TARGET_X86_64
    case MSR_LSTAR:
        env->lstar = val;
        break;
    case MSR_CSTAR:
        env->cstar = val;
        break;
    case MSR_FMASK:
        env->fmask = val;
        break;
    case MSR_FSBASE:
        env->segs[R_FS].base = val;
        break;
    case MSR_GSBASE:
        env->segs[R_GS].base = val;
        break;
    case MSR_KERNELGSBASE:
        env->kernelgsbase = val;
        break;
#endif
    case MSR_MTRRphysBase(0):
    case MSR_MTRRphysBase(1):
    case MSR_MTRRphysBase(2):
    case MSR_MTRRphysBase(3):
    case MSR_MTRRphysBase(4):
    case MSR_MTRRphysBase(5):
    case MSR_MTRRphysBase(6):
    case MSR_MTRRphysBase(7):
        env->mtrr_var[((uint32_t)env->regs[R_ECX] -
                       MSR_MTRRphysBase(0)) / 2].base = val;
        break;
    case MSR_MTRRphysMask(0):
    case MSR_MTRRphysMask(1):
    case MSR_MTRRphysMask(2):
    case MSR_MTRRphysMask(3):
    case MSR_MTRRphysMask(4):
    case MSR_MTRRphysMask(5):
    case MSR_MTRRphysMask(6):
    case MSR_MTRRphysMask(7):
        env->mtrr_var[((uint32_t)env->regs[R_ECX] -
                       MSR_MTRRphysMask(0)) / 2].mask = val;
        break;
    case MSR_MTRRfix64K_00000:
        env->mtrr_fixed[(uint32_t)env->regs[R_ECX] -
                        MSR_MTRRfix64K_00000] = val;
        break;
    case MSR_MTRRfix16K_80000:
    case MSR_MTRRfix16K_A0000:
        env->mtrr_fixed[(uint32_t)env->regs[R_ECX] -
                        MSR_MTRRfix16K_80000 + 1] = val;
        break;
    case MSR_MTRRfix4K_C0000:
    case MSR_MTRRfix4K_C8000:
    case MSR_MTRRfix4K_D0000:
    case MSR_MTRRfix4K_D8000:
    case MSR_MTRRfix4K_E0000:
    case MSR_MTRRfix4K_E8000:
    case MSR_MTRRfix4K_F0000:
    case MSR_MTRRfix4K_F8000:
        env->mtrr_fixed[(uint32_t)env->regs[R_ECX] -
                        MSR_MTRRfix4K_C0000 + 3] = val;
        break;
    case MSR_MTRRdefType:
        env->mtrr_deftype = val;
        break;
    case MSR_MCG_STATUS:
        env->mcg_status = val;
        break;
    case MSR_MCG_CTL:
        if ((env->mcg_cap & MCG_CTL_P)
            && (val == 0 || val == ~(uint64_t)0)) {
            env->mcg_ctl = val;
        }
        break;
    case MSR_TSC_AUX:
        env->tsc_aux = val;
        break;
    case MSR_IA32_MISC_ENABLE:
        env->msr_ia32_misc_enable = val;
        break;
    case MSR_IA32_SPEC_CTRL:
        if (!cpu_has_spec_ctrl_msr(env) || (val & ~0x487ULL)) {
            goto error;
        }
        env->spec_ctrl = val;
        break;
    case MSR_IA32_PRED_CMD:
        if (!cpu_has_pred_cmd_msr(env) || (val & ~0x81ULL)) {
            goto error;
        }
        break;
    case MSR_IA32_ARCH_CAPABILITIES:
        goto error; /* read-only architectural MSR */
    case MSR_IA32_BNDCFGS:
        /* FIXME: #GP if reserved bits are set.  */
        /* FIXME: Extend highest implemented bit of linear address.  */
        env->msr_bndcfgs = val;
        cpu_sync_bndcs_hflags(env);
        break;
    case MSR_APIC_START ... MSR_APIC_END: {
        int ret;
        int index = (uint32_t)env->regs[R_ECX] - MSR_APIC_START;

        bql_lock();
        ret = apic_msr_write(env_archcpu(env)->apic_state, index, val);
        bql_unlock();
        if (ret < 0) {
            goto error;
        }

        break;
    }
    case HV_X64_MSR_GUEST_OS_ID:
        if (!tcg_hv_active(env_archcpu(env))) {
            break;
        }
        env->msr_hv_guest_os_id = val;
        if (!val) {
            env->msr_hv_hypercall &= ~1ULL;
        }
        break;
    case HV_X64_MSR_HYPERCALL:
        if (!tcg_hv_active(env_archcpu(env))) {
            break;
        }
        if (env->msr_hv_guest_os_id && (val & HV_HYPERCALL_ENABLE)) {
            write_hv_hypercall_page(val & ~0xFFFULL);
            env->msr_hv_hypercall = (val & ~0xFFFULL) | HV_HYPERCALL_ENABLE;
        } else {
            env->msr_hv_hypercall = val & ~(uint64_t)HV_HYPERCALL_ENABLE;
        }
        break;
    case HV_X64_MSR_REFERENCE_TSC:
        if (!tcg_hv_active(env_archcpu(env))) {
            break;
        }
        env->msr_hv_tsc = val;
        break;
    case HV_X64_MSR_APIC_ASSIST_PAGE:
        if (!tcg_hv_active(env_archcpu(env))) {
            break;
        }
        env->msr_hv_vapic = val;
        break;
    case HV_X64_MSR_EOI:
        if (tcg_hv_active(env_archcpu(env))) {
            APICCommonState *apic = env_archcpu(env)->apic_state;
            if (apic) {
                uint32_t zero = 0;
                bql_lock();
                address_space_write(&address_space_memory,
                                    (apic->apicbase & MSR_IA32_APICBASE_BASE) + 0xb0,
                                    MEMTXATTRS_UNSPECIFIED, &zero, 4);
                bql_unlock();
            }
        }
        break;
    case HV_X64_MSR_TPR:
        if (tcg_hv_active(env_archcpu(env))) {
            APICCommonState *apic = env_archcpu(env)->apic_state;
            if (apic) {
                bql_lock();
                cpu_set_apic_tpr(apic, (val >> 4) & 0xf);
                bql_unlock();
            }
        }
        break;
    case HV_X64_MSR_ICR:
        if (tcg_hv_active(env_archcpu(env))) {
            APICCommonState *apic = env_archcpu(env)->apic_state;
            if (apic) {
                uint32_t low = (uint32_t)val;
                bql_lock();
                apic->icr[1] = (uint32_t)(val >> 32);
                address_space_write(&address_space_memory,
                                    (apic->apicbase & MSR_IA32_APICBASE_BASE) + 0x300,
                                    MEMTXATTRS_UNSPECIFIED, &low, 4);
                bql_unlock();
            }
        }
        break;
    case HV_X64_MSR_SCONTROL ... HV_X64_MSR_EOM:
    case HV_X64_MSR_SINT0 ... HV_X64_MSR_SINT15:
    case HV_X64_MSR_STIMER0_CONFIG ... HV_X64_MSR_STIMER3_COUNT: {
        bool locked = bql_locked();
        bool ok;
        if (!locked) {
            bql_lock();
        }
        ok = x86_hv_synic_msr_write_bql(env_archcpu(env),
                                        (uint32_t)env->regs[R_ECX], val);
        if (!locked) {
            bql_unlock();
        }
        if (!ok) {
            goto error;
        }
        break;
    }
    default:
        if ((uint32_t)env->regs[R_ECX] >= MSR_MC0_CTL
            && (uint32_t)env->regs[R_ECX] < MSR_MC0_CTL +
            (4 * env->mcg_cap & 0xff)) {
            uint32_t offset = (uint32_t)env->regs[R_ECX] - MSR_MC0_CTL;
            if ((offset & 0x3) != 0
                || (val == 0 || val == ~(uint64_t)0)) {
                env->mce_banks[offset] = val;
            }
            break;
        }
        /* XXX: exception? */
        break;
    }
    return;
error:
    raise_exception_err_ra(env, EXCP0D_GPF, 0, GETPC());
}

void helper_rdmsr(CPUX86State *env)
{
    X86CPU *x86_cpu = env_archcpu(env);
    uint64_t val;

    cpu_svm_check_intercept_param(env, SVM_EXIT_MSR, 0, GETPC());

    switch ((uint32_t)env->regs[R_ECX]) {
    case MSR_IA32_SYSENTER_CS:
        val = env->sysenter_cs;
        break;
    case MSR_IA32_SYSENTER_ESP:
        val = env->sysenter_esp;
        break;
    case MSR_IA32_SYSENTER_EIP:
        val = env->sysenter_eip;
        break;
    case MSR_IA32_APICBASE:
        val = cpu_get_apic_base(env_archcpu(env)->apic_state);
        break;
    case MSR_EFER:
        val = env->efer;
        break;
    case MSR_STAR:
        val = env->star;
        break;
    case MSR_PAT:
        val = env->pat;
        break;
    case MSR_IA32_PKRS:
        val = env->pkrs;
        break;
    case MSR_VM_HSAVE_PA:
        val = env->vm_hsave;
        break;
    case MSR_VM_CR:
        val = env->msr_vm_cr;
        break;
    case MSR_F10H_DECFG:
        val = env->msr_decfg;
        break;
    case MSR_K7_HWCR:
        val = env->msr_hwcr;
        break;
    case MSR_AMD64_TSC_RATIO:
        val = env->amd_tsc_scale_msr;
        break;
    case MSR_VIRT_SSBD:
        val = env->virt_ssbd;
        break;
    case MSR_IA32_MPERF:
        val = x86_host_freq_read_mperf(env_cpu(env)->cpu_index);
        break;
    case MSR_IA32_APERF:
        val = x86_host_freq_read_aperf(env_cpu(env)->cpu_index);
        break;
    case 0xce: /* MSR_PLATFORM_INFO */
        val = (env->user_tsc_khz == 0) ? x86_host_freq_read_platform_info() : 0;
        break;
    case MSR_IA32_PERF_STATUS:
        if (env->user_tsc_khz == 0 && x86_host_freq_max_mhz() > 0) {
            val = x86_host_freq_read_perf_status(env_cpu(env)->cpu_index);
        } else {
            /* tsc_increment_by_tick */
            val = 1000ULL;
            /* CPU multiplier */
            val |= (((uint64_t)4ULL) << 40);
        }
        break;
#ifdef TARGET_X86_64
    case MSR_LSTAR:
        val = env->lstar;
        break;
    case MSR_CSTAR:
        val = env->cstar;
        break;
    case MSR_FMASK:
        val = env->fmask;
        break;
    case MSR_FSBASE:
        val = env->segs[R_FS].base;
        break;
    case MSR_GSBASE:
        val = env->segs[R_GS].base;
        break;
    case MSR_KERNELGSBASE:
        val = env->kernelgsbase;
        break;
    case MSR_TSC_AUX:
        val = env->tsc_aux;
        break;
#endif
    case MSR_SMI_COUNT:
        val = env->msr_smi_count;
        break;
    case MSR_MTRRphysBase(0):
    case MSR_MTRRphysBase(1):
    case MSR_MTRRphysBase(2):
    case MSR_MTRRphysBase(3):
    case MSR_MTRRphysBase(4):
    case MSR_MTRRphysBase(5):
    case MSR_MTRRphysBase(6):
    case MSR_MTRRphysBase(7):
        val = env->mtrr_var[((uint32_t)env->regs[R_ECX] -
                             MSR_MTRRphysBase(0)) / 2].base;
        break;
    case MSR_MTRRphysMask(0):
    case MSR_MTRRphysMask(1):
    case MSR_MTRRphysMask(2):
    case MSR_MTRRphysMask(3):
    case MSR_MTRRphysMask(4):
    case MSR_MTRRphysMask(5):
    case MSR_MTRRphysMask(6):
    case MSR_MTRRphysMask(7):
        val = env->mtrr_var[((uint32_t)env->regs[R_ECX] -
                             MSR_MTRRphysMask(0)) / 2].mask;
        break;
    case MSR_MTRRfix64K_00000:
        val = env->mtrr_fixed[0];
        break;
    case MSR_MTRRfix16K_80000:
    case MSR_MTRRfix16K_A0000:
        val = env->mtrr_fixed[(uint32_t)env->regs[R_ECX] -
                              MSR_MTRRfix16K_80000 + 1];
        break;
    case MSR_MTRRfix4K_C0000:
    case MSR_MTRRfix4K_C8000:
    case MSR_MTRRfix4K_D0000:
    case MSR_MTRRfix4K_D8000:
    case MSR_MTRRfix4K_E0000:
    case MSR_MTRRfix4K_E8000:
    case MSR_MTRRfix4K_F0000:
    case MSR_MTRRfix4K_F8000:
        val = env->mtrr_fixed[(uint32_t)env->regs[R_ECX] -
                              MSR_MTRRfix4K_C0000 + 3];
        break;
    case MSR_MTRRdefType:
        val = env->mtrr_deftype;
        break;
    case MSR_MTRRcap:
        if (env->features[FEAT_1_EDX] & CPUID_MTRR) {
            val = MSR_MTRRcap_VCNT | MSR_MTRRcap_FIXRANGE_SUPPORT |
                MSR_MTRRcap_WC_SUPPORTED;
        } else {
            /* XXX: exception? */
            val = 0;
        }
        break;
    case MSR_MCG_CAP:
        val = env->mcg_cap;
        break;
    case MSR_MCG_CTL:
        if (env->mcg_cap & MCG_CTL_P) {
            val = env->mcg_ctl;
        } else {
            val = 0;
        }
        break;
    case MSR_MCG_STATUS:
        val = env->mcg_status;
        break;
    case MSR_IA32_MISC_ENABLE:
        val = env->msr_ia32_misc_enable;
        break;
    case MSR_IA32_SPEC_CTRL:
        if (!cpu_has_spec_ctrl_msr(env)) {
            raise_exception_err_ra(env, EXCP0D_GPF, 0, GETPC());
        }
        val = env->spec_ctrl;
        break;
    case MSR_IA32_ARCH_CAPABILITIES:
        if (!(env->features[FEAT_7_0_EDX] & CPUID_7_0_EDX_ARCH_CAPABILITIES)) {
            raise_exception_err_ra(env, EXCP0D_GPF, 0, GETPC());
        }
        val = env->features[FEAT_ARCH_CAPABILITIES];
        break;
    case MSR_IA32_BNDCFGS:
        val = env->msr_bndcfgs;
        break;
     case MSR_IA32_UCODE_REV:
        val = x86_cpu->ucode_rev;
        break;
    case MSR_CORE_THREAD_COUNT: {
        val = cpu_x86_get_msr_core_thread_count(x86_cpu);
        break;
    }
    case MSR_APIC_START ... MSR_APIC_END: {
        int ret;
        int index = (uint32_t)env->regs[R_ECX] - MSR_APIC_START;

        bql_lock();
        ret = apic_msr_read(x86_cpu->apic_state, index, &val);
        bql_unlock();
        if (ret < 0) {
            raise_exception_err_ra(env, EXCP0D_GPF, 0, GETPC());
        }

        break;
    }
    case HV_X64_MSR_GUEST_OS_ID:
        val = tcg_hv_active(x86_cpu) ? env->msr_hv_guest_os_id : 0;
        break;
    case HV_X64_MSR_HYPERCALL:
        val = tcg_hv_active(x86_cpu) ? env->msr_hv_hypercall : 0;
        break;
    case HV_X64_MSR_VP_INDEX:
        val = tcg_hv_active(x86_cpu) ? (uint64_t)env_cpu(env)->cpu_index : 0;
        break;
    case HV_X64_MSR_VP_RUNTIME:
        val = tcg_hv_active(x86_cpu) ? (uint64_t)cpu_get_ticks() / 100ULL : 0;
        break;
    case HV_X64_MSR_TIME_REF_COUNT:
        val = tcg_hv_active(x86_cpu) ? (uint64_t)cpu_get_ticks() / 100ULL : 0;
        break;
    case HV_X64_MSR_REFERENCE_TSC:
        val = tcg_hv_active(x86_cpu) ? env->msr_hv_tsc : 0;
        break;
    case HV_X64_MSR_TSC_FREQUENCY:
        val = tcg_hv_active(x86_cpu)
            ? (uint64_t)x86_host_freq_tsc_khz(env->user_tsc_khz) * 1000ULL
            : 0;
        break;
    case HV_X64_MSR_APIC_FREQUENCY:
        val = tcg_hv_active(x86_cpu) ? 1000000000ULL : 0;
        break;
    case HV_X64_MSR_ICR:
        val = (tcg_hv_active(x86_cpu) && x86_cpu->apic_state)
            ? (((uint64_t)x86_cpu->apic_state->icr[1] << 32) | x86_cpu->apic_state->icr[0])
            : 0;
        break;
    case HV_X64_MSR_TPR:
        val = (tcg_hv_active(x86_cpu) && x86_cpu->apic_state)
            ? ((uint64_t)cpu_get_apic_tpr(x86_cpu->apic_state) << 4)
            : 0;
        break;
    case HV_X64_MSR_APIC_ASSIST_PAGE:
        val = tcg_hv_active(x86_cpu) ? env->msr_hv_vapic : 0;
        break;
    case HV_X64_MSR_SCONTROL ... HV_X64_MSR_EOM:
    case HV_X64_MSR_SINT0 ... HV_X64_MSR_SINT15:
    case HV_X64_MSR_STIMER0_CONFIG ... HV_X64_MSR_STIMER3_COUNT: {
        bool locked = bql_locked();
        bool ok;
        if (!locked) {
            bql_lock();
        }
        ok = x86_hv_synic_msr_read_bql(x86_cpu, (uint32_t)env->regs[R_ECX],
                                       &val);
        if (!locked) {
            bql_unlock();
        }
        if (!ok) {
            raise_exception_err_ra(env, EXCP0D_GPF, 0, GETPC());
        }
        break;
    }
    default:
        if ((uint32_t)env->regs[R_ECX] >= MSR_MC0_CTL
            && (uint32_t)env->regs[R_ECX] < MSR_MC0_CTL +
            (4 * env->mcg_cap & 0xff)) {
            uint32_t offset = (uint32_t)env->regs[R_ECX] - MSR_MC0_CTL;
            val = env->mce_banks[offset];
            break;
        }
        /* XXX: exception? */
        val = 0;
        break;
    }
    env->regs[R_EAX] = (uint32_t)(val);
    env->regs[R_EDX] = (uint32_t)(val >> 32);
}

void helper_flush_page(CPUX86State *env, target_ulong addr)
{
    tlb_flush_page(env_cpu(env), addr);
}

G_NORETURN void helper_hlt(CPUX86State *env)
{
    CPUState *cs = env_cpu(env);

    do_end_instruction(env);
    cs->halted = 1;
    cs->exception_index = EXCP_HLT;
    cpu_loop_exit(cs);
}

void helper_monitor(CPUX86State *env, target_ulong ptr)
{
    if ((uint32_t)env->regs[R_ECX] != 0) {
        raise_exception_ra(env, EXCP0D_GPF, GETPC());
    }
    /* XXX: store address? */
    cpu_svm_check_intercept_param(env, SVM_EXIT_MONITOR, 0, GETPC());
}

G_NORETURN void helper_mwait(CPUX86State *env, int next_eip_addend)
{
    CPUState *cs = env_cpu(env);

    if ((uint32_t)env->regs[R_ECX] != 0) {
        raise_exception_ra(env, EXCP0D_GPF, GETPC());
    }
    cpu_svm_check_intercept_param(env, SVM_EXIT_MWAIT, 0, GETPC());
    env->eip += next_eip_addend;

    /* XXX: not complete but not completely erroneous */
    if (cs->cpu_index != 0 || CPU_NEXT(cs) != NULL) {
        helper_pause(env);
    } else {
        helper_hlt(env);
    }
}

void helper_hv_vmcall(CPUX86State *env)
{
    X86CPU *cpu = env_archcpu(env);
    CPUState *cs = env_cpu(env);
#ifdef TARGET_X86_64
    bool long_mode = (env->hflags & HF_CS64_MASK) != 0;
#endif
    uint64_t in_ctrl, in_param;
    uint32_t code, var_head, rep_count, rep_start;
    bool fast;
    uint64_t result;

    if (!tcg_hv_active(cpu) || (env->hflags & HF_CPL_MASK) != 0) {
        raise_exception_ra(env, EXCP06_ILLOP, GETPC());
    }

#ifdef TARGET_X86_64
    if (long_mode) {
        in_ctrl = env->regs[R_ECX];
        in_param = env->regs[R_EDX];
    } else
#endif
    {
        in_ctrl = ((uint64_t)(uint32_t)env->regs[R_EDX] << 32) |
                  (uint32_t)env->regs[R_EAX];
        in_param = ((uint64_t)(uint32_t)env->regs[R_EBX] << 32) |
                   (uint32_t)env->regs[R_ECX];
    }

    code = (uint32_t)(in_ctrl & 0xFFFFu);
    fast = ((in_ctrl >> 16) & 1u) != 0;
    var_head = (uint32_t)((in_ctrl >> 17) & 0x3FFu);
    rep_count = (uint32_t)((in_ctrl >> 32) & 0xFFFu);
    rep_start = (uint32_t)((in_ctrl >> 48) & 0xFFFu);

    if (in_ctrl & 0xF000F000F8000000ULL) {
        result = HV_STATUS_INVALID_HYPERCALL_INPUT;
    } else {
        switch (code) {
        case HVCALL_NOTIFY_LONG_SPIN_WAIT:
            if (rep_count != 0 || rep_start != 0 || var_head != 0) {
                result = HV_STATUS_INVALID_HYPERCALL_INPUT;
                break;
            }
            if (!fast && (in_param & 7ULL)) {
                result = HV_STATUS_INVALID_ALIGNMENT;
                break;
            }
            g_thread_yield();
            result = HV_STATUS_SUCCESS;
            break;
        case HVCALL_FLUSH_VIRTUAL_ADDRESS_SPACE:
        case HVCALL_FLUSH_VIRTUAL_ADDRESS_SPACE_EX:
            if (rep_count != 0 || rep_start != 0 ||
                (code == HVCALL_FLUSH_VIRTUAL_ADDRESS_SPACE && var_head != 0)) {
                result = HV_STATUS_INVALID_HYPERCALL_INPUT;
                break;
            }
            if (!fast && (in_param & 7ULL)) {
                result = HV_STATUS_INVALID_ALIGNMENT;
                break;
            }
            if (tcg_handoff && tcg_handoff->sync_tlb_flush) {
                tcg_handoff->sync_tlb_flush(cs);
            }
            tlb_flush_all_cpus_synced(cs);
            result = HV_STATUS_SUCCESS;
            break;
        case HVCALL_FLUSH_VIRTUAL_ADDRESS_LIST:
        case HVCALL_FLUSH_VIRTUAL_ADDRESS_LIST_EX:
            if (rep_count == 0 || rep_start >= rep_count ||
                (code == HVCALL_FLUSH_VIRTUAL_ADDRESS_LIST && var_head != 0)) {
                result = HV_STATUS_INVALID_HYPERCALL_INPUT;
                break;
            }
            if (!fast && (in_param & 7ULL)) {
                result = HV_STATUS_INVALID_ALIGNMENT;
                break;
            }
            if (tcg_handoff && tcg_handoff->sync_tlb_flush) {
                tcg_handoff->sync_tlb_flush(cs);
            }
            tlb_flush_all_cpus_synced(cs);
            result = ((uint64_t)rep_count << 32) | HV_STATUS_SUCCESS;
            break;
        default:
            result = HV_STATUS_INVALID_HYPERCALL_CODE;
            break;
        }
    }

#ifdef TARGET_X86_64
    if (long_mode) {
        env->regs[R_EAX] = result;
    } else
#endif
    {
        env->regs[R_EAX] = (uint32_t)result;
        env->regs[R_EDX] = (uint32_t)(result >> 32);
    }
}
