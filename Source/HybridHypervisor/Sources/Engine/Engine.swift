import CEngine
import Foundation
import Hypervisor

/// What the embedding machine provides: x86 devices, MSRs and CPUID stay out here. QEMU's AccelOps layer is meant to implement
/// this protocol. Each call runs on the vCPU thread with the guest stopped at an x86 boundary or an ARM load.
public protocol EngineMachine: AnyObject {
    func mmioRead(address: UInt64, size: Int) -> UInt64
    func mmioWrite(address: UInt64, size: Int, value: UInt64)
    func portRead(port: UInt16, size: Int) -> UInt32
    func portWrite(port: UInt16, size: Int, value: UInt32)
    func readMSR(_ msr: UInt32) -> UInt64?
    func writeMSR(_ msr: UInt32, value: UInt64) -> Bool
    func cpuid(leaf: UInt32, subleaf: UInt32) -> (eax: UInt32, ebx: UInt32, ecx: UInt32, edx: UInt32)
    func cpuidEx(leaf: UInt32, subleaf: UInt32, argsVA: UInt64,
                 cr3: UInt64, cr0: UInt64, cr4: UInt64, efer: UInt64, xcr0: UInt64, cpl: UInt32)
        -> (eax: UInt32, ebx: UInt32, ecx: UInt32, edx: UInt32)
    /// Returns the next external interrupt vector the local APIC model would deliver, if any.
    func acknowledgeInterrupt() -> UInt8?
    /// The guest ran `hlt`. Blocks until an interrupt may be pending. False: nothing can ever wake it, the run ends.
    func waitForInterrupt(deadlineNanos: UInt64) -> Bool
    /// EOI of a level-triggered vector, for the IO-APIC model.
    func apicEOI(vector: UInt8)
    /// An IPI the local APIC model cannot finish alone. High word in bits 63:32.
    func apicICR(_ icr: UInt64)
    /// Combined poll+ack for Hybrid HC_IRQ to avoid taking the host lock multiple times per interrupt.
    func pollAndAckInterrupt(canAck: Bool) -> (vector: UInt8?, stillWaiting: Bool)?
    /// Hybrid: CR8/TPR update forwarded directly to QEMU's APIC.
    func apicTPR(_ tpr: UInt8)
    /// Hybrid: VMware backdoor (0x5658) syncing [RAX,RCX,RDX,RBX,RBP,RSI,RDI] directly with QEMU vmport.
    func vmport(regs: inout [UInt64], port: UInt16, size: Int, isWrite: Bool) -> Bool
    /// Hybrid: wake off-engine (TCG HLT) target vCPUs after EL1 posted lockless fast-IPI bits.
    func apicFastIpiWake(_ tcgWakeMask: UInt32)
    /// True when an interrupt wants delivering; the engine then raises the guest's IRQ line on the vCPU thread.
    func hasInterruptWaiting() -> Bool
    /// End this run at a host-visible boundary, including a completed HLT.
    /// Read on the vCPU thread; a machine publishing this from another thread must synchronize it.
    var shouldStopRun: Bool { get }
    /// User-mode shim only: an x86 `syscall` with no kernel model. Registers are in `state`.
    func syscall(_ state: UnsafeMutablePointer<EngineCtx>, engine: Engine) throws
    /// Optional QoS/activity sample hook (hybrid HC_HLT enter/exit, vtimer, translation).
    /// Returns max sleep cap in nanoseconds (0 = no cap) when `hltEnter` is true.
    func qosSample(hltEnter: Bool, hltExit: Bool) -> UInt64
}

extension EngineMachine {
    public var shouldStopRun: Bool { false }
    public func cpuidEx(leaf: UInt32, subleaf: UInt32, argsVA: UInt64,
                        cr3: UInt64, cr0: UInt64, cr4: UInt64, efer: UInt64, xcr0: UInt64, cpl: UInt32)
        -> (eax: UInt32, ebx: UInt32, ecx: UInt32, edx: UInt32) {
        cpuid(leaf: leaf, subleaf: subleaf)
    }
    public func pollAndAckInterrupt(canAck: Bool) -> (vector: UInt8?, stillWaiting: Bool)? {
        nil // Use the split callbacks, rechecking stop after polling.
    }
    public func apicTPR(_ tpr: UInt8) {}
    public func vmport(regs: inout [UInt64], port: UInt16, size: Int, isWrite: Bool) -> Bool { false }
    public func apicFastIpiWake(_ tcgWakeMask: UInt32) {}
    public func qosSample(hltEnter: Bool, hltExit: Bool) -> UInt64 { 0 }
}

public struct EngineOptions {
    public var hostRAM: UnsafeMutableRawPointer?
    public var ramBytes: UInt64 = 2 << 30
    public var preciseFlags = true
    public var useTSO = true
    public var kernelModel = false
    public var tzcntLzcnt = false
    public var codeCacheBytes: UInt64 = 0
    public var shadowPoolPages: UInt32 = 0
    /// Nonzero: this many bytes of RAM at GPA 0, the rest at GPA 4 GB.
    public var ramBelow4G: UInt64 = 0
    /// Another CPU emulator owns the machine and takes single instructions back: see `ENGINE_RUN_FALLBACK`.
    public var hybrid = false
    /// `ENGINE_X87_MODE_*` (0 = default: hybrid ? balanced : accurate, 1 = accurate, 2 = balanced, 3 = fast).
    public var x87Mode: UInt32 = 0
    public init() {}
}

public enum RunOutcome: Equatable, Sendable {
    case boundary(rip: UInt64)
    case halted(rax: UInt64)
    case exited(code: Int32)
    case fallback(rip: UInt64)
}

/// Coordinates two distinct SMP barriers across vCPUs:
/// 1. Code-cache barrier (`inside` / `flushing`): held while a vCPU holds any pointer into the
///    translated code cache (including mid-block `elr` across `HC_MMIO` / `HC_PORT` / `HC_VMPORT`).
///    Released only at clean x86 boundaries (`HC_PARK`, `HC_HLT`, `HC_BOUNDARY`, runLoop exit) so
///    code-cache resets and ring evictions never zero translated code a vCPU will `eret` back into.
/// 2. Stage-2 barrier (`stage2Inside` / `stage2Remapping`): held while a vCPU may execute inside
///    `hv_vcpu_run()`. Released across blocking device I/O (`HC_MMIO`, `HC_PORT`, `HC_VMPORT`) and
///    while parked in a code-cache flush so `remapDirect()` can update stage-2 mappings without
///    AB-BA deadlocking against BQL-taking MMIO (e.g., `virtio_gpu_reset()`) or a concurrent flush.
final class CodeCacheGate: @unchecked Sendable {
    let condition = NSCondition()
    var inside = 0
    var insideThreads: [UInt: Int] = [:]
    var flushing = false
    var flushGeneration: UInt64 = 0
    var stage2Inside = 0
    var stage2InsideThreads: [UInt: Int] = [:]
    var stage2Remapping = false
    var engines: [Engine] = []
    var byIndex: [Engine?] = Array(repeating: nil, count: Int(kMaxVcpus))
    /// Lock-free vCPU handle table indexed by cpuIndex (0..<kMaxVcpus), written once at vCPU setup before any IPI targets it.
    let vcpuHandles = UnsafeMutablePointer<hv_vcpu_t>.allocate(capacity: Int(kMaxVcpus))
    let vcpuRegistered = UnsafeMutablePointer<UInt8>.allocate(capacity: Int(kMaxVcpus))
    var lastBackendPath = ""
    var lastBackendCheckTicks: UInt64 = 0
    /// Serializes host->EL1 Hyper-V partition MSR sync mailbox writes across vCPUs.
    let hvSyncLock = NSLock()

    init() {
        vcpuHandles.initialize(repeating: 0, count: Int(kMaxVcpus))
        vcpuRegistered.initialize(repeating: 0, count: Int(kMaxVcpus))
    }

    deinit {
        vcpuHandles.deallocate()
        vcpuRegistered.deallocate()
    }

    func registerVCPU(_ index: UInt32, handle: hv_vcpu_t) {
        let i = Int(index)
        guard i < Int(kMaxVcpus) else { return }
        condition.lock()
        vcpuHandles[i] = handle
        vcpuRegistered[i] = 1
        condition.unlock()
    }

    private func incrementThread(_ map: inout [UInt: Int], tid: UInt) {
        map[tid, default: 0] += 1
    }

    private func decrementThread(_ map: inout [UInt: Int], tid: UInt) {
        if let n = map[tid], n > 1 {
            map[tid] = n - 1
        } else {
            map.removeValue(forKey: tid)
        }
    }

    func enter() {
        let tid = UInt(bitPattern: pthread_self())
        condition.lock()
        while flushing || stage2Remapping { condition.wait() }
        inside += 1
        incrementThread(&insideThreads, tid: tid)
        stage2Inside += 1
        incrementThread(&stage2InsideThreads, tid: tid)
        condition.unlock()
    }

    func leave() {
        let tid = UInt(bitPattern: pthread_self())
        condition.lock()
        inside -= 1
        decrementThread(&insideThreads, tid: tid)
        stage2Inside -= 1
        decrementThread(&stage2InsideThreads, tid: tid)
        if flushing || stage2Remapping { condition.broadcast() }
        condition.unlock()
    }

    /// Release only the stage-2 execution barrier across blocking device I/O while keeping
    /// the code-cache barrier held so this vCPU's mid-block `elr` cannot be evicted.
    func leaveStage2() {
        let tid = UInt(bitPattern: pthread_self())
        condition.lock()
        stage2Inside -= 1
        decrementThread(&stage2InsideThreads, tid: tid)
        if stage2Remapping { condition.broadcast() }
        condition.unlock()
    }

    /// Re-acquire the stage-2 execution barrier after device I/O. Never waits on `flushing`
    /// because this vCPU still holds `inside` and must resume EL1 to reach an x86 boundary.
    func enterStage2() {
        let tid = UInt(bitPattern: pthread_self())
        condition.lock()
        while stage2Remapping { condition.wait() }
        stage2Inside += 1
        incrementThread(&stage2InsideThreads, tid: tid)
        condition.unlock()
    }

    /// Park a vCPU that hit `flushing` while already at a clean x86 boundary (e.g., HC_TRANSLATE).
    /// Caller must hold `condition`. Returns with `condition` unlocked and both barriers re-acquired.
    func yieldToActiveFlushLocked() {
        let tid = UInt(bitPattern: pthread_self())
        inside -= 1
        decrementThread(&insideThreads, tid: tid)
        stage2Inside -= 1
        decrementThread(&stage2InsideThreads, tid: tid)
        condition.broadcast()
        while flushing || stage2Remapping { condition.wait() }
        inside += 1
        incrementThread(&insideThreads, tid: tid)
        stage2Inside += 1
        incrementThread(&stage2InsideThreads, tid: tid)
        condition.unlock()
    }

    /// Release this thread's stage-2 occupancy while it coordinates a code-cache flush on the host.
    /// Caller must hold `condition`.
    func dropSelfStage2Locked() {
        let tid = UInt(bitPattern: pthread_self())
        stage2Inside -= 1
        decrementThread(&stage2InsideThreads, tid: tid)
        if stage2Remapping { condition.broadcast() }
    }

    /// Re-acquire this thread's stage-2 occupancy after a code-cache flush completes.
    /// Caller must hold `condition`.
    func restoreSelfStage2Locked() {
        let tid = UInt(bitPattern: pthread_self())
        while stage2Remapping { condition.wait() }
        stage2Inside += 1
        incrementThread(&stage2InsideThreads, tid: tid)
    }
}

/// One x86 vCPU, created and run on the calling thread. The first one makes the VM; `init(secondaryOf:index:)` adds another to it, on its own thread.
public final class Engine {
    public let options: EngineOptions
    public let cpuIndex: UInt32
    private let translatorLock: TranslationLock
    private let gate: CodeCacheGate
    public let ram: UnsafeMutableRawPointer
    let priv: UnsafeMutableRawPointer
    public let ctx: UnsafeMutablePointer<EngineCtx>
    public weak var machine: EngineMachine?
    var vcpu: hv_vcpu_t = 0
    var vcpuExit: UnsafeMutablePointer<hv_vcpu_exit_t>!
    public private(set) var exitCount: UInt64 = 0
    private nonisolated(unsafe) var watchdogFired = false
    private var trace = Int(ProcessInfo.processInfo.environment["ENGINE_TRACE"] ?? "") ?? 0
    private let nativeWindowsImages: Set<String> = {
        let env = ProcessInfo.processInfo.environment
        if let explicit = env["LC_HVDBT_FEX_NATIVE_IMAGE"] {
            return Set(explicit.lowercased().split(separator: ",").map(String.init))
        }
        return []
    }()
    private var windowsProcessImages: [UInt64: (parameters: UInt64, isNative: Bool)] = [:]
    public var exitCode: Int32?
    public var requestStop = false
    public internal(set) var boundaryRIP: UInt64 = 0
    private var vtimerMasked = false
    private var vtimerExits = 0
    private var irqLine = false
    private var lastIrqAckGen: UInt64 = 0
    private let hltCond = NSCondition()
    private var hltWoken = false
    private let apicLock = NSLock()
    private var apicActive = false
    // The old shared-APIC-pointer API remains active until an explicit
    // engine_apic_sync_from_host transfers ownership to the in-VM APIC.
    private var apicManaged = false
    private let splitAbove4G: Bool
    private let ips40: Bool
    private var vtimerOffset: UInt64 = 0
    /// End of the guest frame table. Below it there can be holes, which `PI_RAM` tells apart.
    public let ramTop: UInt64
    private let resolvedX87Mode: UInt32
    public var tally: Tally?
    // Opt-in full-stack profiler (LC_HVDBT_PROFILE=<prefix>; default OFF = zero overhead).
    private let profPending = UnsafeMutablePointer<UInt32>.allocate(capacity: 1)
    private static let profCtlPath = "/tmp/hvdbt-profile.ctl"
    private nonisolated(unsafe) var profThreadStarted = false
    private var monSymbols: [(name: String, address: UInt64)] = []
    // For stall reports, read from another thread. One word each, written around each exit.
    private nonisolated(unsafe) var inVCPURun = false
    private nonisolated(unsafe) var lastHostCall = 0
    private nonisolated(unsafe) var fallbackCount: UInt64 = 0
    private nonisolated(unsafe) var portCount: UInt64 = 0
    private var r3ExcLogged: Int = 0
    private var localBackendCheckTicks: UInt64 = 0
    private static let hotReloadEnabled = ProcessInfo.processInfo.environment["LC_HVDBT_HOT_RELOAD"] == "1"
    private static let logR3Exc = ProcessInfo.processInfo.environment["LC_HVDBT_LOG_R3_EXC"] != nil
    // Explicit component-research diagnostic. Disabled in normal launches;
    // the host already times exits, so only a slow enabled event writes RAM.
    let latencyTracing = ProcessInfo.processInfo.environment["VIM_HYBRID_LATENCY_TRACE"] == "1"
    private static let latencyFloorTicks: UInt64 = {
        var scale = mach_timebase_info_data_t()
        mach_timebase_info(&scale)
        return (2_000_000 * UInt64(scale.denom) + UInt64(scale.numer) - 1) / UInt64(scale.numer)
    }()

    func recordLatency(kind: UInt32, code: UInt32, start: UInt64, end: UInt64,
                       wait: UInt64, detail0: UInt64, detail1: UInt64,
                       view: UInt32, cpl: UInt32) {
        // HLT is intentional idle time, not slow execution; it would evict
        // the interesting records. This diagnostic does not qualify wakeup.
        if kind == UInt32(ENGINE_LATENCY_HOST_CALL) && code == UInt32(HC_HLT) { return }
        if latencyTracing && end &- start >= Self.latencyFloorTicks {
            engine_latency_record(cpuIndex, kind, code, start, end &- start,
                                  wait, detail0, detail1, view, cpl)
        }
    }

    public init(options: EngineOptions) throws {
        if options.useTSO {
            guard #available(macOS 15.0, *) else {
                throw EngineError.stop("Hybrid hardware TSO requires macOS 15 or later")
            }
        }
        self.options = options
        let environment = ProcessInfo.processInfo.environment
        let defaultMode: UInt32 = options.hybrid ? UInt32(X87_MODE_BALANCED) : UInt32(X87_MODE_ACCURATE)
        var x87Mode: UInt32 = switch Int(options.x87Mode) {
        case Int(ENGINE_X87_MODE_ACCURATE): UInt32(X87_MODE_ACCURATE)
        case Int(ENGINE_X87_MODE_BALANCED): UInt32(X87_MODE_BALANCED)
        case Int(ENGINE_X87_MODE_FAST): UInt32(X87_MODE_FAST)
        default: defaultMode
        }
        switch environment["VAG_X87_MODE"] {
        case "accurate", "strict": x87Mode = UInt32(X87_MODE_ACCURATE)
        case "balanced": x87Mode = UInt32(X87_MODE_BALANCED)
        case "fast": x87Mode = UInt32(X87_MODE_FAST)
        default: break
        }
        self.resolvedX87Mode = x87Mode
        cpuIndex = 0
        translatorLock = try TranslationLock()
        gate = CodeCacheGate()
        let below = options.ramBelow4G
        splitAbove4G = below != 0 && options.ramBytes > below
        let ramEnd = splitAbove4G ? (1 << 32) + options.ramBytes - below : options.ramBytes
        // Hybrid guests with <= 3 GB RAM place PCI BARs (vga.vram, vmsvga.fifo, headless mailbox) in the 32-bit MMIO hole
        // above RAM and below 4 GB. Keep pageInfo/ramTop covering at least 4 GB so mapDirect accepts those regions instead
        // of forcing every framebuffer write through MMIO/TCG fallback.
        ramTop = options.hybrid ? max(ramEnd, 1 << 32) : ramEnd
        // The monitor's per-frame tables hold 32 GB of frames; see MIRROR_HEAD_OFF and RMAP_HEAD_OFF.
        if ramTop > 32 << 30 { throw EngineError.stop("RAM reaches past GPA 32 GB") }
        var maxIPA: UInt32 = 36
        if #available(macOS 13.0, *), hv_vm_config_get_max_ipa_size(&maxIPA) != HV_SUCCESS { maxIPA = 36 }
        let largeIPA = maxIPA >= 40
        ips40 = largeIPA
        try hvCheck("hv_vm_create") {
            if #available(macOS 13.0, *) {
                let config = hv_vm_config_create()
                if largeIPA {
                    let result = hv_vm_config_set_ipa_size(config, 40)
                    if result != HV_SUCCESS { return result }
                }
                if #available(macOS 26.0, *),
                   let sym = dlsym(UnsafeMutableRawPointer(bitPattern: -2), "hv_vm_config_set_ipa_granule") {
                    typealias SetGranuleFn = @convention(c) (hv_vm_config_t, UInt32) -> hv_return_t
                    let fn = unsafeBitCast(sym, to: SetGranuleFn.self)
                    _ = fn(config, 1)  // HV_IPA_GRANULE_16KB
                }
                return hv_vm_create(config)
            } else {
                return hv_vm_create(nil)
            }
        }
        let noHugePages = ProcessInfo.processInfo.environment["LC_HVDBT_NO_HUGEPAGES"] == "1"
        func anon(_ bytes: UInt64) throws -> UnsafeMutableRawPointer {
            // getpagesize() returns vm_page_size without reading a shared mutable global in Swift 6.
            let pageSize = UInt64(getpagesize())
            guard bytes > 0, bytes % pageSize == 0 else {
                throw EngineError.stop("Invalid allocation size \(bytes), expected a positive multiple of \(pageSize)")
            }
            let align: UInt64 = 2 << 20
            let want2M = !noHugePages && bytes >= align
            var allocBytes = bytes
            if want2M {
                let (padded, overflow) = bytes.addingReportingOverflow(align)
                guard !overflow else { throw EngineError.stop("Allocation size overflow for \(bytes) bytes") }
                allocBytes = padded
            }
            guard let allocSize = Int(exactly: allocBytes), let byteCount = Int(exactly: bytes) else {
                throw EngineError.stop("Allocation size \(allocBytes) exceeds Int.max")
            }
            // macOS charges a page of ordinary memory to the process twice once the guest maps it too. Memory from the hypervisor
            // counts once, but comes aligned to 16 KB only. It lives as long as the process, like the rest here.
            if #available(macOS 12.1, *) {
                var raw: UnsafeMutableRawPointer?
                if hv_vm_allocate(&raw, allocSize, hv_allocate_flags_t(HV_ALLOCATE_DEFAULT)) == HV_SUCCESS, let raw {
                    if !want2M { return raw }
                    let start = UInt64(UInt(bitPattern: raw))
                    let lead = ((start + align - 1) & ~(align - 1)) - start
                    return raw + Int(lead)
                }
            }
            let raw = mmap(nil, allocSize, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE, -1, 0)
            guard let raw, raw != MAP_FAILED else { throw EngineError.stop("mmap failed") }
            if !want2M { return raw }
            let start = UInt64(UInt(bitPattern: raw))
            let lead = Int(((start + align - 1) & ~(align - 1)) - start)
            let tail = allocSize - lead - byteCount
            if lead > 0 { munmap(raw, lead) }
            if tail > 0 { munmap(raw + lead + byteCount, tail) }
            return raw + lead
        }
        ram = try options.hostRAM ?? anon(options.ramBytes)
        priv = try anon(kPrivSize)
        ctx = (priv + Int(kOffCtx)).bindMemory(to: EngineCtx.self, capacity: 1)
        let rwx = hv_memory_flags_t(HV_MEMORY_READ | HV_MEMORY_WRITE | HV_MEMORY_EXEC)
        if splitAbove4G {
            try hvCheck("hv_vm_map ram below 4 GB") { hv_vm_map(ram, 0, Int(below), rwx) }
            try hvCheck("hv_vm_map ram above 4 GB") { hv_vm_map(ram + Int(below), 1 << 32, Int(options.ramBytes - below), rwx) }
        } else {
            try hvCheck("hv_vm_map ram") { hv_vm_map(ram, 0, Int(options.ramBytes), rwx) }
        }
        try hvCheck("hv_vm_map private") { hv_vm_map(priv, kPrivIPA, Int(kPrivSize), rwx) }
        try loadMonitor()
        var config = TrConfig()
        config.priv = priv.assumingMemoryBound(to: UInt8.self)
        config.ram = ram.assumingMemoryBound(to: UInt8.self)
        config.ram_size = ramTop
        config.ram_below_4g = splitAbove4G ? below : 0
        config.hybrid = options.hybrid
        config.x87_mode = resolvedX87Mode
        config.no_bulk_rep = options.hybrid && environment["LC_HVDBT_NO_BULK"] == "1"
        // A host with little RAM beside the guest's (an 8 GB Mac running a 4 GB guest) can't hold the engine's
        // caches too: they push guest RAM into the host's compressor and swap, and a busy guest then spends its
        // time waiting on decompressions. Keep no copies of dead blocks' code bytes and shrink the code cache.
        let tight: Bool
        if let forced = environment["LC_HVDBT_TIGHT"] {
            tight = forced == "1"
        } else {
            tight = ProcessInfo.processInfo.physicalMemory < options.ramBytes * 2 + (4 << 30)
        }
        config.no_reuse = environment["LC_HVDBT_NO_REUSE"].map { $0 == "1" } ?? tight
        config.profile_invalidations = environment["LC_HVDBT_PROFILE_INVALIDATION"] == "1"
        // Track which views actually contain a shared block's lookup. The
        // translator retains its full scan if allocation/tracking is uncertain.
        config.invalidation_membership = true
        config.profile_shift_helpers = environment["LC_HVDBT_PROFILE_SHIFT_HELPERS"] == "1"
        if environment["VIM_HYBRID_HELPER_CENSUS"] == "1" { config.profile_shift_helpers = true }
        config.inline_shr8 = options.hybrid ? (environment["LC_HVDBT_INLINE_SHR8"] != "0") : (environment["LC_HVDBT_INLINE_SHR8"] == "1")
        config.retain_shared_dead = options.hybrid ? (environment["LC_HVDBT_RETAIN_SHARED_DEAD"] != "0") : (environment["LC_HVDBT_RETAIN_SHARED_DEAD"] == "1")
        config.profile_compile_inputs = environment["LC_HVDBT_PROFILE_COMPILE_INPUTS"] == "1"
        config.recip_tables = environment["ENGINE_RECIP_TABLES"] == "1"
        config.page_rep = environment["LC_HVDBT_PAGE_REP"] == "1"
        config.share_user_pfn = options.hybrid
            ? (environment["LC_HVDBT_NO_SHARE"] != "1" && environment["ENGINE_SHARE_PFN"] != "0")
            : environment["ENGINE_SHARE_PFN"] == "1"
        config.no_return_prediction = options.hybrid && environment["LC_HVDBT_NO_RETURN_PREDICTION"] == "1"
        config.all_flags_live = options.hybrid && environment["LC_HVDBT_ALL_FLAGS"] == "1"
        config.keep_kernel_tables = !options.hybrid || environment["LC_HVDBT_KEEP_KPTI"] == "1"
        config.precise_flags = options.preciseFlags
        config.has_tzcnt_lzcnt = options.tzcntLzcnt
        config.code_cache_bytes = options.codeCacheBytes
        if let mb = environment["LC_HVDBT_CC_MB"].flatMap({ UInt64($0) }) {
            config.code_cache_bytes = mb << 20
        } else if tight && options.codeCacheBytes == 0 {
            config.code_cache_bytes = 160 << 20
        }
        let stubs = kPrivVA + kOffStubs
        config.stub_lookup = stubs
        config.stub_ret_miss = stubs + 0x80
        config.stub_pushf = stubs + 0x100
        config.stub_sahf = stubs + 0x180
        x86_zydis_register()
        tr_init(&config)
        ctx.pointee.vcpu_count = 1
        gate.engines = [self]
        gate.byIndex[0] = self
        profPending.initialize(to: 0)
        if tr_profile_enabled() {
            for (name, va) in monSymbols where va >= kPrivVA && va < kPrivVA + kOffMonData {
                name.withCString { tr_profile_register_mon_sym(va, $0) }
            }
            startProfilerHostThread()
        }
        try setUpVCPU()
        gate.registerVCPU(cpuIndex, handle: vcpu)
    }

    deinit {
        if cpuIndex == 0 {
            if tr_profile_enabled() { dumpProfileSlice(tag: "final") }
            tr_aot_flush()
        }
        profPending.deallocate()
    }

    /// Another vCPU in `first`'s VM. Call on the thread that will run it. `prepareCount` must have been called before the first vCPU ran; this one may start later.
    public init(secondaryOf first: Engine, index: UInt32) throws {
        options = first.options
        resolvedX87Mode = first.resolvedX87Mode
        cpuIndex = index
        translatorLock = first.translatorLock
        gate = first.gate
        ram = first.ram
        priv = first.priv
        ramTop = first.ramTop
        splitAbove4G = first.splitAbove4G
        ips40 = first.ips40
        bootTTBR = first.bootTTBR
        ctx = (priv + Int(kOffCtx + UInt64(index) * kCtxSlot)).bindMemory(to: EngineCtx.self, capacity: 1)
        profPending.initialize(to: 0)
        try setUpVCPU()
        gate.registerVCPU(cpuIndex, handle: vcpu)
        // One clock: the TSC and the APIC timer read this counter on every vCPU.
        vtimerOffset = first.vtimerOffset
        try hvCheck("set vtimer offset") { hv_vcpu_set_vtimer_offset(vcpu, vtimerOffset) }
        gate.condition.lock()
        gate.byIndex[Int(index)] = self
        if first.ctx.pointee.profile_el1 != 0 { ctx.pointee.profile_el1 = 1 }
        gate.engines.append(self)
        gate.condition.unlock()
    }

    var firstContext: UnsafeMutablePointer<EngineCtx> { (priv + Int(kOffCtx)).assumingMemoryBound(to: EngineCtx.self) }
    private var severalVCPUs: Bool { firstContext.pointee.vcpu_count > 1 }

    /// Resets the code cache with every other vCPU out of it. This vCPU is inside, in a host call, with the translator lock not held. Its monitor holds no pointer into the
    /// cache that it uses again, and nor does a vCPU at a boundary: each resumes through translate_here.
    private func resetCodeCacheWithOthersOut(afterGeneration: UInt64? = nil, forceAll: Bool = false, forcePrivate: Bool = false) {
        gate.condition.lock()
        if gate.flushing { // another vCPU got here first: this one counts as out
            gate.yieldToActiveFlushLocked()
            return
        }
        if let expected = afterGeneration, gate.flushGeneration != expected {
            gate.condition.unlock()
            return
        }
        gate.flushing = true
        gate.dropSelfStage2Locked()
        while gate.inside > 1 {
            for engine in gate.engines where engine !== self { engine.requestBoundary() }
            gate.condition.wait(until: Date(timeIntervalSinceNow: 0.001))
        }
        gate.condition.unlock()
        translatorLock.lock()
        if tr_needs_flush() {
            tr_flush_parked(false)
        } else if forceAll {
            tr_flush_parked(true)
        } else if forcePrivate {
            tr_flush_parked(false)
        }
        for engine in gate.engines { engine.ctx.pointee.tr_flushed = 1 }
        translatorLock.unlock()
        gate.condition.lock()
        gate.flushGeneration &+= 1
        gate.flushing = false
        gate.condition.broadcast()
        gate.restoreSelfStage2Locked()
        gate.condition.unlock()
    }

    private func reloadBackendWithOthersOut(_ path: String) {
        if severalVCPUs {
            gate.condition.lock()
            if gate.flushing {
                gate.yieldToActiveFlushLocked()
                return
            }
            gate.flushing = true
            gate.dropSelfStage2Locked()
            while gate.inside > 1 {
                for engine in gate.engines where engine !== self { engine.requestBoundary() }
                gate.condition.wait(until: Date(timeIntervalSinceNow: 0.001))
            }
            gate.condition.unlock()
        }
        translatorLock.lock()
        let ok = path.withCString { tr_reload_backend($0) }
        if ok {
            tr_flush_parked(true)
            for engine in gate.engines { engine.ctx.pointee.tr_flushed = 1 }
            gate.lastBackendPath = path
        }
        translatorLock.unlock()
        if severalVCPUs {
            gate.condition.lock()
            gate.flushGeneration &+= 1
            gate.flushing = false
            gate.condition.broadcast()
            gate.restoreSelfStage2Locked()
            gate.condition.unlock()
        }
    }

    private func checkHotReloadBackend() {
        guard Self.hotReloadEnabled else { return }
        let now = mach_absolute_time()
        guard now &- localBackendCheckTicks >= 6_000_000 else { return } // ~0.25s at 24MHz, lock-free
        localBackendCheckTicks = now
        guard access("/tmp/hvdbt-reload.path", F_OK) == 0 else { return }
        gate.condition.lock()
        let prev = gate.lastBackendPath
        gate.condition.unlock()
        guard let raw = try? String(contentsOfFile: "/tmp/hvdbt-reload.path", encoding: .utf8) else { return }
        let path = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !path.isEmpty && path != prev else { return }
        reloadBackendWithOthersOut(path)
    }

    /// On the first vCPU, before any vCPU runs: how many this VM will have.
    public func prepareCount(_ count: UInt32) { ctx.pointee.vcpu_count = count }

    // ---- Private memory ----
    private func loadMonitor() throws {
        let bytes = Array(UnsafeBufferPointer(start: engine_monitor_macho_ptr(), count: engine_monitor_macho_size()))
        let image = try MachOImage(bytes: bytes)
        monSymbols = image.symbols
        image.copy(to: priv, origin: kPrivVA)
        let stubsBytes = Int(kStubsReservedBytes)
        for dstOff in [kOffStubsHi, kOffStubs2, kOffStubs2Hi] {
            memcpy(priv + Int(dstOff), priv + Int(kOffStubs), stubsBytes) // position independent, within ±128 MiB of each half
            sys_icache_invalidate(priv + Int(dstOff), stubsBytes)
        }

        memcpy(priv + Int(kOffConst), engine_recip_table_ptr(), 2 * Int(RECIP_ENTRIES) * MemoryLayout<UInt32>.size)
        memcpy(priv + Int(kOffConstGf2p8Inv), engine_gf2p8_inv_table_ptr(), 256)

        // Static tables for the private slots, 2 MB blocks, shared by every shadow root.
        var next = kOffPT
        func table() -> UInt64 {
            let at = next
            next += 4096
            return at
        }
        func slot(_ tableOff: UInt64, _ index: Int) -> UnsafeMutablePointer<UInt64> {
            (priv + Int(tableOff)).assumingMemoryBound(to: UInt64.self) + index
        }
        func ipa(_ off: UInt64) -> UInt64 { kPrivIPA + off }
        let valid: UInt64 = 3
        let af: UInt64 = 1 << 10
        let sh: UInt64 = 3 << 8
        let uxn: UInt64 = 1 << 54
        let pxn: UInt64 = 1 << 53
        let apEL1RW: UInt64 = 0 << 6
        let apRW: UInt64 = 1 << 6
        let apEL1RO: UInt64 = 2 << 6
        let apRO: UInt64 = 3 << 6
        let block = af | sh | 1

        // Boot root, used until the monitor builds the first view.
        let bootRoot = table()
        let privL1 = table()
        let privL2Count = Int((kPrivSize + (1 << 30) - 1) >> 30)
        slot(bootRoot, Int((kPrivVA >> 39) & 0x1FF)).pointee = ipa(privL1) | valid
        var privL2Tables: [UInt64] = []
        privL2Tables.reserveCapacity(privL2Count)
        for i in 0..<privL2Count {
            let l2 = table()
            slot(privL1, Int((kPrivVA >> 30) & 0x1FF) + i).pointee = ipa(l2) | valid
            privL2Tables.append(l2)
        }
        func block2M(_ off: UInt64) -> UnsafeMutablePointer<UInt64> {
            slot(privL2Tables[Int(off >> 30)], Int((off >> 21) & 0x1FF))
        }
        var off: UInt64 = 0
        while off < kPrivSize {
            var attrs: UInt64
            switch off {
            case kOffMonText..<kOffMonData: attrs = apEL1RO | uxn  // monitor text: EL1 execute
            case kOffStubs..<(kOffCC + kCCSize), kOffStubs2..<(kOffCC2 + kCCSize): attrs = apEL1RW | pxn  // stubs and code: EL0 execute-only
            case kOffCtx..<kOffCtxEnd, kOffFexL1..<kOffFexL1End: attrs = apRW | uxn | pxn
            case kOffHash..<kOffRStacks, kOffSharedHash..<(kOffSharedHash + kSharedHashBytes), kOffConst..<(kOffConst + (2 << 20)):
                attrs = apRO | uxn | pxn
            default: attrs = apEL1RW | uxn | pxn
            }
            if off == kOffStubs || off == kOffStubsHi || off == kOffStubs2 || off == kOffStubs2Hi { attrs = apRO | pxn }
            block2M(off).pointee = ipa(off) | block | attrs
            off += 2 << 20
        }
        // Return stacks grow down: each slot is an unmapped guard, then the writable part.
        for cpu in 0..<UInt32(MAX_VCPUS) {
            let stacks = engine_off_rstacks(cpu)
            var rstackL3: UInt64 = 0
            var page: UInt64 = 0
            while page < UInt64(MAX_VIEWS) * kRStackSlot {
                if page % (2 << 20) == 0 {
                    rstackL3 = table()
                    block2M(stacks + page).pointee = ipa(rstackL3) | valid
                }
                let inSlot = page % kRStackSlot
                if inSlot >= kRStackSlot - kRStackBytes {
                    slot(rstackL3, Int((page >> 12) & 0x1FF)).pointee =
                        ipa(stacks + page) | valid | af | sh | apRW | uxn | pxn
                }
                page += 4096
            }
        }
        // RAM alias for the monitor: 1 GB blocks where possible.
        let ramL1 = table()
        var gb: UInt64 = 0
        while gb < ramTop {
            slot(ramL1, Int((kRamAliasVA + gb) >> 30) & 0x1FF).pointee = gb | block | apEL1RW | uxn | pxn
            gb += 1 << 30
        }
        guard next <= kOffPT + kPtStaticBytes else {
            throw EngineError.stop("Static private page tables overflowed PT_STATIC_BYTES")
        }
        // Handed to the monitor: the root-level descriptors of its private slots.
        let handoff = (priv + Int(kOffMonData) + (1 << 19)).assumingMemoryBound(to: UInt64.self)
        handoff[0] = ipa(privL1) | valid
        handoff[1] = ipa(ramL1) | valid
        slot(bootRoot, Int((kRamAliasVA >> 39) & 0x1FF)).pointee = ipa(ramL1) | valid
        bootTTBR = ipa(bootRoot)
    }
    private var bootTTBR: UInt64 = 0

    private func setUpVCPU() throws {
        try hvCheck("hv_vcpu_create") { hv_vcpu_create(&vcpu, &vcpuExit, nil) }
        func sys(_ reg: hv_sys_reg_t, _ value: UInt64) throws {
            try hvCheck("set sys reg") { hv_vcpu_set_sys_reg(vcpu, reg, value) }
        }
        if #available(macOS 15.0, *) {
            var actlr: UInt64 = 0
            try hvCheck("read ACTLR") { hv_vcpu_get_sys_reg(vcpu, HV_SYS_REG_ACTLR_EL1, &actlr) }
            try sys(HV_SYS_REG_ACTLR_EL1, options.useTSO ? actlr | 2 : actlr & ~2)
            try hvCheck("verify ACTLR") { hv_vcpu_get_sys_reg(vcpu, HV_SYS_REG_ACTLR_EL1, &actlr) }
            if options.useTSO && actlr & 2 == 0 { throw EngineError.stop("Hardware TSO is unavailable") }
        } else if options.useTSO {
            throw EngineError.stop("Hybrid hardware TSO requires macOS 15 or later")
        }
        try sys(HV_SYS_REG_MAIR_EL1, 0xFF)
        // 48-bit VA both ways, 4 KB granule, 16-bit ASIDs from TTBR0, 36-bit or 40-bit IPA.
        let ips: UInt64 = ips40 ? 2 : 1
        let tcrLo: UInt64 = 16 | (16 << 16) | (3 << 12) | (1 << 10) | (1 << 8)
        let tcrHi: UInt64 = (3 << 28) | (1 << 26) | (1 << 24) | (2 << 30) | (ips << 32) | (1 << 36)
        let tcr: UInt64 = tcrLo | tcrHi
        try sys(HV_SYS_REG_TCR_EL1, tcr)
        try sys(HV_SYS_REG_TTBR0_EL1, bootTTBR)
        try sys(HV_SYS_REG_TTBR1_EL1, bootTTBR)
        try sys(HV_SYS_REG_VBAR_EL1, engine_sym_mon_vectors)
        // MMU, caches, nAA for LSE2, RES1 bits.
        let sctlr: UInt64 = 0x30D0_0800 | 1 | (1 << 2) | (1 << 12) | (1 << 6)
        try sys(HV_SYS_REG_SCTLR_EL1, sctlr)
        try sys(HV_SYS_REG_CPACR_EL1, 3 << 20)
        let stackTop = kPrivVA + kOffMonCPU + (UInt64(cpuIndex) + 1) * kCtxSlot - 16
        try sys(HV_SYS_REG_SP_EL1, stackTop)
        try sys(HV_SYS_REG_TPIDR_EL1, stackTop)
        try hvCheck("set x18") { hv_vcpu_set_reg(vcpu, HV_REG_X18, kPrivVA + kOffCtx + UInt64(cpuIndex) * kCtxSlot) }
        hv_vcpu_get_vtimer_offset(vcpu, &vtimerOffset)
        try hvCheck("unmask vtimer") { hv_vcpu_set_vtimer_mask(vcpu, false) }
        ctx.pointee.apic_id = cpuIndex << 24
        ctx.pointee.ram_size = ramTop
        ctx.pointee.hybrid = options.hybrid ? 1 : 0
        ctx.pointee.x87_mode = resolvedX87Mode // 0=accurate, 1=balanced, 2=fast (contract #255)
        let environment = ProcessInfo.processInfo.environment
        ctx.pointee.profile_el1 = environment["LC_HVDBT_TALLY"] != nil || environment["VAG_HVDBT_TALLY"] != nil ? 1 : 0
        let disableResidentX87 = environment["LC_HVDBT_NO_X87_RES"] == "1" || environment["VAG_X87_RES"]?.first == "0"
        ctx.pointee.x87_res_disabled = disableResidentX87 ? 1 : 0
        ctx.pointee.profile_mmu_observations = latencyTracing || environment["LC_HVDBT_MMU_OBSERVATIONS"] == "1" ? 1 : 0
        ctx.pointee.hybrid_xp_smp = environment["LC_HVDBT_XP_SMP"] == "1" ? 1 : 0
        ctx.pointee.profile_el1_ticks = tr_profile_enabled() ? 1 : 0
        ctx.pointee.keeper_inactive_guard = (options.hybrid ? (environment["LC_HVDBT_KEEPER_INACTIVE_GUARD"] != "0") : (environment["LC_HVDBT_KEEPER_INACTIVE_GUARD"] == "1")) ? 1 : 0
        ctx.pointee.profile_shift_helpers = environment["LC_HVDBT_PROFILE_SHIFT_HELPERS"] == "1" ? 1 : 0
        if environment["VIM_HYBRID_HELPER_CENSUS"] == "1" { ctx.pointee.profile_shift_helpers = 1 }
        ctx.pointee.profile_x87_helpers = environment["VIM_HYBRID_HELPER_CENSUS"] == "1" ? 1 : 0
        ctx.pointee.pte_same64 = (options.hybrid ? (environment["LC_HVDBT_PTE_SAME64"] != "0") : (environment["LC_HVDBT_PTE_SAME64"] == "1")) ? 1 : 0
        // hugepages_disabled bitmask:
        //   bit 0 (1): disable 2 MiB L2 Block
        //   bit 1 (2): disable 64 KiB PTE_CONT (fractured large pages)
        //   bit 2 (4): disable 64 KiB PTE_CONT on 4 KiB guest PTEs (default off to avoid 16x TLBI churn; opt-in via LC_HVDBT_HP_64K_4K=1)
        //   bit 3 (8): disable zap_table batched tlbi aside1is (for exact baseline A/B)
        var hpDisabled: UInt32 = environment["LC_HVDBT_HP_64K_4K"] == "1" ? 0 : 4
        if environment["LC_HVDBT_NO_HUGEPAGES"] == "1" { hpDisabled = 15 }
        if environment["LC_HVDBT_NO_HP_2M"] == "1" { hpDisabled |= 1 }
        if environment["LC_HVDBT_NO_HP_64K"] == "1" { hpDisabled |= 6 }
        ctx.pointee.hugepages_disabled = hpDisabled
        ctx.pointee.global_mon_lock = environment["LC_HVDBT_GLOBAL_MON_LOCK"] == "1" ? 1 : 0
        ctx.pointee.nobody_home_flood_writes = options.hybrid ? 16 : 0
        ctx.pointee.opt_hot_smc = environment["LC_HVDBT_HOT_SMC"] == "1" ? 1 : 0
        // ENGINE_SHARE: the keeper rule in a test with no fallbacks, as --smp is, so that it runs with vCPUs really side by side.
        ctx.pointee.share_user = (options.hybrid && environment["LC_HVDBT_NO_SHARE"] != "1") || environment["ENGINE_SHARE"] == "1" ? 1 : 0
        ctx.pointee.clts_on_host = options.hybrid && ProcessInfo.processInfo.environment["LC_HVDBT_CLTS_TCG"] == "1" ? 1 : 0
        ctx.pointee.tsc_den = 1
        ctx.pointee.resume_mxcsr = 0x1F80
        if cpuIndex == 0 {
            let pageInfo = priv + Int(kOffPageInfo)
            let lowFrames = Int(min(options.ramBelow4G != 0 ? options.ramBelow4G : options.ramBytes, options.ramBytes) >> 12)
            memset(pageInfo, Int32(PI_RAM), lowFrames)
            if splitAbove4G { memset(pageInfo + (1 << 20), Int32(PI_RAM), Int((ramTop - (1 << 32)) >> 12)) }
        }
        ctx.pointee.df = 1
        ctx.pointee.rflags_sys = 0x202
        ctx.pointee.spsr = 1 << 29  // EL0t, C set: x86 CF clear
        ctx.pointee.model_kernel = options.kernelModel ? 1 : 0
        ctx.pointee.pool_limit = options.shadowPoolPages
        ctx.pointee.rmap_limit = UInt32(environment["LC_HVDBT_RMAP_NODES"] ?? "") ?? 0  // for tests
        ctx.pointee.cr0 = 0x8001_0033
        ctx.pointee.cr4 = (!options.hybrid && !options.kernelModel && options.tzcntLzcnt) ? 0x50620 : 0x620
        ctx.pointee.efer = 0xD01
        ctx.pointee.xcr0 = (!options.hybrid && !options.kernelModel && options.tzcntLzcnt) ? 7 : 1
        ctx.pointee.avx_cap = options.tzcntLzcnt ? 1 : 0
        ctx.pointee.dr.6 = 0xFFFF_0FF0
        ctx.pointee.dr.7 = 0x400
    }

    func enableTally(_ newTally: Tally) {
        tally = newTally
        gate.condition.lock()
        for engine in gate.engines { engine.ctx.pointee.profile_el1 = 1 }
        gate.condition.unlock()
        tr_set_timing(true)
    }

    // ---- Hyper-V Enlightenments shared block at OFF_MON_DATA + 0x81000 (16 KiB) ----
    static let hvSharedOffset = Int(kOffMonData) + 0x81000
    static let hvSharedSize = Int(HV_SHARED_SIZE)
    static let hvSharedMagic: UInt64 = HV_SHARED_MAGIC
    static let hvSharedVersion: UInt32 = UInt32(HV_SHARED_VERSION)
    static let hvCpuBaseOffset = 64
    static let hvCpuStride = 192

    public func initHyperVSharedBlock() {
        gate.hvSyncLock.lock()
        defer { gate.hvSyncLock.unlock() }
        let base = priv + Self.hvSharedOffset
        if base.load(fromByteOffset: 0, as: UInt64.self) == Self.hvSharedMagic { return }
        guard let machine else { return }
        let iface = machine.cpuid(leaf: 0x4000_0001, subleaf: 0)
        if iface.eax == 0x3123_7648 { // "Hv#1"
            let feat = machine.cpuid(leaf: 0x4000_0003, subleaf: 0)
            let enl = machine.cpuid(leaf: 0x4000_0004, subleaf: 0)
            let env = ProcessInfo.processInfo.environment
            let fastStimer = options.hybrid && env["LC_HVDBT_FAST_STIMER"] != "0" && env["LC_HVDBT_HC_HLT"] != "0"
            engine_hv_init_block(priv, true, feat.eax, feat.edx, enl.eax, enl.ebx, fastStimer)
        } else {
            engine_hv_init_block(priv, false, 0, 0, 0, 0, false)
        }
    }

    private func resetHyperVSharedState() {
        gate.hvSyncLock.lock()
        engine_hv_reset_state(priv)
        gate.hvSyncLock.unlock()
    }

    public func hyperVState() -> EngineHyperVState {
        if cpuIndex == 0 { initHyperVSharedBlock() }
        var state = EngineHyperVState()
        engine_hv_get_state(priv, cpuIndex, &state)
        return state
    }

    public func syncHyperVFromHost(_ state: EngineHyperVState, mask: UInt32) {
        if cpuIndex == 0 { initHyperVSharedBlock() }
        guard mask != 0 else { return }
        gate.hvSyncLock.lock()
        var s = state
        engine_hv_sync_from_host(priv, cpuIndex, &s, mask)
        gate.hvSyncLock.unlock()
    }

    // ---- Running ----

    /// Starts the x86 CPU at `rip`. The caller filled registers in `ctx` and page tables in RAM.
    public func run(entry rip: UInt64) throws -> RunOutcome {
        if cpuIndex == 0 { initHyperVSharedBlock() }
        ctx.pointee.req_a.0 = rip
        if let seconds = ProcessInfo.processInfo.environment["ENGINE_WATCHDOG"].flatMap(Double.init) {
            let target = vcpu
            Thread.detachNewThread { [weak self] in
                Thread.sleep(forTimeInterval: seconds)
                self?.watchdogFired = true
                var v = target
                hv_vcpus_exit(&v, 1)
            }
        }
        try hvCheck("set pc") { hv_vcpu_set_reg(vcpu, HV_REG_PC, engine_sym_mon_init) }
        try hvCheck("set cpsr") { hv_vcpu_set_reg(vcpu, HV_REG_CPSR, 0x3C5) }
        return try runLoop()
    }

    // For the tally: ticks inside hv_vcpu_run, and per host call their number and the ticks from the exit to the end of handling.
    var ticksInVCPU: UInt64 = 0
    var pcAtKick: UInt64 = 0
    var lrAtKick: UInt64 = 0
    var hostCallCount = [UInt64](repeating: 0, count: 32)
    var hostCallTicks = [UInt64](repeating: 0, count: 32)

    // For the tally: how much of a translation is waiting for another vCPU's.
    var translatorWaits: UInt64 = 0
    var translatorWaitTicks: UInt64 = 0
    var invalidations: UInt64 = 0, invalidationWaitTicks: UInt64 = 0, invalidationTicks: UInt64 = 0 // HC_VIEW_INVALIDATE_VA, for the tally
    var translatorBusyReplies: UInt64 = 0
    /// Waits for the translator like lockTranslator, but gives up, returning false, once this vCPU has an interrupt
    /// due: QEMU's line, a posted vector, or the APIC timer. Blocks on the lock's condvar so `unlock()` wakes it
    /// immediately while periodic wakeups still let pending interrupts preempt long contention bursts.
    private func lockTranslatorUnlessInterrupt() -> Bool {
        if translatorLock.tryLock() { return true }
        let start = mach_absolute_time()
        defer { translatorWaits &+= 1; translatorWaitTicks &+= mach_absolute_time() &- start }
        return translatorLock.lockUnless(timeoutNanos: 100_000) {
            engine_ctx_irq_due(ctx, mach_absolute_time() &- vtimerOffset)
        }
    }

    private func lockTranslator() {
        if translatorLock.tryLock() { return }
        let start = mach_absolute_time()
        translatorLock.lock()
        translatorWaits &+= 1
        translatorWaitTicks &+= mach_absolute_time() &- start
    }

    private func runLoop() throws -> RunOutcome {
        gate.enter()
        defer { gate.leave() }
        while true {
            // The hypervisor forgets a pending interrupt at each exit, so the line is held here until the monitor takes it.
            // hv_vcpus_exit does not latch a kick received between calls to hv_vcpu_run.
            if engine_ctx_take_host_kick(ctx) { irqLine = true }
            if irqLine { hv_vcpu_set_pending_interrupt(vcpu, HV_INTERRUPT_TYPE_IRQ, true) }
            inVCPURun = true
            let entered = mach_absolute_time()
            let r = hv_vcpu_run(vcpu)
            let left = mach_absolute_time()
            ticksInVCPU &+= left &- entered
            inVCPURun = false
            if r != HV_SUCCESS { throw EngineError.hypervisor("hv_vcpu_run", r) }
            if ctx.pointee.irq_ack_gen != lastIrqAckGen {
                lastIrqAckGen = ctx.pointee.irq_ack_gen
                irqLine = false
            }
            exitCount += 1
            switch vcpuExit.pointee.reason {
            case HV_EXIT_REASON_EXCEPTION:
                let syndrome = vcpuExit.pointee.exception.syndrome
                let ec = syndrome >> 26
                // Another vCPU's unmapDirect took this memory while this one's shadows still lead there. The kick path's IRQ drops them.
                if ec == 0x24, ctx.pointee.direct_flush != 0 {
                    irqLine = true
                    continue
                }
                if ec != 0x16 {
                    var pc: UInt64 = 0
                    hv_vcpu_get_reg(vcpu, HV_REG_PC, &pc)
                    throw EngineError.stop(
                        "unexpected exit: syndrome \(hex(syndrome)) pc \(hex(pc)) va \(hex(vcpuExit.pointee.exception.virtual_address))")
                }
                var code: UInt64 = 0
                hv_vcpu_get_reg(vcpu, HV_REG_X0, &code)
                if trace > 0 {
                    trace -= 1
                    FileHandle.standardError.write(
                        Data(
                            "hc \(code) a0 \(hex(ctx.pointee.req_a.0)) a1 \(hex(ctx.pointee.req_a.1)) a2 \(hex(ctx.pointee.req_a.2)) elr \(hex(ctx.pointee.elr)) esr \(hex(ctx.pointee.esr))\n"
                                .utf8))
                }
                lastHostCall = Int(code)
                let observed = latencyTracing ? (translatorWaitTicks, ctx.pointee.req_a.1,
                    ctx.pointee.req_a.2, ctx.pointee.view, ctx.pointee.cpl) : (0, 0, 0, 0, 0)
                let outcome = try hostCall(Int(code))
                let completed = mach_absolute_time()
                if code < 32 {
                    hostCallCount[Int(code)] &+= 1
                    hostCallTicks[Int(code)] &+= completed &- left
                }
                if latencyTracing {
                    recordLatency(kind: UInt32(ENGINE_LATENCY_HOST_CALL), code: UInt32(truncatingIfNeeded: code),
                                  start: left, end: completed, wait: translatorWaitTicks &- observed.0,
                                  detail0: observed.1, detail1: observed.2, view: observed.3, cpl: observed.4)
                }
                if let outcome { return outcome }
            case HV_EXIT_REASON_CANCELED:
                if tr_profile_enabled() && tr_profile_flag_take(profPending) {
                    var pc: UInt64 = 0, cpsr: UInt64 = 0, elr: UInt64 = 0, lr: UInt64 = 0
                    hv_vcpu_get_reg(vcpu, HV_REG_PC, &pc)
                    hv_vcpu_get_reg(vcpu, HV_REG_CPSR, &cpsr)
                    let el = UInt16((cpsr >> 2) & 3)
                    if el != 0 {
                        hv_vcpu_get_sys_reg(vcpu, HV_SYS_REG_ELR_EL1, &elr)
                        hv_vcpu_get_reg(vcpu, HV_REG_LR, &lr)
                    }
                    var s = TrProfSample(pc: pc, elr: elr, lr: lr, cr3: ctx.pointee.cr3,
                                         cpu: cpuIndex, el: el, cpl: UInt16(truncatingIfNeeded: ctx.pointee.cpl))
                    tr_profile_record_sample(&s)
                    let fc = firstContext.pointee
                    let ifOpen = (ctx.pointee.rflags_sys & 0x200) != 0
                    let hasHostIrq = options.hybrid && (machine?.hasInterruptWaiting() ?? false) && ifOpen
                    let otherWork = hasHostIrq || ctx.pointee.stop_requested != 0 || ctx.pointee.direct_flush != 0
                        || (ctx.pointee.irq_pending != 0 && ifOpen)
                        || fc.note_head != fc.note_tail || fc.note_overflow != 0
                    if !otherWork && !watchdogFired { continue }
                }
                if watchdogFired {
                    var pc: UInt64 = 0
                    var elr: UInt64 = 0
                    var esr: UInt64 = 0
                    var far: UInt64 = 0
                    hv_vcpu_get_reg(vcpu, HV_REG_PC, &pc)
                    hv_vcpu_get_sys_reg(vcpu, HV_SYS_REG_ELR_EL1, &elr)
                    hv_vcpu_get_sys_reg(vcpu, HV_SYS_REG_ESR_EL1, &esr)
                    hv_vcpu_get_sys_reg(vcpu, HV_SYS_REG_FAR_EL1, &far)
                    let regs = withUnsafeBytes(of: &ctx.pointee.x) { Array($0.bindMemory(to: UInt64.self)) }
                    var ctl: UInt64 = 0
                    var cval: UInt64 = 0
                    hv_vcpu_get_sys_reg(vcpu, HV_SYS_REG_CNTV_CTL_EL0, &ctl)
                    hv_vcpu_get_sys_reg(vcpu, HV_SYS_REG_CNTV_CVAL_EL0, &cval)
                    FileHandle.standardError.write(
                        Data(
                            "vtimer ctl \(ctl) cval \(hex(cval)) deadline \(hex(ctx.pointee.apic_deadline_cnt)) now \(hex(mach_absolute_time() &- vtimerOffset)) lvt \(hex(UInt64(ctx.pointee.apic_lvt_timer))) vtexits \(vtimerExits) masked \(vtimerMasked) irqs \(ctx.pointee.stat_irq) apictimer \(ctx.pointee.stat_apic_timer) rf \(hex(ctx.pointee.rflags_sys))\n"
                                .utf8))
                    throw EngineError.stop(
                        "watchdog: pc \(hex(pc)) elr \(hex(elr)) esr \(hex(esr)) far \(hex(far)) exits \(exitCount) "
                            + "ctx.elr \(hex(ctx.pointee.elr)) x16 \(hex(regs[16])) x30 \(hex(regs[30]))")
                }
                // A kick means a device interrupt, a posted vector or a stop request: the monitor sorts out which.
                if tally != nil {
                    hv_vcpu_get_reg(vcpu, HV_REG_PC, &pcAtKick)  // the only live view of a vCPU that stays in the monitor, for the stall report
                    hv_vcpu_get_reg(vcpu, HV_REG_LR, &lrAtKick)
                }
                if options.hybrid {
                    if ctx.pointee.apic_enabled != 0 {
                        irqLine = true
                        continue
                    }
                    let hasFastIpi = engine_ctx_has_fast_ipi(ctx)
                    let line = machine?.hasInterruptWaiting() ?? false
                    engine_ctx_set_irq_line(ctx, line)
                    let ifOpen = (ctx.pointee.rflags_sys & 0x200) != 0
                    let fc = firstContext.pointee
                    if ((line || hasFastIpi) && ifOpen) || ctx.pointee.stop_requested != 0 || ctx.pointee.direct_flush != 0 ||
                        (ctx.pointee.irq_pending != 0 && ifOpen) ||
                        fc.note_head != fc.note_tail || fc.note_overflow != 0 {
                        irqLine = true
                    }
                    continue
                }
                irqLine = true
                continue
            case HV_EXIT_REASON_VTIMER_ACTIVATED:
                if options.hybrid && ctx.pointee.apic_enabled != 0 {
                    vtimerExits += 1
                    _ = machine?.qosSample(hltEnter: false, hltExit: false)
                    // Hybrid in-VM APIC + EL1 Hyper-V STIMER (direct & SynIC message modes):
                    // deliver expired APIC timer directly here, and enter mon_irq whenever an
                    // EL1 STIMER is due (mon_irq runs hv_stimer_check() and rearms
                    // CNTV_CVAL_EL0 cleanly with zero HC_IRQ round-trip and zero BQL).
                    let now = mach_absolute_time() &- vtimerOffset
                    let deadline = ctx.pointee.apic_deadline_cnt
                    let lvt = ctx.pointee.apic_lvt_timer
                    let masked = (lvt & 0x10000) != 0
                    var fired = false
                    var nextApic: UInt64 = 0
                    if deadline != 0 && now >= deadline {
                        if !masked {
                            engine_ctx_post_vector(ctx, UInt8(truncatingIfNeeded: lvt), false)
                            fired = true
                        }
                        ctx.pointee.stat_apic_timer &+= 1
                        if ((lvt >> 17) & 3) == 1 && ctx.pointee.apic_tmict != 0 {
                            let ticks = UInt64(ctx.pointee.apic_tmict) << UInt64(ctx.pointee.apic_timer_shift)
                            let period = (ticks * 3 / 125) | 1
                            var next = deadline &+ period
                            if next <= now { next = now &+ period }
                            ctx.pointee.apic_timer_start_cnt = next &- period
                            ctx.pointee.apic_deadline_cnt = next
                            if !masked { nextApic = next }
                        } else {
                            ctx.pointee.apic_deadline_cnt = 0
                        }
                    } else if deadline != 0 && !masked {
                        nextApic = deadline
                    }
                    let stimerDl = ctx.pointee.hv_stimer_deadline_cnt
                    if stimerDl != 0 && now >= stimerDl {
                        hv_vcpu_set_sys_reg(vcpu, HV_SYS_REG_CNTV_CTL_EL0, 2)
                        fired = true
                    } else {
                        let best: UInt64
                        if nextApic != 0 && stimerDl != 0 {
                            best = min(nextApic, stimerDl)
                        } else {
                            best = nextApic != 0 ? nextApic : stimerDl
                        }
                        if best != 0 {
                            hv_vcpu_set_sys_reg(vcpu, HV_SYS_REG_CNTV_CVAL_EL0, best)
                            hv_vcpu_set_sys_reg(vcpu, HV_SYS_REG_CNTV_CTL_EL0, 1)
                        } else {
                            hv_vcpu_set_sys_reg(vcpu, HV_SYS_REG_CNTV_CTL_EL0, 2)
                        }
                    }
                    hv_vcpu_set_vtimer_mask(vcpu, false)
                    vtimerMasked = false
                    if fired { irqLine = true }
                    _ = machine?.qosSample(hltEnter: false, hltExit: false)
                    continue
                }
                // The APIC or Hyper-V direct STIMER compare fired. The monitor rearms it during the IRQ it now takes, then HC_IRQ unmasks.
                hv_vcpu_set_vtimer_mask(vcpu, true)
                vtimerMasked = true
                vtimerExits += 1
                if options.hybrid {
                    // Lockless QoS sample (0 BQL when no QEMU POLL/OTHER_INTERRUPTS) so busy 1T/8T vCPUs promote on STIMER ticks.
                    // Keep hasInterruptWaiting() until hvdbt.c wires EngineMachineOps.qos_sample.
                    _ = machine?.hasInterruptWaiting()
                    _ = machine?.qosSample(hltEnter: false, hltExit: false)
                }
                irqLine = true
                continue
            default:
                throw EngineError.stop("unexpected exit reason \(vcpuExit.pointee.reason)")
            }
        }
    }

    public func stats() -> String {
        let t = tr_stats()
        var line =
            "exits \(exitCount) blocks \(t.blocks) x86-insns \(t.insns) arm-words \(t.words) "
            + "stack \(ctx.pointee.stat_stack_deepest) cache-resets \(t.cache_resets) invalidated \(t.invalidated) fills \(ctx.pointee.stat_fills) dirty \(ctx.pointee.stat_dirty) "
            + "smc \(ctx.pointee.stat_smc) pfs \(ctx.pointee.stat_pf_delivered) pt-writes \(ctx.pointee.stat_pt_writes) "
            + "steps \(ctx.pointee.stat_steps) irqs \(ctx.pointee.stat_irq) view-evictions \(ctx.pointee.stat_view_evictions) unshadowed \(ctx.pointee.stat_pt_unshadow) pool-reclaims \(ctx.pointee.stat_pool_reclaim) rmap-reclaims \(ctx.pointee.stat_rmap_reclaim)"
        if t.insns > 0 { line += String(format: " words/insn %.2f", Double(t.words) / Double(t.insns)) }
        line += "\nlookup tails (global translator, not per-vCPU): calls \(t.call_tails) jumps \(t.jump_tails)"
        if t.invalidation_membership_enabled != 0 {
            line += "\nmembership (global translator, not per-vCPU): enabled \(t.invalidation_membership_enabled) reliable \(t.invalidation_membership_reliable) bytes \(t.invalidation_membership_bytes) "
                + "inserts \(t.invalidation_membership_inserts) visits \(t.invalidation_membership_view_visits) stales \(t.invalidation_membership_stale_visits) removals \(t.invalidation_membership_removals) "
                + "trackFailures \(t.invalidation_membership_tracking_failures) fullScans \(t.invalidation_membership_full_scans)"
        }
        if ctx.pointee.keeper_inactive_guard != 0 {
            line += "\nkeeper inactive guard (this vCPU): enabled \(ctx.pointee.keeper_inactive_guard) "
                + "suppressed \(ctx.pointee.stat_keeper_inactive_suppressed) thresholdFallbacks \(ctx.pointee.stat_keeper_inactive_threshold_fallbacks) "
                + "sharedDirs \(firstContext.pointee.shared_dir_count)"
        }
        line += "\nshared dead hints (global translator; repeated, do not sum): enabled \(t.retain_shared_dead_enabled) "
            + "retained \(t.shared_dead_retained_hints) cleared \(t.shared_dead_cleared_hints)"
        line += "\ncompile inputs (inert global census; repeated, do not sum): requested \(t.compile_inputs_enabled) "
            + "available \(t.compile_inputs_available) bytes \(t.compile_inputs_bytes) attempts \(t.compile_inputs_attempts) "
            + "admitted \(t.compile_inputs_admitted) exact \(t.compile_inputs_exact) evictions \(t.compile_inputs_evictions)"
        line += "\npage REP: enabled \(t.page_rep_enabled) (global configuration; repeated), "
            + "this vCPU committed prefixes \(ctx.pointee.stat_rep_page_prefixes) bytes \(ctx.pointee.stat_rep_page_bytes)"
        return line
    }

    private func hostCall(_ code: Int) throws -> RunOutcome? {
        if code == Int(HC_TRANSLATE) || code == Int(HC_BOUNDARY) || code == Int(HC_HLT) {
            checkHotReloadBackend()
        }
        let c = ctx
        // The translator's tables are one set for the VM. Taken here, in the slow path of a host exit that costs far more.
        let isTranslate = code == Int(HC_TRANSLATE)
        let invalidating = code == Int(HC_VIEW_INVALIDATE_VA) || code == Int(HC_VIEW_INVALIDATE_BATCH)
        let translating = isTranslate || code == Int(HC_SMC) || invalidating || code == Int(HC_VIEW_FORGET) || code == Int(HC_VIEW_DROP) || code == Int(HC_CALL_TAIL)
        var cacheWasReset = false
        var lockHeld = false
        let single = isTranslate && (c.pointee.req_a.4 & 1) != 0
        let interruptible = isTranslate && (c.pointee.req_a.4 & 2) != 0
        let parFastTranslate = isTranslate && severalVCPUs && !single && tr_par_enabled()
        // Once a translation has prepared per-thread state, always finish
        // committing it. Interruptible waits are safe before that point.
        func acquireForTranslation() -> Bool {
            if !interruptible {
                lockTranslator()
                return true
            }
            if lockTranslatorUnlessInterrupt() { return true }
            c.pointee.req_r = (0, 0, 0, UInt64(TR_BUSY))
            translatorBusyReplies &+= 1
            return false
        }
        if isTranslate && severalVCPUs && !parFastTranslate {
            guard acquireForTranslation() else { return nil }
            lockHeld = true
            while tr_needs_flush() {
                lockHeld = false
                translatorLock.unlock()
                resetCodeCacheWithOthersOut()
                cacheWasReset = true
                lockTranslator()
                lockHeld = true
            }
        } else if translating && !parFastTranslate {
            let start = invalidating ? mach_absolute_time() : 0
            lockTranslator()
            lockHeld = true
            if start != 0 { invalidationWaitTicks &+= mach_absolute_time() &- start }
        }
        defer { if lockHeld { translatorLock.unlock() } }
        switch code {
        case Int(HC_TRANSLATE):
            let view = Int32(c.pointee.req_a.0)
            let rip = c.pointee.req_a.1
            let site = c.pointee.req_a.2
            let kind = Int32(c.pointee.req_a.3)
            let cr3 = c.pointee.req_a.5
            let cpl = Int32(c.pointee.cpl)
            let compat = c.pointee.compat != 0
            var walkMode: UInt32 = 0
            if (c.pointee.efer & (1 << 10)) == 0 { walkMode |= UInt32(TR_WALK_LEGACY32) }
            if (c.pointee.cr4 & (1 << 5)) != 0 { walkMode |= UInt32(TR_WALK_PAE) }
            if (c.pointee.cr4 & (1 << 4)) != 0 { walkMode |= UInt32(TR_WALK_PSE) }
            if (c.pointee.efer & (1 << 11)) != 0 { walkMode |= UInt32(TR_WALK_NXE) }
            if (c.pointee.cr0 & 0xC) != 0 { walkMode |= UInt32(TR_WALK_FP_TRAP) }
            if options.tzcntLzcnt && (c.pointee.cr4 & (1 << 18)) != 0 && (c.pointee.xcr0 & 6) == 6 {
                walkMode |= UInt32(TR_WALK_AVX)
            }
            tr_set_walk_mode(walkMode)
            tr_set_caller_ctx(c)
            let coldBefore = tally != nil ? tr_stats().blocks : 0
            var result = TrResult()
            var needPost = false
            if parFastTranslate {
                var parRetries = 0
                while true {
                    let flushGen = gate.flushGeneration
                    var r = TrResult()
                    // 1-lock parallel fast path: probe lock-free and prepare (AOT or decode+DAG+emit) BEFORE taking translatorLock!
                    let prepared = tr_translate_try_prepare_unlocked(view, cr3, cpl, compat, rip)
                    if prepared {
                        lockTranslator()
                    } else if !acquireForTranslation() {
                        return nil
                    }
                    lockHeld = true
                    if !prepared {
                        // Fast hit, dead-block reuse, unprotected frame, or cache-full: resolve under single lock!
                        while tr_needs_flush() {
                            lockHeld = false
                            translatorLock.unlock()
                            resetCodeCacheWithOthersOut()
                            cacheWasReset = true
                            lockTranslator()
                            lockHeld = true
                        }
                        if tr_translate_fast(view, cr3, cpl, compat, rip, false, &r) {
                            if r.needs_flush {
                                let isSharedPart = (UInt32(bitPattern: r.key) & 0x4000_0000) != 0
                                lockHeld = false
                                translatorLock.unlock()
                                resetCodeCacheWithOthersOut(afterGeneration: flushGen, forceAll: isSharedPart, forcePrivate: !isSharedPart)
                                cacheWasReset = true
                                continue
                            }
                            result = r
                            break
                        }
                        // Rare hint mismatch: unlock, prepare, and relock to commit.
                        lockHeld = false
                        translatorLock.unlock()
                        tr_translate_prepare()
                        lockTranslator()
                        lockHeld = true
                    }
                    let commitStatus = tr_translate_commit(&r)
                    if commitStatus < 0 {
                        let isSharedPart = (UInt32(bitPattern: r.key) & 0x4000_0000) != 0
                        lockHeld = false
                        translatorLock.unlock()
                        resetCodeCacheWithOthersOut(afterGeneration: flushGen, forceAll: isSharedPart, forcePrivate: !isSharedPart)
                        cacheWasReset = true
                        continue
                    }
                    if commitStatus == 0 {
                        parRetries += 1
                        if parRetries <= 2 {
                            lockHeld = false
                            translatorLock.unlock()
                            continue
                        }
                        let sr = tr_translate(view, cr3, cpl, compat, rip, false)
                        if sr.needs_flush {
                            let isSharedPart = (UInt32(bitPattern: sr.key) & 0x4000_0000) != 0
                            lockHeld = false
                            translatorLock.unlock()
                            resetCodeCacheWithOthersOut(afterGeneration: flushGen, forceAll: isSharedPart, forcePrivate: !isSharedPart)
                            cacheWasReset = true
                            continue
                        }
                        result = sr
                        break
                    }
                    result = r
                    needPost = true
                    break
                }
            } else {
                while true {
                    let flushGen = gate.flushGeneration
                    let r = tr_translate(view, cr3, cpl, compat, rip, single)
                    if r.needs_flush && severalVCPUs {
                        let isSharedPart = (UInt32(bitPattern: r.key) & 0x4000_0000) != 0
                        lockHeld = false
                        translatorLock.unlock()
                        resetCodeCacheWithOthersOut(afterGeneration: flushGen, forceAll: isSharedPart, forcePrivate: !isSharedPart)
                        cacheWasReset = true
                        lockTranslator()
                        lockHeld = true
                        continue
                    }
                    result = r
                    break
                }
            }
            if let tally, c.pointee.cpl == 3, (c.pointee.efer & (1 << 10)) != 0, tr_stats().blocks != coldBefore { tally.coldUserBlock(rip: rip, cr3: cr3) }
            if result.fetch_fault_va != 0 {
                c.pointee.req_r = (0, result.fetch_fault_va &+ 1, 0, 0)
                if needPost { lockHeld = false; translatorLock.unlock(); tr_translate_post() }
                return nil
            }
            if result.unprotected != 0 {
                c.pointee.req_r.0 = 0
                c.pointee.req_r.1 = 0
                c.pointee.req_r.2 = (result.unprotected - 1) | 1
                c.pointee.req_r.3 = 0
                if needPost { lockHeld = false; translatorLock.unlock(); tr_translate_post() }
                return nil
            }
            c.pointee.req_r.0 = result.arm
            c.pointee.req_r.1 = result.frames.1 == ~0 ? 0 : result.page1
            c.pointee.req_r.2 = result.frames.0 == ~0 ? 0 : result.frames.0 | 1
            c.pointee.req_r.3 = result.frames.1 == ~0 ? 0 : result.frames.1 | 1
            if !single {
                if kind == SVC_LOOKUP_MISS {
                    // Only the source site went away on a flush. The new target can be looked up.
                    tr_hash_insert(view, rip, result.arm)
                } else if !result.flushed && site != 0 {
                    if !cacheWasReset { tr_link(site, kind, result.arm, result.key, rip) } // or the site is in the old cache
                    tr_hash_insert(view, rip, result.arm) // so the next site with this target links in the monitor
                }
            }
            if needPost {
                lockHeld = false
                translatorLock.unlock()
                tr_translate_post()
            } else if lockHeld {
                lockHeld = false
                translatorLock.unlock()
            }
            if options.hybrid {
                _ = machine?.qosSample(hltEnter: false, hltExit: false)
            }
        case Int(HC_SMC):
            _ = tr_invalidate_frame_ex(c.pointee.req_a.0, UInt32(c.pointee.req_a.1), UInt32(c.pointee.req_a.2), UInt32(c.pointee.req_a.3))
        case Int(HC_VIEW_INVALIDATE_VA):
            let start = mach_absolute_time()
            defer { invalidations &+= 1; invalidationTicks &+= mach_absolute_time() &- start }
            _ = tr_invalidate_view_va(Int32(c.pointee.req_a.0), c.pointee.req_a.1, UInt32(c.pointee.req_a.2), c.pointee.req_a.3 != 0, c.pointee.req_a.4 != 0)
        case Int(HC_VIEW_INVALIDATE_BATCH):
            let start = mach_absolute_time()
            let count = min(c.pointee.inv_count, UInt32(INV_BATCH_MAX))
            defer { invalidations &+= UInt64(count); invalidationTicks &+= mach_absolute_time() &- start }
            if count > 0 {
                withUnsafePointer(to: &c.pointee.inv_va) { vaPtr in
                    withUnsafePointer(to: &c.pointee.inv_meta) { metaPtr in
                        vaPtr.withMemoryRebound(to: UInt64.self, capacity: Int(INV_BATCH_MAX)) { vas in
                            metaPtr.withMemoryRebound(to: UInt64.self, capacity: Int(INV_BATCH_MAX)) { metas in
                                _ = tr_invalidate_view_va_batch(vas, metas, count)
                            }
                        }
                    }
                }
            }
            c.pointee.inv_count = 0
        case Int(HC_YIELD):
            let waitTicks = c.pointee.req_a.1
            if waitTicks > 5 * 24_000_000 && (waitTicks % (5 * 24_000_000)) < 500_000 {
                let owner = Int(c.pointee.req_a.0)
                let site = c.pointee.req_a.2
                let ownerCtx = (priv + Int(kOffCtx + UInt64(owner) * kCtxSlot)).assumingMemoryBound(to: EngineCtx.self).pointee
                let msg = "[hvdbt-monlock-stall] vCPU \(cpuIndex) waited \(waitTicks / 24_000_000)s for owner vCPU \(owner) lock_site=\(site) owner.elr=\(hex(ownerCtx.elr)) owner.esr=\(hex(ownerCtx.esr)) owner.far=\(hex(ownerCtx.far)) owner.cr3=\(hex(ownerCtx.cr3)) owner.cpl=\(ownerCtx.cpl)\n"
                _ = msg.withCString { fputs($0, stderr) }
            }
            sched_yield()
        case Int(HC_PARK):
            gate.leave()
            gate.enter()
        case Int(HC_CALL_TAIL):
            if !tr_needs_flush() { tr_lookup_tail(c.pointee.req_a.0, c.pointee.req_a.1) }
        case Int(HC_VM3D_HWVSYNC):
            var walkMode: UInt32 = 0
            if (c.pointee.efer & (1 << 10)) == 0 { walkMode |= UInt32(TR_WALK_LEGACY32) }
            if (c.pointee.cr4 & (1 << 5)) != 0 { walkMode |= UInt32(TR_WALK_PAE) }
            if (c.pointee.cr4 & (1 << 4)) != 0 { walkMode |= UInt32(TR_WALK_PSE) }
            if (c.pointee.efer & (1 << 11)) != 0 { walkMode |= UInt32(TR_WALK_NXE) }
            if (c.pointee.cr0 & 0xC) != 0 { walkMode |= UInt32(TR_WALK_FP_TRAP) }
            if options.tzcntLzcnt && (c.pointee.cr4 & (1 << 18)) != 0 && (c.pointee.xcr0 & 6) == 6 {
                walkMode |= UInt32(TR_WALK_AVX)
            }
            tr_set_walk_mode(walkMode)
            tr_vm3d_hwvsync_eval_host(c, c.pointee.req_a.1, c.pointee.req_a.5)
        case Int(HC_VIEW_FORGET):
            tr_view_forget(Int32(c.pointee.req_a.0))
        case Int(HC_VIEW_DROP):
            tr_view_drop(Int32(c.pointee.req_a.0))
        case Int(HC_SYSCALL):
            guard let machine else { throw EngineError.stop("syscall with no machine attached") }
            try machine.syscall(c, engine: self)
            if let code = exitCode { return .exited(code: code) }
        case Int(HC_MMIO):
            guard let machine else { throw EngineError.stop("device access with no machine attached") }
            tally?.mmio(c.pointee.req_a.0)
            if c.pointee.req_a.4 != 0 {
                tally?.mmioSample(rip: c.pointee.req_a.4, gpa: c.pointee.req_a.0, size: c.pointee.req_a.1, write: c.pointee.req_a.2 != 0)
            }
            // Release only the stage-2 barrier across BQL-taking MMIO so paths like
            // virtio_gpu_reset() (qemu_cond_wait_bql) cannot AB-BA deadlock against qemu_main
            // calling remapDirect(), while keeping the code-cache barrier held because EL1
            // returns directly to this translated block's mid-block `elr`.
            gate.leaveStage2()
            defer { gate.enterStage2() }
            if c.pointee.req_a.2 != 0 {
                machine.mmioWrite(address: c.pointee.req_a.0, size: Int(c.pointee.req_a.1), value: c.pointee.req_a.3)
            } else {
                c.pointee.req_r.0 = machine.mmioRead(address: c.pointee.req_a.0, size: Int(c.pointee.req_a.1))
            }
        case Int(HC_PORT):
            guard let machine else { throw EngineError.stop("port access with no machine attached") }
            tally?.port(UInt16(truncatingIfNeeded: c.pointee.req_a.0))
            portCount += 1
            gate.leaveStage2()
            defer { gate.enterStage2() }
            if c.pointee.req_a.2 != 0 {
                machine.portWrite(
                    port: UInt16(truncatingIfNeeded: c.pointee.req_a.0), size: Int(c.pointee.req_a.1),
                    value: UInt32(truncatingIfNeeded: c.pointee.req_a.3))
            } else {
                c.pointee.req_r.0 = UInt64(
                    machine.portRead(port: UInt16(truncatingIfNeeded: c.pointee.req_a.0), size: Int(c.pointee.req_a.1)))
            }
            if requestStop { return .exited(code: exitCode ?? 0) }
        case Int(HC_RDMSR):
            let msr = UInt32(truncatingIfNeeded: c.pointee.req_a.0)
            tally?.rdmsr(msr)
            let v = machine?.readMSR(msr)
            c.pointee.req_r.0 = v ?? 0
            c.pointee.req_r.1 = v == nil ? 1 : 0
        case Int(HC_WRMSR):
            let msr = UInt32(truncatingIfNeeded: c.pointee.req_a.0)
            tally?.wrmsr(msr)
            let ok = machine?.writeMSR(msr, value: c.pointee.req_a.1) ?? false
            c.pointee.req_r.1 = ok ? 0 : 1
        case Int(HC_CPUID):
            let leaf = UInt32(truncatingIfNeeded: c.pointee.req_a.0)
            let subleaf = UInt32(truncatingIfNeeded: c.pointee.req_a.1)
            let v =
                machine?.cpuidEx(
                    leaf: leaf,
                    subleaf: subleaf,
                    argsVA: c.pointee.req_a.2,
                    cr3: c.pointee.cr3,
                    cr0: c.pointee.cr0,
                    cr4: c.pointee.cr4,
                    efer: c.pointee.efer,
                    xcr0: c.pointee.xcr0,
                    cpl: c.pointee.cpl) ?? (0, 0, 0, 0)
            c.pointee.req_r = (UInt64(v.0), UInt64(v.1), UInt64(v.2), UInt64(v.3))
        case Int(HC_HLT):
            if options.hybrid && c.pointee.apic_enabled != 0 {
                // In-engine HLT sleep with zero BQL, zero TCG fallback, and microsecond wakeup on MSI, IPI, timer, or boundary stop.
                let deadlineCnt = c.pointee.req_a.1
                var qosCapNanos = machine?.qosSample(hltEnter: true, hltExit: false) ?? 0
                gate.leave()
                engine_burst_halt()
                hltCond.lock()
                while !hltWoken && !engine_ctx_stop_requested(c) {
                    let now = mach_absolute_time() &- vtimerOffset
                    if engine_ctx_irq_due(c, now) { break }
                    var waitNanos: UInt64 = 0
                    var hasDeadline = false
                    if deadlineCnt != 0 {
                        if now >= deadlineCnt { break }
                        let deltaTicks = min(deadlineCnt &- now, 24_000_000 * 60)
                        waitNanos = deltaTicks * 125 / 3
                        hasDeadline = true
                    }
                    if qosCapNanos != 0 && (!hasDeadline || qosCapNanos < waitNanos) {
                        let timedOut = !hltCond.wait(until: Date(timeIntervalSinceNow: Double(qosCapNanos) / 1e9))
                        if timedOut {
                            hltCond.unlock()
                            qosCapNanos = machine?.qosSample(hltEnter: true, hltExit: false) ?? 0
                            hltCond.lock()
                            continue
                        }
                    } else if hasDeadline {
                        if !hltCond.wait(until: Date(timeIntervalSinceNow: Double(waitNanos) / 1e9)) { break }
                    } else {
                        hltCond.wait()
                    }
                }
                hltWoken = false
                hltCond.unlock()
                engine_burst_resume()
                gate.enter()
                _ = machine?.qosSample(hltEnter: false, hltExit: true)
                c.pointee.req_r.0 = ~0
                c.pointee.req_r.1 = 0
                return nil
            }
            guard let machine else { throw EngineError.stop("hlt with no machine attached") }
            if options.hybrid {
                var deadlineNanos: UInt64 = 0
                if c.pointee.req_a.1 != 0 {
                    let now = mach_absolute_time() &- vtimerOffset
                    deadlineNanos = c.pointee.req_a.1 > now ? (c.pointee.req_a.1 - now) * 125 / 3 : 1
                }
                let qosCapNanos = machine.qosSample(hltEnter: true, hltExit: false)
                if qosCapNanos != 0 && (deadlineNanos == 0 || qosCapNanos < deadlineNanos) {
                    deadlineNanos = qosCapNanos
                }
                gate.leave()
                engine_burst_halt()
                let wake = machine.waitForInterrupt(deadlineNanos: deadlineNanos)
                engine_burst_resume()
                gate.enter()
                _ = machine.qosSample(hltEnter: false, hltExit: true)
                // Monitor exit_check runs immediately after SVC_HLT; clear stale virtual IRQ latch.
                irqLine = false
                if vtimerMasked {
                    vtimerMasked = false
                    hv_vcpu_set_vtimer_mask(vcpu, false)
                }
                if !wake {
                    c.pointee.req_r.0 = ~0
                    c.pointee.req_r.1 = 1
                    return nil
                }
                if machine.shouldStopRun || c.pointee.stop_requested != 0 {
                    c.pointee.stop_requested = 0
                    boundaryRIP = c.pointee.req_a.2
                    c.pointee.req_r.1 = 2
                    tally?.boundary(rip: boundaryRIP, cpl: c.pointee.cpl, cr3: c.pointee.cr3)
                    return .boundary(rip: boundaryRIP)
                }
                c.pointee.req_r.0 = ~0
                c.pointee.req_r.1 = 0
                if c.pointee.irq_line != 0 && !engine_ctx_has_fast_ipi(c) {
                    engine_ctx_set_irq_line(c, false)
                    let line = machine.hasInterruptWaiting()
                    if line { engine_ctx_set_irq_line(c, true) }
                    if machine.shouldStopRun || c.pointee.stop_requested != 0 {
                        c.pointee.stop_requested = 0
                        boundaryRIP = c.pointee.req_a.2
                        c.pointee.req_r.1 = 2
                        tally?.boundary(rip: boundaryRIP, cpl: c.pointee.cpl, cr3: c.pointee.cr3)
                        return .boundary(rip: boundaryRIP)
                    }
                    if line && c.pointee.irq_pending == 0 && (c.pointee.rflags_sys & 0x200) != 0 {
                        if let vector = machine.acknowledgeInterrupt() {
                            c.pointee.req_r.0 = UInt64(vector)
                        }
                        engine_ctx_set_irq_line(c, false)
                        if machine.hasInterruptWaiting() { engine_ctx_set_irq_line(c, true) }
                    }
                }
                return nil
            }
            // The APIC deadline arrives in guest counter ticks. It stays in the virtual counter's terms, which track the host's.
            var deadlineNanos: UInt64 = 0
            if c.pointee.req_a.1 != 0 {
                let now = mach_absolute_time() &- vtimerOffset
                deadlineNanos = c.pointee.req_a.1 > now ? (c.pointee.req_a.1 - now) * 125 / 3 : 1
            }
            // Asleep it holds nothing in the code cache: it resumes through translate_here. A code cache reset or remapDirect need not wait for this vCPU's next interrupt.
            gate.leave()
            engine_burst_halt()
            let wake = machine.waitForInterrupt(deadlineNanos: deadlineNanos)
            engine_burst_resume()
            gate.enter()
            // With IF clear, the monitor can keep sleeping in the HLT host-call
            // loop without reaching HC_BOUNDARY. HLT has already completed here.
            if !options.hybrid && machine.shouldStopRun { return .halted(rax: c.pointee.x.0) }
            if let vector = machine.acknowledgeInterrupt() {
                c.pointee.req_r.0 = UInt64(vector)
            } else {
                c.pointee.req_r.0 = ~0
            }
            c.pointee.req_r.1 = wake || deadlineNanos != 0 ? 0 : 1
        case Int(HC_APIC_EOI):
            machine?.apicEOI(vector: UInt8(truncatingIfNeeded: c.pointee.req_a.0))
        case Int(HC_APIC_ICR):
            machine?.apicICR(c.pointee.req_a.0)
        case Int(HC_APIC_TPR):
            machine?.apicTPR(UInt8(truncatingIfNeeded: c.pointee.req_a.0))
        case Int(HC_VMPORT):
            guard let machine else { throw EngineError.stop("vmport access with no machine attached") }
            let port = UInt16(truncatingIfNeeded: c.pointee.req_a.0)
            let size = Int(c.pointee.req_a.1)
            let isWrite = c.pointee.req_a.2 != 0
            tally?.port(port)
            portCount += 1
            var regs: [UInt64] = [
                c.pointee.x.0, c.pointee.x.1, c.pointee.x.2, c.pointee.x.3,
                c.pointee.x.5, c.pointee.x.6, c.pointee.x.7,
            ]
            gate.leaveStage2()
            defer { gate.enterStage2() }
            if machine.vmport(regs: &regs, port: port, size: size, isWrite: isWrite) {
                c.pointee.x.0 = regs[0]
                c.pointee.x.1 = regs[1]
                c.pointee.x.2 = regs[2]
                c.pointee.x.3 = regs[3]
                c.pointee.x.5 = regs[4]
                c.pointee.x.6 = regs[5]
                c.pointee.x.7 = regs[6]
                c.pointee.req_r.0 = regs[0]
                c.pointee.req_r.1 = 1
            } else {
                c.pointee.req_r.1 = 0
            }
        case Int(HC_IPI_KICK):
            let kickMask = UInt32(truncatingIfNeeded: c.pointee.req_a.0)
            let tcgWakeMask = UInt32(truncatingIfNeeded: c.pointee.req_a.1)
            if kickMask != 0 {
                // Single lockless batched hv_vcpus_exit across all running in-engine target vCPUs (ZERO BQL!).
                var handles: (
                    hv_vcpu_t, hv_vcpu_t, hv_vcpu_t, hv_vcpu_t,
                    hv_vcpu_t, hv_vcpu_t, hv_vcpu_t, hv_vcpu_t,
                    hv_vcpu_t, hv_vcpu_t, hv_vcpu_t, hv_vcpu_t,
                    hv_vcpu_t, hv_vcpu_t, hv_vcpu_t, hv_vcpu_t
                ) = (0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
                withUnsafeMutableBytes(of: &handles) { raw in
                    let buf = raw.bindMemory(to: hv_vcpu_t.self)
                    var count = 0
                    var m = kickMask
                    while m != 0 {
                        let idx = m.trailingZeroBitCount
                        m &= m &- 1
                        if idx < Int(kMaxVcpus) && gate.vcpuRegistered[idx] != 0 {
                            buf[count] = gate.vcpuHandles[idx]
                            count += 1
                        }
                    }
                    if count > 0 {
                        hv_vcpus_exit(buf.baseAddress!, UInt32(count))
                    }
                }
            }
            if tcgWakeMask != 0 {
                machine?.apicFastIpiWake(tcgWakeMask)
            }
        case Int(HC_RDRAND):
            // getentropy accepts at most 256 bytes. Publish the cached words
            // only after both calls succeed, preserving CF=0 on failure.
            let ok = withUnsafeMutableBytes(of: &c.pointee.rdrand_buf) { buf in
                engine_csprng_fill(buf.baseAddress, 256) && engine_csprng_fill(buf.baseAddress! + 256, 256)
            }
            c.pointee.rdrand_left = ok ? 63 : 0
            c.pointee.req_r.0 = ok ? c.pointee.rdrand_buf.63 : 0
            c.pointee.req_r.1 = ok ? 1 : 0
        case Int(HC_APIC_KICK):
            gate.condition.lock()
            let targets = gate.byIndex
            gate.condition.unlock()
            let rawMask = c.pointee.req_a.0
            let vec = UInt8(truncatingIfNeeded: c.pointee.req_a.1)
            if rawMask & (rawMask &- 1) == 0 {
                // Fast path: single-target Fixed IPI (99% of remote IPIs) — zero heap allocation, single uncontended lock.
                let idx = rawMask.trailingZeroBitCount
                if idx < targets.count, let target = targets[idx] {
                    c.pointee.req_r.0 = target.tryPostVector(vec, level: false).handled ? 0 : 1
                } else {
                    c.pointee.req_r.0 = 1
                }
                return nil
            }
            // Multi-target IPI: lock targets in ascending CPU index order without heap allocation.
            var mask = rawMask
            var lockedMask: UInt64 = 0
            var allActive = true
            while mask != 0 {
                let idx = mask.trailingZeroBitCount
                mask &= mask &- 1
                guard idx < targets.count, let target = targets[idx] else {
                    allActive = false
                    break
                }
                target.apicLock.lock()
                lockedMask |= (1 &<< idx)
                if !target.apicActive {
                    allActive = false
                    break
                }
            }
            if allActive {
                var postMask = rawMask
                while postMask != 0 {
                    let idx = postMask.trailingZeroBitCount
                    postMask &= postMask &- 1
                    if let target = targets[idx] {
                        engine_ctx_post_vector(target.ctx, vec, false)
                    }
                }
            }
            var unlockMask = lockedMask
            while unlockMask != 0 {
                let idx = 63 &- unlockMask.leadingZeroBitCount
                unlockMask &= ~(1 &<< idx)
                targets[idx]?.apicLock.unlock()
            }
            if allActive {
                var wakeMask = rawMask
                while wakeMask != 0 {
                    let idx = wakeMask.trailingZeroBitCount
                    wakeMask &= wakeMask &- 1
                    targets[idx]?.apicWake()
                }
                c.pointee.req_r.0 = 0
            } else {
                c.pointee.req_r.0 = 1
            }
        case Int(HC_BOUNDARY):
            if !options.hybrid && severalVCPUs && machine?.shouldStopRun != true { // a cache reset keeps this vCPU in the monitor; an explicit machine stop does not
                gate.leave()
                gate.enter()
                return nil
            }
            // In hybrid mode exit_check skips HC_IRQ while stopping; clear any latched kick line so
            // re-entry does not take a spurious virtual IRQ (hvdbt_run re-arms irq_line if needed).
            if options.hybrid {
                irqLine = false
                if vtimerMasked {
                    vtimerMasked = false
                    hv_vcpu_set_vtimer_mask(vcpu, false)
                }
            }
            boundaryRIP = c.pointee.req_a.0
            tally?.boundary(rip: boundaryRIP, cpl: c.pointee.cpl, cr3: c.pointee.cr3)
            return .boundary(rip: boundaryRIP)
        case Int(HC_NOTE):
            tally?.processNote()
            let noteKind = c.pointee.req_a.0
            if (noteKind == 3 || noteKind == 4) && Self.logR3Exc {
                if r3ExcLogged < 16 {
                    r3ExcLogged += 1
                    let rip = c.pointee.req_a.1
                    let b = bytes(at: rip, count: 16)
                    fputs("[hvdbt-r3-exc] cpu=\(cpuIndex) kind=\(noteKind) fex=\(c.pointee.req_a.4) rip=0x\(String(rip, radix: 16)) a2=0x\(String(c.pointee.req_a.2, radix: 16)) err=0x\(String(c.pointee.req_a.3, radix: 16)) cr3=0x\(String(c.pointee.cr3, radix: 16)) bytes=\(b)\n", stderr)
                }
            }
        case Int(HC_FALLBACK):
            boundaryRIP = c.pointee.req_a.1
            fallbackCount += 1
            if let tally {
                tally.fallback(
                    reason: fallbackReason(), rip: boundaryRIP, bytes: bytes(at: boundaryRIP, count: 4),
                    detail: c.pointee.req_a.3)
            }
            return .fallback(rip: boundaryRIP)
        case Int(HC_IRQ):
            irqLine = false
            if vtimerMasked {
                vtimerMasked = false
                hv_vcpu_set_vtimer_mask(vcpu, false)
            }
            if options.hybrid {
                // QEMU's APIC keeps a vector until it is taken, so take one only when it can go in at once. The monitor comes back here when IF opens.
                c.pointee.req_r.0 = ~0
                // A pure line-drop exit needs no host APIC poll. Clear the
                // old line before polling so a concurrent kick survives.
                if c.pointee.req_a.0 != 0 || (c.pointee.apic_enabled != 0 && c.pointee.irq_line != 0) {
                    engine_ctx_set_irq_line(c, false)
                    let canAck = c.pointee.req_a.0 != 0 && c.pointee.irq_pending == 0
                        && c.pointee.rflags_sys & 0x200 != 0 && !engine_ctx_stop_requested(c)
                        && !(machine?.shouldStopRun ?? false)
                    if let result = machine?.pollAndAckInterrupt(canAck: canAck) {
                        if let vector = result.vector { c.pointee.req_r.0 = UInt64(vector) }
                        if result.stillWaiting { engine_ctx_set_irq_line(c, true) }
                    } else if let machine, machine.hasInterruptWaiting() {
                        // Legacy poll may synchronously request a stop. Never
                        // acknowledge on its behalf once it requested one.
                        if canAck && !engine_ctx_stop_requested(c) && !machine.shouldStopRun {
                            if let vector = machine.acknowledgeInterrupt() {
                                c.pointee.req_r.0 = UInt64(vector)
                            }
                            if machine.hasInterruptWaiting() { engine_ctx_set_irq_line(c, true) }
                        } else {
                            engine_ctx_set_irq_line(c, true)
                        }
                    }
                }
            } else if let vector = machine?.acknowledgeInterrupt() {
                c.pointee.req_r.0 = UInt64(vector)
            } else {
                c.pointee.req_r.0 = ~0
            }
        case Int(HC_STOP):
            return try stopReport()
        case Int(HC_CODE_FETCH_RETRY):
            let a = c.pointee.req_a
            let message = "hvdbt: vCPU \(cpuIndex) re-fetching translated code after a stale Unknown instruction; arm-pc \(hex(a.0)) x86-rip \(hex(a.1)) retry \(a.2)\n"
            FileHandle.standardError.write(Data(message.utf8))
        default:
            throw EngineError.stop("unknown host call \(code)")
        }
        return nil
    }

    internal func fallbackReason() -> String {
        let a = ctx.pointee.req_a
        switch Int(a.0) {
        case Int(STOP_UNTRANSLATED):
            return String(cString: tr_stop_reason(UInt32(truncatingIfNeeded: a.2)))
        case Int(STOP_UNSUPPORTED):
            let names: [UInt64: String] = [
                3: "split locked access", 4: "mmio form: pair, atomic or SIMD to a device", 5: "split store on a page table",
                7: "16 or 32-bit iret", 8: "entering compatibility mode with a segment only TCG runs", 9: "TF set",
                10: "CR0 write: paging, protection or WP off", 11: "CR4 write: unsupported bit", 13: "segment load only TCG runs in compatibility mode",
                14: "unmasked SSE exceptions", 15: "split access across a device page", 18: "far transfer through a gate, to 16-bit code or with a 16-bit operand", 19: "stack or frame outside RAM", 16: "x87 with an exception unmasked or pending", 17: "x87 area on a device", 20: "fsin/fcos range or 32-bit task/16-bit IDT gate",
            ]
            return names[a.2] ?? "unsupported case \(a.2)"
        default:
            switch Int(a.2) {
            case Int(FB_UD): return "unknown opcode: #UD or a feature only TCG has"
            case Int(FB_HLT): return "hlt"
            case Int(FB_FX): return "fxsave, fxrstor: a device, a tracked frame, an unmasked MXCSR or no OSFXSR"
            case Int(FB_X87): return "x87 with an exception unmasked or pending"
            case Int(FB_CR8): return "mov cr8: the TPR is in QEMU's APIC"
            case Int(FB_RDMSR): return "rdmsr \(hex(a.3))"
            case Int(FB_WRMSR): return "wrmsr \(hex(a.3))"
            case Int(FB_FETCH_NOT_RAM): return "fetch from a page outside RAM"
            case Int(FB_CLTS): return "clts, on TCG by request"
            case Int(FB_VMPORT): return "vmport: its model uses the CPU's registers"
            case Int(FB_DR): return "debug registers: active breakpoint or watchpoint"
            default: return "fallback \(a.2)"
            }
        }
    }

    private func stopReport() throws -> RunOutcome? {
        let a = ctx.pointee.req_a
        let rip = a.1
        switch Int(a.0) {
        case Int(STOP_GUEST_HALT):
            return .halted(rax: a.2)
        case Int(STOP_UNTRANSLATED):
            let why = String(cString: tr_stop_reason(UInt32(truncatingIfNeeded: a.2)))
            throw EngineError.stop("\(why) at x86 rip \(hex(rip)): \(bytes(at: rip))")
        case Int(STOP_MONITOR_FAULT):
            // In any dump that follows, the registers are the monitor's at the fault, and the rip is the last boundary or fallback.
            let instruction = a.5 & (1 << 32) != 0 ?
                String(format: " arm-word 0x%08x", UInt32(truncatingIfNeeded: a.5)) : ""
            // The translated code's ARM registers, as saved on the faulting entry: where a bad branch came from (x30), the
            // lookup's result and probe (x22, x16, x17, x20, x23) and the shadow return stack (x26).
            let x = withUnsafeBytes(of: ctx.pointee.x) { Array($0.bindMemory(to: UInt64.self)) }
            let arm = [16, 17, 20, 22, 23, 26, 30].map { "x\($0) \(hex(x[$0]))" }.joined(separator: " ")
            throw EngineError.stop("monitor fault: esr \(hex(a.2)) far \(hex(a.3)) elr \(hex(a.4))\(instruction); arm \(arm), the registers below are the monitor's, not the guest's")
        case Int(STOP_UNSUPPORTED):
            throw EngineError.stop("unsupported case \(a.2) at x86 rip \(hex(rip)): \(hex(a.3)) \(hex(a.4))")
        case Int(STOP_TRIPLE_FAULT):
            throw EngineError.stop("triple fault at x86 rip \(hex(rip)): vector \(a.2) error \(hex(a.3)) \(hex(a.4))")
        case Int(STOP_GUEST_FAULT_NO_IDT):
            throw EngineError.stop(
                "x86 exception \(a.2) error \(hex(a.3)) at rip \(hex(rip)) address \(hex(a.4)): \(bytes(at: rip))")
        case Int(STOP_SHADOW_FULL):
            let what = a.2 == 3 ? "reverse map" : a.2 == 4 ? "reverse map of large pages" : "shadow pool"
            throw EngineError.stop("\(what) exhausted (\(a.2), \(a.3))")
        default:
            throw EngineError.stop("stop reason \(a.0)")
        }
    }

    func hex(_ v: UInt64) -> String { "0x" + String(v, radix: 16) }

    // Opt-in Win64 diagnosis. Identify the image from the current thread's TEB,
    // and cache the classification only as long as that PEB parameter block is current.
    private func useNativeWindowsImage(at rip: UInt64) -> Bool {
        guard ctx.pointee.cpl == 3, ctx.pointee.compat == 0 else { return false }
        let cr3 = ctx.pointee.cr3
        func userPointer(_ address: UInt64) -> Bool { address >= 0x10000 && address < 0x0000_8000_0000_0000 }
        func pointer(_ address: UInt64) -> UInt64? {
            readGuest(address, count: 8)?.withUnsafeBytes { $0.loadUnaligned(as: UInt64.self) }
        }
        let teb = withUnsafeBytes(of: ctx.pointee.x) { $0.bindMemory(to: UInt64.self)[27] }
        guard userPointer(teb), let peb = pointer(teb + 0x60), userPointer(peb),
              let parameters = pointer(peb + 0x20), userPointer(parameters)
        else { return false }
        if let cached = windowsProcessImages[cr3], cached.parameters == parameters {
            return cached.isNative
        }
        // RTL_USER_PROCESS_PARAMETERS.ImagePathName is a Win64 UNICODE_STRING.
        guard let descriptor = readGuest(parameters + 0x60, count: 16) else { return false }
        let count = Int(descriptor.withUnsafeBytes { $0.loadUnaligned(as: UInt16.self) })
        let address = descriptor.withUnsafeBytes { $0.loadUnaligned(fromByteOffset: 8, as: UInt64.self) }
        guard count > 0, count <= 2048, count % 2 == 0, userPointer(address),
              let data = readGuest(address, count: count),
              let path = String(bytes: data, encoding: .utf16LittleEndian)
        else { return false }
        let image = path.split(separator: "\\").last?.lowercased() ?? ""
        let isNative = nativeWindowsImages.contains(image)
        if windowsProcessImages.count >= 512 { windowsProcessImages.removeAll(keepingCapacity: true) }
        windowsProcessImages[cr3] = (parameters, isNative)
        if isNative {
            let message = "hvdbt: vCPU \(cpuIndex) selecting native JIT for \(image) cr3 \(hex(cr3)) at x86-rip \(hex(rip))\n"
            _ = message.withCString { fputs($0, stderr) }
        }
        return isNative
    }

    /// Guest bytes at a VA for error messages, through the current CR3.
    public func bytes(at va: UInt64, count: Int = 12, cr3: UInt64? = nil) -> String {
        var out: [String] = []
        let cr3 = cr3 ?? ctx.pointee.cr3  // once: from another thread it changes mid-read, and a user page's bytes stop at the first switch
        for i in 0..<count {
            guard let gpa = translate(va + UInt64(i), cr3: cr3), let at = host(gpa) else { break }
            out.append(String(format: "%02x", at.load(as: UInt8.self)))
        }
        return out.joined(separator: " ")
    }

    /// The host address of a RAM GPA.
    public func host(_ gpa: UInt64) -> UnsafeMutableRawPointer? {
        guard gpa < ramTop, (priv + Int(kOffPageInfo)).load(fromByteOffset: Int(gpa >> 12), as: UInt8.self) & UInt8(PI_RAM) != 0 else { return nil }
        return ram + Int(splitAbove4G && gpa >= 1 << 32 ? gpa - (1 << 32) + options.ramBelow4G : gpa)
    }

    public func mapDirect(gpa: UInt64, host: UnsafeMutableRawPointer, bytes: UInt64) -> Bool {
        guard bytes != 0, gpa &+ bytes > gpa else { return false }
        if gpa + bytes > kPrivIPA {
            // Low PCI BARs retain the existing page_info representation.
            // Only high mappings need one of the four range slots.
            guard gpa >= kPrivIPA + kPrivSize, gpa + bytes <= (UInt64(1) << (ips40 ? 40 : 36)) else { return false }
            let rwx = hv_memory_flags_t(HV_MEMORY_READ | HV_MEMORY_WRITE | HV_MEMORY_EXEC)
            return withUnsafeMutableBytes(of: &firstContext.pointee.high_direct_end) { raw in
                let ends = raw.bindMemory(to: UInt64.self)
                guard let slot = ends.firstIndex(of: 0), hv_vm_map(host, gpa, Int(bytes), rwx) == HV_SUCCESS else { return false }
                withUnsafeMutableBytes(of: &firstContext.pointee.high_direct_base) {
                    $0.bindMemory(to: UInt64.self)[slot] = gpa
                }
                ends[slot] = gpa + bytes
                return true
            }
        }
        let pageInfo = (priv + Int(kOffPageInfo)).assumingMemoryBound(to: UInt8.self)
        for frame in stride(from: gpa >> 12, to: (gpa + bytes) >> 12, by: 1) where pageInfo[Int(frame)] & UInt8(PI_RAM) != 0 { return false }
        let rwx = hv_memory_flags_t(HV_MEMORY_READ | HV_MEMORY_WRITE | HV_MEMORY_EXEC)
        guard hv_vm_map(host, gpa, Int(bytes), rwx) == HV_SUCCESS else { return false }
        for frame in stride(from: gpa >> 12, to: (gpa + bytes) >> 12, by: 1) { pageInfo[Int(frame)] |= UInt8(PI_DIRECT) }
        return true
    }

    public func remapDirect(gpa: UInt64, host: UnsafeMutableRawPointer, bytes: UInt64) -> Bool {
        guard bytes != 0, gpa &+ bytes > gpa else { return false }
        let high = gpa + bytes > kPrivIPA
        if high {
            let mapped = withUnsafeBytes(of: firstContext.pointee.high_direct_base) { rawBases in
                withUnsafeBytes(of: firstContext.pointee.high_direct_end) { rawEnds in
                    let bases = rawBases.bindMemory(to: UInt64.self)
                    let ends = rawEnds.bindMemory(to: UInt64.self)
                    return bases.indices.contains { bases[$0] <= gpa && gpa + bytes <= ends[$0] }
                }
            }
            if !mapped { return false }
        }
        let pageInfo = (priv + Int(kOffPageInfo)).assumingMemoryBound(to: UInt8.self)
        let startFrame = gpa >> 12
        let endFrame = high ? startFrame : (gpa + bytes) >> 12
        for frame in stride(from: startFrame, to: endFrame, by: 1) where pageInfo[Int(frame)] & UInt8(PI_RAM) != 0 {
            return false
        }
        let caller = UInt(bitPattern: pthread_self())
        gate.condition.lock()
        let selfStage2Inside = gate.stage2InsideThreads[caller] ?? 0
        while gate.stage2Remapping {
            if selfStage2Inside > 0 {
                // Avoid deadlocking another concurrent remapper waiting for stage2Inside <= 0/1.
                gate.stage2Inside -= selfStage2Inside
                gate.condition.broadcast()
                gate.condition.wait()
                gate.stage2Inside += selfStage2Inside
            } else {
                gate.condition.wait()
            }
        }
        gate.stage2Remapping = true
        let engines = gate.engines
        for engine in engines { engine.ctx.pointee.direct_flush = 1 }
        while gate.stage2Inside > selfStage2Inside {
            for engine in engines { engine.requestBoundary() }
            gate.condition.wait(until: Date(timeIntervalSinceNow: 0.001))
        }
        gate.condition.unlock()
        defer {
            gate.condition.lock()
            gate.stage2Remapping = false
            gate.condition.broadcast()
            gate.condition.unlock()
        }
        var hadDirect = high
        for frame in stride(from: startFrame, to: endFrame, by: 1) {
            if pageInfo[Int(frame)] & UInt8(PI_DIRECT) != 0 { hadDirect = true; break }
        }
        let rwx = hv_memory_flags_t(HV_MEMORY_READ | HV_MEMORY_WRITE | HV_MEMORY_EXEC)
        let rcUnmap = hv_vm_unmap(gpa, Int(bytes))
        if rcUnmap != HV_SUCCESS && hadDirect {
            // Leave PI_DIRECT intact while the previous stage-2 mapping remains live.
            return false
        }
        let rcMap = hv_vm_map(host, gpa, Int(bytes), rwx)
        if rcMap == HV_SUCCESS {
            for frame in stride(from: startFrame, to: endFrame, by: 1) { pageInfo[Int(frame)] |= UInt8(PI_DIRECT) }
        } else {
            for frame in stride(from: startFrame, to: endFrame, by: 1) { pageInfo[Int(frame)] &= ~UInt8(PI_DIRECT) }
        }
        return rcMap == HV_SUCCESS
    }

    public func forgetAll() {
        translatorLock.lock()
        tr_flush_parked(true)
        resetHyperVSharedState()
        gate.condition.lock()
        for engine in gate.engines {
            engine.ctx.pointee.tr_flushed = 1
            engine.ctx.pointee.direct_flush = 1 // the next run drops its shadows too
            engine.ctx.pointee.irq_pending = 0
            engine.ctx.pointee.fallback_irq = 0
            engine.ctx.pointee.irq_line = 0
            engine.ctx.pointee.irq_shadow_rip = ~0
        }
        gate.condition.unlock()
        translatorLock.unlock()
    }

    public func unmapDirect(gpa: UInt64, bytes: UInt64) {
        let pageInfo = (priv + Int(kOffPageInfo)).assumingMemoryBound(to: UInt8.self)
        guard bytes != 0, gpa &+ bytes > gpa else { return }
        let end = gpa + bytes
        if end <= kPrivIPA {
            for frame in stride(from: gpa >> 12, to: end >> 12, by: 1) { pageInfo[Int(frame)] &= ~UInt8(PI_DIRECT) }
        } else {
            let removed = withUnsafeMutableBytes(of: &firstContext.pointee.high_direct_base) { rawBases in
                withUnsafeMutableBytes(of: &firstContext.pointee.high_direct_end) { rawEnds in
                    let bases = rawBases.bindMemory(to: UInt64.self)
                    let ends = rawEnds.bindMemory(to: UInt64.self)
                    guard let slot = bases.indices.first(where: { bases[$0] == gpa && ends[$0] == end }) else { return false }
                    ends[slot] = 0
                    bases[slot] = 0
                    return true
                }
            }
            if !removed { return }
        }
        gate.condition.lock()
        let engines = gate.engines
        for engine in engines { engine.ctx.pointee.direct_flush = 1 }
        gate.condition.unlock()
        for engine in engines { engine.interruptRequested() }
        hv_vm_unmap(gpa, Int(bytes))
    }

    /// Before the first run: a device answers for this range, whatever RAM lies behind it.
    public func markDevice(gpa: UInt64, bytes: UInt64) {
        let pageInfo = (priv + Int(kOffPageInfo)).assumingMemoryBound(to: UInt8.self)
        var at = gpa & ~0xFFF
        while at < min(gpa + bytes, ramTop) {
            pageInfo[Int(at >> 12)] &= ~UInt8(PI_RAM)
            at += 4096
        }
    }

    /// Any thread: guest RAM was written other than by this engine. See `engine_note_write`.
    @discardableResult
    public func noteWrite(gpa: UInt64, bytes: UInt64) -> Bool {
        guard engine_ctx_note_write(
            firstContext,
            (priv + Int(kOffPageInfo)).assumingMemoryBound(to: UInt8.self),
            (priv + Int(kOffNoteRing)).assumingMemoryBound(to: UInt32.self),
            (priv + Int(kOffNoteSummary)).assumingMemoryBound(to: UInt64.self),
            gpa,
            bytes
        ) else { return false }
        if severalVCPUs {
            gate.condition.lock()
            let engines = gate.engines
            gate.condition.unlock()
            for engine in engines { engine.interruptRequested() }
        } else {
            interruptRequested()
        }
        return true
    }

    /// Software walk with no permission checks.
    public func translate(_ va: UInt64, cr3: UInt64? = nil) -> UInt64? {
        let curCR3 = cr3 ?? ctx.pointee.cr3
        let legacy32 = (ctx.pointee.efer & (1 << 10)) == 0
        if !legacy32 {
            var table = curCR3 & 0x000F_FFFF_FFFF_F000
            var level = 3
            while level >= 0 {
                let index = (va >> UInt64(12 + 9 * level)) & 0x1FF
                guard let at = host(table + index * 8) else { return nil }
                let entry = at.load(as: UInt64.self)
                if entry & 1 == 0 { return nil }
                if level == 0 || (level < 3 && entry & 0x80 != 0) {
                    let size = UInt64(1) << UInt64(12 + 9 * level)
                    return (entry & 0x000F_FFFF_FFFF_F000 & ~(size - 1)) | (va & (size - 1))
                }
                table = entry & 0x000F_FFFF_FFFF_F000
                level -= 1
            }
            return nil
        }
        let va32 = va & 0xFFFF_FFFF
        if (ctx.pointee.cr4 & (1 << 5)) != 0 {
            let pdptIndex = (va32 >> 30) & 3
            guard let pdptAt = host((curCR3 & 0xFFFF_FFE0) + pdptIndex * 8) else { return nil }
            let pdpte = pdptAt.load(as: UInt64.self)
            if pdpte & 1 == 0 { return nil }
            var table = pdpte & 0x000F_FFFF_FFFF_F000
            var level = 1
            while level >= 0 {
                let index = (va32 >> UInt64(12 + 9 * level)) & 0x1FF
                guard let at = host(table + index * 8) else { return nil }
                let entry = at.load(as: UInt64.self)
                if entry & 1 == 0 { return nil }
                if level == 0 || (level == 1 && entry & 0x80 != 0) {
                    let size = UInt64(1) << UInt64(12 + 9 * level)
                    return (entry & 0x000F_FFFF_FFFF_F000 & ~(size - 1)) | (va32 & (size - 1))
                }
                table = entry & 0x000F_FFFF_FFFF_F000
                level -= 1
            }
            return nil
        }
        let pdeIndex = (va32 >> 22) & 0x3FF
        guard let pdeAt = host((curCR3 & 0xFFFF_F000) + pdeIndex * 4) else { return nil }
        let pde = pdeAt.load(as: UInt32.self)
        if pde & 1 == 0 { return nil }
        if (ctx.pointee.cr4 & (1 << 4)) != 0 && (pde & 0x80) != 0 {
            let base = UInt64(pde & 0xFFC0_0000) | (UInt64((pde >> 13) & 0xFF) << 32)
            return base | (va32 & 0x3F_FFFF)
        }
        let pteIndex = (va32 >> 12) & 0x3FF
        guard let pteAt = host(UInt64(pde & 0xFFFF_F000) + pteIndex * 4) else { return nil }
        let pte = pteAt.load(as: UInt32.self)
        if pte & 1 == 0 { return nil }
        return UInt64(pte & 0xFFFF_F000) | (va32 & 0xFFF)
    }

    /// Reads guest virtual memory, for shims.
    public func readGuest(_ va: UInt64, count: Int) -> [UInt8]? {
        var out = [UInt8](repeating: 0, count: count)
        var done = 0
        while done < count {
            guard let gpa = translate(va + UInt64(done)), let src = host(gpa) else { return nil }
            let chunk = min(4096 - Int((va + UInt64(done)) & 0xFFF), count - done)
            out.withUnsafeMutableBytes { dest in
                dest.baseAddress!.advanced(by: done).copyMemory(from: src, byteCount: chunk)
            }
            done += chunk
        }
        return out
    }

    /// Writes guest virtual memory, for shims. The caller must keep away from frames holding code or page tables.
    public func writeGuest(_ va: UInt64, bytes: [UInt8]) -> Bool {
        var done = 0
        while done < bytes.count {
            guard let gpa = translate(va + UInt64(done)), let dst = host(gpa) else { return false }
            let chunk = min(4096 - Int((va + UInt64(done)) & 0xFFF), bytes.count - done)
            bytes.withUnsafeBytes { src in
                dst.copyMemory(from: src.baseAddress!.advanced(by: done), byteCount: chunk)
            }
            done += chunk
        }
        return true
    }

    /// Any thread: wakes a halted vCPU and forces a VM exit if running.
    public func apicWake() {
        engine_ctx_set_host_kick(ctx)
        hltCond.lock()
        hltWoken = true
        hltCond.signal()
        hltCond.unlock()
        var v = vcpu
        hv_vcpus_exit(&v, 1)
    }

    /// Any thread: forces a VM exit, after which the run loop asks the machine about pending interrupts.
    public func interruptRequested() {
        apicWake()
    }

    /// Any thread: `run` returns `.boundary` at the next x86 instruction boundary.
    public func requestBoundary() {
        engine_ctx_set_stop(ctx)
        apicWake()
    }

    /// Current vCPU thread inside a host call: mark stop_requested without latching a self-cancel via hv_vcpus_exit.
    public func requestBoundaryLocal() {
        engine_ctx_set_stop(ctx)
    }

    /// Any thread: a vector for the virtual APIC's IRR, as an IO-APIC or MSI would deliver.
    public func postVector(_ vector: UInt8, level: Bool, autoEOI: Bool = false) {
        engine_ctx_post_vector_ex(ctx, vector, level, autoEOI)
        interruptRequested()
    }

    /// Any thread: atomically posts a vector into the host IRR/AutoEOI bitmap and reports whether
    /// it was newly latched (delivered == true) rather than coalesced onto an already-pending bit.
    @discardableResult
    public func tryPostVector(_ vector: UInt8, level: Bool, autoEOI: Bool = false) -> (handled: Bool, delivered: Bool) {
        apicLock.lock()
        let managed = apicManaged
        if managed && !apicActive {
            apicLock.unlock()
            return (false, false)
        }
        let delivered = engine_ctx_try_post_vector_ex(ctx, vector, level, autoEOI)
        apicLock.unlock()
        apicWake()
        if !managed, let machine, cpuIndex < 32 {
            machine.apicFastIpiWake(1 << cpuIndex)
        }
        return (true, delivered)
    }

    /// While stopped: sync QEMU's APICCommonState into the engine's in-VM APIC and arm CNTV.
    public func apicSyncFromHost(_ state: EngineApicState) {
        var copy = state
        let now = mach_absolute_time() &- vtimerOffset
        apicLock.lock()
        apicManaged = true
        engine_ctx_apic_sync_from_host(ctx, &copy, now)
        // The EL1 monitor and the pointer-based QEMU API use the same
        // shared STIMER mailbox. Keep one owner of adopted timer state.
        var timers = EngineHvStimerState()
        timers.cfg = copy.hv_stimer_cfg
        timers.cnt = copy.hv_stimer_cnt
        timers.mask = copy.hv_stimer_mask
        timers.pending_mask = copy.hv_stimer_pending_mask
        timers.pending_exp = copy.hv_stimer_pending_exp
        timers.synic_valid = copy.hv_synic_valid
        timers.synic_simp = copy.hv_synic_simp
        timers.synic_sint = copy.hv_synic_sint
        engine_hv_set_stimer_adopt_priv(priv, cpuIndex, &timers)
        ctx.pointee.hv_stimer_adopt_mask = 0
        ctx.pointee.hv_stimer_adopt_pending_mask = 0
        apicActive = ctx.pointee.apic_enabled != 0
        apicLock.unlock()
        if ctx.pointee.apic_enabled != 0 {
            let apicDl = (ctx.pointee.apic_lvt_timer & 0x10000) == 0 ? ctx.pointee.apic_deadline_cnt : 0
            let stimerDl = ctx.pointee.hv_stimer_deadline_cnt
            let best: UInt64
            if apicDl != 0 && stimerDl != 0 {
                best = min(apicDl, stimerDl)
            } else {
                best = apicDl != 0 ? apicDl : stimerDl
            }
            if best != 0 {
                hv_vcpu_set_sys_reg(vcpu, HV_SYS_REG_CNTV_CVAL_EL0, best)
                hv_vcpu_set_sys_reg(vcpu, HV_SYS_REG_CNTV_CTL_EL0, 1)
            } else {
                hv_vcpu_set_sys_reg(vcpu, HV_SYS_REG_CNTV_CTL_EL0, 2)
            }
            vtimerMasked = false
            hv_vcpu_set_vtimer_mask(vcpu, false)
        }
    }

    /// While stopped: sync the engine's in-VM APIC back into QEMU's APICCommonState and disarm CNTV.
    public func apicSyncToHost() -> EngineApicState {
        var state = EngineApicState()
        hv_vcpu_set_sys_reg(vcpu, HV_SYS_REG_CNTV_CTL_EL0, 2)
        let now = mach_absolute_time() &- vtimerOffset
        apicLock.lock()
        apicActive = false
        engine_ctx_apic_sync_to_host(ctx, &state, now)
        var timers = EngineHvStimerState()
        engine_hv_get_stimer_handoff_priv(priv, cpuIndex, &timers)
        state.hv_stimer_cfg = timers.cfg
        state.hv_stimer_cnt = timers.cnt
        state.hv_stimer_mask = timers.mask
        state.hv_stimer_pending_mask = timers.pending_mask
        state.hv_stimer_pending_exp = timers.pending_exp
        ctx.pointee.apic_enabled = 0
        apicLock.unlock()
        return state
    }

    /// Continues after `.boundary`. The rip in `req_r.0` is where execution resumes.
    public func resume() throws -> RunOutcome { try runLoop() }

    /// While stopped. See `engine_set_tsc`. The monitor's counter runs behind the host's by the VM's virtual timer offset.
    public func setTSC(nsOffset: UInt64, tscOffset: UInt64, num: UInt64, den: UInt64) {
        ctx.pointee.tsc_counter_offset = vtimerOffset
        ctx.pointee.tsc_ns_offset = nsOffset
        ctx.pointee.tsc_offset = tscOffset
        ctx.pointee.tsc_num = num
        ctx.pointee.tsc_den = den
    }

    func progress() -> UInt64 {
        let c = ctx.pointee
        return tr_stats().blocks &+ fallbackCount &+ portCount &+ c.stat_fills &+ c.stat_dirty &+ c.stat_smc &+ c.stat_pf_delivered
            &+ c.stat_pt_writes &+ c.stat_iret &+ c.stat_syscall &+ c.stat_mmio &+ c.stat_irq &+ c.stat_cr3
    }

    func debugText() -> String {
        let c = ctx.pointee
        let ns = ((mach_absolute_time() &- vtimerOffset) &+ c.tsc_counter_offset) &* 125 / 3 &+ c.tsc_ns_offset
        let tsc = ns &+ ns &* c.tsc_num / c.tsc_den &+ c.tsc_offset
        var o = "in hv_vcpu_run: \(inVCPURun), last host call \(lastHostCall), exits \(exitCount), progress \(progress())\n"
        o += "at the last kick: pc \(hex(pcAtKick)) lr \(hex(lrAtKick))\n"
        o += "monitor: elr \(hex(c.elr)) esr \(hex(c.esr)) far \(hex(c.far)) spsr \(hex(c.spsr)) cpl \(c.cpl) compat \(c.compat) view \(c.view) cr0 \(hex(c.cr0)) cr3 \(hex(c.cr3)) cr4 \(hex(c.cr4)) efer \(hex(c.efer))\n"
        o += "interrupts: rflags_sys \(hex(c.rflags_sys)) irq_line \(c.irq_line) irq_pending \(c.irq_pending) stop_requested \(c.stop_requested) stepping \(c.stepping) steps \(c.stat_steps) irqs \(c.stat_irq) fallback_irq \(c.fallback_irq)\n"
        o += "engine TSC by its formula: \(hex(tsc))\n"
        // When the vCPU will not stop, this says what it last entered the monitor from. The monitor's own loops do not move elr.
        let codeBase = kPrivVA + UInt64(kOffCC)
        if c.elr >= codeBase + 32, c.elr < codeBase + UInt64(kCCSize) {
            let words = (priv + Int(kOffCC) + Int(c.elr - codeBase) - 32).assumingMemoryBound(to: UInt32.self)
            o += "code around elr, from elr-32: " + (0..<16).map { String(format: "%08x", words[$0]) }.joined(separator: " ") + "\n"
        }
        let x = withUnsafeBytes(of: c.x) { Array($0.bindMemory(to: UInt64.self)) }
        o += "registers at the last monitor entry, x0-x15 are rax rcx rdx rbx rsp rbp rsi rdi r8-r15:\n"
        for i in 0..<16 { o += hex(x[i]) + (i % 4 == 3 ? "\n" : " ") }
        return o
    }

    // ---- Opt-in Full-Stack Profiler Host Sampler & Per-Workload Slicer ----
    private func collectVcpuSnapshots() -> [TrProfVcpuSnap] {
        gate.condition.lock()
        let list = gate.engines
        gate.condition.unlock()
        var out = [TrProfVcpuSnap]()
        out.reserveCapacity(list.count)
        for eng in list {
            let c = eng.ctx.pointee
            var snap = TrProfVcpuSnap()
            snap.cpu = eng.cpuIndex
            snap.ticks_in_vcpu = eng.ticksInVCPU
            snap.el1_sync_svc_ticks = c.stat_el1_sync_svc_ticks
            snap.el1_sync_dabt_ticks = c.stat_el1_sync_dabt_ticks
            snap.el1_irq_ticks = c.stat_el1_irq_ticks
            snap.el1_hvc_ticks = c.stat_el1_hvc_ticks
            snap.translator_wait_ticks = eng.translatorWaitTicks
            snap.vm_exits = eng.exitCount
            snap.shadow_fills = c.stat_fills
            snap.cr3_writes = c.stat_cr3
            snap.syscalls = c.stat_syscall
            snap.irets = c.stat_iret
            snap.smc_events = c.stat_smc
            snap.mon_wait_ticks = c.stat_mon_wait
            withUnsafeMutableBytes(of: &snap.hc_count) { dst in
                eng.hostCallCount.withUnsafeBytes { dst.copyMemory(from: $0) }
            }
            withUnsafeMutableBytes(of: &snap.hc_ticks) { dst in
                eng.hostCallTicks.withUnsafeBytes { dst.copyMemory(from: $0) }
            }
            withUnsafeMutableBytes(of: &snap.svc_count) { dst in
                withUnsafeBytes(of: c.stat_svc) { dst.copyMemory(from: $0) }
            }
            out.append(snap)
        }
        return out
    }

    private func dumpProfileSlice(tag: String) {
        let snaps = collectVcpuSnapshots()
        snaps.withUnsafeBufferPointer { buf in
            tag.withCString { _ = tr_profile_dump($0, buf.baseAddress, UInt32(buf.count)) }
        }
    }

    private func resetProfileSlice() {
        let snaps = collectVcpuSnapshots()
        snaps.withUnsafeBufferPointer { buf in
            tr_profile_reset(buf.baseAddress, UInt32(buf.count))
        }
    }

    private func startProfilerHostThread() {
        guard !profThreadStarted else { return }
        profThreadStarted = true
        tr_profile_install_sigusr1()
        let baseUs = max(250, Int(1_000_000 / max(100, tr_profile_hz())))
        Thread.detachNewThread { [weak self] in
            var rng: UInt64 = 0x9E37_79B9_7F4A_7C15
            var ctlPoll = 0
            var sigSeq = 0
            while let self {
                rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17
                let span = max(1, baseUs * 15 / 100)
                let jitter = Int(rng % UInt64(span * 2 + 1)) - span
                usleep(useconds_t(max(100, baseUs + jitter)))

                self.gate.condition.lock()
                let list = self.gate.engines
                self.gate.condition.unlock()
                for eng in list where eng.inVCPURun && eng.ctx.pointee.halted == 0 {
                    tr_profile_flag_set(eng.profPending)
                    var v = eng.vcpu
                    hv_vcpus_exit(&v, 1)
                }

                if tr_profile_take_sigusr1() {
                    sigSeq += 1
                    self.dumpProfileSlice(tag: "sigusr1_\(sigSeq)")
                }
                ctlPoll += 1
                if ctlPoll >= 25 {
                    ctlPoll = 0
                    if let cmd = try? String(contentsOfFile: Self.profCtlPath, encoding: .utf8) {
                        _ = unlink(Self.profCtlPath)
                        let parts = cmd.trimmingCharacters(in: .whitespacesAndNewlines).split(separator: " ", maxSplits: 1)
                        if let verb = parts.first {
                            if verb == "reset" {
                                self.resetProfileSlice()
                            } else if verb == "dump" {
                                let tag = parts.count > 1 ? String(parts[1]) : "slice"
                                self.dumpProfileSlice(tag: tag)
                            } else if verb == "dump_reset" {
                                let tag = parts.count > 1 ? String(parts[1]) : "slice"
                                self.dumpProfileSlice(tag: tag)
                                self.resetProfileSlice()
                            }
                        }
                    }
                }
            }
        }
    }

    func mxcsr() -> UInt32 {
        var fpsr: UInt64 = 0
        hv_vcpu_get_reg(vcpu, HV_REG_FPSR, &fpsr)
        var v = ctx.pointee.mxcsr
        if fpsr & 1 != 0 { v |= 1 }
        if fpsr & 2 != 0 { v |= 4 }
        if fpsr & 4 != 0 { v |= 8 }
        if fpsr & 8 != 0 { v |= 16 }
        if fpsr & 16 != 0 { v |= 32 }
        if fpsr & 128 != 0 { v |= 2 }
        return v
    }

    func readXMM(into s: inout EngineX86State) {
        withUnsafeMutableBytes(of: &s.xmm) { out in
            for i in 0..<16 {
                var value = hv_simd_fp_uchar16_t()
                hv_vcpu_get_simd_fp_reg(vcpu, hv_simd_fp_reg_t(rawValue: HV_SIMD_FP_REG_Q0.rawValue + UInt32(i)), &value)
                withUnsafeBytes(of: value) { (out.baseAddress! + i * 16).copyMemory(from: $0.baseAddress!, byteCount: 16) }
            }
        }
    }

    func writeXMM(from s: EngineX86State) {
        var copy = s
        withUnsafeBytes(of: &copy.xmm) { input in
            for i in 0..<16 {
                let value = input.loadUnaligned(fromByteOffset: i * 16, as: hv_simd_fp_uchar16_t.self)
                hv_vcpu_set_simd_fp_reg(vcpu, hv_simd_fp_reg_t(rawValue: HV_SIMD_FP_REG_Q0.rawValue + UInt32(i)), value)
            }
        }
    }

    /// The first YMM_PINNED registers use v16-v23 while AVX is active.
    func readPinnedYMM(into s: inout EngineX86State) {
        withUnsafeMutableBytes(of: &s.ymm_hi) { out in
            for i in 0..<Int(YMM_PINNED) {
                var value = hv_simd_fp_uchar16_t()
                hv_vcpu_get_simd_fp_reg(vcpu, hv_simd_fp_reg_t(rawValue: HV_SIMD_FP_REG_Q0.rawValue + UInt32(V_YMM_HI) + UInt32(i)), &value)
                withUnsafeBytes(of: value) { (out.baseAddress! + i * 16).copyMemory(from: $0.baseAddress!, byteCount: 16) }
            }
        }
    }

    func writePinnedYMM(from s: EngineX86State) {
        var copy = s
        withUnsafeBytes(of: &copy.ymm_hi) { input in
            for i in 0..<Int(YMM_PINNED) {
                let value = input.loadUnaligned(fromByteOffset: i * 16, as: hv_simd_fp_uchar16_t.self)
                hv_vcpu_set_simd_fp_reg(vcpu, hv_simd_fp_reg_t(rawValue: HV_SIMD_FP_REG_Q0.rawValue + UInt32(V_YMM_HI) + UInt32(i)), value)
            }
        }
    }
}

func hvCheck(_ what: String, _ call: () -> hv_return_t) throws {
    let r = call()
    if r != HV_SUCCESS { throw EngineError.hypervisor(what, r) }
}
