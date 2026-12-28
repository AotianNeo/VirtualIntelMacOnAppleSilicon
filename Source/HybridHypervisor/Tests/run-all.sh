#!/bin/zsh
# The engine's regression suite: sanity, the fuzz and test-i386 transcripts against Rosetta, SMC, the freestanding kernel.
here=${0:A:h}
images=$here/../.build/images
engine=$here/../.build/release/engine-run
fail=0

python3 "$here/test-flag-decode-reuse.py" && echo "pass decoded-input flag analysis" || {
    echo "FAIL decoded-input flag analysis"
    fail=1
}

policy=$(mktemp -d "${TMPDIR:-/tmp}/engine-segment-policy.XXXXXX") || exit 1
if clang -O2 -Wall -Wextra -Werror "$here/hlt-poll.c" -o "$policy/hlt-poll" && "$policy/hlt-poll"; then
    echo "pass adaptive HLT polling"
else
    echo "FAIL adaptive HLT polling"
    fail=1
fi
rm -f "$policy/hlt-poll"
if clang -O2 -Wl,-dead_strip -I"$here/../Sources/CEngine" -I"$here/../Sources/CEngine/include" \
    "$here/test-aot-save-full.c" -o "$policy/aot-save-full" && "$policy/aot-save-full"; then
    echo "pass saving a full AOT cache"
else
    echo "FAIL saving a full AOT cache"
    fail=1
fi
rm -f "$policy/aot-save-full"
if clang -O2 -Wall -Wextra -Werror "$here/compat-segment-policy.c" -o "$policy/check" && "$policy/check"; then
    echo "pass supervisor/user segment policies"
else
    echo "FAIL supervisor/user segment policies"
    fail=1
fi
if xcrun swiftc -O -target arm64-apple-macosx11.0 \
    "$here/../Sources/Engine/TranslationLock.swift" \
    "$here/translation-lock.swift" -o "$policy/translation-lock" && "$policy/translation-lock"; then
    echo "pass host translator lock"
else
    echo "FAIL host translator lock"
    fail=1
fi
rm -f "$policy/check"
rm -f "$policy/translation-lock"
aot_ok=1
for build in 1 2; do
    mkdir -p "$policy/aot-$build" &&
    clang -O2 -Wall -Wextra -Werror -DBUILD=$build -Wl,-dead_strip \
        -I"$here/../Sources/CEngine" -I"$here/../Sources/CEngine/include" \
        "$here/test-aot-build-id.c" -o "$policy/aot-$build/aot-build" || aot_ok=0
done
if [ "$aot_ok" -eq 1 ]; then
    first=$("$policy/aot-1/aot-build") && again=$("$policy/aot-1/aot-build") && second=$("$policy/aot-2/aot-build") || aot_ok=0
else
    first="" again="" second=""
fi
if [ "$aot_ok" -eq 1 ] && [ -n "$first" ] && [ -n "$second" ] && [ "$first" = "$again" ] && [ "$first" != "$second" ]; then
    echo "pass AOT cache tells engine builds apart"
else
    echo "FAIL AOT cache tells engine builds apart"
    fail=1
fi
rm -rf "$policy/aot-1" "$policy/aot-2"
if clang -O2 -Wall -Wextra -Werror -I"$here/../Sources/CEngine/include" \
    "$here/../Sources/CEngine/latency.c" "$here/latency-ring.c" -o "$policy/latency-ring" && "$policy/latency-ring"; then
    echo "pass bounded host latency recorder"
else
    echo "FAIL bounded host latency recorder"
    fail=1
fi
rm -f "$policy/latency-ring"
if clang -O2 -Wall -Wextra -Werror -I"$here/../Sources/CEngine/include" -framework AudioToolbox \
    "$here/../Sources/CEngine/halt.c" "$here/halt.c" -o "$policy/halt" && "$policy/halt"; then
    echo "pass halted vCPU sleep and bursts"
else
    echo "FAIL halted vCPU sleep and bursts"
    fail=1
fi
rm -f "$policy/halt"
if clang -O2 -Wall -Wextra -Werror -I"$here/../Sources/CEngine/include" \
    "$here/x87-helper-census.c" -o "$policy/x87-census" && "$policy/x87-census"; then
    echo "pass disabled/opt-in x87 helper census"
else
    echo "FAIL disabled/opt-in x87 helper census"
    fail=1
fi
rm -f "$policy/x87-census"
if clang -O2 -Wall -Wextra -Werror -I"$here/../Sources/CEngine/include" \
    "$here/note-rescan-profile.c" -o "$policy/note-rescans" && "$policy/note-rescans"; then
    echo "pass bounded note rescan recorder"
else
    echo "FAIL bounded note rescan recorder"
    fail=1
fi
rm -f "$policy/note-rescans"
if clang -O2 -Wall -Wextra -Werror -pthread -I"$here/../Sources/CEngine/include" \
    "$here/test-note-ring-stress.c" "$here/../Sources/CEngine/api_atomics.c" -o "$policy/note-ring-stress" && "$policy/note-ring-stress"; then
    echo "pass note ring overflow concurrency stress"
else
    echo "FAIL note ring overflow concurrency stress"
    fail=1
fi
rm -f "$policy/note-ring-stress"
if python3 "$here/test-page-rep.py" --emit-c "$policy/page-rep.c" && \
    clang -O2 -Wall -Wextra "$policy/page-rep.c" -o "$policy/page-rep" && "$policy/page-rep"; then
    echo "pass page REP and interrupt-shadow retry"
else
    echo "FAIL page REP and interrupt-shadow retry"
    fail=1
fi
if python3 "$here/test-vzeroupper-xsave.py"; then
    echo "pass VZEROUPPER across XSAVE"
else
    echo "FAIL VZEROUPPER across XSAVE"
    fail=1
fi
rm -f "$policy/page-rep" "$policy/page-rep.c" "$policy/page-rep.json"
rmdir "$policy"

check_same() { # name image [args]
    local name=$1 image=$2
    shift 2
    if [[ "$(arch -x86_64 "$images/flatrun" "$images/$image" "$@" 2>&1 | grep -v '^time')" == "$("$engine" "$images/$image" "$@" 2>&1 | grep -v '^time')" ]]; then
        echo "pass $name"
    else
        echo "FAIL $name"
        fail=1
    fi
}

check_same sanity t_sanity
check_same smc t_smc
check_same rep t_rep
check_same x87 t_x87
check_same x87-loads t_x87_loads
for mode in strict balanced fast; do
    VAG_X87_MODE=$mode check_same "x87 stage A ($mode)" t_x87_stage_a
    VAG_X87_MODE=$mode check_same "x87 stage B ($mode)" t_x87_stage_b
done
"$engine" "$images/t_x87_loads" 1 || fail=1
check_same shr16 t_shr16
"$engine" "$images/t_shr16" 1 || fail=1
"$engine" "$images/t_sse_scalar_lanes" || fail=1
"$engine" "$images/t_aesni" > /dev/null && echo "pass aes-ni (FIPS-197)" || { echo "FAIL aes-ni"; fail=1; }
"$engine" "$images/t_bmi" > /dev/null && echo "pass bmi1/bmi2" || { echo "FAIL bmi1/bmi2"; fail=1; }
"$engine" "$images/t_fx" > /dev/null && echo "pass fxsave and fxrstor round trips, both formats" || { echo "FAIL fxsave and fxrstor"; fail=1; }
"$engine" "$images/t_vex" > /dev/null && echo "pass avx/avx2/fma3/f16c/sse4/mmx/gather" || { echo "FAIL avx/avx2/fma3/f16c/sse4/mmx/gather"; fail=1; }
"$engine" "$images/t_adx_shani" > /dev/null && ENGINE_NO_I8MM=1 "$engine" "$images/t_adx_shani" > /dev/null && echo "pass adx/sha-ni/rdseed/usdot+fallback" || { echo "FAIL adx/sha-ni/rdseed/usdot+fallback"; fail=1; }
python3 "$here/test-shuffle-imm.py" > /dev/null && echo "pass every pshufd, pshuflw, pshufhw and shufps immediate" || { echo "FAIL shuffle immediates"; fail=1; }
python3 "$here/test-align-checks.py" > /dev/null && echo "pass alignment faults with repeated checks left out" || { echo "FAIL alignment faults"; fail=1; }
python3 "$here/recip-tables.py" > /dev/null && echo "pass the rcpps and rsqrtps model is Rosetta for all 2^32 inputs" || { echo "FAIL rcpps and rsqrtps model against Rosetta"; fail=1; }
python3 "$here/test-recip.py" > /dev/null && echo "pass rcpps and rsqrtps against the model, by instruction and by table" || { echo "FAIL rcpps and rsqrtps"; fail=1; }
python3 "$here/test-rcl-popf.py" > /dev/null && echo "pass rcl and rcr at every count, popfq with every flag" || { echo "FAIL rcl, rcr or popfq"; fail=1; }
python3 "$here/test-vex-forms.py" > /dev/null && echo "pass every VEX form, registers of both halves and every aliasing" || { echo "FAIL VEX forms"; fail=1; }
python3 "$here/test-ymm-survives.py" > /dev/null && ENGINE_RECIP_TABLES=1 python3 "$here/test-ymm-survives.py" > /dev/null && VAG_X87_MODE=balanced python3 "$here/test-ymm-survives.py" > /dev/null && VAG_X87_MODE=fast python3 "$here/test-ymm-survives.py" > /dev/null && echo "pass ymm upper halves through every other inline path" || { echo "FAIL ymm upper halves clobbered"; fail=1; }
python3 "$here/audit-isa-completeness.py" --strict --skip-corpus > /dev/null && echo "pass ISA completeness audit (Haswell-noTSX/Penryn)" || { echo "FAIL ISA completeness audit"; fail=1; }
python3 "$here/test-flag-deopt.py" > /dev/null && echo "pass decoded-input flag deoptimization" || { echo "FAIL decoded-input flag deoptimization"; fail=1; }
python3 "$here/test-mmx-fast-flags-deopt.py" > /dev/null && echo "pass MMX deferred spill under FAST_FLAGS, IRQ, #PF, and SMC" || { echo "FAIL MMX deferred spill under FAST_FLAGS/IRQ/SMC"; fail=1; }
python3 "$here/test-opt-crossarch.py" > /dev/null && echo "pass cross-arch translation optimizations vs Rosetta" || { echo "FAIL cross-arch translation optimizations"; fail=1; }
python3 "$here/run-cache-fixtures.py" > /dev/null && echo "pass cache fixtures and negative controls" || { echo "FAIL cache fixtures"; fail=1; }
sh "$here/run-engine-fixtures.sh" > /dev/null && echo "pass translator and SynIC fixtures" || { echo "FAIL translator and SynIC fixtures"; fail=1; }
python3 "$here/test-x87-res-ftol2.py" > /dev/null && echo "pass x87 resident conversion and folding" || { echo "FAIL x87 resident conversion"; fail=1; }
check_same corpus-O0 t_corpus_O0
check_same corpus-O1 t_corpus_O1
check_same corpus-O2 t_corpus_O2
check_same corpus-O3 t_corpus_O3
check_same corpus-Os t_corpus_Os
check_same corpus-ssse3 t_corpus_ssse3
check_same fuzz fuzz
ENGINE_FAST_FLAGS=1 check_same fuzz-fast-flags fuzz
zsh "$here/diff-i386.sh" 4 | tail -1 | grep -q 'differences: 0$' && echo "pass test-i386" || { echo "FAIL test-i386"; fail=1; }

"$engine" --kernel "$images/kernel" > /dev/null && echo "pass kernel" || { echo "FAIL kernel"; fail=1; }
for fixture in descriptor-widths kernel-far-jumps; do
    if zsh "$here/build-cross-key-jumps.sh" "${images:A}" "$fixture" && \
        ENGINE_ALARM=30 "$engine" --kernel "$images/$fixture"; then
        echo "pass $fixture"
    else
        echo "FAIL $fixture"
        fail=1
    fi
done
if zsh "$here/build-cross-key-jumps.sh" "${images:A}" shared-table-reuse; then
    reuse_out=$(mktemp "${TMPDIR:-/tmp}/shared-table-reuse.out.XXXXXX")
    reuse_err=$(mktemp "${TMPDIR:-/tmp}/shared-table-reuse.err.XXXXXX")
    if ENGINE_SHARE=1 ENGINE_STATS=1 LC_HVDBT_KEEPER_INACTIVE_GUARD=1 ENGINE_ALARM=60 \
        "$engine" --kernel "$images/shared-table-reuse" >"$reuse_out" 2>"$reuse_err" && \
        grep -q 'shared-table-reuse done, 400 generations, 0 failures' "$reuse_out" && \
        grep -Eq 'membership \(global translator, not per-vCPU\): enabled 1 .* visits 0 ' "$reuse_err" && \
        grep -Eq 'keeper inactive guard \(this vCPU\): enabled 1 .* sharedDirs 0$' "$reuse_err"; then
        echo "pass shared-table-reuse"
    else
        echo "FAIL shared-table-reuse"
        cat "$reuse_out" "$reuse_err"
        fail=1
    fi
    rm -f "$reuse_out" "$reuse_err"
else
    echo "FAIL shared-table-reuse"
    fail=1
fi
# kernel-far-null-stack deliberately needs TCG for its transient invalid
# Engine stack model. Compare that image under real QEMU+hybrid and plain TCG;
# a standalone Engine pass is not the expected behavior for that fixture.
keeper=$(mktemp -d "$images/keeper.XXXXXX") || exit 1
if zsh "$here/build-keeper-smp-fixture.sh" "$keeper/smp"; then
    for cpus in 2 4; do
        ENGINE_SHARE=1 ENGINE_STATS=1 LC_HVDBT_KEEPER_INACTIVE_GUARD=1 ENGINE_ALARM=60 "$engine" --smp "$cpus" \
            "$keeper/smp/keeper-smp" >"$keeper/smp$cpus.out" 2>"$keeper/smp$cpus.err"
        observed=$?
        if python3 "$here/check-keeper-smp-fixture.py" "$keeper/smp$cpus.out" \
            "$keeper/smp$cpus.err" "$observed" --cpus "$cpus" --guard 1; then
            echo "pass experimental shared-keeper retirement, $cpus vCPUs"
        else
            echo "FAIL experimental shared-keeper retirement, $cpus vCPUs"
            fail=1
        fi
    done
else
    echo "FAIL building keeper SMP fixture"
    fail=1
fi
if zsh "$here/build-keeper-fixture.sh" "$keeper/single"; then
    ENGINE_SHARE=1 ENGINE_STATS=1 LC_HVDBT_KEEPER_INACTIVE_GUARD=1 ENGINE_POOL_PAGES=128 ENGINE_ALARM=60 "$engine" \
        --kernel "$keeper/single/keeper-inactive" >"$keeper/pool.out" 2>"$keeper/pool.err"
    observed=$?
    if python3 "$here/check-keeper-fixture.py" "$keeper/pool.out" "$keeper/pool.err" \
        "$observed" --require-pool-reclaim; then
        echo "pass experimental shared-keeper retirement under pool pressure"
    else
        echo "FAIL experimental shared-keeper retirement under pool pressure"
        fail=1
    fi
else
    echo "FAIL building keeper pool fixture"
    fail=1
fi
"$engine" --kernel-capi "$images/kernel" > /dev/null 2>&1 && echo "pass kernel through the C API" || { echo "FAIL kernel through the C API"; fail=1; }
ENGINE_TZCNT=1 ENGINE_ALARM=60 "$engine" --kernel-capi "$images/ymm-state" > /dev/null 2>&1 && echo "pass ymm registers through state round trips and xsave" || { echo "FAIL ymm registers through state round trips and xsave"; fail=1; }
"$engine" --hybrid "$images/hybrid" > /dev/null && echo "pass hybrid" || { echo "FAIL hybrid"; fail=1; }
ENGINE_HYBRID_SMP=1 ENGINE_ALARM=120 "$engine" --hybrid "$images/hybrid" > /dev/null && echo "pass hybrid, a second vCPU joining" || { echo "FAIL hybrid, a second vCPU joining"; fail=1; }
LC_HVDBT_NO_SHARE=1 "$engine" --hybrid "$images/hybrid" > /dev/null && echo "pass hybrid, no sharing" || { echo "FAIL hybrid, no sharing"; fail=1; }
LC_HVDBT_NO_REUSE=1 "$engine" --hybrid "$images/hybrid" > /dev/null && echo "pass hybrid, no reuse" || { echo "FAIL hybrid, no reuse"; fail=1; }
python3 "$here/test-held-irq-stop.py" --lib "$(dirname "$engine")/libEngine.a" && echo "pass hybrid held-irq stop invariants" || { echo "FAIL hybrid held-irq stop invariants"; fail=1; }

# 32-bit code in compatibility mode, in its own kernel. The transcript's hash is TCG's: Tests/diff-compat.sh --update writes it, after comparing with QEMU itself.
compat=$here/x86/compat
if ENGINE_TZCNT=1 ENGINE_ALARM=120 "$engine" --kernel "$images/compat" 2>/dev/null | python3 "$compat/transcript.py" "$compat/tcg-known.txt" | shasum | cut -d' ' -f1 | grep -qf "$compat/tcg-transcript.sha"; then
    echo "pass compat, as TCG's transcript"
else
    echo "FAIL compat: see Tests/diff-compat.sh"
    fail=1
fi
ENGINE_TZCNT=1 "$engine" --kernel-capi "$images/compat" >/dev/null 2>&1 && echo "pass compat through the C API" || { echo "FAIL compat through the C API"; fail=1; }
python3 "$here/test-t2-compat.py" && echo "pass legacy32 compat Tier-2" || { echo "FAIL legacy32 compat Tier-2"; fail=1; }
python3 "$here/test-wow64-compat-r8-r15.py" && echo "pass wow64 compat R8-R15 preservation" || { echo "FAIL wow64 compat R8-R15 preservation"; fail=1; }
python3 "$here/test-wow64-t2-borrow-gpr.py" && echo "pass wow64 Tier-2 borrowed GPR & x87 RNE" || { echo "FAIL wow64 Tier-2 borrowed GPR & x87 RNE"; fail=1; }
python3 "$here/test-hvdbt-b1-b10.py" && echo "pass HVDBT B1-B10 correctness regressions" || { echo "FAIL HVDBT B1-B10 correctness regressions"; fail=1; }
python3 "$here/test-hvdbt-wave2.py" && echo "pass HVDBT Wave 2 optimizations & 64-bit borrowed GPR" || { echo "FAIL HVDBT Wave 2 optimizations & 64-bit borrowed GPR"; fail=1; }
for vcpus in 2 4 8; do
    ENGINE_ALARM=60 "$engine" --smp $vcpus "$images/smp" > /dev/null && echo "pass $vcpus vCPUs" || { echo "FAIL $vcpus vCPUs"; fail=1; }
    ENGINE_SHARE=1 ENGINE_ALARM=60 "$engine" --smp $vcpus "$images/smp" > /dev/null && echo "pass $vcpus vCPUs, keeper rule" || { echo "FAIL $vcpus vCPUs, keeper rule"; fail=1; }
done
exit $fail
