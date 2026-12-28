#!/usr/bin/env python3
"""Self-contained unit tests for WDDM kernel HVCI and NX-pool static safety checks."""
from __future__ import annotations

import contextlib
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPT_DIR = REPO_ROOT / 'Source/scripts'
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from check_wddm_kernel_safety import (
    main as cli_main,
    run_safety_check,
    scan_source_root,
    scan_source_text,
    scan_unified_patch,
    strip_c_comments_and_literals,
)


class TestCheckWddmKernelSafety(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix='vag-kmd-safety-')
        self.td = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_lexical_stripper_eliminates_comment_and_literal_false_positives(self) -> None:
        src = r'''
// Never call MmMapIoSpace or MmMapIoSpaceEx(pa, sz, PAGE_EXECUTE_READWRITE) here!
// Also avoid bare NonPagedPool and unconditional ExInitializeDriverRuntime(DrvRtPoolNxOptIn) \
// continued onto the next line with MmMapIoSpace(pa, sz, MmNonCached);
/*
 * Multi-line block comment explaining HVCI policy:
 *   MmMapIoSpaceEx(pa, sz, PAGE_EXECUTE);
 *   ExAllocatePoolWithTag(NonPagedPool, 16, 'OIVg');
 *   ExInitializeDriverRuntime(DrvRtPoolNxOptIn);
 */
static const char *kMsg1 = "MmMapIoSpace(pa, sz, MmNonCached) and PAGE_EXECUTE_READWRITE and NonPagedPool";
static const wchar_t *kMsg2 = L"ExInitializeDriverRuntime \"NonPagedPool\"";
static const char *kRaw = R"delim(MmMapIoSpace(a,b,c) PAGE_EXECUTE NonPagedPool)delim";
static const ULONG kTag = 'OIVg';
static const char kEsc = '\'';
VOID CleanFunc(PHYSICAL_ADDRESS pa, SIZE_T sz)
{
    PVOID p = MmMapIoSpaceEx(pa, sz, PAGE_READWRITE | PAGE_WRITECOMBINE);
    PVOID q = ExAllocatePoolWithTag(NonPagedPoolNx, 64, 'OIVg');
    (void)p;
    (void)q;
}
'''
        stripped = strip_c_comments_and_literals(src)
        self.assertEqual(len(stripped.splitlines()), len(src.splitlines()))
        self.assertNotIn('PAGE_EXECUTE', stripped)
        self.assertNotIn('ExInitializeDriverRuntime', stripped)
        self.assertNotIn('MmMapIoSpace(', stripped)

        violations = scan_source_text(src, 'viogpu3d/clean.cpp')
        self.assertEqual(violations, [])

    def test_mmio_protect_flags_and_unguarded_mmmapiospace(self) -> None:
        src = '''
VOID TestMmio(PHYSICAL_ADDRESS pa, SIZE_T sz)
{
    PVOID a = MmMapIoSpaceEx(pa, sz, PAGE_READONLY);
    PVOID b = MmMapIoSpaceEx(pa, sz, PAGE_READWRITE);
    PVOID c = MmMapIoSpaceEx(pa, sz, PAGE_READWRITE | PAGE_NOCACHE);
    PVOID d = MmMapIoSpaceEx(
        pa,
        sz,
        PAGE_READWRITE | PAGE_WRITECOMBINE
    );
    PVOID bad1 = MmMapIoSpaceEx(pa, sz, PAGE_EXECUTE_READWRITE);
    PVOID bad2 = MmMapIoSpaceEx(pa, sz, PAGE_READWRITE | PAGE_EXECUTE);
    PVOID bad3 = MmMapIoSpaceEx(pa, sz, 0x40);
    PVOID bad4 = MmMapIoSpace(pa, sz, MmNonCached);
#if defined(VIOGPU_WIN7) || defined(VIOGPU_WIN8)
    PVOID ok_legacy1 = MmMapIoSpace(pa, sz, MmCached);
#else
    PVOID ok_modern = MmMapIoSpaceEx(pa, sz, PAGE_READWRITE);
#endif
#ifdef VIOGPU_WDDM1
    PVOID ok_legacy2 = MmMapIoSpace(pa, sz, MmWriteCombined);
#endif
#if NTDDI_VERSION < NTDDI_WIN10
    PVOID ok_legacy3 = MmMapIoSpace(pa, sz, MmNonCached);
#endif
}
'''
        violations = scan_source_text(src, 'common/mmio.cpp')
        by_rule = [(v.rule, v.line) for v in violations]
        self.assertEqual(
            by_rule,
            [
                ('MMIO_EXECUTABLE_FLAG', 12),
                ('MMIO_EXECUTABLE_FLAG', 13),
                ('MMIO_UNRECOGNIZED_PROTECT_FLAG', 14),
                ('UNGUARDED_MM_MAP_IO_SPACE', 15),
            ],
        )

    def test_multi_os_ex_initialize_driver_runtime_and_driver_entry_optin(self) -> None:
        # 1. Unconditional ExInitializeDriverRuntime breaks Vista/Win7 -> MUST FAIL.
        uncond_src = '''
extern "C" NTSTATUS DriverEntry(DRIVER_OBJECT *drv, UNICODE_STRING *reg)
{
    ExInitializeDriverRuntime(DrvRtPoolNxOptIn);
    return STATUS_SUCCESS;
}
'''
        v_uncond = scan_source_text(uncond_src, 'viogpu3d/driver.cpp')
        rules = [v.rule for v in v_uncond]
        self.assertIn('UNCONDITIONAL_EX_INITIALIZE_DRIVER_RUNTIME', rules)

        # 2. Missing DrvRtPoolNxOptIn in DriverEntry -> MUST FAIL.
        missing_src = '''
extern "C" NTSTATUS DriverEntry(DRIVER_OBJECT *drv, UNICODE_STRING *reg)
{
    return STATUS_SUCCESS;
}
'''
        v_missing = scan_source_text(missing_src, 'viogpu3d/driver.cpp')
        self.assertEqual([v.rule for v in v_missing], ['MISSING_MODERN_POOL_NX_OPTIN'])

        # 3. Properly guarded with NTDDI_VERSION >= NTDDI_WIN8 -> PASS.
        good_ntddi = '''
extern "C" NTSTATUS DriverEntry(DRIVER_OBJECT *drv, UNICODE_STRING *reg)
{
#if NTDDI_VERSION >= NTDDI_WIN8
    ExInitializeDriverRuntime(DrvRtPoolNxOptIn);
#endif
    return STATUS_SUCCESS;
}
'''
        self.assertEqual(scan_source_text(good_ntddi, 'viogpu3d/driver.cpp'), [])

        # 4. Bare `#ifndef VIOGPU_WIN7` alone STILL leaks into Vista (which defines VIOGPU_VISTA=1,
        # not VIOGPU_WIN7), even when VIOGPU_VISTA does not appear anywhere in the file -> MUST FAIL!
        bare_ifndef_win7 = '''
extern "C" NTSTATUS DriverEntry(DRIVER_OBJECT *drv, UNICODE_STRING *reg)
{
#ifndef VIOGPU_WIN7
    ExInitializeDriverRuntime(DrvRtPoolNxOptIn);
#endif
    return STATUS_SUCCESS;
}
'''
        v_bare_win7 = scan_source_text(bare_ifndef_win7, 'viogpu3d/driver.cpp')
        self.assertIn('UNCONDITIONAL_EX_INITIALIZE_DRIVER_RUNTIME', [v.rule for v in v_bare_win7])

        # 5. `#ifdef VIOGPU_VISTA ... #else` leaks into Win7 -> MUST FAIL!
        vista_else_leak = '''
extern "C" NTSTATUS DriverEntry(DRIVER_OBJECT *drv, UNICODE_STRING *reg)
{
#ifdef VIOGPU_VISTA
    ULONG ver = 1;
#else
    ExInitializeDriverRuntime(DrvRtPoolNxOptIn);
#endif
    return STATUS_SUCCESS;
}
'''
        v_vista_else = scan_source_text(vista_else_leak, 'viogpu3d/driver.cpp')
        self.assertIn('UNCONDITIONAL_EX_INITIALIZE_DRIVER_RUNTIME', [v.rule for v in v_vista_else])

        # 6. `#ifdef VIOGPU_WIN8 ... #else` leaks into BOTH Vista and Win7 -> MUST FAIL!
        win8_else_leak = '''
extern "C" NTSTATUS DriverEntry(DRIVER_OBJECT *drv, UNICODE_STRING *reg)
{
#ifdef VIOGPU_WIN8
    ULONG ver = 8;
#else
    ExInitializeDriverRuntime(DrvRtPoolNxOptIn);
#endif
    return STATUS_SUCCESS;
}
'''
        v_win8_else = scan_source_text(win8_else_leak, 'viogpu3d/driver.cpp')
        self.assertIn('UNCONDITIONAL_EX_INITIALIZE_DRIVER_RUNTIME', [v.rule for v in v_win8_else])

        # 7. Properly guarded with !defined(VIOGPU_VISTA) && !defined(VIOGPU_WIN7) -> PASS!
        vista_win7_safe = '''
extern "C" NTSTATUS DriverEntry(DRIVER_OBJECT *drv, UNICODE_STRING *reg)
{
#if !defined(VIOGPU_VISTA) && !defined(VIOGPU_WIN7)
    ExInitializeDriverRuntime(DrvRtPoolNxOptIn);
#endif
    return STATUS_SUCCESS;
}
'''
        self.assertEqual(scan_source_text(vista_win7_safe, 'viogpu3d/driver.cpp'), [])

        # 8. Properly guarded via `#ifndef VIOGPU_WDDM1` or `#else` of Vista||Win7 -> PASS!
        wddm1_safe = '''
extern "C" NTSTATUS DriverEntry(DRIVER_OBJECT *drv, UNICODE_STRING *reg)
{
#ifndef VIOGPU_WDDM1
    ExInitializeDriverRuntime(DrvRtPoolNxOptIn);
#endif
    return STATUS_SUCCESS;
}
'''
        self.assertEqual(scan_source_text(wddm1_safe, 'viogpu3d/driver.cpp'), [])

        else_after_vista_or_win7 = '''
extern "C" NTSTATUS DriverEntry(DRIVER_OBJECT *drv, UNICODE_STRING *reg)
{
#if defined(VIOGPU_VISTA) || defined(VIOGPU_WIN7)
    ULONG legacy = 1;
#else
    ExInitializeDriverRuntime(DrvRtPoolNxOptIn);
#endif
    return STATUS_SUCCESS;
}
'''
        self.assertEqual(scan_source_text(else_after_vista_or_win7, 'viogpu3d/driver.cpp'), [])

        # 9. Dynamic runtime lookup via MmGetSystemRoutineAddress, including pointer variable
        # whose name contains the substring `ExInitializeDriverRuntime` -> PASS!
        dynamic_optin = '''
extern "C" NTSTATUS DriverEntry(DRIVER_OBJECT *drv, UNICODE_STRING *reg)
{
    typedef VOID (*PFN_EX_INIT_DRV_RT)(ULONG);
    UNICODE_STRING name = RTL_CONSTANT_STRING(L"ExInitializeDriverRuntime");
    PFN_EX_INIT_DRV_RT pExInitializeDriverRuntime =
        (PFN_EX_INIT_DRV_RT)MmGetSystemRoutineAddress(&name);
    if (pExInitializeDriverRuntime) {
        pExInitializeDriverRuntime(DrvRtPoolNxOptIn);
    }
    return STATUS_SUCCESS;
}
'''
        self.assertEqual(scan_source_text(dynamic_optin, 'viogpu3d/driver.cpp'), [])

    def test_bare_nonpaged_pool_and_compat_macro_shim(self) -> None:
        src = '''
#if defined(VIOGPU_VISTA) || defined(VIOGPU_WIN7)
#ifdef NonPagedPoolNx
#undef NonPagedPoolNx
#endif
#define NonPagedPoolNx NonPagedPool
#define VIOGPU_NONPAGED_POOL NonPagedPool
#endif

#define UNGUARDED_BAD_POOL NonPagedPool

VOID AllocTest()
{
    PVOID ok1 = ExAllocatePoolWithTag(NonPagedPoolNx, 32, 'OIVg');
    PVOID ok2 = ExAllocatePoolWithTag(VIOGPU_NONPAGED_POOL, 32, 'OIVg');
    PVOID ok3 = ExAllocatePoolWithTag(PagedPool, 32, 'OIVg');
    PVOID bad1 = ExAllocatePoolWithTag(NonPagedPool, 32, 'OIVg');
    PVOID bad2 = ExAllocatePoolWithTag(NonPagedPoolExecute, 32, 'OIVg');
    PVOID bad3 = new (NonPagedPoolNX) ULONG[4];
}
'''
        violations = scan_source_text(src, 'common/pool.cpp')
        self.assertEqual(
            [(v.rule, v.line) for v in violations],
            [
                ('BARE_NONPAGED_POOL', 10),
                ('BARE_NONPAGED_POOL', 17),
                ('EXECUTABLE_NONPAGED_POOL', 18),
                ('NONPAGED_POOL_NX_CASING', 19),
            ],
        )

    def test_root_scan_ignores_build_dirs_and_supports_baseline_and_cli(self) -> None:
        root = self.td / 'viogpu-wddm'
        (root / 'viogpu3d').mkdir(parents=True)
        (root / 'common').mkdir(parents=True)
        (root / 'viogpu3d/objfre_win10_amd64/amd64').mkdir(parents=True)

        (root / 'common/good.cpp').write_text(
            'VOID f() { ExAllocatePoolWithTag(NonPagedPoolNx, 16, \'OIVg\'); }\n',
            encoding='utf-8',
        )
        # Build output file with bad code should be ignored.
        (root / 'viogpu3d/objfre_win10_amd64/amd64/generated.cpp').write_text(
            'VOID f() { ExAllocatePoolWithTag(NonPagedPool, 16, \'OIVg\'); }\n',
            encoding='utf-8',
        )
        (root / 'viogpu3d/driver.cpp').write_text(
            'extern "C" NTSTATUS DriverEntry(DRIVER_OBJECT *d, UNICODE_STRING *r)\n'
            '{\n'
            '#if NTDDI_VERSION >= NTDDI_WIN8\n'
            '    ExInitializeDriverRuntime(DrvRtPoolNxOptIn);\n'
            '#endif\n'
            '    PVOID p = ExAllocatePoolWithTag(NonPagedPool, 8, \'OIVg\');\n'
            '    return p ? STATUS_SUCCESS : STATUS_NO_MEMORY;\n'
            '}\n',
            encoding='utf-8',
        )

        files, violations = scan_source_root(root)
        self.assertEqual(files, ['viogpu3d/driver.cpp', 'common/good.cpp'])
        self.assertEqual([(v.rule, v.path, v.line) for v in violations], [('BARE_NONPAGED_POOL', 'viogpu3d/driver.cpp', 6)])

        # Baseline suppresses only the matched known item.
        baseline = self.td / 'baseline.json'
        baseline.write_text(
            json.dumps([{'rule': 'BARE_NONPAGED_POOL', 'path': 'viogpu3d/driver.cpp', 'line': 6}]),
            encoding='utf-8',
        )
        rep_base = run_safety_check(root=root, baseline_path=baseline)
        self.assertTrue(rep_base['passed'])
        self.assertEqual(rep_base['violation_count'], 0)
        self.assertEqual(rep_base['baselined_count'], 1)

        # CLI without baseline -> exit 1; with baseline -> exit 0.
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc_fail = cli_main(['--root', str(root), '--json'])
        self.assertEqual(rc_fail, 1)
        self.assertEqual(json.loads(out.getvalue())['violation_count'], 1)

        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc_pass = cli_main(['--root', str(root), '--baseline', str(baseline), '--json'])
        self.assertEqual(rc_pass, 0)
        self.assertEqual(json.loads(out.getvalue())['baselined_count'], 1)

    def test_unified_patch_mode_scans_added_and_context_only_with_exact_lines(self) -> None:
        patch_file = self.td / 'test.patch'
        patch_file.write_text(
            'diff --git a/common/viogpu_idr.cpp b/common/viogpu_idr.cpp\n'
            '--- a/common/viogpu_idr.cpp\n'
            '+++ b/common/viogpu_idr.cpp\n'
            '@@ -196,4 +196,5 @@ VOID Reserve()\n'
            '         // Removing bad NonPagedPool below:\n'
            '-        ULONG *old_items = new (NonPagedPool) ULONG[8];\n'
            '+        ULONG *new_items = new (NonPagedPoolNx) ULONG[8];\n'
            '+        ULONG *bad_items = new (NonPagedPool) ULONG[8];\n'
            '         return;\n'
            'diff --git a/viogpu3d/viogpu_adapter.cpp b/viogpu3d/viogpu_adapter.cpp\n'
            '--- a/viogpu3d/viogpu_adapter.cpp\n'
            '+++ b/viogpu3d/viogpu_adapter.cpp\n'
            '@@ -100,2 +100,4 @@ VOID Map()\n'
            '     PHYSICAL_ADDRESS pa;\n'
            '+    PVOID bad = MmMapIoSpaceEx(pa, PAGE_SIZE, PAGE_EXECUTE_READ);\n'
            '     return;\n',
            encoding='utf-8',
        )
        files, violations = scan_unified_patch(patch_file)
        self.assertEqual(files, ['common/viogpu_idr.cpp', 'viogpu3d/viogpu_adapter.cpp'])
        self.assertEqual(
            [(v.rule, v.path, v.line) for v in violations],
            [
                ('BARE_NONPAGED_POOL', 'common/viogpu_idr.cpp', 198),
                ('MMIO_EXECUTABLE_FLAG', 'viogpu3d/viogpu_adapter.cpp', 101),
            ],
        )

    def test_canonical_viogpu_patch_real_scan_has_no_comment_false_positives(self) -> None:
        patch_path = REPO_ROOT / 'Source/vendor/patches/viogpu-wddm-win7-wddm11.patch'
        self.assertTrue(patch_path.is_file(), f'Expected canonical patch at {patch_path}')
        files, violations = scan_unified_patch(patch_path)
        self.assertIn('viogpu3d/driver.cpp', files)
        self.assertIn('common/helper.h', files)
        self.assertIn('common/viogpu_pci.cpp', files)
        self.assertEqual(violations, [], f'Expected 0 kernel safety violations in canonical patch, got: {violations}')

    def test_clean_ci_checkout_falls_back_to_canonical_patch(self) -> None:
        fake_repo = self.td / 'clean_ci_repo'
        patch_dir = fake_repo / 'Source/vendor/patches'
        patch_dir.mkdir(parents=True)
        (patch_dir / 'viogpu-wddm-win7-wddm11.patch').write_text(
            'diff --git a/common/ok.cpp b/common/ok.cpp\n'
            '--- a/common/ok.cpp\n'
            '+++ b/common/ok.cpp\n'
            '@@ -1,1 +1,2 @@\n'
            ' // clean\n'
            '+PVOID p = ExAllocatePoolWithTag(NonPagedPoolNx, 16, \'OIVg\');\n',
            encoding='utf-8',
        )
        rep = run_safety_check(repo_root=fake_repo)
        self.assertEqual(rep['mode'], 'patch')
        self.assertTrue(rep['passed'])
        self.assertEqual(rep['file_count'], 1)


if __name__ == '__main__':
    unittest.main()
