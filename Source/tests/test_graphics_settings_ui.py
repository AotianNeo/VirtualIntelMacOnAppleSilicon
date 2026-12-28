"""Localization and AppKit layout tests for VM Settings Graphics UI.

Verifies:
1. Localizable.xcstrings completeness, format specifier parity, and CJK spacing
   rules across all locales for every VIMLocalized string in VIMMachineSettings.m
   and VIMD3DMetalSetupWindow.m, with no unused settings.graphics.apis.* keys.
2. User UX invariants in VIMMachineSettings.m:
   - Only actionable 3D Graphics controls (DirectX Backend and Video Memory) are
     shown; no read-only Vulkan & OpenGL status row or manual Vulkan toggles.
   - No hardcoded guest OpenGL version numbers (e.g. OpenGL 4.2/2.1/4.5) in
     host VM Settings copy.
3. Live headless AppKit rendering of VIMConfigurationWindow's Graphics pane
   across Windows 11, Windows 7, Windows Vista, Windows XP, and macOS Mojave
   in both English and Simplified Chinese when compiled app objects exist
   (via VAG_TEST_DERIVED_DATA or Source/Build/{App,DerivedDataAppKit}), verifying section grouping,
   caption alignment, pre-Vista omission, and zero truncation or clipping.
"""

from __future__ import annotations

import collections
import json
import os
from pathlib import Path
import platform
import plistlib
import re
import shutil
import subprocess
import tempfile
import unittest

SOURCE = Path(__file__).resolve().parents[1]
APP_SRC = SOURCE / "VirtualIntelMac"
CATALOG = APP_SRC / "Localizable.xcstrings"

FORMAT_SPECIFIER = re.compile(
    r"%(?:(\d+)\$)?[-+ #0]*(?:\d+|\*)?(?:\.(?:\d+|\*))?(?:hh|ll|[hljztL])?([@diuoxXfFeEgGaAcCsSp%])"
)
CJK_LATIN_SPACE = re.compile(
    r"[\u3400-\u9fff][ \u00a0]+[A-Za-z0-9]|[A-Za-z0-9][ \u00a0]+[\u3400-\u9fff]"
)

REQUIRED_GRAPHICS_KEYS = (
    "settings.graphics.section-display",
    "settings.graphics.section-3d",
    "settings.graphics.windows-auto-scaling",
    "settings.graphics.windows-footer",
    "settings.graphics.windows-footer-display-only",
    "settings.directx-backend.title",
    "settings.directx-backend.tooltip",
    "settings.directx-backend.hint-dxmt",
    "settings.directx-backend.hint-ready",
    "settings.directx-backend.hint-ready-dx12",
    "settings.directx-backend.hint-missing",
    "settings.vram.title",
)

APPKIT_PROBE_OBJC = r"""
#import <Cocoa/Cocoa.h>
#import "VIMMachine.h"
#import "VIMMachineSettings.h"

@interface NSWindowController (GraphicsProbe)
@property NSString *section;
@property(nonatomic, copy) NSString *selectedCategory;
- (instancetype)initWithMachine:(VIMMachine *)machine;
- (void)render;
@end

static void CollectViews(NSView *root, NSMutableArray<NSView *> *out) {
    if (!root) return;
    [out addObject:root];
    if ([root isKindOfClass:NSGridView.class]) {
        NSGridView *grid = (NSGridView *)root;
        for (NSInteger r = 0; r < grid.numberOfRows; r++) {
            for (NSInteger c = 0; c < grid.numberOfColumns; c++) {
                NSView *cellView = [grid cellAtColumnIndex:c rowIndex:r].contentView;
                if (cellView) CollectViews(cellView, out);
            }
        }
    }
    for (NSView *sub in root.subviews) {
        if (![out containsObject:sub]) CollectViews(sub, out);
    }
}

static NSDictionary *InspectGraphicsPane(NSString *guest, NSDictionary *extra, NSString *rootDir, NSString *screenshotDir, NSString *langTag) {
    NSMutableDictionary *cfg = [@{
        @"Identifier": NSUUID.UUID.UUIDString,
        @"Name": [NSString stringWithFormat:@"Test-%@", guest],
        @"Guest": guest,
        @"CPUCount": @4,
        @"MemoryMiB": @4096,
        @"Disk": @"Disks/System.qcow2",
        @"InstallState": @"installed",
    } mutableCopy];
    if (extra) [cfg addEntriesFromDictionary:extra];

    VIMMachine *machine = [VIMMachine new];
    NSString *pkg = [rootDir stringByAppendingPathComponent:[cfg[@"Name"] stringByAppendingString:@".vintelmac"]];
    [machine setValue:[NSURL fileURLWithPath:pkg] forKey:@"URL"];
    [machine setValue:[cfg copy] forKey:@"configuration"];

    Class winCls = NSClassFromString(@"VIMConfigurationWindow");
    NSWindowController *ctrl = [[winCls alloc] initWithMachine:machine];
    ctrl.section = @"Hardware";
    ctrl.selectedCategory = @"Graphics";
    [ctrl render];
    [ctrl.window.contentView layoutSubtreeIfNeeded];

    if (screenshotDir.length) {
        NSView *content = ctrl.window.contentView;
        NSBitmapImageRep *rep = [content bitmapImageRepForCachingDisplayInRect:content.bounds];
        if (rep) {
            [content cacheDisplayInRect:content.bounds toBitmapImageRep:rep];
            NSData *png = [rep representationUsingType:NSBitmapImageFileTypePNG properties:@{}];
            NSString *fileName = [NSString stringWithFormat:@"graphics-%@-%@.png", guest, langTag ?: @"default"];
            [png writeToFile:[screenshotDir stringByAppendingPathComponent:fileName] atomically:YES];
        }
    }

    NSMutableArray<NSView *> *all = [NSMutableArray new];
    CollectViews(ctrl.window.contentView, all);

    NSView *detailDoc = nil;
    CGFloat paneHeight = 0;
    for (NSView *v in all) {
        if ([v isKindOfClass:NSScrollView.class] && [v.identifier isEqual:@"ConfigurationDetail"]) {
            detailDoc = ((NSScrollView *)v).documentView;
            paneHeight = detailDoc.subviews.firstObject.fittingSize.height;
            break;
        }
    }

    NSMutableArray<NSView *> *detailViews = [NSMutableArray new];
    CollectViews(detailDoc ?: ctrl.window.contentView, detailViews);

    NSMutableArray<NSNumber *> *gridCaptionWidths = [NSMutableArray new];
    NSMutableArray<NSArray<NSString *> *> *gridRowCaptions = [NSMutableArray new];
    NSMutableArray<NSString *> *texts = [NSMutableArray new];
    NSMutableArray<NSString *> *buttonTitles = [NSMutableArray new];
    NSMutableArray<NSString *> *popupLabels = [NSMutableArray new];
    NSMutableArray<NSString *> *layoutIssues = [NSMutableArray new];

    for (NSView *v in detailViews) {
        if ([v isKindOfClass:NSGridView.class]) {
            NSGridView *g = (NSGridView *)v;
            if (g.numberOfColumns == 2) {
                [gridCaptionWidths addObject:@([g columnAtIndex:0].width)];
                NSMutableArray<NSString *> *captions = [NSMutableArray new];
                for (NSInteger r = 0; r < g.numberOfRows; r++) {
                    NSView *cell = [g cellAtColumnIndex:0 rowIndex:r].contentView;
                    if ([cell isKindOfClass:NSTextField.class]) {
                        [captions addObject:((NSTextField *)cell).stringValue ?: @""];
                    }
                }
                [gridRowCaptions addObject:captions];
            }
        } else if ([v isKindOfClass:NSTextField.class]) {
            NSTextField *tf = (NSTextField *)v;
            if (tf.stringValue.length) [texts addObject:tf.stringValue];
            if (detailDoc && !tf.hidden && tf.stringValue.length && tf.superview) {
                NSRect rect = [tf.superview convertRect:[tf alignmentRectForFrame:tf.frame] toView:detailDoc];
                if (NSMaxX(rect) > NSWidth(detailDoc.bounds) + 1.0) {
                    [layoutIssues addObject:[NSString stringWithFormat:@"clipped-text:%@(%.1f>%.1f)", tf.stringValue, NSMaxX(rect), NSWidth(detailDoc.bounds)]];
                }
                if (tf.usesSingleLineMode || tf.maximumNumberOfLines == 1) {
                    CGFloat intrinsicW = tf.intrinsicContentSize.width;
                    if (intrinsicW != NSViewNoIntrinsicMetric && NSWidth(tf.frame) + 1.0 < intrinsicW) {
                        [layoutIssues addObject:[NSString stringWithFormat:@"truncated-text:%@(%.1f<%.1f)", tf.stringValue, NSWidth(tf.frame), intrinsicW]];
                    }
                }
            }
        } else if ([v isKindOfClass:NSPopUpButton.class]) {
            NSPopUpButton *pb = (NSPopUpButton *)v;
            if (pb.accessibilityLabel.length) [popupLabels addObject:pb.accessibilityLabel];
            if (detailDoc && !pb.hidden && pb.superview) {
                NSRect rect = [pb.superview convertRect:[pb alignmentRectForFrame:pb.frame] toView:detailDoc];
                if (NSMaxX(rect) > NSWidth(detailDoc.bounds) + 1.0) {
                    [layoutIssues addObject:[NSString stringWithFormat:@"clipped-popup:%@(%.1f>%.1f)", pb.accessibilityLabel ?: pb.titleOfSelectedItem ?: @"", NSMaxX(rect), NSWidth(detailDoc.bounds)]];
                }
            }
        } else if ([v isKindOfClass:NSButton.class]) {
            NSButton *b = (NSButton *)v;
            if (b.title.length) [buttonTitles addObject:b.title];
            if (detailDoc && !b.hidden && b.title.length && b.superview) {
                NSRect rect = [b.superview convertRect:[b alignmentRectForFrame:b.frame] toView:detailDoc];
                if (NSMaxX(rect) > NSWidth(detailDoc.bounds) + 1.0) {
                    [layoutIssues addObject:[NSString stringWithFormat:@"clipped-button:%@(%.1f>%.1f)", b.title, NSMaxX(rect), NSWidth(detailDoc.bounds)]];
                }
                CGFloat intrinsicW = b.intrinsicContentSize.width;
                if (intrinsicW != NSViewNoIntrinsicMetric && NSWidth(b.frame) + 1.0 < intrinsicW) {
                    [layoutIssues addObject:[NSString stringWithFormat:@"truncated-button:%@(%.1f<%.1f)", b.title, NSWidth(b.frame), intrinsicW]];
                }
            }
        }
    }

    CGFloat windowWidth = NSWidth(ctrl.window.contentView.bounds);
    [ctrl close];

    return @{
        @"guest": guest,
        @"windowWidth": @(windowWidth),
        @"paneHeight": @(paneHeight),
        @"gridCaptionWidths": gridCaptionWidths,
        @"gridRowCaptions": gridRowCaptions,
        @"texts": texts,
        @"buttonTitles": buttonTitles,
        @"popupLabels": popupLabels,
        @"layoutIssues": layoutIssues,
    };
}

int main(int argc, const char *argv[]) {
    @autoreleasepool {
        [NSApplication sharedApplication];
        NSString *rootDir = argc > 1 ? @(argv[argc - 1]) : NSTemporaryDirectory();
        const char *shotEnv = getenv("VAG_GRAPHICS_UI_SCREENSHOT_DIR");
        NSString *screenshotDir = shotEnv && shotEnv[0] ? @(shotEnv) : nil;
        const char *langEnv = getenv("VAG_GRAPHICS_UI_LANG_TAG");
        NSString *langTag = langEnv && langEnv[0] ? @(langEnv) : nil;
        NSArray *results = @[
            InspectGraphicsPane(@"win11", @{@"GuestArch": @"x64", @"NeptuneBackend": @"dxmt"}, rootDir, screenshotDir, langTag),
            InspectGraphicsPane(@"win7", @{@"GuestArch": @"x64", @"NeptuneBackend": @"dxmt"}, rootDir, screenshotDir, langTag),
            InspectGraphicsPane(@"vista", @{@"GuestArch": @"x64", @"NeptuneBackend": @"dxmt"}, rootDir, screenshotDir, langTag),
            InspectGraphicsPane(@"winxp", @{@"GuestArch": @"x86"}, rootDir, screenshotDir, langTag),
            InspectGraphicsPane(@"mojave", @{}, rootDir, screenshotDir, langTag),
        ];
        NSData *json = [NSJSONSerialization dataWithJSONObject:results options:0 error:nil];
        fwrite(json.bytes, 1, json.length, stdout);
        fputc('\n', stdout);
        fflush(stdout);
    }
    return 0;
}
"""


def _format_arguments(text: str) -> collections.Counter[tuple[int, str]]:
    result: collections.Counter[tuple[int, str]] = collections.Counter()
    index = 0
    for match in FORMAT_SPECIFIER.finditer(text):
        if match[2] == "%":
            continue
        index += 1
        spec = re.sub(r"^%\d+\$", "%", match[0])
        result[(int(match[1]) if match[1] else index, spec)] += 1
    return result


def _find_build_products() -> tuple[Path, Path] | None:
    env_dd = os.environ.get("VAG_TEST_DERIVED_DATA", "").strip()
    candidates = [Path(env_dd)] if env_dd else [SOURCE / "Build/App", SOURCE / "Build/DerivedDataAppKit"]
    arch = platform.machine()
    src_mtime = max(
        (APP_SRC / "VIMMachineSettings.m").stat().st_mtime,
        CATALOG.stat().st_mtime,
    )
    for dd in candidates:
        if not dd.is_dir():
            continue
        for config in ("Debug", "Release"):
            app_dir = dd / "Build/Products" / config / "ChimeraVM.app"
            en_strings = app_dir / "Contents/Resources/en.lproj/Localizable.strings"
            if not en_strings.is_file() or en_strings.stat().st_mtime < src_mtime:
                continue
            for project in ("ChimeraVM", "VirtualIntelMac"):
                obj_dir = (
                    dd / "Build/Intermediates.noindex" / f"{project}.build" / config
                    / "ChimeraVM.build/Objects-normal" / arch
                )
                settings_obj = obj_dir / "VIMMachineSettings.o"
                if settings_obj.is_file() and settings_obj.stat().st_mtime >= src_mtime:
                    return obj_dir, app_dir
    return None


class GraphicsSettingsLocalizationTests(unittest.TestCase):
    def test_catalog_graphics_keys_complete_and_valid(self) -> None:
        doc = json.loads(CATALOG.read_text(encoding="utf-8"))
        self.assertEqual(doc["sourceLanguage"], "en")
        strings = doc["strings"]
        locales = sorted({loc for entry in strings.values() for loc in entry.get("localizations", {})})
        self.assertGreaterEqual(len(locales), 2)
        self.assertIn("en", locales)
        self.assertIn("zh-Hans", locales)

        for key in REQUIRED_GRAPHICS_KEYS:
            self.assertIn(key, strings, f"Missing required Graphics localization key: {key}")
            locs = strings[key].get("localizations", {})
            for loc in locales:
                val = locs.get(loc, {}).get("stringUnit", {}).get("value", "")
                self.assertTrue(val, f"Empty {loc} translation for {key}")
            en_val = locs["en"]["stringUnit"]["value"]
            zh_val = locs["zh-Hans"]["stringUnit"]["value"]
            self.assertEqual(_format_arguments(en_val), _format_arguments(zh_val), f"Format mismatch for {key}")
            self.assertIsNone(CJK_LATIN_SPACE.search(zh_val), f"Manual CJK/Latin space in {key}: {zh_val!r}")

        leftover_api_keys = [k for k in strings if k.startswith("settings.graphics.apis.")]
        self.assertEqual(
            leftover_api_keys,
            [],
            f"Unused non-actionable settings.graphics.apis.* keys remain in Localizable.xcstrings: {leftover_api_keys}",
        )

    def test_settings_sources_match_catalog_and_ux_policy(self) -> None:
        strings = json.loads(CATALOG.read_text(encoding="utf-8"))["strings"]
        for filename in ("VIMMachineSettings.m", "VIMD3DMetalSetupWindow.m"):
            src = (APP_SRC / filename).read_text(encoding="utf-8")
            calls = re.findall(r'VIMLocalized\(@"([^"\n]+)",\s*@"((?:[^"\\]|\\.)*)"\)', src)
            self.assertEqual(
                len(calls),
                len(re.findall(r"\bVIMLocalized\(", src)),
                f"{filename}: all VIMLocalized calls must use literal keys and fallbacks",
            )
            for key, fallback in calls:
                self.assertIn(key, strings, f"{filename}: missing catalog key {key}")
                expected_en = strings[key]["localizations"]["en"]["stringUnit"]["value"]
                self.assertEqual(json.loads('"' + fallback + '"'), expected_en, f"{filename}: fallback drift for {key}")

        settings_src = (APP_SRC / "VIMMachineSettings.m").read_text(encoding="utf-8")
        # No hardcoded guest OpenGL versions in host VM Settings UI.
        self.assertIsNone(
            re.search(r"OpenGL\s+\d+\.\d+", settings_src),
            "VIMMachineSettings.m must not hardcode guest OpenGL version numbers",
        )
        # Vulkan must remain automatic with no manual toggles or non-actionable status row.
        self.assertIsNone(
            re.search(r"checkboxWithTitle:.*Vulkan|VulkanEnabled|EnableVulkan", settings_src),
            "VIMMachineSettings.m must not expose a manual Vulkan toggle",
        )
        self.assertNotIn(
            "settings.graphics.apis.",
            settings_src,
            "VIMMachineSettings.m must not render a non-actionable Vulkan & OpenGL row",
        )
        self.assertNotIn(
            "VIMHostHasBundledVulkanICD",
            settings_src,
            "VIMMachineSettings.m must not keep dead VIMHostHasBundledVulkanICD helper",
        )

    @unittest.skipUnless(platform.system() == "Darwin", "requires macOS xcstringstool")
    def test_xcstrings_compiles_cleanly(self) -> None:
        with tempfile.TemporaryDirectory(prefix="vag-xcstrings-compile-") as td:
            subprocess.run(
                ["xcrun", "xcstringstool", "compile", str(CATALOG), "--output-directory", td],
                check=True,
                capture_output=True,
                text=True,
            )
            for lang in ("en", "zh-Hans"):
                self.assertTrue((Path(td) / f"{lang}.lproj/Localizable.strings").is_file())


@unittest.skipUnless(platform.system() == "Darwin" and platform.machine() == "arm64", "requires Apple Silicon macOS")
class GraphicsSettingsAppKitLayoutTests(unittest.TestCase):
    def test_live_graphics_pane_layout_and_localization(self) -> None:
        found = _find_build_products()
        if found is None:
            self.skipTest("No compiled DerivedData found (set VAG_TEST_DERIVED_DATA or build Source/Build/App)")
        obj_dir, app_dir = found
        inputs = sorted(str(p) for p in obj_dir.glob("*.o") if p.name != "main.o")
        self.assertTrue(inputs, "Expected compiled app objects")

        with tempfile.TemporaryDirectory(prefix="vag-graphics-ui-probe-") as td:
            work = Path(td)
            contents = work / "GraphicsUIProbe.app/Contents"
            resources = contents / "Resources"
            executable = contents / "MacOS/GraphicsUIProbe"
            executable.parent.mkdir(parents=True)
            resources.mkdir()
            (contents / "Info.plist").write_bytes(
                plistlib.dumps(
                    {
                        "CFBundleExecutable": executable.name,
                        "CFBundleIdentifier": "com.aotianneo.chimeravm.graphics-ui-probe",
                        "CFBundlePackageType": "APPL",
                        "CFBundleDevelopmentRegion": "en",
                    }
                )
            )
            for lproj in (app_dir / "Contents/Resources").glob("*.lproj"):
                shutil.copytree(lproj, resources / lproj.name, dirs_exist_ok=True)

            probe_src = work / "probe.m"
            probe_src.write_text(APPKIT_PROBE_OBJC, encoding="utf-8")
            subprocess.run(
                [
                    "xcrun",
                    "clang",
                    "-fobjc-arc",
                    "-fmodules",
                    "-framework",
                    "Cocoa",
                    "-lbsm",
                    "-lz",
                    "-weak_framework",
                    "MetalFX",
                    "-I",
                    str(APP_SRC),
                    str(probe_src),
                    *inputs,
                    "-o",
                    str(executable),
                ],
                check=True,
                capture_output=True,
                text=True,
            )

            for lang in ("en", "zh-Hans"):
                env = os.environ.copy()
                env["VAG_GRAPHICS_UI_LANG_TAG"] = lang
                proc = subprocess.run(
                    [str(executable), "-AppleLanguages", f"({lang})", str(work)],
                    check=True,
                    capture_output=True,
                    text=True,
                    env=env,
                )
                by_guest = {item["guest"]: item for item in json.loads(proc.stdout)}

                expected_section_display = "显示" if lang == "zh-Hans" else "Display"
                expected_section_3d = "3D图形" if lang == "zh-Hans" else "3D Graphics"
                expected_3d_captions = (
                    ["DirectX后端：", "显存："] if lang == "zh-Hans" else ["DirectX Backend:", "Video Memory:"]
                )
                expected_xp_footer = (
                    "显示更改即时生效。" if lang == "zh-Hans" else "Display changes apply immediately."
                )

                # Vista, Win7, Win11 get 2 aligned grids (Display + 3D Graphics) with only
                # actionable 3D controls (DirectX Backend + Video Memory) and zero clipping/truncation.
                for guest in ("win11", "win7", "vista"):
                    info = by_guest[guest]
                    self.assertAlmostEqual(info["windowWidth"], 720.0, places=1)
                    self.assertEqual(len(info["gridCaptionWidths"]), 2, f"{guest}/{lang}: expected 2 grids")
                    self.assertEqual(
                        info["gridCaptionWidths"][0],
                        info["gridCaptionWidths"][1],
                        f"{guest}/{lang}: Display and 3D Graphics caption columns must align",
                    )
                    self.assertEqual(
                        info["gridRowCaptions"][1],
                        expected_3d_captions,
                        f"{guest}/{lang}: 3D Graphics must contain only DirectX Backend and Video Memory rows",
                    )
                    self.assertIn(expected_section_display, info["texts"])
                    self.assertIn(expected_section_3d, info["texts"])
                    self.assertEqual(
                        info["layoutIssues"],
                        [],
                        f"{guest}/{lang}: unexpected truncation/clipping issues: {info['layoutIssues']}",
                    )
                    for text in info["texts"]:
                        self.assertNotIn("Vulkan", text, f"{guest}/{lang}: unexpected Vulkan text {text!r}")
                        self.assertNotIn("OpenGL", text, f"{guest}/{lang}: unexpected OpenGL text {text!r}")
                    for title in info["buttonTitles"]:
                        self.assertNotIn("Vulkan", title, f"{guest}/{lang}: unexpected Vulkan button {title!r}")
                    for label in info["popupLabels"]:
                        self.assertNotIn("Vulkan", label, f"{guest}/{lang}: unexpected Vulkan popup {label!r}")
                        self.assertNotIn("OpenGL", label, f"{guest}/{lang}: unexpected OpenGL popup {label!r}")

                # Windows XP (pre-WDDM) omits 3D Graphics controls completely
                xp = by_guest["winxp"]
                self.assertEqual(len(xp["gridCaptionWidths"]), 1)
                self.assertNotIn(expected_section_3d, xp["texts"])
                self.assertIn(expected_xp_footer, xp["texts"])
                self.assertEqual(
                    xp["layoutIssues"],
                    [],
                    f"winxp/{lang}: unexpected truncation/clipping issues: {xp['layoutIssues']}",
                )
                for text in xp["texts"]:
                    self.assertNotIn("Vulkan", text, f"winxp/{lang}: unexpected Vulkan text {text!r}")
                    self.assertNotIn("OpenGL", text, f"winxp/{lang}: unexpected OpenGL text {text!r}")

                # macOS Mojave stays untouched (1 grid, no Windows 3D section)
                mojave = by_guest["mojave"]
                self.assertEqual(len(mojave["gridCaptionWidths"]), 1)
                self.assertNotIn(expected_section_3d, mojave["texts"])
                self.assertEqual(
                    mojave["layoutIssues"],
                    [],
                    f"mojave/{lang}: unexpected truncation/clipping issues: {mojave['layoutIssues']}",
                )


if __name__ == "__main__":
    unittest.main(verbosity=2)
