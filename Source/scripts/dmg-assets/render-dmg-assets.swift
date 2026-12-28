#!/usr/bin/env swift
// Native macOS CoreGraphics/AppKit asset renderer for ChimeraVM DMG.
// Zero third-party dependencies — runs with system Swift on macOS 15/26/27+.

import AppKit
import CoreGraphics
import CoreText
import Foundation
import ImageIO
import UniformTypeIdentifiers

// MARK: - Helpers

func fail(_ message: String) -> Never {
    fputs("render-dmg-assets.swift: error: \(message)\n", stderr)
    exit(1)
}

func colorSRGB(_ r: CGFloat, _ g: CGFloat, _ b: CGFloat, _ a: CGFloat = 1.0) -> CGColor {
    let cs = CGColorSpace(name: CGColorSpace.sRGB)!
    return CGColor(colorSpace: cs, components: [r / 255.0, g / 255.0, b / 255.0, a])!
}

func nsColorSRGB(_ r: CGFloat, _ g: CGFloat, _ b: CGFloat, _ a: CGFloat = 1.0) -> NSColor {
    return NSColor(srgbRed: r / 255.0, green: g / 255.0, blue: b / 255.0, alpha: a)
}

func writePNG(_ image: CGImage, to path: String, dpi: Int) throws {
    let url = URL(fileURLWithPath: path)
    let parent = url.deletingLastPathComponent()
    try FileManager.default.createDirectory(at: parent, withIntermediateDirectories: true)

    guard let dest = CGImageDestinationCreateWithURL(
        url as CFURL,
        UTType.png.identifier as CFString,
        1,
        nil
    ) else {
        fail("Failed to create PNG destination at \(path)")
    }

    let props: [CFString: Any] = [
        kCGImagePropertyDPIWidth: dpi,
        kCGImagePropertyDPIHeight: dpi,
    ]
    CGImageDestinationAddImage(dest, image, props as CFDictionary)
    if !CGImageDestinationFinalize(dest) {
        fail("Failed to write PNG image to \(path)")
    }
}

// MARK: - Background Renderer

struct BackgroundConfig {
    var width: CGFloat = 660
    var height: CGFloat = 400
    var leftX: CGFloat = 185
    var rightX: CGFloat = 475
    var iconY: CGFloat = 195
    var title: String = "ChimeraVM"
    var subtitle: String = "Drag to Applications"
}

func renderBackground(config: BackgroundConfig, scale: Int) -> CGImage {
    let pxW = Int(config.width) * scale
    let pxH = Int(config.height) * scale
    let cs = CGColorSpace(name: CGColorSpace.sRGB)!

    guard let ctx = CGContext(
        data: nil,
        width: pxW,
        height: pxH,
        bitsPerComponent: 8,
        bytesPerRow: 0,
        space: cs,
        bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue
    ) else {
        fail("Failed to allocate CGContext (\(pxW)x\(pxH))")
    }

    ctx.setAllowsAntialiasing(true)
    ctx.setShouldAntialias(true)
    ctx.setAllowsFontSmoothing(true)
    ctx.setShouldSmoothFonts(true)
    ctx.setAllowsFontSubpixelPositioning(true)
    ctx.setShouldSubpixelPositionFonts(true)

    // Scale into logical points (top-down coordinate space matching Finder Iloc)
    ctx.scaleBy(x: CGFloat(scale), y: CGFloat(scale))
    ctx.translateBy(x: 0, y: config.height)
    ctx.scaleBy(x: 1, y: -1)

    let bounds = CGRect(x: 0, y: 0, width: config.width, height: config.height)

    // 1. Base Apple alabaster / frosted-silver vertical gradient (#FAFBFE -> #F2F5FA -> #E8EEF6)
    // Cool frosted depth gives crisp contrast behind the pearl-white Liquid Glass app icon.
    let bgColors = [
        colorSRGB(250, 251, 254, 1.0), // #FAFBFE top
        colorSRGB(242, 245, 250, 1.0), // #F2F5FA mid
        colorSRGB(232, 238, 246, 1.0), // #E8EEF6 bottom
    ] as CFArray
    let bgLocations: [CGFloat] = [0.0, 0.54, 1.0]
    if let grad = CGGradient(colorsSpace: cs, colors: bgColors, locations: bgLocations) {
        ctx.drawLinearGradient(
            grad,
            start: CGPoint(x: config.width * 0.5, y: 0),
            end: CGPoint(x: config.width * 0.5, y: config.height),
            options: [.drawsBeforeStartLocation, .drawsAfterEndLocation]
        )
    }

    // 2. Restrained icy-glass ambient glows (subtle Aero sky-ice mist, zero garish color)
    ctx.saveGState()
    let leftGlowColors = [
        colorSRGB(148, 198, 248, 0.16),
        colorSRGB(176, 214, 250, 0.06),
        colorSRGB(205, 228, 252, 0.0),
    ] as CFArray
    if let glow1 = CGGradient(colorsSpace: cs, colors: leftGlowColors, locations: [0.0, 0.52, 1.0]) {
        let c1 = CGPoint(x: config.leftX + 8, y: config.iconY - 18)
        ctx.drawRadialGradient(
            glow1,
            startCenter: c1, startRadius: 0,
            endCenter: c1, endRadius: 255,
            options: [.drawsBeforeStartLocation]
        )
    }

    let rightGlowColors = [
        colorSRGB(174, 210, 246, 0.12),
        colorSRGB(198, 224, 248, 0.04),
        colorSRGB(220, 234, 250, 0.0),
    ] as CFArray
    if let glow2 = CGGradient(colorsSpace: cs, colors: rightGlowColors, locations: [0.0, 0.58, 1.0]) {
        let c2 = CGPoint(x: config.rightX - 8, y: config.iconY + 14)
        ctx.drawRadialGradient(
            glow2,
            startCenter: c2, startRadius: 0,
            endCenter: c2, endRadius: 235,
            options: [.drawsBeforeStartLocation]
        )
    }

    // Soft architectural top-edge white glass sheen
    let sheenColors = [
        colorSRGB(255, 255, 255, 0.82),
        colorSRGB(255, 255, 255, 0.0),
    ] as CFArray
    if let sheen = CGGradient(colorsSpace: cs, colors: sheenColors, locations: [0.0, 1.0]) {
        ctx.drawLinearGradient(
            sheen,
            start: CGPoint(x: 0, y: 0),
            end: CGPoint(x: 0, y: 84),
            options: []
        )
    }
    ctx.restoreGState()

    // 3. Crisp minimal Apple vector arrow centered optically between the two 128pt icon anchors
    // Optical offset (+3.5pt) centers between the app squircle and Applications folder body.
    let arrowCenterX = (config.leftX + config.rightX) * 0.5
    let arrowCenterY = config.iconY + 3.5

    ctx.saveGState()
    let shaftHalfLen: CGFloat = 19.0
    let chevronDepth: CGFloat = 9.0
    let chevronHalfH: CGFloat = 8.5

    // Subtle 1pt white etched highlight beneath the arrow for frosted-glass crispness
    let arrowPath = CGMutablePath()
    arrowPath.move(to: CGPoint(x: arrowCenterX - shaftHalfLen, y: arrowCenterY))
    arrowPath.addLine(to: CGPoint(x: arrowCenterX + shaftHalfLen, y: arrowCenterY))
    arrowPath.move(to: CGPoint(x: arrowCenterX + shaftHalfLen - chevronDepth, y: arrowCenterY - chevronHalfH))
    arrowPath.addLine(to: CGPoint(x: arrowCenterX + shaftHalfLen, y: arrowCenterY))
    arrowPath.addLine(to: CGPoint(x: arrowCenterX + shaftHalfLen - chevronDepth, y: arrowCenterY + chevronHalfH))

    ctx.setLineCap(.round)
    ctx.setLineJoin(.round)
    ctx.setLineWidth(2.2)

    // Delicate bottom highlight
    ctx.saveGState()
    ctx.translateBy(x: 0, y: 1.0)
    ctx.addPath(arrowPath)
    ctx.setStrokeColor(colorSRGB(255, 255, 255, 0.85))
    ctx.strokePath()
    ctx.restoreGState()

    // Main Apple secondary gray (#86868B) vector arrow
    ctx.addPath(arrowPath)
    ctx.setStrokeColor(colorSRGB(134, 134, 139, 0.88))
    ctx.strokePath()
    ctx.restoreGState()

    // 4. Typography via AppKit/NSAttributedString in unflipped local coordinates
    // Draw centered title at top and whisper-light footer cue at bottom.
    func drawCenteredText(
        _ text: String,
        topY: CGFloat,
        font: NSFont,
        color: NSColor,
        kern: CGFloat
    ) {
        let paragraph = NSMutableParagraphStyle()
        paragraph.alignment = .center
        let attrs: [NSAttributedString.Key: Any] = [
            .font: font,
            .foregroundColor: color,
            .kern: kern,
            .paragraphStyle: paragraph,
        ]
        let attrStr = NSAttributedString(string: text, attributes: attrs)
        let line = CTLineCreateWithAttributedString(attrStr)
        var ascent: CGFloat = 0
        var descent: CGFloat = 0
        var leading: CGFloat = 0
        let textWidth = CGFloat(CTLineGetTypographicBounds(line, &ascent, &descent, &leading))

        ctx.saveGState()
        // Flip text matrix back upright because context is top-down flipped
        ctx.textMatrix = CGAffineTransform(scaleX: 1.0, y: -1.0)
        let drawX = (config.width - textWidth) * 0.5
        let baselineY = topY + ascent
        ctx.textPosition = CGPoint(x: drawX, y: baselineY)
        CTLineDraw(line, ctx)
        ctx.restoreGState()
    }

    if !config.title.isEmpty {
        let titleFont = NSFont.systemFont(ofSize: 21.0, weight: .semibold)
        drawCenteredText(
            config.title,
            topY: 26,
            font: titleFont,
            color: nsColorSRGB(29, 29, 31, 0.92), // Apple primary label #1D1D1F
            kern: -0.40
        )
    }

    if !config.subtitle.isEmpty {
        let subtitleFont = NSFont.systemFont(ofSize: 13.0, weight: .regular)
        // Positioned at y = iconY + 110 (~272pt) so it stays cleanly below icon labels
        // AND remains visible even when a user has Finder's Tab/Path/Status bars enabled.
        let footerTopY = min(config.height - 52, config.iconY + 110)
        drawCenteredText(
            config.subtitle,
            topY: footerTopY,
            font: subtitleFont,
            color: nsColorSRGB(134, 134, 139, 0.94), // Apple secondary label #86868B
            kern: -0.08
        )
    }

    // Subtle 1px top hairline specular edge to meet Finder's title bar cleanly
    ctx.saveGState()
    ctx.setFillColor(colorSRGB(255, 255, 255, 0.55))
    ctx.fill(CGRect(x: bounds.minX, y: bounds.minY, width: bounds.width, height: 1.0))
    ctx.restoreGState()

    guard let image = ctx.makeImage() else {
        fail("Failed to create CGImage from context")
    }
    return image
}

// MARK: - App Icon -> Multi-Size Iconset Renderer

func loadBestAppIcon(appPath: String) -> NSImage {
    // Prefer NSWorkspace.shared.icon(forFile:) because modern macOS apps compile
    // high-resolution Liquid Glass icons into Assets.car while AppIcon.icns may be smaller.
    let wsIcon = NSWorkspace.shared.icon(forFile: appPath)
    if wsIcon.representations.contains(where: { $0.pixelsWide >= 256 }) {
        return wsIcon
    }

    // Fallback: inspect Contents/Resources/*.icns directly (useful if LaunchServices is unavailable).
    let infoPlistPath = (appPath as NSString).appendingPathComponent("Contents/Info.plist")
    let resourcesDir = (appPath as NSString).appendingPathComponent("Contents/Resources")
    if let dict = NSDictionary(contentsOfFile: infoPlistPath) as? [String: Any],
       let iconFile = dict["CFBundleIconFile"] as? String {
        let candidate = iconFile.hasSuffix(".icns") ? iconFile : "\(iconFile).icns"
        let full = (resourcesDir as NSString).appendingPathComponent(candidate)
        if let img = NSImage(contentsOfFile: full) {
            return img
        }
    }

    if let entries = try? FileManager.default.contentsOfDirectory(atPath: resourcesDir) {
        for entry in entries.sorted() where entry.hasSuffix(".icns") {
            let full = (resourcesDir as NSString).appendingPathComponent(entry)
            if let img = NSImage(contentsOfFile: full) {
                return img
            }
        }
    }

    return wsIcon
}

func renderIconset(appPath: String, iconsetDir: String) throws {
    let icon = loadBestAppIcon(appPath: appPath)
    let fm = FileManager.default
    try fm.createDirectory(atPath: iconsetDir, withIntermediateDirectories: true)

    let specs: [(name: String, pixels: Int, dpi: Int)] = [
        ("icon_16x16.png", 16, 72),
        ("icon_16x16@2x.png", 32, 144),
        ("icon_32x32.png", 32, 72),
        ("icon_32x32@2x.png", 64, 144),
        ("icon_128x128.png", 128, 72),
        ("icon_128x128@2x.png", 256, 144),
        ("icon_256x256.png", 256, 72),
        ("icon_256x256@2x.png", 512, 144),
        ("icon_512x512.png", 512, 72),
        ("icon_512x512@2x.png", 1024, 144),
    ]

    let cs = CGColorSpace(name: CGColorSpace.sRGB)!
    for spec in specs {
        guard let ctx = CGContext(
            data: nil,
            width: spec.pixels,
            height: spec.pixels,
            bitsPerComponent: 8,
            bytesPerRow: 0,
            space: cs,
            bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue
        ) else {
            fail("Failed to create icon bitmap context for \(spec.name)")
        }

        ctx.interpolationQuality = .high
        let nsCtx = NSGraphicsContext(cgContext: ctx, flipped: false)
        NSGraphicsContext.saveGraphicsState()
        NSGraphicsContext.current = nsCtx
        icon.draw(
            in: NSRect(x: 0, y: 0, width: spec.pixels, height: spec.pixels),
            from: .zero,
            operation: .sourceOver,
            fraction: 1.0
        )
        NSGraphicsContext.restoreGraphicsState()

        guard let cgImg = ctx.makeImage() else {
            fail("Failed to extract CGImage for \(spec.name)")
        }
        let outPath = (iconsetDir as NSString).appendingPathComponent(spec.name)
        try writePNG(cgImg, to: outPath, dpi: spec.dpi)
    }
}

// MARK: - CLI Dispatch

let args = Array(CommandLine.arguments.dropFirst())
guard let subcommand = args.first else {
    fail("Usage: render-dmg-assets.swift <background|icon> [options]")
}

func parseFlags(_ tokens: [String]) -> [String: String] {
    var result: [String: String] = [:]
    var i = 0
    while i < tokens.count {
        let key = tokens[i]
        guard key.hasPrefix("--"), i + 1 < tokens.count else {
            fail("Invalid argument: \(key)")
        }
        result[key] = tokens[i + 1]
        i += 2
    }
    return result
}

let flags = parseFlags(Array(args.dropFirst()))

do {
    switch subcommand {
    case "background":
        guard let out1x = flags["--output-1x"], let out2x = flags["--output-2x"] else {
            fail("background requires --output-1x and --output-2x")
        }
        var cfg = BackgroundConfig()
        if let v = flags["--width"], let d = Double(v) { cfg.width = CGFloat(d) }
        if let v = flags["--height"], let d = Double(v) { cfg.height = CGFloat(d) }
        if let v = flags["--left-x"], let d = Double(v) { cfg.leftX = CGFloat(d) }
        if let v = flags["--right-x"], let d = Double(v) { cfg.rightX = CGFloat(d) }
        if let v = flags["--icon-y"], let d = Double(v) { cfg.iconY = CGFloat(d) }
        if let v = flags["--title"] { cfg.title = v }
        if let v = flags["--subtitle"] { cfg.subtitle = v }

        let img1x = renderBackground(config: cfg, scale: 1)
        let img2x = renderBackground(config: cfg, scale: 2)
        try writePNG(img1x, to: out1x, dpi: 72)
        try writePNG(img2x, to: out2x, dpi: 144)

    case "icon":
        guard let appPath = flags["--app"], let iconsetDir = flags["--iconset"] else {
            fail("icon requires --app and --iconset")
        }
        try renderIconset(appPath: appPath, iconsetDir: iconsetDir)

    default:
        fail("Unknown subcommand: \(subcommand)")
    }
} catch {
    fail("\(error)")
}
