#!/usr/bin/env python3
"""
JustDrop Brand Asset Generator (MIT License).

Renders high-DPI studio-grade raster assets (PNG, multi-size Windows ICO,
Inno Setup 24-bit BMPs, and a Brand Showcase sheet) matching the master vector
SVGs in assets/brand/, using macOS CoreGraphics (via Swift) + Pillow.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from PIL import Image

REPO_ROOT = Path(__file__).resolve().parent.parent

SWIFT_RENDERER = r"""
import Foundation
import CoreGraphics
import CoreText
import ImageIO
import UniformTypeIdentifiers

func color(_ r: CGFloat, _ g: CGFloat, _ b: CGFloat, _ a: CGFloat = 1.0) -> CGColor {
    CGColor(colorSpace: CGColorSpace(name: CGColorSpace.sRGB)!, components: [r/255.0, g/255.0, b/255.0, a])!
}

func makeContext(width: Int, height: Int) -> CGContext {
    let cs = CGColorSpace(name: CGColorSpace.sRGB)!
    let ctx = CGContext(
        data: nil,
        width: width,
        height: height,
        bitsPerComponent: 8,
        bytesPerRow: width * 4,
        space: cs,
        bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue
    )!
    ctx.setAllowsAntialiasing(true)
    ctx.setShouldAntialias(true)
    ctx.interpolationQuality = .high
    // Flip to top-left origin to match SVG coordinates
    ctx.translateBy(x: 0, y: CGFloat(height))
    ctx.scaleBy(x: 1, y: -1)
    return ctx
}

func savePNG(_ ctx: CGContext, to path: String) {
    guard let img = ctx.makeImage() else { fatalError("makeImage failed") }
    let url = URL(fileURLWithPath: path)
    guard let dest = CGImageDestinationCreateWithURL(url as CFURL, UTType.png.identifier as CFString, 1, nil) else {
        fatalError("CGImageDestinationCreateWithURL failed for \(path)")
    }
    CGImageDestinationAddImage(dest, img, nil)
    if !CGImageDestinationFinalize(dest) {
        fatalError("Failed to write \(path)")
    }
}

func roundedRectPath(_ rect: CGRect, radius: CGFloat) -> CGPath {
    CGPath(roundedRect: rect, cornerWidth: radius, cornerHeight: radius, transform: nil)
}

func makeDropPath(cx: CGFloat, topY: CGFloat, bottomY: CGFloat, halfW: CGFloat) -> CGPath {
    let circleCY = bottomY - halfW
    let p = CGMutablePath()
    p.move(to: CGPoint(x: cx, y: topY))
    p.addCurve(
        to: CGPoint(x: cx + halfW, y: circleCY),
        control1: CGPoint(x: cx, y: topY),
        control2: CGPoint(x: cx + halfW, y: topY + (circleCY - topY) * 0.65)
    )
    // Bottom semicircle (top-left origin: 0 -> pi goes clockwise through bottom)
    p.addArc(center: CGPoint(x: cx, y: circleCY), radius: halfW, startAngle: 0, endAngle: .pi, clockwise: false)
    p.addCurve(
        to: CGPoint(x: cx, y: topY),
        control1: CGPoint(x: cx - halfW, y: topY + (circleCY - topY) * 0.65),
        control2: CGPoint(x: cx, y: topY)
    )
    p.closeSubpath()
    return p
}

func drawLinearGradient(_ ctx: CGContext, colors: [CGColor], locations: [CGFloat], start: CGPoint, end: CGPoint) {
    let cs = CGColorSpace(name: CGColorSpace.sRGB)!
    let grad = CGGradient(colorsSpace: cs, colors: colors as CFArray, locations: locations)!
    ctx.drawLinearGradient(grad, start: start, end: end, options: [.drawsBeforeStartLocation, .drawsAfterEndLocation])
}

func drawRadialGradient(_ ctx: CGContext, colors: [CGColor], locations: [CGFloat], center: CGPoint, radius: CGFloat) {
    let cs = CGColorSpace(name: CGColorSpace.sRGB)!
    let grad = CGGradient(colorsSpace: cs, colors: colors as CFArray, locations: locations)!
    ctx.drawRadialGradient(grad, startCenter: center, startRadius: 0, endCenter: center, endRadius: radius, options: [.drawsAfterEndLocation])
}

/// Draws the JustDrop squircle app icon inside rect (designed in 512x512 coordinates).
func drawAppIcon(_ ctx: CGContext, rect: CGRect, withDropShadow: Bool = false) {
    ctx.saveGState()
    ctx.translateBy(x: rect.origin.x, y: rect.origin.y)
    let s = rect.width / 512.0
    ctx.scaleBy(x: s, y: s)

    let squircle = roundedRectPath(CGRect(x: 24, y: 24, width: 464, height: 464), radius: 112)

    if withDropShadow {
        ctx.saveGState()
        ctx.setShadow(offset: CGSize(width: 0, height: -14 * s), blur: 28 * s, color: color(0, 42, 115, 0.30))
        ctx.addPath(squircle)
        ctx.setFillColor(color(10, 132, 255, 1))
        ctx.fillPath()
        ctx.restoreGState()
    }

    // Clip to squircle for background gradients
    ctx.saveGState()
    ctx.addPath(squircle)
    ctx.clip()

    drawLinearGradient(
        ctx,
        colors: [color(56, 189, 248), color(10, 132, 255), color(0, 82, 204)],
        locations: [0.0, 0.46, 1.0],
        start: CGPoint(x: 64, y: 32),
        end: CGPoint(x: 448, y: 480)
    )

    drawRadialGradient(
        ctx,
        colors: [color(125, 211, 252, 0.42), color(56, 189, 248, 0.12), color(0, 82, 204, 0.0)],
        locations: [0.0, 0.55, 1.0],
        center: CGPoint(x: 256, y: 296),
        radius: 200
    )
    ctx.restoreGState()

    // Glass rim stroke
    let rimPath = roundedRectPath(CGRect(x: 27, y: 27, width: 458, height: 458), radius: 109)
    ctx.saveGState()
    ctx.addPath(rimPath)
    ctx.setLineWidth(6)
    ctx.replacePathWithStrokedPath()
    ctx.clip()
    drawLinearGradient(
        ctx,
        colors: [color(255, 255, 255, 0.44), color(255, 255, 255, 0.10), color(0, 31, 84, 0.28)],
        locations: [0.0, 0.35, 1.0],
        start: CGPoint(x: 256, y: 24),
        end: CGPoint(x: 256, y: 488)
    )
    ctx.restoreGState()

    // Foreground wireless arcs + crystalline drop with subtle elevation shadow
    ctx.saveGState()
    ctx.setShadow(offset: CGSize(width: 0, height: -10 * s), blur: 18 * s, color: color(0, 36, 102, 0.28))

    // Outer wireless arc (top-left origin: angles -138 deg to -42 deg)
    let arcCenter = CGPoint(x: 256, y: 288)
    let outerArc = CGMutablePath()
    outerArc.addArc(center: arcCenter, radius: 184, startAngle: -138 * .pi / 180, endAngle: -42 * .pi / 180, clockwise: false)
    ctx.saveGState()
    ctx.addPath(outerArc)
    ctx.setLineWidth(25)
    ctx.setLineCap(.round)
    ctx.replacePathWithStrokedPath()
    ctx.clip()
    drawLinearGradient(
        ctx,
        colors: [color(255, 255, 255, 0.78), color(186, 230, 253, 0.56)],
        locations: [0.0, 1.0],
        start: CGPoint(x: 256, y: 90),
        end: CGPoint(x: 256, y: 195)
    )
    ctx.restoreGState()

    // Inner wireless arc
    let innerArc = CGMutablePath()
    innerArc.addArc(center: arcCenter, radius: 124, startAngle: -136 * .pi / 180, endAngle: -44 * .pi / 180, clockwise: false)
    ctx.saveGState()
    ctx.addPath(innerArc)
    ctx.setLineWidth(25)
    ctx.setLineCap(.round)
    ctx.replacePathWithStrokedPath()
    ctx.clip()
    drawLinearGradient(
        ctx,
        colors: [color(255, 255, 255, 0.96), color(224, 242, 254, 0.84)],
        locations: [0.0, 1.0],
        start: CGPoint(x: 256, y: 145),
        end: CGPoint(x: 256, y: 225)
    )
    ctx.restoreGState()

    // Crystalline water drop
    let drop = makeDropPath(cx: 256, topY: 206, bottomY: 430, halfW: 88)
    ctx.saveGState()
    ctx.addPath(drop)
    ctx.clip()
    drawLinearGradient(
        ctx,
        colors: [color(255, 255, 255), color(240, 249, 255), color(186, 230, 253)],
        locations: [0.0, 0.66, 1.0],
        start: CGPoint(x: 256, y: 206),
        end: CGPoint(x: 256, y: 430)
    )

    // Subtle inner Fluent shading crescent on left-bottom curve
    let innerCurve = CGMutablePath()
    innerCurve.move(to: CGPoint(x: 218, y: 338))
    innerCurve.addCurve(to: CGPoint(x: 248, y: 270), control1: CGPoint(x: 218, y: 315), control2: CGPoint(x: 234, y: 290))
    innerCurve.addCurve(to: CGPoint(x: 229, y: 341), control1: CGPoint(x: 231, y: 297), control2: CGPoint(x: 228, y: 320))
    innerCurve.addCurve(to: CGPoint(x: 256, y: 382), control1: CGPoint(x: 230, y: 359), control2: CGPoint(x: 240, y: 374))
    innerCurve.addCurve(to: CGPoint(x: 218, y: 338), control1: CGPoint(x: 231, y: 380), control2: CGPoint(x: 218, y: 361))
    innerCurve.closeSubpath()
    ctx.addPath(innerCurve)
    ctx.setFillColor(color(10, 132, 255, 0.14))
    ctx.fillPath()

    ctx.restoreGState() // drop clip
    ctx.restoreGState() // shadow
    ctx.restoreGState()
}

/// Draws tray icon states (designed in 64x64 coordinates)
func drawTrayIcon(_ ctx: CGContext, rect: CGRect, mode: String) {
    ctx.saveGState()
    ctx.translateBy(x: rect.origin.x, y: rect.origin.y)
    let s = rect.width / 64.0
    ctx.scaleBy(x: s, y: s)

    let arcCenter = CGPoint(x: 32, y: 36)
    let drop = makeDropPath(cx: 32, topY: 22, bottomY: 59, halfW: 15.2)

    if mode == "stopped" {
        let arc = CGMutablePath()
        arc.addArc(center: arcCenter, radius: 24, startAngle: -136 * .pi / 180, endAngle: -44 * .pi / 180, clockwise: false)
        ctx.addPath(arc)
        ctx.setStrokeColor(color(142, 149, 162, 0.72))
        ctx.setLineWidth(4.8)
        ctx.setLineCap(.round)
        ctx.strokePath()

        ctx.addPath(drop)
        ctx.setStrokeColor(color(142, 149, 162, 0.92))
        ctx.setLineWidth(4.8)
        ctx.setLineJoin(.round)
        ctx.strokePath()
    } else if mode == "ready" {
        let outer = CGMutablePath()
        outer.addArc(center: arcCenter, radius: 29, startAngle: -138 * .pi / 180, endAngle: -42 * .pi / 180, clockwise: false)
        ctx.addPath(outer)
        ctx.setStrokeColor(color(56, 189, 248, 0.78))
        ctx.setLineWidth(4.8)
        ctx.setLineCap(.round)
        ctx.strokePath()

        let inner = CGMutablePath()
        inner.addArc(center: arcCenter, radius: 19.5, startAngle: -136 * .pi / 180, endAngle: -44 * .pi / 180, clockwise: false)
        ctx.addPath(inner)
        ctx.setStrokeColor(color(10, 132, 255, 0.96))
        ctx.setLineWidth(4.8)
        ctx.setLineCap(.round)
        ctx.strokePath()

        ctx.saveGState()
        ctx.addPath(drop)
        ctx.clip()
        drawLinearGradient(
            ctx,
            colors: [color(56, 189, 248), color(0, 113, 227)],
            locations: [0.0, 1.0],
            start: CGPoint(x: 32, y: 20),
            end: CGPoint(x: 32, y: 60)
        )
        ctx.restoreGState()
    } else {
        // active transfer
        let outer = CGMutablePath()
        outer.addArc(center: arcCenter, radius: 29, startAngle: -138 * .pi / 180, endAngle: -42 * .pi / 180, clockwise: false)
        ctx.addPath(outer)
        ctx.setStrokeColor(color(96, 213, 255, 0.96))
        ctx.setLineWidth(5.0)
        ctx.setLineCap(.round)
        ctx.strokePath()

        let inner = CGMutablePath()
        inner.addArc(center: arcCenter, radius: 19.5, startAngle: -136 * .pi / 180, endAngle: -44 * .pi / 180, clockwise: false)
        ctx.addPath(inner)
        ctx.setStrokeColor(color(10, 132, 255, 1.0))
        ctx.setLineWidth(5.0)
        ctx.setLineCap(.round)
        ctx.strokePath()

        ctx.saveGState()
        ctx.addPath(drop)
        ctx.clip()
        drawLinearGradient(
            ctx,
            colors: [color(96, 213, 255), color(10, 132, 255)],
            locations: [0.0, 1.0],
            start: CGPoint(x: 32, y: 20),
            end: CGPoint(x: 32, y: 60)
        )
        ctx.restoreGState()

        // Emerald activity badge
        ctx.setFillColor(color(11, 18, 32, 1.0))
        ctx.fillEllipse(in: CGRect(x: 39.5, y: 39.5, width: 22, height: 22))
        ctx.setFillColor(color(34, 197, 94, 1.0))
        ctx.fillEllipse(in: CGRect(x: 42.8, y: 42.8, width: 15.4, height: 15.4))
    }

    ctx.restoreGState()
}

func drawText(_ ctx: CGContext, text: String, x: CGFloat, y: CGFloat, size: CGFloat, weight: String = "regular", fg: CGColor, centered: Bool = false) {
    let fontName: String
    switch weight {
    case "bold": fontName = "HelveticaNeue-Bold"
    case "semibold": fontName = "HelveticaNeue-Medium"
    default: fontName = "HelveticaNeue"
    }
    let font = CTFontCreateWithName(fontName as CFString, size, nil)
    let attrs: [NSAttributedString.Key: Any] = [
        NSAttributedString.Key(kCTFontAttributeName as String): font,
        NSAttributedString.Key(kCTForegroundColorAttributeName as String): fg,
    ]
    let attrStr = NSAttributedString(string: text, attributes: attrs)
    let line = CTLineCreateWithAttributedString(attrStr)
    let bounds = CTLineGetBoundsWithOptions(line, [])
    ctx.saveGState()
    // CoreText draws upright in standard (unflipped) Y-up coordinates
    ctx.textMatrix = .identity
    let drawX = centered ? (x - bounds.width / 2.0) : x
    ctx.translateBy(x: drawX, y: y)
    ctx.scaleBy(x: 1, y: -1)
    ctx.textPosition = .zero
    CTLineDraw(line, ctx)
    ctx.restoreGState()
}

let outDir = CommandLine.arguments[1]

// 1. Master App Icon (1024x1024)
do {
    let ctx = makeContext(width: 1024, height: 1024)
    drawAppIcon(ctx, rect: CGRect(x: 0, y: 0, width: 1024, height: 1024))
    savePNG(ctx, to: "\(outDir)/app-icon-1024.png")
}

// 2. Tray icons (256x256 master for crisp downscaling)
for mode in ["stopped", "ready", "active"] {
    let ctx = makeContext(width: 256, height: 256)
    drawTrayIcon(ctx, rect: CGRect(x: 0, y: 0, width: 256, height: 256), mode: mode)
    savePNG(ctx, to: "\(outDir)/tray-\(mode)-256.png")
}

// 3. Wide 310x150 MSIX tile (rendered at 620x300 then downscaled)
do {
    let ctx = makeContext(width: 620, height: 300)
    drawLinearGradient(
        ctx,
        colors: [color(10, 18, 34), color(15, 28, 51)],
        locations: [0.0, 1.0],
        start: CGPoint(x: 0, y: 0),
        end: CGPoint(x: 620, y: 300)
    )
    drawAppIcon(ctx, rect: CGRect(x: 56, y: 66, width: 168, height: 168))
    drawText(ctx, text: "JustDrop", x: 256, y: 158, size: 62, weight: "bold", fg: color(248, 250, 252))
    drawText(ctx, text: "Just drop it.", x: 258, y: 204, size: 24, weight: "regular", fg: color(148, 163, 184))
    savePNG(ctx, to: "\(outDir)/wide-310x150.png")
}

// 4. Inno Setup Wizard Sidebar (164x314, rendered 2x at 328x628)
do {
    let ctx = makeContext(width: 328, height: 628)
    drawLinearGradient(
        ctx,
        colors: [color(10, 20, 42), color(0, 64, 168), color(10, 132, 255)],
        locations: [0.0, 0.58, 1.0],
        start: CGPoint(x: 0, y: 0),
        end: CGPoint(x: 328, y: 628)
    )
    // Subtle decorative signal circles
    ctx.setStrokeColor(color(255, 255, 255, 0.12))
    ctx.setLineWidth(3)
    for r in [95.0, 150.0, 210.0] as [CGFloat] {
        ctx.strokeEllipse(in: CGRect(x: 164 - r, y: 230 - r, width: r * 2, height: r * 2))
    }
    drawAppIcon(ctx, rect: CGRect(x: 74, y: 140, width: 180, height: 180), withDropShadow: true)
    drawText(ctx, text: "JustDrop", x: 164, y: 382, size: 42, weight: "bold", fg: color(255, 255, 255), centered: true)
    drawText(ctx, text: "Just drop it.", x: 164, y: 420, size: 20, weight: "regular", fg: color(224, 242, 254, 0.85), centered: true)
    savePNG(ctx, to: "\(outDir)/wizard-sidebar-2x.png")
}

// 5. Inno Setup Wizard Small Icon (55x58, rendered 2x at 110x116 on white surface)
do {
    let ctx = makeContext(width: 110, height: 116)
    ctx.setFillColor(color(255, 255, 255))
    ctx.fill(CGRect(x: 0, y: 0, width: 110, height: 116))
    drawAppIcon(ctx, rect: CGRect(x: 7, y: 10, width: 96, height: 96))
    savePNG(ctx, to: "\(outDir)/wizard-small-2x.png")
}

// 6. README Hero Banner (1280x340)
do {
    let ctx = makeContext(width: 1280, height: 340)
    let card = roundedRectPath(CGRect(x: 2, y: 2, width: 1276, height: 336), radius: 28)
    ctx.saveGState()
    ctx.addPath(card)
    ctx.clip()
    drawLinearGradient(
        ctx,
        colors: [color(10, 18, 34), color(15, 28, 51), color(10, 21, 40)],
        locations: [0.0, 0.52, 1.0],
        start: CGPoint(x: 0, y: 0),
        end: CGPoint(x: 1280, y: 340)
    )
    drawRadialGradient(
        ctx,
        colors: [color(10, 132, 255, 0.34), color(56, 189, 248, 0.08), color(10, 18, 34, 0.0)],
        locations: [0.0, 0.6, 1.0],
        center: CGPoint(x: 235, y: 170),
        radius: 260
    )
    ctx.setStrokeColor(color(56, 189, 248, 0.09))
    ctx.setLineWidth(2)
    for r in [110.0, 185.0, 260.0] as [CGFloat] {
        ctx.strokeEllipse(in: CGRect(x: 1140 - r, y: 170 - r, width: r * 2, height: r * 2))
    }
    ctx.restoreGState()

    ctx.addPath(card)
    ctx.setStrokeColor(color(56, 189, 248, 0.28))
    ctx.setLineWidth(2)
    ctx.strokePath()

    drawAppIcon(ctx, rect: CGRect(x: 112, y: 58, width: 224, height: 224), withDropShadow: true)
    drawText(ctx, text: "JustDrop", x: 374, y: 152, size: 74, weight: "bold", fg: color(248, 250, 252))
    drawText(ctx, text: "Just drop it.  •  Native Apple AirDrop for Windows 11", x: 376, y: 200, size: 24, weight: "regular", fg: color(148, 163, 184))

    let pills: [(String, CGFloat, CGFloat, CGColor, CGColor, CGColor)] = [
        ("AWDL + BLE Native", 376, 198, color(10, 132, 255, 0.18), color(56, 189, 248, 0.42), color(125, 211, 252)),
        ("Rust + WinUI 3", 590, 168, color(255, 255, 255, 0.07), color(255, 255, 255, 0.18), color(226, 232, 240)),
        ("USB & PCIe Ready", 774, 182, color(255, 255, 255, 0.07), color(255, 255, 255, 0.18), color(226, 232, 240)),
        ("MIT License", 972, 134, color(34, 197, 94, 0.16), color(34, 197, 94, 0.40), color(134, 239, 172)),
    ]
    for (label, px, pw, bg, border, fg) in pills {
        let p = roundedRectPath(CGRect(x: px, y: 232, width: pw, height: 36), radius: 18)
        ctx.addPath(p)
        ctx.setFillColor(bg)
        ctx.fillPath()
        ctx.addPath(p)
        ctx.setStrokeColor(border)
        ctx.setLineWidth(1.5)
        ctx.strokePath()
        drawText(ctx, text: label, x: px + pw / 2.0, y: 256, size: 15.5, weight: "semibold", fg: fg, centered: true)
    }
    savePNG(ctx, to: "\(outDir)/justdrop-banner.png")
}

// 7. Brand Showcase Sheet (1200x760) for visual review
do {
    let ctx = makeContext(width: 1200, height: 760)
    // Dark sleek canvas
    ctx.setFillColor(color(11, 15, 25))
    ctx.fill(CGRect(x: 0, y: 0, width: 1200, height: 760))

    drawText(ctx, text: "JustDrop Brand Identity", x: 56, y: 66, size: 32, weight: "bold", fg: color(248, 250, 252))
    drawText(ctx, text: "Fluent 2 x Apple Minimalism  •  App Icon, Dark/Light Surfaces, System Tray States & Palette", x: 56, y: 98, size: 16, weight: "regular", fg: color(148, 163, 184))

    // Left panel: Dark surface app icon + wordmark
    let darkCard = roundedRectPath(CGRect(x: 56, y: 128, width: 530, height: 340), radius: 22)
    ctx.addPath(darkCard)
    ctx.setFillColor(color(18, 26, 43))
    ctx.fillPath()
    ctx.addPath(darkCard)
    ctx.setStrokeColor(color(255, 255, 255, 0.09))
    ctx.setLineWidth(1.5)
    ctx.strokePath()
    drawText(ctx, text: "DARK SURFACE", x: 84, y: 164, size: 12, weight: "semibold", fg: color(100, 116, 139))
    drawAppIcon(ctx, rect: CGRect(x: 92, y: 196, width: 210, height: 210), withDropShadow: true)
    drawText(ctx, text: "JustDrop", x: 324, y: 296, size: 48, weight: "bold", fg: color(248, 250, 252))
    drawText(ctx, text: "Just drop it.", x: 326, y: 334, size: 20, weight: "regular", fg: color(148, 163, 184))

    // Right panel: Light surface app icon + wordmark
    let lightCard = roundedRectPath(CGRect(x: 614, y: 128, width: 530, height: 340), radius: 22)
    ctx.addPath(lightCard)
    ctx.setFillColor(color(244, 247, 251))
    ctx.fillPath()
    ctx.addPath(lightCard)
    ctx.setStrokeColor(color(15, 23, 42, 0.08))
    ctx.setLineWidth(1.5)
    ctx.strokePath()
    drawText(ctx, text: "LIGHT SURFACE", x: 642, y: 164, size: 12, weight: "semibold", fg: color(100, 116, 139))
    drawAppIcon(ctx, rect: CGRect(x: 650, y: 196, width: 210, height: 210), withDropShadow: true)
    drawText(ctx, text: "JustDrop", x: 882, y: 296, size: 48, weight: "bold", fg: color(15, 23, 42))
    drawText(ctx, text: "Just drop it.", x: 884, y: 334, size: 20, weight: "regular", fg: color(71, 85, 105))

    // Bottom left: System Tray 3 states
    let trayCard = roundedRectPath(CGRect(x: 56, y: 494, width: 530, height: 214), radius: 22)
    ctx.addPath(trayCard)
    ctx.setFillColor(color(18, 26, 43))
    ctx.fillPath()
    ctx.addPath(trayCard)
    ctx.setStrokeColor(color(255, 255, 255, 0.09))
    ctx.setLineWidth(1.5)
    ctx.strokePath()
    drawText(ctx, text: "WINDOWS 11 SYSTEM TRAY STATES", x: 84, y: 530, size: 12, weight: "semibold", fg: color(100, 116, 139))

    let trayItems: [(String, String, CGFloat)] = [
        ("stopped", "Stopped / Off", 148),
        ("ready", "Ready", 321),
        ("active", "Transferring", 494),
    ]
    for (mode, label, cx) in trayItems {
        let box = roundedRectPath(CGRect(x: cx - 56, y: 552, width: 112, height: 100), radius: 14)
        ctx.addPath(box)
        ctx.setFillColor(color(11, 15, 25))
        ctx.fillPath()
        drawTrayIcon(ctx, rect: CGRect(x: cx - 32, y: 570, width: 64, height: 64), mode: mode)
        drawText(ctx, text: label, x: cx, y: 682, size: 14, weight: "semibold", fg: color(203, 213, 225), centered: true)
    }

    // Bottom right: Brand Palette & Size Scalability
    let palCard = roundedRectPath(CGRect(x: 614, y: 494, width: 530, height: 214), radius: 22)
    ctx.addPath(palCard)
    ctx.setFillColor(color(18, 26, 43))
    ctx.fillPath()
    ctx.addPath(palCard)
    ctx.setStrokeColor(color(255, 255, 255, 0.09))
    ctx.setLineWidth(1.5)
    ctx.strokePath()
    drawText(ctx, text: "COLOR TOKENS & ICON SCALING", x: 642, y: 530, size: 12, weight: "semibold", fg: color(100, 116, 139))

    let swatches: [(String, CGColor, CGFloat)] = [
        ("#38BDF8", color(56, 189, 248), 642),
        ("#0A84FF", color(10, 132, 255), 732),
        ("#0052CC", color(0, 82, 204), 822),
        ("#22C55E", color(34, 197, 94), 912),
    ]
    for (hex, col, sx) in swatches {
        let r = roundedRectPath(CGRect(x: sx, y: 552, width: 72, height: 52), radius: 10)
        ctx.addPath(r)
        ctx.setFillColor(col)
        ctx.fillPath()
        drawText(ctx, text: hex, x: sx + 36, y: 626, size: 12, weight: "semibold", fg: color(148, 163, 184), centered: true)
    }

    // Scaling strip (64px, 44px, 32px, 16px)
    drawAppIcon(ctx, rect: CGRect(x: 1016, y: 548, width: 64, height: 64))
    drawAppIcon(ctx, rect: CGRect(x: 1016, y: 624, width: 44, height: 44))
    drawAppIcon(ctx, rect: CGRect(x: 1070, y: 636, width: 32, height: 32))
    drawAppIcon(ctx, rect: CGRect(x: 1094, y: 594, width: 18, height: 18))
    drawText(ctx, text: "16 - 512 px", x: 1062, y: 688, size: 12, weight: "regular", fg: color(148, 163, 184), centered: true)

    savePNG(ctx, to: "\(outDir)/brand-showcase.png")
}
"""


def save_ico(master_png: Path, dst: Path, sizes: list[int]) -> None:
    dst.parent.mkdir(parents=True, exist_ok=True)
    with Image.open(master_png).convert("RGBA") as img:
        img.save(dst, format="ICO", sizes=[(s, s) for s in sizes])


def save_resized_png(master_png: Path, dst: Path, width: int, height: int) -> None:
    dst.parent.mkdir(parents=True, exist_ok=True)
    with Image.open(master_png).convert("RGBA") as img:
        resized = img.resize((width, height), Image.Resampling.LANCZOS)
        resized.save(dst, format="PNG", optimize=True)


def copy_asset(src: Path, dst: Path) -> None:
    dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(src, dst)


def save_bmp24(master_png: Path, dst: Path, width: int, height: int) -> None:
    dst.parent.mkdir(parents=True, exist_ok=True)
    with Image.open(master_png).convert("RGB") as img:
        resized = img.resize((width, height), Image.Resampling.LANCZOS)
        resized.save(dst, format="BMP")


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="justdrop-brand-") as tmp_str:
        tmp = Path(tmp_str)
        swift_file = tmp / "render.swift"
        swift_file.write_text(SWIFT_RENDERER, encoding="utf-8")

        subprocess.run(
            ["swift", str(swift_file), str(tmp)],
            check=True,
        )

        app_master = tmp / "app-icon-1024.png"
        tray_stopped = tmp / "tray-stopped-256.png"
        tray_ready = tmp / "tray-ready-256.png"
        tray_active = tmp / "tray-active-256.png"
        wide_tile = tmp / "wide-310x150.png"
        wiz_sidebar = tmp / "wizard-sidebar-2x.png"
        wiz_small = tmp / "wizard-small-2x.png"

        brand_dir = REPO_ROOT / "assets" / "brand"
        brand_dir.mkdir(parents=True, exist_ok=True)

        # Master PNGs & showcase in assets/brand/
        save_resized_png(app_master, brand_dir / "justdrop-logo-512.png", 512, 512)
        shutil.copy2(tmp / "justdrop-banner.png", brand_dir / "justdrop-banner.png")
        shutil.copy2(tmp / "brand-showcase.png", brand_dir / "brand-showcase.png")

        # Multi-resolution Windows App ICO (16..256px) — encode once and copy to consumers
        ico_sizes = [16, 24, 32, 48, 64, 128, 256]
        tray_sizes = [16, 20, 24, 32, 48, 64]

        brand_ico = brand_dir / "justdrop.ico"
        save_ico(app_master, brand_ico, ico_sizes)

        # WinUI 3 App assets
        app_assets = REPO_ROOT / "ui" / "JustDrop.App" / "Assets"
        copy_asset(brand_ico, app_assets / "justdrop.ico")
        save_ico(tray_stopped, app_assets / "tray-stopped.ico", tray_sizes)
        save_ico(tray_ready, app_assets / "tray-ready.ico", tray_sizes)
        save_ico(tray_active, app_assets / "tray-active.ico", tray_sizes)
        save_resized_png(wide_tile, app_assets / "Wide310x150Logo.png", 310, 150)

        # Shared square MSIX logos — render once for WinUI and copy to ShellExt
        shell_assets = REPO_ROOT / "ui" / "JustDrop.ShellExt" / "Assets"
        for filename, dim in (
            ("StoreLogo.png", 50),
            ("Square44x44Logo.png", 44),
            ("Square150x150Logo.png", 150),
        ):
            app_png = app_assets / filename
            save_resized_png(app_master, app_png, dim, dim)
            copy_asset(app_png, shell_assets / filename)

        # Inno Setup installer assets
        inst_assets = REPO_ROOT / "installer" / "assets"
        copy_asset(brand_ico, inst_assets / "justdrop.ico")
        save_bmp24(wiz_sidebar, inst_assets / "wizard-sidebar.bmp", 164, 314)
        save_bmp24(wiz_small, inst_assets / "wizard-small.bmp", 55, 58)

    print("Generated JustDrop brand assets successfully.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
