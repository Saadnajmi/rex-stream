import AppKit
import CoreGraphics
import Foundation

// Generates a clean, original, MIT-licensed geometric macOS iconset for RexScreen.app.
// Zero third-party artwork or trademarks.

let outDir = CommandLine.arguments.count > 1 ? CommandLine.arguments[1] : "AppIcon.iconset"
let fm = FileManager.default
try? fm.removeItem(atPath: outDir)
try fm.createDirectory(atPath: outDir, withIntermediateDirectories: true)

func drawIcon(size: CGFloat) -> Data? {
    let px = Int(size)
    guard let rep = NSBitmapImageRep(
        bitmapDataPlanes: nil,
        pixelsWide: px,
        pixelsHigh: px,
        bitsPerSample: 8,
        samplesPerPixel: 4,
        hasAlpha: true,
        isPlanar: false,
        colorSpaceName: .deviceRGB,
        bytesPerRow: 0,
        bitsPerPixel: 0
    ) else { return nil }

    NSGraphicsContext.saveGraphicsState()
    NSGraphicsContext.current = NSGraphicsContext(bitmapImageRep: rep)
    guard let ctx = NSGraphicsContext.current?.cgContext else { return nil }

    let s = size
    let pad = s * 0.08
    let rect = CGRect(x: pad, y: pad, width: s - 2 * pad, height: s - 2 * pad)
    let corner = rect.width * 0.225

    // Background squircle with rich midnight-indigo gradient
    let bgPath = CGPath(roundedRect: rect, cornerWidth: corner, cornerHeight: corner, transform: nil)
    ctx.saveGState()
    ctx.addPath(bgPath)
    ctx.clip()

    let cs = CGColorSpaceCreateDeviceRGB()
    let colors = [
        CGColor(red: 0.07, green: 0.09, blue: 0.16, alpha: 1.0),
        CGColor(red: 0.11, green: 0.16, blue: 0.29, alpha: 1.0),
        CGColor(red: 0.06, green: 0.22, blue: 0.34, alpha: 1.0),
    ] as CFArray
    if let grad = CGGradient(colorsSpace: cs, colors: colors, locations: [0.0, 0.55, 1.0]) {
        ctx.drawLinearGradient(grad, start: CGPoint(x: rect.minX, y: rect.maxY), end: CGPoint(x: rect.maxX, y: rect.minY), options: [])
    }

    // Subtle top-left radial glow
    let glowColors = [
        CGColor(red: 0.20, green: 0.78, blue: 0.98, alpha: 0.28),
        CGColor(red: 0.20, green: 0.78, blue: 0.98, alpha: 0.0),
    ] as CFArray
    if let rad = CGGradient(colorsSpace: cs, colors: glowColors, locations: [0.0, 1.0]) {
        ctx.drawRadialGradient(
            rad,
            startCenter: CGPoint(x: s * 0.32, y: s * 0.72),
            startRadius: 0,
            endCenter: CGPoint(x: s * 0.32, y: s * 0.72),
            endRadius: s * 0.55,
            options: []
        )
    }
    ctx.restoreGState()

    // Crisp glass border
    ctx.addPath(bgPath)
    ctx.setStrokeColor(CGColor(red: 1, green: 1, blue: 1, alpha: 0.18))
    ctx.setLineWidth(max(1.0, s * 0.012))
    ctx.strokePath()

    // Back display frame (offset top-right, translucent)
    let backRect = CGRect(x: s * 0.34, y: s * 0.36, width: s * 0.44, height: s * 0.32)
    let backPath = CGPath(roundedRect: backRect, cornerWidth: s * 0.04, cornerHeight: s * 0.04, transform: nil)
    ctx.addPath(backPath)
    ctx.setFillColor(CGColor(red: 0.25, green: 0.80, blue: 1.0, alpha: 0.18))
    ctx.fillPath()
    ctx.addPath(backPath)
    ctx.setStrokeColor(CGColor(red: 0.45, green: 0.88, blue: 1.0, alpha: 0.55))
    ctx.setLineWidth(max(1.0, s * 0.018))
    ctx.strokePath()

    // Front display frame (bottom-left, solid crisp gradient border)
    let frontRect = CGRect(x: s * 0.22, y: s * 0.26, width: s * 0.46, height: s * 0.34)
    let frontPath = CGPath(roundedRect: frontRect, cornerWidth: s * 0.045, cornerHeight: s * 0.045, transform: nil)
    ctx.addPath(frontPath)
    ctx.setFillColor(CGColor(red: 0.06, green: 0.10, blue: 0.18, alpha: 0.92))
    ctx.fillPath()
    ctx.addPath(frontPath)
    ctx.setStrokeColor(CGColor(red: 0.92, green: 0.97, blue: 1.0, alpha: 0.92))
    ctx.setLineWidth(max(1.2, s * 0.022))
    ctx.strokePath()

    // Minimal stand bar under front display
    let standW = s * 0.18
    let standH = max(1.5, s * 0.024)
    let standRect = CGRect(x: frontRect.midX - standW / 2, y: frontRect.minY - s * 0.06, width: standW, height: standH)
    ctx.addPath(CGPath(roundedRect: standRect, cornerWidth: standH / 2, cornerHeight: standH / 2, transform: nil))
    ctx.setFillColor(CGColor(red: 0.82, green: 0.92, blue: 1.0, alpha: 0.78))
    ctx.fillPath()

    // Clean geometric bolt / fast-stream accent centered in front display
    let cx = frontRect.midX
    let cy = frontRect.midY
    let bh = frontRect.height * 0.56
    let bw = bh * 0.62
    let bolt = CGMutablePath()
    bolt.move(to: CGPoint(x: cx + bw * 0.12, y: cy + bh * 0.50))
    bolt.addLine(to: CGPoint(x: cx - bw * 0.42, y: cy - bh * 0.04))
    bolt.addLine(to: CGPoint(x: cx - bw * 0.02, y: cy - bh * 0.04))
    bolt.addLine(to: CGPoint(x: cx - bw * 0.14, y: cy - bh * 0.50))
    bolt.addLine(to: CGPoint(x: cx + bw * 0.42, y: cy + bh * 0.06))
    bolt.addLine(to: CGPoint(x: cx + bw * 0.02, y: cy + bh * 0.06))
    bolt.closeSubpath()

    ctx.saveGState()
    ctx.addPath(bolt)
    ctx.clip()
    let boltColors = [
        CGColor(red: 1.0, green: 0.86, blue: 0.30, alpha: 1.0),
        CGColor(red: 0.25, green: 0.88, blue: 1.0, alpha: 1.0),
    ] as CFArray
    if let bGrad = CGGradient(colorsSpace: cs, colors: boltColors, locations: [0.0, 1.0]) {
        ctx.drawLinearGradient(bGrad, start: CGPoint(x: cx, y: cy + bh * 0.5), end: CGPoint(x: cx, y: cy - bh * 0.5), options: [])
    }
    ctx.restoreGState()

    NSGraphicsContext.restoreGraphicsState()
    return rep.representation(using: .png, properties: [:])
}

let specs: [(String, CGFloat)] = [
    ("icon_16x16.png", 16),
    ("icon_16x16@2x.png", 32),
    ("icon_32x32.png", 32),
    ("icon_32x32@2x.png", 64),
    ("icon_128x128.png", 128),
    ("icon_128x128@2x.png", 256),
    ("icon_256x256.png", 256),
    ("icon_256x256@2x.png", 512),
    ("icon_512x512.png", 512),
    ("icon_512x512@2x.png", 1024),
]

for (name, px) in specs {
    if let data = drawIcon(size: px) {
        try data.write(to: URL(fileURLWithPath: "\(outDir)/\(name)"))
    }
}
print("Generated \(specs.count) icon PNGs in \(outDir)")
