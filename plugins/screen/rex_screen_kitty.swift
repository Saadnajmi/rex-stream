import ApplicationServices
import AppKit
import CoreGraphics
import CoreMedia
import CoreVideo
import Foundation
import ImageIO
import ScreenCaptureKit
import UniformTypeIdentifiers

// MARK: - CLI Options

struct Options {
    var listOnly = false
    var displayIndex = 0
    var windowID: CGWindowID? = nil
    var appFilter: String? = nil
    var excludeRex = false
    var fps: Int = 15
    var maxWidth: Int = 960
    var allowControl = true
    var promptAccessibility = false
    var lowBandwidth = false
}

func parseArgs() -> Options {
    var opts = Options()
    let args = Array(CommandLine.arguments.dropFirst())
    var i = 0
    while i < args.count {
        switch args[i] {
        case "--list", "-l":
            opts.listOnly = true
        case "--display", "-d":
            i += 1
            if i < args.count, let v = Int(args[i]) { opts.displayIndex = v }
        case "--window", "-w":
            i += 1
            if i < args.count, let v = UInt32(args[i]) { opts.windowID = v }
        case "--app", "-a":
            i += 1
            if i < args.count { opts.appFilter = args[i] }
        case "--exclude-rex":
            opts.excludeRex = true
        case "--fps":
            i += 1
            if i < args.count, let v = Int(args[i]), v >= 1, v <= 60 { opts.fps = v }
        case "--max-width":
            i += 1
            if i < args.count, let v = Int(args[i]), v >= 200, v <= 3840 { opts.maxWidth = v }
        case "--low-bw":
            opts.lowBandwidth = true
            opts.maxWidth = 720
            opts.fps = 12
        case "--view-only":
            opts.allowControl = false
        case "--prompt-accessibility":
            opts.promptAccessibility = true
        case "--help", "-h":
            print("""
            rex-screen: low-bandwidth tiled macOS screen sharing + control in a Rex pane

            Usage:
              rex-screen --list
              rex-screen [--display N] [--exclude-rex] [--fps 15] [--max-width 960] [--low-bw]
              rex-screen --app <name> [--fps 15]
              rex-screen --window <windowID> [--fps 15]

            Quit: Ctrl+] (or q in view-only mode)
            """)
            exit(0)
        default:
            break
        }
        i += 1
    }
    return opts
}

// MARK: - Terminal Helpers

struct TermSize {
    var cols: Int
    var rows: Int
    var xpixel: Int
    var ypixel: Int
}

func getTermSize() -> TermSize {
    var ws = winsize()
    if ioctl(STDOUT_FILENO, TIOCGWINSZ, &ws) == 0 && ws.ws_col > 0 && ws.ws_row > 0 {
        let cols = Int(ws.ws_col)
        let rows = Int(ws.ws_row)
        let xp = ws.ws_xpixel > 0 ? Int(ws.ws_xpixel) : cols * 10
        let yp = ws.ws_ypixel > 0 ? Int(ws.ws_ypixel) : rows * 20
        return TermSize(cols: cols, rows: rows, xpixel: xp, ypixel: yp)
    }
    return TermSize(cols: 100, rows: 35, xpixel: 1000, ypixel: 700)
}

var origTermios = termios()
var rawModeEnabled = false

func enableRawMode() {
    if tcgetattr(STDIN_FILENO, &origTermios) == 0 {
        var raw = origTermios
        cfmakeraw(&raw)
        tcsetattr(STDIN_FILENO, TCSANOW, &raw)
        rawModeEnabled = true
    }
}

func disableRawMode() {
    if rawModeEnabled {
        tcsetattr(STDIN_FILENO, TCSANOW, &origTermios)
        rawModeEnabled = false
    }
}

let stdoutLock = NSLock()

func writeStdout(_ data: Data) {
    stdoutLock.lock()
    defer { stdoutLock.unlock() }
    data.withUnsafeBytes { rawBuf in
        guard let base = rawBuf.baseAddress else { return }
        var written = 0
        while written < data.count {
            let n = write(STDOUT_FILENO, base.advanced(by: written), data.count - written)
            if n <= 0 { break }
            written += n
        }
    }
}

func writeStdout(_ str: String) {
    if let data = str.data(using: .utf8) {
        writeStdout(data)
    }
}

func enterAltScreen() {
    writeStdout("\u{1B}[?1049h\u{1B}[?25l\u{1B}[2J\u{1B}[H\u{1B}[?1000h\u{1B}[?1002h\u{1B}[?1003h\u{1B}[?1006h\u{1B}[>1u")
}

func leaveAltScreen() {
    writeStdout("\u{1B}[<u\u{1B}_Ga=d,d=A,q=2;\u{1B}\\\u{1B}[?1006l\u{1B}[?1003l\u{1B}[?1002l\u{1B}[?1000l\u{1B}[?25h\u{1B}[?1049l")
}

func formatStatusBar(_ text: String, maxCols: Int) -> String {
    let budget = max(8, maxCols - 2)
    let clipped = text.count > budget ? String(text.prefix(budget - 1)) + "…" : text
    return "\u{1B}[1;1H\u{1B}[2K\u{1B}[7m \(clipped) \u{1B}[0m"
}

// MARK: - Tile Grid & Fast Diffing

struct TileSpec {
    let id: Int
    let cellCol: Int   // 1-based terminal col
    let cellRow: Int   // 1-based terminal row (starts at row 2)
    let cellCols: Int
    let cellRows: Int
    let pxX: Int
    let pxY: Int
    let pxW: Int
    let pxH: Int
}

func buildTileGrid(renderCols: Int, renderRows: Int, capW: Int, capH: Int) -> [TileSpec] {
    let nx = max(1, min(8, renderCols / 10))
    let ny = max(1, min(6, renderRows / 5))
    var tiles: [TileSpec] = []
    tiles.reserveCapacity(nx * ny)

    for ty in 0..<ny {
        let r0 = (ty * renderRows) / ny
        let r1 = ((ty + 1) * renderRows) / ny
        let py0 = (r0 * capH) / renderRows
        let py1 = (r1 * capH) / renderRows
        if r1 <= r0 || py1 <= py0 { continue }

        for tx in 0..<nx {
            let c0 = (tx * renderCols) / nx
            let c1 = ((tx + 1) * renderCols) / nx
            let px0 = (c0 * capW) / renderCols
            let px1 = (c1 * capW) / renderCols
            if c1 <= c0 || px1 <= px0 { continue }

            let id = 10 + ty * nx + tx
            tiles.append(TileSpec(
                id: id,
                cellCol: 1 + c0,
                cellRow: 2 + r0,
                cellCols: c1 - c0,
                cellRows: r1 - r0,
                pxX: px0,
                pxY: py0,
                pxW: px1 - px0,
                pxH: py1 - py0
            ))
        }
    }
    return tiles
}

/// Fast FNV-1a 64-bit hash over a tile's BGRA pixels (samples every pixel; ~0.15ms for full frame in -O).
func hashTileBGRA(base: UnsafePointer<UInt8>, bytesPerRow: Int, tile: TileSpec, mask: UInt8) -> UInt64 {
    var h: UInt64 = 14695981039346656037
    let prime: UInt64 = 1099511628211
    let rowBytes = tile.pxW * 4
    let startOffset = tile.pxX * 4

    for y in tile.pxY..<(tile.pxY + tile.pxH) {
        let rowPtr = base.advanced(by: y * bytesPerRow + startOffset)
        var x = 0
        if mask == 0xFF {
            // 8-byte stride (2 BGRA pixels at a time)
            while x + 8 <= rowBytes {
                var chunk: UInt64 = 0
                memcpy(&chunk, rowPtr.advanced(by: x), 8)
                h ^= chunk
                h = h &* prime
                x += 8
            }
        } else {
            let mask64: UInt64 = UInt64(mask) * 0x0101010101010101
            while x + 8 <= rowBytes {
                var chunk: UInt64 = 0
                memcpy(&chunk, rowPtr.advanced(by: x), 8)
                h ^= (chunk & mask64)
                h = h &* prime
                x += 8
            }
        }
        while x < rowBytes {
            h ^= UInt64(rowPtr[x] & mask)
            h = h &* prime
            x += 1
        }
    }
    return h
}

func appendKittyTile(_ out: inout Data, pngData: Data, tile: TileSpec) {
    let pos = "\u{1B}[\(tile.cellRow);\(tile.cellCol)H"
    out.append(contentsOf: pos.utf8)

    let b64 = pngData.base64EncodedString()
    let bytes = Array(b64.utf8)
    let chunkSize = 4096
    var offset = 0
    var first = true
    while offset < bytes.count {
        let end = min(offset + chunkSize, bytes.count)
        let more = end < bytes.count ? 1 : 0
        if first {
            let ctrl = "\u{1B}_Ga=T,f=100,i=\(tile.id),p=1,c=\(tile.cellCols),r=\(tile.cellRows),C=1,q=2,m=\(more);"
            out.append(contentsOf: ctrl.utf8)
            first = false
        } else {
            let ctrl = "\u{1B}_Gm=\(more);"
            out.append(contentsOf: ctrl.utf8)
        }
        out.append(contentsOf: bytes[offset..<end])
        out.append(contentsOf: "\u{1B}\\".utf8)
        offset = end
    }
}

// MARK: - Stream Delegate

final class FrameStreamer: NSObject, SCStreamOutput, SCStreamDelegate, @unchecked Sendable {
    let targetLabel: String
    let sourceRect: CGRect
    let allowControl: Bool
    let lowBandwidth: Bool

    private let lock = NSLock()
    private var _termCols: Int
    private var _renderCols: Int
    private var _renderRows: Int
    private var _capW: Int
    private var _capH: Int
    private var _tiles: [TileSpec]
    private var _prevHashes: [UInt64]
    private var _needsClear = false
    private var _axTrusted: Bool
    private var isEncoding = false

    private var frameCount = 0
    private var bytesSent = 0
    private var lastChangedTiles = 0
    private var lastStatTime = Date()
    private var currentFps: Double = 0
    private var currentKbps: Double = 0

    init(
        targetLabel: String,
        sourceRect: CGRect,
        allowControl: Bool,
        lowBandwidth: Bool,
        axTrusted: Bool,
        termCols: Int,
        renderCols: Int,
        renderRows: Int,
        capW: Int,
        capH: Int
    ) {
        self.targetLabel = targetLabel
        self.sourceRect = sourceRect
        self.allowControl = allowControl
        self.lowBandwidth = lowBandwidth
        self._axTrusted = axTrusted
        self._termCols = termCols
        self._renderCols = renderCols
        self._renderRows = renderRows
        self._capW = capW
        self._capH = capH
        let tiles = buildTileGrid(renderCols: renderCols, renderRows: renderRows, capW: capW, capH: capH)
        self._tiles = tiles
        self._prevHashes = Array(repeating: 0, count: tiles.count)
    }

    var canControl: Bool {
        lock.lock()
        defer { lock.unlock() }
        return allowControl && _axTrusted
    }

    func setAxTrusted(_ trusted: Bool) {
        lock.lock()
        let changed = (_axTrusted != trusted)
        _axTrusted = trusted
        let bar = formatStatusBar(makeStatusLocked(), maxCols: _termCols)
        lock.unlock()
        if changed {
            writeStdout(bar)
        }
    }

    func tickStats() {
        lock.lock()
        let now = Date()
        let dt = now.timeIntervalSince(lastStatTime)
        guard dt >= 1.0 else {
            lock.unlock()
            return
        }
        currentFps = Double(frameCount) / dt
        currentKbps = (Double(bytesSent) / 1024.0) / dt
        frameCount = 0
        bytesSent = 0
        lastStatTime = now
        let bar = formatStatusBar(makeStatusLocked(), maxCols: _termCols)
        lock.unlock()
        writeStdout(bar)
    }

    func renderGrid() -> (cols: Int, rows: Int) {
        lock.lock()
        defer { lock.unlock() }
        return (_renderCols, _renderRows)
    }

    func updateLayout(termCols: Int, renderCols: Int, renderRows: Int, capW: Int, capH: Int) {
        lock.lock()
        _termCols = termCols
        _renderCols = renderCols
        _renderRows = renderRows
        _capW = capW
        _capH = capH
        let tiles = buildTileGrid(renderCols: renderCols, renderRows: renderRows, capW: capW, capH: capH)
        _tiles = tiles
        _prevHashes = Array(repeating: 0, count: tiles.count)
        _needsClear = true
        lock.unlock()
    }

    private func makeStatusLocked() -> String {
        let fpsStr = String(format: "%.1f", currentFps)
        let kbpsStr = String(format: "%.0f", currentKbps)
        let modeTag = (allowControl && _axTrusted) ? "CONTROL ON | Ctrl+]: quit" : "view-only | Ctrl+]/q: quit"
        return "rex-screen | \(targetLabel) | \(fpsStr) fps | \(kbpsStr) KB/s | \(lastChangedTiles)/\(_tiles.count) tiles | \(modeTag)"
    }

    func stream(_ stream: SCStream, didOutputSampleBuffer sampleBuffer: CMSampleBuffer, of type: SCStreamOutputType) {
        guard type == .screen else { return }

        if let attachments = CMSampleBufferGetSampleAttachmentsArray(sampleBuffer, createIfNecessary: false) as? [[SCStreamFrameInfo: Any]],
           let info = attachments.first {
            if let statusRaw = info[.status] as? Int,
               let status = SCFrameStatus(rawValue: statusRaw),
               status == .idle {
                return
            }
        }

        guard let pixelBuffer = CMSampleBufferGetImageBuffer(sampleBuffer) else { return }

        lock.lock()
        if isEncoding {
            lock.unlock()
            return
        }
        isEncoding = true
        let tiles = _tiles
        var prevHashes = _prevHashes
        let needsClear = _needsClear
        let termCols = _termCols
        let expectedW = _capW
        let expectedH = _capH
        lock.unlock()

        defer {
            lock.lock()
            isEncoding = false
            lock.unlock()
        }

        CVPixelBufferLockBaseAddress(pixelBuffer, .readOnly)
        defer { CVPixelBufferUnlockBaseAddress(pixelBuffer, .readOnly) }

        let width = CVPixelBufferGetWidth(pixelBuffer)
        let height = CVPixelBufferGetHeight(pixelBuffer)
        let bytesPerRow = CVPixelBufferGetBytesPerRow(pixelBuffer)
        guard width == expectedW, height == expectedH,
              let rawBase = CVPixelBufferGetBaseAddress(pixelBuffer) else {
            return
        }
        let basePtr = rawBase.assumingMemoryBound(to: UInt8.self)

        // Find changed tiles via fast hash
        let quantMask: UInt8 = lowBandwidth ? 0xF0 : 0xFF
        var changedIndices: [Int] = []
        var newHashes = prevHashes
        if newHashes.count != tiles.count {
            newHashes = Array(repeating: 0, count: tiles.count)
        }
        for (idx, tile) in tiles.enumerated() {
            let h = hashTileBGRA(base: basePtr, bytesPerRow: bytesPerRow, tile: tile, mask: quantMask)
            if needsClear || h != newHashes[idx] {
                changedIndices.append(idx)
                newHashes[idx] = h
            }
        }

        if changedIndices.isEmpty {
            return
        }

        // Create CGImage once for the frame, then crop only changed tiles
        let colorSpace = CGColorSpaceCreateDeviceRGB()
        let bitmapInfo = CGBitmapInfo.byteOrder32Little.rawValue | CGImageAlphaInfo.premultipliedFirst.rawValue
        guard let ctx = CGContext(
            data: rawBase,
            width: width,
            height: height,
            bitsPerComponent: 8,
            bytesPerRow: bytesPerRow,
            space: colorSpace,
            bitmapInfo: bitmapInfo
        ), let fullImage = ctx.makeImage() else {
            return
        }

        var out = Data()
        out.append(contentsOf: "\u{1B}[?2026h".utf8)
        if needsClear {
            out.append(contentsOf: "\u{1B}_Ga=d,d=A,q=2;\u{1B}\\\u{1B}[2J".utf8)
        }

        var frameBytes = 0
        for idx in changedIndices {
            let tile = tiles[idx]
            let cropRect = CGRect(x: tile.pxX, y: tile.pxY, width: tile.pxW, height: tile.pxH)
            guard let tileImg = fullImage.cropping(to: cropRect) else { continue }
            guard let pngData = encodePNG(tileImg) else { continue }
            appendKittyTile(&out, pngData: pngData, tile: tile)
            frameBytes += pngData.count
        }

        lock.lock()
        // Only commit hashes if layout didn't change mid-encode
        if _tiles.count == newHashes.count {
            _prevHashes = newHashes
            _needsClear = false
        }
        frameCount += 1
        bytesSent += frameBytes
        lastChangedTiles = changedIndices.count
        let now = Date()
        let dt = now.timeIntervalSince(lastStatTime)
        if dt >= 1.0 {
            currentFps = Double(frameCount) / dt
            currentKbps = (Double(bytesSent) / 1024.0) / dt
            frameCount = 0
            bytesSent = 0
            lastStatTime = now
        }
        let bar = formatStatusBar(makeStatusLocked(), maxCols: termCols)
        lock.unlock()

        out.append(contentsOf: bar.utf8)
        out.append(contentsOf: "\u{1B}[?2026l".utf8)
        writeStdout(out)
    }

    func stream(_ stream: SCStream, didStopWithError error: Error) {}

    private func encodePNG(_ image: CGImage) -> Data? {
        let outData = NSMutableData()
        guard let dest = CGImageDestinationCreateWithData(outData, UTType.png.identifier as CFString, 1, nil) else {
            return nil
        }
        CGImageDestinationAddImage(dest, image, nil)
        guard CGImageDestinationFinalize(dest) else { return nil }
        return outData as Data
    }
}

// MARK: - Input Injection (CGEvent)

func postMouseEvent(type: CGEventType, button: CGMouseButton, at point: CGPoint, clickState: Int64 = 1) {
    if let ev = CGEvent(mouseEventSource: nil, mouseType: type, mouseCursorPosition: point, mouseButton: button) {
        if type == .leftMouseDown || type == .leftMouseUp {
            ev.setIntegerValueField(.mouseEventClickState, value: clickState)
        }
        ev.post(tap: .cghidEventTap)
    }
}

func postScrollEvent(deltaY: Int32) {
    if let ev = CGEvent(scrollWheelEvent2Source: nil, units: .line, wheelCount: 1, wheel1: deltaY, wheel2: 0, wheel3: 0) {
        ev.post(tap: .cghidEventTap)
    }
}

func postKeyCode(_ keyCode: CGKeyCode, flags: CGEventFlags = []) {
    if let down = CGEvent(keyboardEventSource: nil, virtualKey: keyCode, keyDown: true),
       let up = CGEvent(keyboardEventSource: nil, virtualKey: keyCode, keyDown: false) {
        down.flags = flags
        up.flags = flags
        down.post(tap: .cghidEventTap)
        up.post(tap: .cghidEventTap)
    }
}

func postUnicodeScalar(_ scalar: UnicodeScalar, flags: CGEventFlags = []) {
    if flags.contains(.maskCommand) || flags.contains(.maskControl) {
        if let vk = asciiKeyCode(scalar) {
            postKeyCode(vk, flags: flags)
            return
        }
    }
    var chars = Array(String(scalar).utf16)
    if let down = CGEvent(keyboardEventSource: nil, virtualKey: 0, keyDown: true),
       let up = CGEvent(keyboardEventSource: nil, virtualKey: 0, keyDown: false) {
        down.flags = flags
        up.flags = flags
        down.keyboardSetUnicodeString(stringLength: chars.count, unicodeString: &chars)
        up.keyboardSetUnicodeString(stringLength: chars.count, unicodeString: &chars)
        down.post(tap: .cghidEventTap)
        up.post(tap: .cghidEventTap)
    }
}

func asciiKeyCode(_ scalar: UnicodeScalar) -> CGKeyCode? {
    let ch = Character(scalar).lowercased()
    let map: [String: CGKeyCode] = [
        "a": 0, "s": 1, "d": 2, "f": 3, "h": 4, "g": 5, "z": 6, "x": 7, "c": 8, "v": 9,
        "b": 11, "q": 12, "w": 13, "e": 14, "r": 15, "y": 16, "t": 17, "1": 18, "2": 19,
        "3": 20, "4": 21, "6": 22, "5": 23, "=": 24, "9": 25, "7": 26, "-": 27, "8": 28,
        "0": 29, "]": 30, "o": 31, "u": 32, "[": 33, "i": 34, "p": 35, "l": 37, "j": 38,
        "'": 39, "k": 40, ";": 41, "\\": 42, ",": 43, "/": 44, "n": 45, "m": 46, ".": 47,
        " ": 49, "`": 50,
    ]
    return map[ch]
}

func kittyFlagsToCG(_ mod: Int) -> CGEventFlags {
    let bits = max(0, mod - 1)
    var flags: CGEventFlags = []
    if (bits & 1) != 0 { flags.insert(.maskShift) }
    if (bits & 2) != 0 { flags.insert(.maskAlternate) }
    if (bits & 4) != 0 { flags.insert(.maskControl) }
    if (bits & 8) != 0 { flags.insert(.maskCommand) }
    return flags
}

func handleKittyCSIu(_ body: String) {
    let parts = body.split(separator: ";")
    guard let first = parts.first else { return }
    let cpStr = first.split(separator: ":").first ?? first
    guard let cp = Int(cpStr) else { return }
    let mod = parts.count >= 2 ? (Int(parts[1].split(separator: ":").first ?? "") ?? 1) : 1
    let flags = kittyFlagsToCG(mod)

    switch cp {
    case 13: postKeyCode(36, flags: flags)
    case 9: postKeyCode(48, flags: flags)
    case 127, 8: postKeyCode(51, flags: flags)
    case 27: postKeyCode(53, flags: flags)
    default:
        if let scalar = UnicodeScalar(cp) {
            postUnicodeScalar(scalar, flags: flags)
        }
    }
}

// MARK: - Layout Math

func computeTargetSize(sourceSize: CGSize, term: TermSize, maxWidth: Int) -> (width: Int, height: Int, cols: Int, rows: Int) {
    let availCols = max(10, term.cols)
    let availRows = max(5, term.rows - 1)
    let cellW = max(1.0, Double(term.xpixel) / Double(term.cols))
    let cellH = max(1.0, Double(term.ypixel) / Double(term.rows))
    let availPxW = Double(availCols) * cellW
    let availPxH = Double(availRows) * cellH

    let aspect = Double(sourceSize.width) / max(1.0, Double(sourceSize.height))
    var fitPxW = availPxW
    var fitPxH = fitPxW / aspect
    if fitPxH > availPxH {
        fitPxH = availPxH
        fitPxW = fitPxH * aspect
    }

    let renderCols = max(1, min(availCols, Int(round(fitPxW / cellW))))
    let renderRows = max(1, min(availRows, Int(round(fitPxH / cellH))))

    var capW = Int(round(fitPxW))
    if capW > maxWidth { capW = maxWidth }
    capW = max(160, (capW / 2) * 2)
    var capH = Int(round(Double(capW) / aspect))
    capH = max(120, (capH / 2) * 2)

    return (capW, capH, renderCols, renderRows)
}

@main
struct RexScreenMain {
    static func main() async {
        let opts = parseArgs()

        guard CGPreflightScreenCaptureAccess() else {
            fputs("error: Screen Recording permission is not granted for this terminal.\n", stderr)
            exit(1)
        }

        if opts.promptAccessibility && !AXIsProcessTrusted() {
            let promptKey = "AXTrustedCheckOptionPrompt" as CFString
            let options = [promptKey: true] as CFDictionary
            _ = AXIsProcessTrustedWithOptions(options)
        }

        let content: SCShareableContent
        do {
            content = try await SCShareableContent.excludingDesktopWindows(false, onScreenWindowsOnly: true)
        } catch {
            fputs("error: SCShareableContent failed: \(error.localizedDescription)\n", stderr)
            exit(1)
        }

        if opts.listOnly {
            print("Displays:")
            for (idx, d) in content.displays.enumerated() {
                print("  [\(idx)] id=\(d.displayID) \(d.width)x\(d.height)")
            }
            print("\nWindows:")
            for w in content.windows {
                let app = w.owningApplication?.applicationName ?? "?"
                let title = (w.title ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
                if w.frame.width < 100 || w.frame.height < 100 { continue }
                if title.isEmpty && app == "Window Server" { continue }
                print("  id=\(w.windowID)  [\(app)]  \"\(title)\"  (\(Int(w.frame.width))x\(Int(w.frame.height)))")
            }
            exit(0)
        }

        let filter: SCContentFilter
        let sourceRect: CGRect
        let targetLabel: String

        if let wid = opts.windowID {
            guard let win = content.windows.first(where: { $0.windowID == wid }) else {
                fputs("error: window id \(wid) not found (run --list)\n", stderr)
                exit(1)
            }
            filter = SCContentFilter(desktopIndependentWindow: win)
            sourceRect = win.frame
            targetLabel = "\(win.owningApplication?.applicationName ?? "Window"): \(win.title ?? "#\(wid)")"
        } else if let appSub = opts.appFilter?.lowercased() {
            let matches = content.windows.filter {
                let name = ($0.owningApplication?.applicationName ?? "").lowercased()
                let title = ($0.title ?? "").lowercased()
                return (name.contains(appSub) || title.contains(appSub)) && $0.frame.width >= 200 && $0.frame.height >= 150
            }
            guard let win = matches.max(by: { ($0.frame.width * $0.frame.height) < ($1.frame.width * $1.frame.height) }) else {
                fputs("error: no on-screen window matching '\(opts.appFilter!)' (run --list)\n", stderr)
                exit(1)
            }
            filter = SCContentFilter(desktopIndependentWindow: win)
            sourceRect = win.frame
            targetLabel = "\(win.owningApplication?.applicationName ?? "Window"): \(win.title ?? "")"
        } else {
            guard opts.displayIndex >= 0 && opts.displayIndex < content.displays.count else {
                fputs("error: display index \(opts.displayIndex) out of range\n", stderr)
                exit(1)
            }
            let display = content.displays[opts.displayIndex]
            let excluded = opts.excludeRex
                ? content.applications.filter { $0.bundleIdentifier.lowercased().contains("superlogical.rex") }
                : []
            filter = SCContentFilter(display: display, excludingApplications: excluded, exceptingWindows: [])
            sourceRect = display.frame
            targetLabel = "Display \(opts.displayIndex) (\(display.width)x\(display.height))" + (opts.excludeRex ? " [-Rex]" : "")
        }

        let term = getTermSize()
        let dims = computeTargetSize(sourceSize: sourceRect.size, term: term, maxWidth: opts.maxWidth)

        let cfg = SCStreamConfiguration()
        cfg.width = dims.width
        cfg.height = dims.height
        cfg.minimumFrameInterval = CMTime(value: 1, timescale: Int32(opts.fps))
        cfg.pixelFormat = kCVPixelFormatType_32BGRA
        cfg.showsCursor = true
        cfg.queueDepth = 2

        let streamer = FrameStreamer(
            targetLabel: targetLabel,
            sourceRect: sourceRect,
            allowControl: opts.allowControl,
            lowBandwidth: opts.lowBandwidth,
            axTrusted: AXIsProcessTrusted(),
            termCols: term.cols,
            renderCols: dims.cols,
            renderRows: dims.rows,
            capW: dims.width,
            capH: dims.height
        )

        let stream = SCStream(filter: filter, configuration: cfg, delegate: streamer)
        let queue = DispatchQueue(label: "rex.screen.capture", qos: .userInteractive)
        do {
            try stream.addStreamOutput(streamer, type: .screen, sampleHandlerQueue: queue)
        } catch {
            fputs("error: addStreamOutput failed: \(error.localizedDescription)\n", stderr)
            exit(1)
        }

        enterAltScreen()
        enableRawMode()
        let cleanup = {
            disableRawMode()
            leaveAltScreen()
        }

        signal(SIGINT, SIG_IGN)
        signal(SIGTERM, SIG_IGN)
        let sigIntSrc = DispatchSource.makeSignalSource(signal: SIGINT, queue: .main)
        let sigTermSrc = DispatchSource.makeSignalSource(signal: SIGTERM, queue: .main)

        var stopContinuation: CheckedContinuation<Void, Never>?
        let triggerStop = {
            if let cont = stopContinuation {
                stopContinuation = nil
                cont.resume()
            }
        }
        sigIntSrc.setEventHandler { triggerStop() }
        sigTermSrc.setEventHandler { triggerStop() }
        sigIntSrc.resume()
        sigTermSrc.resume()

        // 1s stats + Accessibility status ticker (shows 0 KB/s when idle)
        let ticker = DispatchSource.makeTimerSource(queue: .global())
        ticker.schedule(deadline: .now() + 1, repeating: 1)
        ticker.setEventHandler {
            streamer.setAxTrusted(AXIsProcessTrusted())
            streamer.tickStats()
        }
        ticker.resume()

        // Handle SIGWINCH (pane resize)
        signal(SIGWINCH, SIG_IGN)
        let winchSrc = DispatchSource.makeSignalSource(signal: SIGWINCH, queue: .global())
        winchSrc.setEventHandler {
            let newTerm = getTermSize()
            let newDims = computeTargetSize(sourceSize: sourceRect.size, term: newTerm, maxWidth: opts.maxWidth)
            streamer.updateLayout(
                termCols: newTerm.cols,
                renderCols: newDims.cols,
                renderRows: newDims.rows,
                capW: newDims.width,
                capH: newDims.height
            )
            let newCfg = SCStreamConfiguration()
            newCfg.width = newDims.width
            newCfg.height = newDims.height
            newCfg.minimumFrameInterval = CMTime(value: 1, timescale: Int32(opts.fps))
            newCfg.pixelFormat = kCVPixelFormatType_32BGRA
            newCfg.showsCursor = true
            newCfg.queueDepth = 2
            stream.updateConfiguration(newCfg) { _ in }
        }
        winchSrc.resume()

        do {
            try await stream.startCapture()
        } catch {
            cleanup()
            fputs("error: startCapture failed: \(error.localizedDescription)\n", stderr)
            exit(1)
        }

        // Read stdin for mouse + keyboard control and quit (Ctrl+] = 0x1D)
        DispatchQueue.global(qos: .userInteractive).async {
            var buf = [UInt8](repeating: 0, count: 256)
            var escBuf = ""
            var lastClickTime = Date.distantPast
            var lastMoveTime = Date.distantPast
            var clickCount: Int64 = 1

            while true {
                let n = read(STDIN_FILENO, &buf, buf.count)
                if n <= 0 {
                    DispatchQueue.main.async { triggerStop() }
                    break
                }
                for idx in 0..<n {
                    let b = buf[idx]

                    if b == 0x1D || (!streamer.canControl && escBuf.isEmpty && (b == 3 || b == UInt8(ascii: "q") || b == UInt8(ascii: "Q"))) {
                        DispatchQueue.main.async { triggerStop() }
                        return
                    }

                    if b == 0x1B {
                        escBuf = "\u{1B}"
                        continue
                    }

                    if !escBuf.isEmpty {
                        escBuf.append(Character(UnicodeScalar(b)))
                        if escBuf.hasPrefix("\u{1B}[") && escBuf.count >= 3 && b >= 0x40 && b <= 0x7E {
                            let seq = escBuf
                            escBuf = ""
                            guard streamer.canControl else { continue }

                            if seq.hasPrefix("\u{1B}[<") && (b == UInt8(ascii: "M") || b == UInt8(ascii: "m")) {
                                let body = String(seq.dropFirst(3).dropLast(1))
                                let parts = body.split(separator: ";").compactMap { Int($0) }
                                let grid = streamer.renderGrid()
                                if parts.count == 3 {
                                    let btn = parts[0]
                                    let col = parts[1]
                                    let row = parts[2] - 1
                                    if row >= 1 && row <= grid.rows && col >= 1 && col <= grid.cols {
                                        let nx = (Double(col) - 0.5) / Double(grid.cols)
                                        let ny = (Double(row) - 0.5) / Double(grid.rows)
                                        let pt = CGPoint(
                                            x: sourceRect.origin.x + nx * sourceRect.width,
                                            y: sourceRect.origin.y + ny * sourceRect.height
                                        )
                                        let pressed = (b == UInt8(ascii: "M"))
                                        if btn == 64 {
                                            postScrollEvent(deltaY: 3)
                                        } else if btn == 65 {
                                            postScrollEvent(deltaY: -3)
                                        } else if btn == 0 {
                                            if pressed {
                                                let now = Date()
                                                clickCount = now.timeIntervalSince(lastClickTime) < 0.35 ? (clickCount + 1) : 1
                                                lastClickTime = now
                                                postMouseEvent(type: .leftMouseDown, button: .left, at: pt, clickState: clickCount)
                                            } else {
                                                postMouseEvent(type: .leftMouseUp, button: .left, at: pt, clickState: clickCount)
                                            }
                                        } else if btn == 2 {
                                            postMouseEvent(type: pressed ? .rightMouseDown : .rightMouseUp, button: .right, at: pt)
                                        } else if btn == 32 {
                                            postMouseEvent(type: .leftMouseDragged, button: .left, at: pt)
                                        } else if btn == 35 {
                                            let now = Date()
                                            if now.timeIntervalSince(lastMoveTime) >= 0.033 {
                                                lastMoveTime = now
                                                postMouseEvent(type: .mouseMoved, button: .left, at: pt)
                                            }
                                        }
                                    }
                                }
                            } else if b == UInt8(ascii: "u") {
                                let body = String(seq.dropFirst(2).dropLast(1))
                                if body.hasPrefix("93;5") {
                                    DispatchQueue.main.async { triggerStop() }
                                    return
                                }
                                handleKittyCSIu(body)
                            } else {
                                switch seq {
                                case "\u{1B}[A": postKeyCode(126)
                                case "\u{1B}[B": postKeyCode(125)
                                case "\u{1B}[C": postKeyCode(124)
                                case "\u{1B}[D": postKeyCode(123)
                                case "\u{1B}[3~": postKeyCode(117)
                                case "\u{1B}[H": postKeyCode(115)
                                case "\u{1B}[F": postKeyCode(119)
                                default: break
                                }
                            }
                        } else if escBuf.count > 32 {
                            escBuf = ""
                        }
                        continue
                    }

                    guard streamer.canControl else { continue }
                    switch b {
                    case 13, 10: postKeyCode(36)
                    case 9: postKeyCode(48)
                    case 127, 8: postKeyCode(51)
                    case 1...26:
                        let scalar = UnicodeScalar(Int(b) + 96)!
                        postUnicodeScalar(scalar, flags: .maskControl)
                    default:
                        if b >= 32 && b < 127, let scalar = UnicodeScalar(Int(b)) {
                            postUnicodeScalar(scalar)
                        }
                    }
                }
            }
        }

        await withCheckedContinuation { cont in
            stopContinuation = cont
        }

        ticker.cancel()
        try? await stream.stopCapture()
        cleanup()
    }
}
