import AppKit
import AVFoundation
import CoreGraphics
import CoreMedia
import Foundation
import Network
import SwiftUI

struct StreamStats {
    var fps: Double = 0
    var mbps: Double = 0
    var totalMB: Double = 0
}

private extension Data {
    mutating func appendBE<T: FixedWidthInteger>(_ value: T) {
        var v = value.bigEndian
        Swift.withUnsafeBytes(of: &v) { append(contentsOf: $0) }
    }
    mutating func appendFloat32(_ value: Float32) {
        appendBE(value.bitPattern)
    }
    func readBE<T: FixedWidthInteger>(_ type: T.Type, at offset: Int) -> T {
        var v: T = 0
        _ = Swift.withUnsafeMutableBytes(of: &v) { dst in
            copyBytes(to: dst, from: offset..<(offset + MemoryLayout<T>.size))
        }
        return T(bigEndian: v)
    }
}

private func makeWirePacket(type: UInt8, payload: Data) -> Data {
    var d = Data(capacity: 5 + payload.count)
    d.append(type)
    var lenBE = UInt32(payload.count).bigEndian
    Swift.withUnsafeBytes(of: &lenBE) { d.append(contentsOf: $0) }
    d.append(payload)
    return d
}

final class HEVCCanvasNSView: NSView {
    let displayLayer = AVSampleBufferDisplayLayer()
    var onStats: ((StreamStats) -> Void)?

    private var conn: NWConnection?
    private var formatDesc: CMVideoFormatDescription?
    private var videoAspect: CGFloat = 16.0 / 10.0
    private var lastMove = Date.distantPast
    private var frames = 0
    private var bytes = 0
    private var totalBytes: Int64 = 0
    private var lastStat = Date()
    private var connectedPort: Int = 0

    override init(frame frameRect: NSRect) {
        super.init(frame: frameRect)
        wantsLayer = true
        layer = CALayer()
        layer?.backgroundColor = NSColor.black.cgColor
        displayLayer.videoGravity = .resizeAspectFill
        displayLayer.cornerRadius = 0
        displayLayer.masksToBounds = true
        layer?.addSublayer(displayLayer)
    }

    required init?(coder: NSCoder) { fatalError() }
    override var acceptsFirstResponder: Bool { true }

    override func layout() {
        super.layout()
        updateDisplayLayerFrame()
    }

    private func updateDisplayLayerFrame() {
        let bw = max(1, bounds.width)
        let bh = max(1, bounds.height)
        var vw = bw
        var vh = vw / videoAspect
        if vh > bh {
            vh = bh
            vw = vh * videoAspect
        }
        let vx = (bounds.width - vw) * 0.5
        let vy = (bounds.height - vh) * 0.5
        CATransaction.begin()
        CATransaction.setDisableActions(true)
        displayLayer.frame = CGRect(x: vx, y: vy, width: vw, height: vh)
        CATransaction.commit()
    }

    override func updateTrackingAreas() {
        super.updateTrackingAreas()
        for t in trackingAreas { removeTrackingArea(t) }
        addTrackingArea(NSTrackingArea(rect: bounds, options: [.mouseMoved, .activeInKeyWindow, .inVisibleRect], owner: self, userInfo: nil))
    }

    func connectToPort(_ port: Int, token: String?) {
        guard port > 0, port != connectedPort else { return }
        disconnect()
        connectedPort = port
        let authToken = token.flatMap(sessionTokenBytes)
        frames = 0; bytes = 0; totalBytes = 0; lastStat = Date()

        let tcpOpts = NWProtocolTCP.Options()
        tcpOpts.noDelay = true
        let params = NWParameters(tls: nil, tcp: tcpOpts)
        let c = NWConnection(host: "127.0.0.1", port: NWEndpoint.Port(rawValue: UInt16(port))!, using: params)
        self.conn = c
        c.stateUpdateHandler = { [weak self] state in
            if case .ready = state {
                if let authToken {
                    c.send(content: authToken, completion: .idempotent)
                }
                self?.readNextPacket()
            }
        }
        c.start(queue: DispatchQueue(label: "rexscreen.canvas.net", qos: .userInteractive))
    }

    func disconnect() {
        conn?.cancel()
        conn = nil
        connectedPort = 0
        formatDesc = nil
        displayLayer.sampleBufferRenderer.flush()
    }

    private func readNextPacket() {
        guard let c = conn else { return }
        c.receive(minimumIncompleteLength: 5, maximumLength: 5) { [weak self] hdr, _, isComp, err in
            guard let self = self, let hdr = hdr, hdr.count == 5, err == nil, !isComp else { return }
            let typeRaw = hdr[0]
            let length = Int(hdr.readBE(UInt32.self, at: 1))
            c.receive(minimumIncompleteLength: length, maximumLength: length) { payload, _, isComp2, err2 in
                guard let payload = payload, payload.count == length, err2 == nil, !isComp2 else { return }
                DispatchQueue.main.async {
                    self.handlePacket(typeRaw: typeRaw, payload: payload)
                    self.readNextPacket()
                }
            }
        }
    }

    private func handlePacket(typeRaw: UInt8, payload: Data) {
        switch typeRaw {
        case 0x01 where payload.count >= 8: // HELLO
            let w = payload.readBE(UInt32.self, at: 0)
            let h = payload.readBE(UInt32.self, at: 4)
            if h > 0 {
                videoAspect = CGFloat(w) / CGFloat(h)
                updateDisplayLayerFrame()
            }
        case 0x02 where payload.count >= 1: // HEVC_PARAMS
            let count = Int(payload[0])
            var sets: [Data] = []
            var off = 1
            for _ in 0..<count {
                guard off + 2 <= payload.count else { break }
                let l = Int(payload.readBE(UInt16.self, at: off)); off += 2
                guard off + l <= payload.count else { break }
                sets.append(payload.subdata(in: off..<(off + l))); off += l
            }
            if !sets.isEmpty {
                let pinned = sets.map { $0 as NSData }
                let ptrs = pinned.map { $0.bytes.assumingMemoryBound(to: UInt8.self) }
                let sizes = pinned.map { $0.length }
                var desc: CMVideoFormatDescription?
                if CMVideoFormatDescriptionCreateFromHEVCParameterSets(
                    allocator: kCFAllocatorDefault, parameterSetCount: sets.count,
                    parameterSetPointers: ptrs, parameterSetSizes: sizes,
                    nalUnitHeaderLength: 4, extensions: nil, formatDescriptionOut: &desc
                ) == noErr {
                    self.formatDesc = desc
                }
            }
        case 0x03 where payload.count > 9: // HEVC_FRAME
            guard let fmt = formatDesc else { return }
            let nalu = payload.subdata(in: 9..<payload.count)
            let len = nalu.count
            var bb: CMBlockBuffer?
            guard CMBlockBufferCreateWithMemoryBlock(
                allocator: kCFAllocatorDefault, memoryBlock: nil, blockLength: len,
                blockAllocator: kCFAllocatorDefault, customBlockSource: nil,
                offsetToData: 0, dataLength: len, flags: 0, blockBufferOut: &bb
            ) == kCMBlockBufferNoErr, let block = bb else { return }
            nalu.withUnsafeBytes { raw in
                if let base = raw.baseAddress {
                    CMBlockBufferReplaceDataBytes(with: base, blockBuffer: block, offsetIntoDestination: 0, dataLength: len)
                }
            }
            var sb: CMSampleBuffer?
            var sampleSize = len
            var timing = CMSampleTimingInfo(duration: .invalid, presentationTimeStamp: .zero, decodeTimeStamp: .invalid)
            guard CMSampleBufferCreateReady(
                allocator: kCFAllocatorDefault, dataBuffer: block, formatDescription: fmt,
                sampleCount: 1, sampleTimingEntryCount: 1, sampleTimingArray: &timing,
                sampleSizeEntryCount: 1, sampleSizeArray: &sampleSize, sampleBufferOut: &sb
            ) == noErr, let sample = sb else { return }

            if let attachments = CMSampleBufferGetSampleAttachmentsArray(sample, createIfNecessary: true) {
                let dict = unsafeBitCast(CFArrayGetValueAtIndex(attachments, 0), to: CFMutableDictionary.self)
                CFDictionarySetValue(dict, Unmanaged.passUnretained(kCMSampleAttachmentKey_DisplayImmediately).toOpaque(), Unmanaged.passUnretained(kCFBooleanTrue).toOpaque())
            }
            let renderer = displayLayer.sampleBufferRenderer
            if renderer.status == .failed { renderer.flush() }
            renderer.enqueue(sample)

            frames += 1
            bytes += payload.count
            totalBytes += Int64(payload.count)
            let now = Date()
            let dt = now.timeIntervalSince(lastStat)
            if dt >= 1.0 {
                let stats = StreamStats(
                    fps: Double(frames) / dt,
                    mbps: (Double(bytes) * 8.0 / 1_000_000.0) / dt,
                    totalMB: Double(totalBytes) / (1024.0 * 1024.0)
                )
                frames = 0; bytes = 0; lastStat = now
                onStats?(stats)
            }
        default:
            break
        }
    }

    // MARK: - Native Mouse & Keyboard Forwarding

    private func normalizedPoint(_ event: NSEvent) -> (Float32, Float32)? {
        let p = convert(event.locationInWindow, from: nil)
        let f = displayLayer.frame
        guard f.width > 0, f.height > 0 else { return nil }
        let nx = (p.x - f.minX) / f.width
        let ny = 1.0 - (p.y - f.minY) / f.height
        guard nx >= 0, nx <= 1, ny >= 0, ny <= 1 else { return nil }
        return (Float32(nx), Float32(ny))
    }

    private func sendMouse(_ kind: UInt8, _ nx: Float32, _ ny: Float32, _ extra: Int32) {
        var p = Data(capacity: 13)
        p.append(kind); p.appendFloat32(nx); p.appendFloat32(ny); p.appendBE(extra)
        conn?.send(content: makeWirePacket(type: 0x10, payload: p), completion: .idempotent)
    }

    override func mouseMoved(with event: NSEvent) {
        let now = Date()
        if now.timeIntervalSince(lastMove) < 0.016 { return }
        lastMove = now
        if let (nx, ny) = normalizedPoint(event) { sendMouse(0, nx, ny, 0) }
    }
    override func mouseDown(with event: NSEvent) {
        window?.makeFirstResponder(self)
        if let (nx, ny) = normalizedPoint(event) { sendMouse(1, nx, ny, Int32(event.clickCount)) }
    }
    override func mouseUp(with event: NSEvent) {
        if let (nx, ny) = normalizedPoint(event) { sendMouse(2, nx, ny, Int32(event.clickCount)) }
    }
    override func mouseDragged(with event: NSEvent) {
        if let (nx, ny) = normalizedPoint(event) { sendMouse(3, nx, ny, 0) }
    }
    override func rightMouseDown(with event: NSEvent) {
        window?.makeFirstResponder(self)
        if let (nx, ny) = normalizedPoint(event) { sendMouse(4, nx, ny, 1) }
    }
    override func rightMouseUp(with event: NSEvent) {
        if let (nx, ny) = normalizedPoint(event) { sendMouse(5, nx, ny, 1) }
    }
    override func scrollWheel(with event: NSEvent) {
        let dy = Int32(round(event.scrollingDeltaY * (event.hasPreciseScrollingDeltas ? 0.3 : 1.0)))
        if dy != 0, let (nx, ny) = normalizedPoint(event) { sendMouse(6, nx, ny, dy) }
    }

    private func cgFlags(from ns: NSEvent.ModifierFlags) -> UInt64 {
        var f: CGEventFlags = []
        if ns.contains(.shift) { f.insert(.maskShift) }
        if ns.contains(.control) { f.insert(.maskControl) }
        if ns.contains(.option) { f.insert(.maskAlternate) }
        if ns.contains(.command) { f.insert(.maskCommand) }
        return f.rawValue
    }

    override func keyDown(with event: NSEvent) {
        var p = Data(capacity: 11)
        p.append(1); p.appendBE(event.keyCode); p.appendBE(cgFlags(from: event.modifierFlags))
        conn?.send(content: makeWirePacket(type: 0x11, payload: p), completion: .idempotent)
    }
    override func keyUp(with event: NSEvent) {
        var p = Data(capacity: 11)
        p.append(0); p.appendBE(event.keyCode); p.appendBE(cgFlags(from: event.modifierFlags))
        conn?.send(content: makeWirePacket(type: 0x11, payload: p), completion: .idempotent)
    }
}

func sessionTokenBytes(_ hex: String) -> Data? {
    let chars = Array(hex.utf8)
    guard chars.count == 64 else { return nil }
    var out = Data(capacity: 32)
    var i = 0
    while i < chars.count {
        guard let hi = hexValue(chars[i]), let lo = hexValue(chars[i + 1]) else { return nil }
        out.append(hi << 4 | lo)
        i += 2
    }
    return out
}

private func hexValue(_ c: UInt8) -> UInt8? {
    switch c {
    case 48...57: return c - 48
    case 97...102: return c - 87
    case 65...70: return c - 55
    default: return nil
    }
}

struct StreamCanvasView: NSViewRepresentable {
    let localPort: Int
    let token: String?
    @Binding var stats: StreamStats

    func makeNSView(context: Context) -> HEVCCanvasNSView {
        let v = HEVCCanvasNSView(frame: .zero)
        v.onStats = { newStats in
            DispatchQueue.main.async { self.stats = newStats }
        }
        v.connectToPort(localPort, token: token)
        return v
    }

    func updateNSView(_ nsView: HEVCCanvasNSView, context: Context) {
        nsView.connectToPort(localPort, token: token)
    }

    static func dismantleNSView(_ nsView: HEVCCanvasNSView, coordinator: ()) {
        nsView.disconnect()
    }
}
