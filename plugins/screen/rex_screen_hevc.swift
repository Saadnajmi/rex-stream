import ApplicationServices
import AppKit
import AVFoundation
import CommonCrypto
import CoreGraphics
import CoreMedia
import CoreVideo
import Foundation
import ImageIO
import Network
import ScreenCaptureKit
import Security
import UniformTypeIdentifiers
import VideoToolbox

// MARK: - Wire Protocol
// Frame: [type: UInt8][length: UInt32 BE][payload...]

enum MsgType: UInt8 {
    case hello = 0x01
    case hevcParams = 0x02
    case hevcFrame = 0x03
    case mouse = 0x10
    case key = 0x11
}

func makePacket(type: MsgType, payload: Data) -> Data {
    var d = Data(capacity: 5 + payload.count)
    d.append(type.rawValue)
    var lenBE = UInt32(payload.count).bigEndian
    Swift.withUnsafeBytes(of: &lenBE) { d.append(contentsOf: $0) }
    d.append(payload)
    return d
}

extension Data {
    mutating func appendBE<T: FixedWidthInteger>(_ value: T) {
        var v = value.bigEndian
        Swift.withUnsafeBytes(of: &v) { append(contentsOf: $0) }
    }
    mutating func appendFloat32(_ value: Float32) {
        appendBE(value.bitPattern)
    }
    mutating func appendFloat64(_ value: Float64) {
        appendBE(value.bitPattern)
    }
    func readBE<T: FixedWidthInteger>(_ type: T.Type, at offset: Int) -> T {
        var v: T = 0
        _ = Swift.withUnsafeMutableBytes(of: &v) { dst in
            copyBytes(to: dst, from: offset..<(offset + MemoryLayout<T>.size))
        }
        return T(bigEndian: v)
    }
    func readFloat32(at offset: Int) -> Float32 {
        Float32(bitPattern: readBE(UInt32.self, at: offset))
    }
    func readFloat64(at offset: Int) -> Float64 {
        Float64(bitPattern: readBE(UInt64.self, at: offset))
    }
}

// MARK: - TLS-PSK Parameters (ephemeral key exchanged over Rex / Dev Tunnel)

func randomHexToken(bytes: Int = 32) -> String {
    var buf = [UInt8](repeating: 0, count: bytes)
    _ = SecRandomCopyBytes(kSecRandomDefault, bytes, &buf)
    return buf.map { String(format: "%02x", $0) }.joined()
}

func hexData(_ hex: String) -> Data? {
    let chars = Array(hex.utf8)
    guard chars.count % 2 == 0 else { return nil }
    var out = Data(capacity: chars.count / 2)
    var i = 0
    while i < chars.count {
        guard let hi = hexNibble(chars[i]), let lo = hexNibble(chars[i + 1]) else { return nil }
        out.append(hi << 4 | lo)
        i += 2
    }
    return out
}

private func hexNibble(_ c: UInt8) -> UInt8? {
    switch c {
    case 48...57: return c - 48
    case 97...102: return c - 87
    case 65...70: return c - 55
    default: return nil
    }
}

func constantTimeEqual(_ a: Data, _ b: Data) -> Bool {
    guard a.count == b.count else { return false }
    var diff: UInt8 = 0
    for (x, y) in zip(a, b) { diff |= x ^ y }
    return diff == 0
}

func readSessionToken(fd: Int32) -> Data? {
    let handle = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
    let raw = handle.readDataToEndOfFile()
    guard let text = String(data: raw, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines),
          let token = hexData(text), token.count == 32 else { return nil }
    return token
}

func sessionTokenArg(_ args: [String], _ i: inout Int) -> Data? {
    i += 1
    guard i < args.count, let fd = Int32(args[i]) else {
        fputs("error: --auth-fd needs a file descriptor number\n", stderr)
        exit(2)
    }
    guard let token = readSessionToken(fd: fd) else {
        fputs("error: --auth-fd \(fd) did not hold a 64-character hex session token\n", stderr)
        exit(2)
    }
    return token
}

// MARK: - Ephemeral Self-Signed Identity & Cert Pinning (for QUIC TLS 1.3)

func sha256Hex(_ data: Data) -> String {
    var digest = [UInt8](repeating: 0, count: Int(CC_SHA256_DIGEST_LENGTH))
    data.withUnsafeBytes { raw in
        _ = CC_SHA256(raw.baseAddress, CC_LONG(data.count), &digest)
    }
    return digest.map { String(format: "%02x", $0) }.joined()
}

func generateEphemeralIdentity() throws -> (identity: SecIdentity, certSHA256: String) {
    let dir = FileManager.default.temporaryDirectory.appendingPathComponent("rex-quic-\(UUID().uuidString)")
    try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: dir) }

    let keyURL = dir.appendingPathComponent("key.pem")
    let certURL = dir.appendingPathComponent("cert.pem")
    let p12URL = dir.appendingPathComponent("id.p12")
    let pass = randomHexToken(bytes: 12)

    func runOpenSSL(_ args: [String]) throws {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/usr/bin/openssl")
        p.arguments = args
        p.standardOutput = Pipe()
        p.standardError = Pipe()
        try p.run()
        p.waitUntilExit()
        if p.terminationStatus != 0 {
            throw NSError(domain: "rex-screen", code: Int(p.terminationStatus), userInfo: [NSLocalizedDescriptionKey: "openssl failed (\(args.first ?? ""))"])
        }
    }

    try runOpenSSL(["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                    "-keyout", keyURL.path, "-out", certURL.path, "-days", "1", "-nodes", "-subj", "/CN=rex-screen"])
    try runOpenSSL(["pkcs12", "-export", "-inkey", keyURL.path, "-in", certURL.path,
                    "-out", p12URL.path, "-passout", "pass:\(pass)"])

    let p12Data = try Data(contentsOf: p12URL)
    var items: CFArray?
    let st = SecPKCS12Import(p12Data as CFData, [kSecImportExportPassphrase as String: pass] as CFDictionary, &items)
    guard st == errSecSuccess,
          let arr = items as? [[String: Any]],
          let first = arr.first,
          let identRef = first[kSecImportItemIdentity as String] else {
        throw NSError(domain: "rex-screen", code: Int(st), userInfo: [NSLocalizedDescriptionKey: "SecPKCS12Import failed (\(st))"])
    }
    let identity = identRef as! SecIdentity
    var certRef: SecCertificate?
    SecIdentityCopyCertificate(identity, &certRef)
    guard let cert = certRef else {
        throw NSError(domain: "rex-screen", code: -1, userInfo: [NSLocalizedDescriptionKey: "SecIdentityCopyCertificate failed"])
    }
    let der = SecCertificateCopyData(cert) as Data
    return (identity, sha256Hex(der))
}

func makeNWParameters(pskToken: String?, useQUIC: Bool = false, serverIdentity: SecIdentity? = nil, pinnedCertSHA256: String? = nil) -> NWParameters {
    if useQUIC {
        let quicOpts = NWProtocolQUIC.Options(alpn: ["rex-screen-v1"])
        quicOpts.direction = .bidirectional
        quicOpts.isDatagram = false
        quicOpts.initialMaxStreamsBidirectional = 4
        quicOpts.initialMaxData = 16 * 1024 * 1024
        quicOpts.initialMaxStreamDataBidirectionalLocal = 8 * 1024 * 1024
        quicOpts.initialMaxStreamDataBidirectionalRemote = 8 * 1024 * 1024

        let secOpts = quicOpts.securityProtocolOptions
        if let ident = serverIdentity, let secIdent = sec_identity_create(ident) {
            sec_protocol_options_set_local_identity(secOpts, secIdent)
        }
        if let expected = pinnedCertSHA256?.lowercased(), !expected.isEmpty {
            sec_protocol_options_set_verify_block(secOpts, { _, secTrust, complete in
                let trust = sec_trust_copy_ref(secTrust).takeRetainedValue()
                guard let chain = SecTrustCopyCertificateChain(trust) as? [SecCertificate],
                      let leaf = chain.first else {
                    complete(false)
                    return
                }
                let actual = sha256Hex(SecCertificateCopyData(leaf) as Data)
                complete(actual == expected)
            }, DispatchQueue.global(qos: .userInteractive))
        }
        return NWParameters(quic: quicOpts)
    }

    let tcpOpts = NWProtocolTCP.Options()
    tcpOpts.noDelay = true

    guard let token = pskToken, !token.isEmpty else {
        return NWParameters(tls: nil, tcp: tcpOpts)
    }

    let tlsOpts = NWProtocolTLS.Options()
    let secOpts = tlsOpts.securityProtocolOptions
    let pskData = Data(token.utf8)
    let idData = Data("rex-screen-v1".utf8)
    let pskDispatch = pskData.withUnsafeBytes { DispatchData(bytes: $0) }
    let idDispatch = idData.withUnsafeBytes { DispatchData(bytes: $0) }

    sec_protocol_options_add_pre_shared_key(secOpts, pskDispatch as __DispatchData, idDispatch as __DispatchData)
    sec_protocol_options_append_tls_ciphersuite(secOpts, tls_ciphersuite_t(rawValue: UInt16(TLS_PSK_WITH_AES_128_GCM_SHA256))!)
    sec_protocol_options_set_min_tls_protocol_version(secOpts, .TLSv12)
    return NWParameters(tls: tlsOpts, tcp: tcpOpts)
}

// MARK: - Network Interface Discovery

struct Candidate: Codable {
    let kind: String
    let iface: String
    let ip: String
}

func discoverCandidates() -> [Candidate] {
    var result: [Candidate] = []
    var ifaddr: UnsafeMutablePointer<ifaddrs>?
    guard getifaddrs(&ifaddr) == 0, let first = ifaddr else { return result }
    defer { freeifaddrs(ifaddr) }

    var cur: UnsafeMutablePointer<ifaddrs>? = first
    while let c = cur {
        let name = String(cString: c.pointee.ifa_name)
        let flags = Int32(c.pointee.ifa_flags)
        let isUp = (flags & IFF_UP) != 0 && (flags & IFF_RUNNING) != 0
        if isUp, let addr = c.pointee.ifa_addr, addr.pointee.sa_family == UInt8(AF_INET) {
            var hostBuf = [CChar](repeating: 0, count: Int(NI_MAXHOST))
            getnameinfo(addr, socklen_t(addr.pointee.sa_len), &hostBuf, socklen_t(hostBuf.count), nil, 0, NI_NUMERICHOST)
            let ip = String(cString: hostBuf)
            if name == "bridge0" {
                result.append(Candidate(kind: "thunderbolt", iface: name, ip: ip))
            } else if name == "en0" && !ip.hasPrefix("169.254.") {
                result.append(Candidate(kind: "lan", iface: name, ip: ip))
            } else if name.hasPrefix("utun") && ip.hasPrefix("100.") {
                result.append(Candidate(kind: "tailscale", iface: name, ip: ip))
            }
        }
        cur = c.pointee.ifa_next
    }
    let order = ["thunderbolt": 0, "lan": 1, "tailscale": 2]
    return result.sorted { (order[$0.kind] ?? 9) < (order[$1.kind] ?? 9) }
}

// MARK: - Host (ScreenCaptureKit -> VideoToolbox HEVC -> TLS-PSK TCP)

final class HostServer: NSObject, SCStreamOutput, SCStreamDelegate, @unchecked Sendable {
    let port: UInt16
    let bindHost: String?
    let fps: Int
    let bitrate: Int
    let scale: Double
    let excludeApp: String?
    let appFilter: String?
    let displayIndex: Int
    let pskToken: String?
    let authToken: Data?
    let useQUIC: Bool
    let handshakeJSON: Bool

    private var listener: NWListener?
    private var stream: SCStream?
    private var vtSession: VTCompressionSession?
    private var clients: [ObjectIdentifier: NWConnection] = [:]
    private let clientLock = NSLock()

    private var capW: Int = 0
    private var capH: Int = 0
    private var sourceRect: CGRect = .zero
    private var needsKeyframe = false
    private var frameCount = 0
    private var bytesSent = 0
    private var lastStat = Date()
    private let axTrusted = AXIsProcessTrusted()

    init(port: UInt16, bindHost: String?, fps: Int, bitrate: Int, scale: Double, excludeApp: String?, appFilter: String?, displayIndex: Int, pskToken: String?, authToken: Data?, useQUIC: Bool, handshakeJSON: Bool) {
        self.port = port
        self.bindHost = bindHost
        self.fps = fps
        self.bitrate = bitrate
        self.scale = scale
        self.excludeApp = excludeApp
        self.appFilter = appFilter
        self.displayIndex = displayIndex
        self.pskToken = pskToken
        self.authToken = authToken
        self.useQUIC = useQUIC
        self.handshakeJSON = handshakeJSON
    }

    func start() async throws {
        // Initialize CoreGraphics WindowServer connection (required by SCContentFilter(desktopIndependentWindow:))
        _ = CGMainDisplayID()
        guard CGPreflightScreenCaptureAccess() else {
            throw NSError(domain: "rex-screen", code: 1, userInfo: [NSLocalizedDescriptionKey: "Screen Recording permission not granted"])
        }

        let content = try await SCShareableContent.excludingDesktopWindows(true, onScreenWindowsOnly: appFilter == nil)
        let filter: SCContentFilter
        if let appSub = appFilter?.lowercased() {
            let matches = content.windows.filter {
                let name = ($0.owningApplication?.applicationName ?? "").lowercased()
                let title = ($0.title ?? "").lowercased()
                return (name.contains(appSub) || title.contains(appSub)) && $0.frame.width >= 200 && $0.frame.height >= 150
            }
            // Prefer on-screen windows with a real title over hidden/helper windows, then largest area
            let ranked = matches.sorted { a, b in
                if a.isOnScreen != b.isOnScreen { return a.isOnScreen }
                let aTitled = !(a.title ?? "").trimmingCharacters(in: .whitespaces).isEmpty
                let bTitled = !(b.title ?? "").trimmingCharacters(in: .whitespaces).isEmpty
                if aTitled != bTitled { return aTitled }
                return (a.frame.width * a.frame.height) > (b.frame.width * b.frame.height)
            }
            guard let win = ranked.first else {
                let avail = Array(Set(content.windows.filter { $0.frame.width >= 200 && $0.frame.height >= 150 }.compactMap { $0.owningApplication?.applicationName })).sorted().joined(separator: ", ")
                throw NSError(domain: "rex-screen", code: 3, userInfo: [NSLocalizedDescriptionKey: "No window matching '\(appFilter!)' (open apps: \(avail))"])
            }
            filter = SCContentFilter(desktopIndependentWindow: win)
            sourceRect = win.frame
            // SCWindow.frame is in 1x points; capture at 2x Retina pixels for razor-sharp text
            let retinaScale = max(scale, 2.0)
            capW = min(3840, max(320, (Int(Double(win.frame.width) * retinaScale) / 2) * 2))
            capH = min(2160, max(240, (Int(Double(win.frame.height) * retinaScale) / 2) * 2))
        } else {
            guard displayIndex >= 0 && displayIndex < content.displays.count else {
                throw NSError(domain: "rex-screen", code: 2, userInfo: [NSLocalizedDescriptionKey: "Display \(displayIndex) not found"])
            }
            let display = content.displays[displayIndex]
            sourceRect = display.frame
            // SCDisplay.width is in 1x logical points; capture at 2x Retina (up to 3024px) for razor-sharp text
            let retinaScale = max(scale, 2.0)
            let rawW = Int(Double(display.width) * retinaScale)
            let rawH = Int(Double(display.height) * retinaScale)
            if rawW > 3024 {
                capW = 3024
                capH = max(240, (Int(Double(3024) * Double(display.height) / max(1.0, Double(display.width))) / 2) * 2)
            } else {
                capW = max(320, (rawW / 2) * 2)
                capH = max(240, (rawH / 2) * 2)
            }

            var excluded: [SCRunningApplication] = []
            if let ex = excludeApp?.lowercased() {
                excluded = content.applications.filter {
                    $0.bundleIdentifier.lowercased().contains(ex) || $0.applicationName.lowercased().contains(ex)
                }
            }
            excluded.append(contentsOf: content.applications.filter { $0.processID == getpid() })
            filter = SCContentFilter(display: display, excludingApplications: excluded, exceptingWindows: [])
        }
        let cfg = SCStreamConfiguration()
        cfg.width = capW
        cfg.height = capH
        cfg.minimumFrameInterval = CMTime(value: 1, timescale: Int32(fps))
        cfg.pixelFormat = kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange
        cfg.colorSpaceName = CGColorSpace.displayP3
        cfg.showsCursor = true
        cfg.queueDepth = 3

        try setupEncoder(width: capW, height: capH, tenBit: true)
        var serverIdent: SecIdentity? = nil
        var certPin: String? = nil
        if useQUIC {
            let gen = try generateEphemeralIdentity()
            serverIdent = gen.identity
            certPin = gen.certSHA256
        }
        let actualPort = try await startListener(serverIdentity: serverIdent)

        let sc = SCStream(filter: filter, configuration: cfg, delegate: self)
        try sc.addStreamOutput(self, type: .screen, sampleHandlerQueue: DispatchQueue(label: "tb.capture", qos: .userInteractive))
        try await sc.startCapture()
        self.stream = sc

        let candidates = discoverCandidates()
        if handshakeJSON {
            struct Handshake: Codable {
                let port: UInt16
                let width: Int
                let height: Int
                let control: Bool
                let tls_psk: Bool
                let quic: Bool
                let token: String?
                let cert_sha256: String?
                let candidates: [Candidate]
            }
            let hs = Handshake(
                port: actualPort,
                width: capW,
                height: capH,
                control: axTrusted,
                tls_psk: pskToken != nil && !useQUIC,
                quic: useQUIC,
                token: useQUIC ? nil : pskToken,
                cert_sha256: certPin,
                candidates: candidates
            )
            if let data = try? JSONEncoder().encode(hs), let s = String(data: data, encoding: .utf8) {
                print("HANDSHAKE_JSON:\(s)")
                fflush(stdout)
            }
        } else {
            let hostDesc = bindHost ?? "0.0.0.0"
            print("rex-screen host listening on \(hostDesc):\(actualPort) (\(pskToken != nil ? "TLS-PSK" : "plain"))")
            print("  capture: Display \(displayIndex) \(capW)x\(capH) @ \(fps) fps, \(bitrate / 1_000_000) Mbps HEVC HW")
            print("  control: \(axTrusted ? "ENABLED" : "view-only")")
            for c in candidates {
                print("  candidate [\(c.kind)/\(c.iface)]: \(c.ip):\(actualPort)")
            }
            fflush(stdout)
        }
    }

    private func setupEncoder(width: Int, height: Int, tenBit: Bool = true) throws {
        var session: VTCompressionSession?
        let encoderSpec: CFDictionary = [
            kVTVideoEncoderSpecification_EnableHardwareAcceleratedVideoEncoder: true
        ] as CFDictionary

        let status = VTCompressionSessionCreate(
            allocator: kCFAllocatorDefault,
            width: Int32(width),
            height: Int32(height),
            codecType: kCMVideoCodecType_HEVC,
            encoderSpecification: encoderSpec,
            imageBufferAttributes: nil,
            compressedDataAllocator: nil,
            outputCallback: nil,
            refcon: nil,
            compressionSessionOut: &session
        )
        guard status == noErr, let s = session else {
            throw NSError(domain: "rex-screen", code: Int(status), userInfo: [NSLocalizedDescriptionKey: "VTCompressionSessionCreate failed (\(status))"])
        }

        VTSessionSetProperty(s, key: kVTCompressionPropertyKey_RealTime, value: kCFBooleanTrue)
        VTSessionSetProperty(s, key: kVTCompressionPropertyKey_AllowFrameReordering, value: kCFBooleanFalse)
        let profile = tenBit ? kVTProfileLevel_HEVC_Main10_AutoLevel : kVTProfileLevel_HEVC_Main_AutoLevel
        if VTSessionSetProperty(s, key: kVTCompressionPropertyKey_ProfileLevel, value: profile) != noErr {
            VTSessionSetProperty(s, key: kVTCompressionPropertyKey_ProfileLevel, value: kVTProfileLevel_HEVC_Main_AutoLevel)
        }
        VTSessionSetProperty(s, key: kVTCompressionPropertyKey_ColorPrimaries, value: kCVImageBufferColorPrimaries_P3_D65)
        VTSessionSetProperty(s, key: kVTCompressionPropertyKey_TransferFunction, value: kCVImageBufferTransferFunction_ITU_R_709_2)
        VTSessionSetProperty(s, key: kVTCompressionPropertyKey_YCbCrMatrix, value: kCVImageBufferYCbCrMatrix_ITU_R_709_2)
        VTSessionSetProperty(s, key: kVTCompressionPropertyKey_AverageBitRate, value: NSNumber(value: bitrate))
        VTSessionSetProperty(s, key: kVTCompressionPropertyKey_MaxKeyFrameInterval, value: NSNumber(value: fps * 2))
        VTSessionSetProperty(s, key: kVTCompressionPropertyKey_ExpectedFrameRate, value: NSNumber(value: fps))
        VTCompressionSessionPrepareToEncodeFrames(s)
        self.vtSession = s
    }

    private func startListener(serverIdentity: SecIdentity? = nil) async throws -> UInt16 {
        let params = makeNWParameters(pskToken: pskToken, useQUIC: useQUIC, serverIdentity: serverIdentity)
        params.allowLocalEndpointReuse = true
        if let bindHost = bindHost {
            params.requiredLocalEndpoint = NWEndpoint.hostPort(host: NWEndpoint.Host(bindHost), port: NWEndpoint.Port(rawValue: port) ?? .any)
        }

        let nwPort: NWEndpoint.Port = (bindHost == nil && port != 0) ? NWEndpoint.Port(rawValue: port)! : .any
        let l = try NWListener(using: params, on: nwPort)
        l.newConnectionHandler = { [weak self] conn in
            self?.handleNewClient(conn)
        }

        return try await withCheckedThrowingContinuation { cont in
            let once = NSLock()
            var resumed = false
            l.stateUpdateHandler = { state in
                once.lock()
                if resumed { once.unlock(); return }
                switch state {
                case .ready:
                    resumed = true
                    once.unlock()
                    cont.resume(returning: l.port?.rawValue ?? self.port)
                case .failed(let err):
                    resumed = true
                    once.unlock()
                    cont.resume(throwing: err)
                default:
                    once.unlock()
                }
            }
            l.start(queue: DispatchQueue(label: "tb.net", qos: .userInteractive))
            self.listener = l
        }
    }

    private func handleNewClient(_ conn: NWConnection) {
        let id = ObjectIdentifier(conn)
        conn.stateUpdateHandler = { [weak self] state in
            guard let self = self else { return }
            switch state {
            case .ready:
                guard let expected = self.authToken else {
                    self.admitClient(conn, id: id)
                    return
                }
                let deadline = DispatchWorkItem { conn.cancel() }
                DispatchQueue.global().asyncAfter(deadline: .now() + 5, execute: deadline)
                conn.receive(minimumIncompleteLength: expected.count, maximumLength: expected.count) { [weak self] data, _, _, err in
                    deadline.cancel()
                    guard let self = self, err == nil, let data = data, constantTimeEqual(data, expected) else {
                        print("client rejected: missing or wrong session token")
                        fflush(stdout)
                        conn.cancel()
                        return
                    }
                    self.admitClient(conn, id: id)
                }
            case .failed, .cancelled:
                self.clientLock.lock()
                self.clients.removeValue(forKey: id)
                self.clientLock.unlock()
                print("client disconnected")
                fflush(stdout)
            default:
                break
            }
        }
        conn.start(queue: DispatchQueue(label: "tb.client.\(id.hashValue)", qos: .userInteractive))
    }

    private func admitClient(_ conn: NWConnection, id: ObjectIdentifier) {
        print("client connected: \(conn.endpoint)")
        fflush(stdout)
        clientLock.lock()
        clients[id] = conn
        needsKeyframe = true
        clientLock.unlock()

        var payload = Data()
        payload.appendBE(UInt32(capW))
        payload.appendBE(UInt32(capH))
        payload.appendFloat64(Double(sourceRect.origin.x))
        payload.appendFloat64(Double(sourceRect.origin.y))
        payload.appendFloat64(Double(sourceRect.size.width))
        payload.appendFloat64(Double(sourceRect.size.height))
        conn.send(content: makePacket(type: .hello, payload: payload), completion: .idempotent)
        readClientInput(conn)
    }

    private func readClientInput(_ conn: NWConnection) {
        conn.receive(minimumIncompleteLength: 5, maximumLength: 5) { [weak self] header, _, isComplete, err in
            guard let self = self, let header = header, header.count == 5, err == nil, !isComplete else {
                conn.cancel()
                return
            }
            let typeRaw = header[0]
            let length = Int(header.readBE(UInt32.self, at: 1))
            if length == 0 {
                self.readClientInput(conn)
                return
            }
            conn.receive(minimumIncompleteLength: length, maximumLength: length) { payload, _, isComp2, err2 in
                guard let payload = payload, payload.count == length, err2 == nil, !isComp2 else {
                    conn.cancel()
                    return
                }
                if self.axTrusted {
                    self.dispatchInput(typeRaw: typeRaw, payload: payload)
                }
                self.readClientInput(conn)
            }
        }
    }

    private func dispatchInput(typeRaw: UInt8, payload: Data) {
        guard let msg = MsgType(rawValue: typeRaw) else { return }
        switch msg {
        case .mouse where payload.count >= 13:
            let kind = payload[0]
            let nx = Double(payload.readFloat32(at: 1))
            let ny = Double(payload.readFloat32(at: 5))
            let extra = payload.readBE(Int32.self, at: 9)
            let pt = CGPoint(
                x: sourceRect.origin.x + nx * sourceRect.width,
                y: sourceRect.origin.y + ny * sourceRect.height
            )
            switch kind {
            case 0:
                CGEvent(mouseEventSource: nil, mouseType: .mouseMoved, mouseCursorPosition: pt, mouseButton: .left)?.post(tap: .cghidEventTap)
            case 1:
                if let ev = CGEvent(mouseEventSource: nil, mouseType: .leftMouseDown, mouseCursorPosition: pt, mouseButton: .left) {
                    ev.setIntegerValueField(.mouseEventClickState, value: Int64(max(1, extra)))
                    ev.post(tap: .cghidEventTap)
                }
            case 2:
                if let ev = CGEvent(mouseEventSource: nil, mouseType: .leftMouseUp, mouseCursorPosition: pt, mouseButton: .left) {
                    ev.setIntegerValueField(.mouseEventClickState, value: Int64(max(1, extra)))
                    ev.post(tap: .cghidEventTap)
                }
            case 3:
                CGEvent(mouseEventSource: nil, mouseType: .leftMouseDragged, mouseCursorPosition: pt, mouseButton: .left)?.post(tap: .cghidEventTap)
            case 4:
                CGEvent(mouseEventSource: nil, mouseType: .rightMouseDown, mouseCursorPosition: pt, mouseButton: .right)?.post(tap: .cghidEventTap)
            case 5:
                CGEvent(mouseEventSource: nil, mouseType: .rightMouseUp, mouseCursorPosition: pt, mouseButton: .right)?.post(tap: .cghidEventTap)
            case 6:
                CGEvent(scrollWheelEvent2Source: nil, units: .line, wheelCount: 1, wheel1: extra, wheel2: 0, wheel3: 0)?.post(tap: .cghidEventTap)
            default:
                break
            }
        case .key where payload.count >= 11:
            let isDown = payload[0] != 0
            let keyCode = CGKeyCode(payload.readBE(UInt16.self, at: 1))
            let flags = CGEventFlags(rawValue: payload.readBE(UInt64.self, at: 3))
            if let ev = CGEvent(keyboardEventSource: nil, virtualKey: keyCode, keyDown: isDown) {
                ev.flags = flags
                ev.post(tap: .cghidEventTap)
            }
        default:
            break
        }
    }

    func stream(_ stream: SCStream, didOutputSampleBuffer sampleBuffer: CMSampleBuffer, of type: SCStreamOutputType) {
        guard type == .screen else { return }
        guard let pixelBuffer = CMSampleBufferGetImageBuffer(sampleBuffer) else { return }
        guard let vt = vtSession else { return }

        clientLock.lock()
        let hasClients = !clients.isEmpty
        let forceKF = needsKeyframe
        if forceKF { needsKeyframe = false }
        clientLock.unlock()
        guard hasClients else { return }

        let pts = CMSampleBufferGetPresentationTimeStamp(sampleBuffer)
        let frameProps: CFDictionary? = forceKF ? [kVTEncodeFrameOptionKey_ForceKeyFrame: true] as CFDictionary : nil

        VTCompressionSessionEncodeFrame(vt, imageBuffer: pixelBuffer, presentationTimeStamp: pts, duration: .invalid, frameProperties: frameProps, infoFlagsOut: nil) { [weak self] status, _, encodedSample in
            guard let self = self, status == noErr, let sb = encodedSample else { return }
            self.broadcastEncodedSample(sb)
        }
    }

    private func broadcastEncodedSample(_ sb: CMSampleBuffer) {
        let attachments = CMSampleBufferGetSampleAttachmentsArray(sb, createIfNecessary: false) as? [[CFString: Any]]
        let notSync = (attachments?.first?[kCMSampleAttachmentKey_NotSync] as? Bool) ?? false
        let isKeyframe = !notSync

        var packets: [Data] = []
        if isKeyframe, let fmt = CMSampleBufferGetFormatDescription(sb) {
            var count = 0
            CMVideoFormatDescriptionGetHEVCParameterSetAtIndex(fmt, parameterSetIndex: 0, parameterSetPointerOut: nil, parameterSetSizeOut: nil, parameterSetCountOut: &count, nalUnitHeaderLengthOut: nil)
            if count > 0 {
                var psPayload = Data()
                psPayload.append(UInt8(count))
                for idx in 0..<count {
                    var ptr: UnsafePointer<UInt8>?
                    var size = 0
                    if CMVideoFormatDescriptionGetHEVCParameterSetAtIndex(fmt, parameterSetIndex: idx, parameterSetPointerOut: &ptr, parameterSetSizeOut: &size, parameterSetCountOut: nil, nalUnitHeaderLengthOut: nil) == noErr,
                       let p = ptr {
                        psPayload.appendBE(UInt16(size))
                        psPayload.append(p, count: size)
                    }
                }
                packets.append(makePacket(type: .hevcParams, payload: psPayload))
            }
        }

        guard let block = CMSampleBufferGetDataBuffer(sb) else { return }
        var totalLen = 0
        var dataPtr: UnsafeMutablePointer<Int8>?
        guard CMBlockBufferGetDataPointer(block, atOffset: 0, lengthAtOffsetOut: nil, totalLengthOut: &totalLen, dataPointerOut: &dataPtr) == kCMBlockBufferNoErr,
              let ptr = dataPtr, totalLen > 0 else { return }

        let ptsUs = Int64(CMTimeGetSeconds(CMSampleBufferGetPresentationTimeStamp(sb)) * 1_000_000.0)
        var framePayload = Data(capacity: 9 + totalLen)
        framePayload.appendBE(ptsUs)
        framePayload.append(isKeyframe ? 1 : 0)
        framePayload.append(UnsafeBufferPointer(start: UnsafeRawPointer(ptr).assumingMemoryBound(to: UInt8.self), count: totalLen))
        packets.append(makePacket(type: .hevcFrame, payload: framePayload))

        let totalBytes = packets.reduce(0) { $0 + $1.count }
        clientLock.lock()
        let active = Array(clients.values)
        frameCount += 1
        bytesSent += totalBytes
        let now = Date()
        let dt = now.timeIntervalSince(lastStat)
        if dt >= 2.0 {
            let fps = Double(frameCount) / dt
            let mbps = (Double(bytesSent) * 8.0 / 1_000_000.0) / dt
            print(String(format: "streaming -> %d client(s) | %.1f fps | %.2f Mbps", active.count, fps, mbps))
            fflush(stdout)
            frameCount = 0
            bytesSent = 0
            lastStat = now
        }
        clientLock.unlock()

        for conn in active {
            for pkt in packets {
                conn.send(content: pkt, completion: .idempotent)
            }
        }
    }
}

// MARK: - Native macOS Viewer (TLS-PSK TCP -> VideoToolbox HW Decode -> AVSampleBufferDisplayLayer)

final class StreamView: NSView {
    let displayLayer = AVSampleBufferDisplayLayer()
    var onMouse: ((UInt8, Float32, Float32, Int32) -> Void)?
    var onKey: ((Bool, UInt16, UInt64) -> Void)?
    var videoAspect: CGFloat = 16.0 / 10.0
    private var lastMove = Date.distantPast

    override init(frame frameRect: NSRect) {
        super.init(frame: frameRect)
        wantsLayer = true
        layer = CALayer()
        layer?.backgroundColor = NSColor.black.cgColor
        displayLayer.videoGravity = .resizeAspect
        displayLayer.frame = bounds
        displayLayer.autoresizingMask = [.layerWidthSizable, .layerHeightSizable]
        layer?.addSublayer(displayLayer)
    }

    required init?(coder: NSCoder) { fatalError() }

    override var acceptsFirstResponder: Bool { true }

    override func updateTrackingAreas() {
        super.updateTrackingAreas()
        for t in trackingAreas { removeTrackingArea(t) }
        addTrackingArea(NSTrackingArea(rect: bounds, options: [.mouseMoved, .activeAlways, .inVisibleRect], owner: self, userInfo: nil))
    }

    private func normalizedPoint(_ event: NSEvent) -> (Float32, Float32)? {
        let p = convert(event.locationInWindow, from: nil)
        let bw = bounds.width
        let bh = bounds.height
        guard bw > 0, bh > 0 else { return nil }
        var vw = bw
        var vh = vw / videoAspect
        if vh > bh {
            vh = bh
            vw = vh * videoAspect
        }
        let vx = (bw - vw) * 0.5
        let vy = (bh - vh) * 0.5
        let nx = (p.x - vx) / vw
        let ny = 1.0 - (p.y - vy) / vh
        guard nx >= 0, nx <= 1, ny >= 0, ny <= 1 else { return nil }
        return (Float32(nx), Float32(ny))
    }

    override func mouseMoved(with event: NSEvent) {
        let now = Date()
        if now.timeIntervalSince(lastMove) < 0.016 { return }
        lastMove = now
        if let (nx, ny) = normalizedPoint(event) { onMouse?(0, nx, ny, 0) }
    }
    override func mouseDown(with event: NSEvent) {
        if let (nx, ny) = normalizedPoint(event) { onMouse?(1, nx, ny, Int32(event.clickCount)) }
    }
    override func mouseUp(with event: NSEvent) {
        if let (nx, ny) = normalizedPoint(event) { onMouse?(2, nx, ny, Int32(event.clickCount)) }
    }
    override func mouseDragged(with event: NSEvent) {
        if let (nx, ny) = normalizedPoint(event) { onMouse?(3, nx, ny, 0) }
    }
    override func rightMouseDown(with event: NSEvent) {
        if let (nx, ny) = normalizedPoint(event) { onMouse?(4, nx, ny, 1) }
    }
    override func rightMouseUp(with event: NSEvent) {
        if let (nx, ny) = normalizedPoint(event) { onMouse?(5, nx, ny, 1) }
    }
    override func scrollWheel(with event: NSEvent) {
        let dy = Int32(round(event.scrollingDeltaY * (event.hasPreciseScrollingDeltas ? 0.3 : 1.0)))
        if dy != 0, let (nx, ny) = normalizedPoint(event) {
            onMouse?(6, nx, ny, dy)
        }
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
        onKey?(true, event.keyCode, cgFlags(from: event.modifierFlags))
    }
    override func keyUp(with event: NSEvent) {
        onKey?(false, event.keyCode, cgFlags(from: event.modifierFlags))
    }
}

@MainActor
final class ViewerApp: NSObject, NSApplicationDelegate {
    let host: String
    let port: UInt16
    let localIP: String?
    let pskToken: String?
    let useQUIC: Bool
    let maxMB: Double?
    let transportLabel: String
    var window: NSWindow!
    var streamView: StreamView!
    var conn: NWConnection?
    var formatDesc: CMVideoFormatDescription?

    var frames = 0
    var bytes = 0
    var totalBytes: Int64 = 0
    var lastStat = Date()

    var authToken: Data?

    init(host: String, port: UInt16, localIP: String?, pskToken: String?, useQUIC: Bool, maxMB: Double?, transportLabel: String) {
        self.host = host
        self.port = port
        self.localIP = localIP
        self.pskToken = pskToken
        self.useQUIC = useQUIC
        self.maxMB = maxMB
        self.transportLabel = transportLabel
    }

    func applicationDidFinishLaunching(_ notification: Notification) {
        let rect = NSRect(x: 100, y: 100, width: 1100, height: 720)
        window = NSWindow(
            contentRect: rect,
            styleMask: [.titled, .closable, .miniaturizable, .resizable],
            backing: .buffered,
            defer: false
        )
        window.title = "rex-screen | \(transportLabel) | connecting…"
        streamView = StreamView(frame: rect)
        window.contentView = streamView
        window.level = .floating
        window.makeKeyAndOrderFront(nil)
        window.orderFrontRegardless()
        window.makeFirstResponder(streamView)
        NSApp.activate(ignoringOtherApps: true)
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.4) { [weak self] in
            self?.window.level = .normal
        }

        streamView.onMouse = { [weak self] kind, nx, ny, extra in
            var p = Data(capacity: 13)
            p.append(kind)
            p.appendFloat32(nx)
            p.appendFloat32(ny)
            p.appendBE(extra)
            self?.conn?.send(content: makePacket(type: .mouse, payload: p), completion: .idempotent)
        }
        streamView.onKey = { [weak self] down, code, flags in
            var p = Data(capacity: 11)
            p.append(down ? 1 : 0)
            p.appendBE(code)
            p.appendBE(flags)
            self?.conn?.send(content: makePacket(type: .key, payload: p), completion: .idempotent)
        }

        connect()
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { true }

    private func connect() {
        let params = makeNWParameters(pskToken: pskToken, useQUIC: useQUIC, pinnedCertSHA256: useQUIC ? pskToken : nil)
        if let lip = localIP {
            params.requiredLocalEndpoint = NWEndpoint.hostPort(host: NWEndpoint.Host(lip), port: .any)
        }
        let c = NWConnection(host: NWEndpoint.Host(host), port: NWEndpoint.Port(rawValue: port)!, using: params)
        c.stateUpdateHandler = { [weak self] state in
            DispatchQueue.main.async {
                guard let self = self else { return }
                switch state {
                case .ready:
                    let proto = self.useQUIC ? "QUIC" : (self.pskToken != nil ? "TLS-PSK" : "plain")
                    self.window.title = "rex-screen | \(self.transportLabel) | \(proto) | connected"
                    self.window.orderFrontRegardless()
                    NSApp.activate(ignoringOtherApps: true)
                    if let token = self.authToken {
                        c.send(content: token, completion: .idempotent)
                    }
                    self.readNextPacket()
                case .failed(let err):
                    self.window.title = "rex-screen | error: \(err.localizedDescription)"
                default:
                    break
                }
            }
        }
        c.start(queue: DispatchQueue(label: "tb.viewer.net", qos: .userInteractive))
        self.conn = c
    }

    private func readNextPacket() {
        guard let c = conn else { return }
        c.receive(minimumIncompleteLength: 5, maximumLength: 5) { [weak self] header, _, isComplete, err in
            guard let self = self, let header = header, header.count == 5, err == nil, !isComplete else { return }
            let typeRaw = header[0]
            let length = Int(header.readBE(UInt32.self, at: 1))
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
        guard let msg = MsgType(rawValue: typeRaw) else { return }
        switch msg {
        case .hello where payload.count >= 8:
            let w = payload.readBE(UInt32.self, at: 0)
            let h = payload.readBE(UInt32.self, at: 4)
            if h > 0 {
                streamView.videoAspect = CGFloat(w) / CGFloat(h)
            }
        case .hevcParams where payload.count >= 1:
            let count = Int(payload[0])
            var sets: [Data] = []
            var offset = 1
            for _ in 0..<count {
                guard offset + 2 <= payload.count else { break }
                let len = Int(payload.readBE(UInt16.self, at: offset))
                offset += 2
                guard offset + len <= payload.count else { break }
                sets.append(payload.subdata(in: offset..<(offset + len)))
                offset += len
            }
            if !sets.isEmpty {
                var pointers: [UnsafePointer<UInt8>] = []
                var sizes: [Int] = []
                let pinned = sets.map { $0 as NSData }
                for ns in pinned {
                    pointers.append(ns.bytes.assumingMemoryBound(to: UInt8.self))
                    sizes.append(ns.length)
                }
                var desc: CMVideoFormatDescription?
                let st = CMVideoFormatDescriptionCreateFromHEVCParameterSets(
                    allocator: kCFAllocatorDefault,
                    parameterSetCount: sets.count,
                    parameterSetPointers: pointers,
                    parameterSetSizes: sizes,
                    nalUnitHeaderLength: 4,
                    extensions: nil,
                    formatDescriptionOut: &desc
                )
                if st == noErr {
                    self.formatDesc = desc
                }
            }
        case .hevcFrame where payload.count > 9:
            guard let fmt = formatDesc else { return }
            let naluData = payload.subdata(in: 9..<payload.count)
            let len = naluData.count

            var blockBuf: CMBlockBuffer?
            guard CMBlockBufferCreateWithMemoryBlock(
                allocator: kCFAllocatorDefault,
                memoryBlock: nil,
                blockLength: len,
                blockAllocator: kCFAllocatorDefault,
                customBlockSource: nil,
                offsetToData: 0,
                dataLength: len,
                flags: 0,
                blockBufferOut: &blockBuf
            ) == kCMBlockBufferNoErr, let bb = blockBuf else { return }

            naluData.withUnsafeBytes { raw in
                if let base = raw.baseAddress {
                    CMBlockBufferReplaceDataBytes(with: base, blockBuffer: bb, offsetIntoDestination: 0, dataLength: len)
                }
            }

            var sampleBuf: CMSampleBuffer?
            var sampleSize = len
            var timing = CMSampleTimingInfo(duration: .invalid, presentationTimeStamp: .zero, decodeTimeStamp: .invalid)
            guard CMSampleBufferCreateReady(
                allocator: kCFAllocatorDefault,
                dataBuffer: bb,
                formatDescription: fmt,
                sampleCount: 1,
                sampleTimingEntryCount: 1,
                sampleTimingArray: &timing,
                sampleSizeEntryCount: 1,
                sampleSizeArray: &sampleSize,
                sampleBufferOut: &sampleBuf
            ) == noErr, let sb = sampleBuf else { return }

            if let attachments = CMSampleBufferGetSampleAttachmentsArray(sb, createIfNecessary: true) {
                let dict = unsafeBitCast(CFArrayGetValueAtIndex(attachments, 0), to: CFMutableDictionary.self)
                CFDictionarySetValue(dict, Unmanaged.passUnretained(kCMSampleAttachmentKey_DisplayImmediately).toOpaque(), Unmanaged.passUnretained(kCFBooleanTrue).toOpaque())
            }

            let renderer = streamView.displayLayer.sampleBufferRenderer
            if renderer.status == .failed {
                renderer.flush()
            }
            renderer.enqueue(sb)

            frames += 1
            bytes += payload.count
            totalBytes += Int64(payload.count)
            let totalMB = Double(totalBytes) / (1024.0 * 1024.0)
            if let cap = maxMB, totalMB >= cap {
                window.title = String(format: "rex-screen | QUOTA CAP REACHED (%.1f MB) — closing", totalMB)
                conn?.cancel()
                NSApp.terminate(nil)
                return
            }
            let now = Date()
            let dt = now.timeIntervalSince(lastStat)
            if dt >= 1.0 {
                let fps = Double(frames) / dt
                let mbps = (Double(bytes) * 8.0 / 1_000_000.0) / dt
                let proto = useQUIC ? "QUIC" : (pskToken != nil ? "TLS-PSK" : "plain")
                window.title = String(format: "rex-screen | %@ | %@ | %.1f fps | %.1f Mbps | %.1f MB", transportLabel, proto, fps, mbps, totalMB)
                frames = 0
                bytes = 0
                lastStat = now
            }
        default:
            break
        }
    }
}

// MARK: - In-Pane Kitty Graphics HEVC Viewer (HW HEVC Decode -> 8x6 Tiled Kitty Graphics)

final class KittyHEVCViewer: @unchecked Sendable {
    let host: String
    let port: UInt16
    let localIP: String?
    let pskToken: String?
    let maxMB: Double?
    let transportLabel: String

    private var conn: NWConnection?
    private var formatDesc: CMVideoFormatDescription?
    private var decompressSession: VTDecompressionSession?
    private var origTermios = termios()
    private var rawEnabled = false

    private let lock = NSLock()
    private let stdoutLock = NSLock()
    private var termCols = 100
    private var termRows = 35
    private var renderCols = 100
    private var renderRows = 34
    private var dstW = 960
    private var dstH = 540
    private var videoW: Double = 1600
    private var videoH: Double = 900
    private var tiles: [(id: Int, c: Int, r: Int, cols: Int, rows: Int, x: Int, y: Int, w: Int, h: Int)] = []
    private var prevHashes: [UInt64] = []
    private var lastImage: CGImage? = nil
    private var needsClear = true
    private var isRendering = false
    private var frames = 0
    private var netBytes = 0
    private var totalNetBytes: Int64 = 0
    private var lastStat = Date()
    private var curFps = 0.0
    private var curMbps = 0.0
    private var lastChanged = 0

    var authToken: Data?

    init(host: String, port: UInt16, localIP: String?, pskToken: String?, maxMB: Double?, transportLabel: String) {
        self.host = host
        self.port = port
        self.localIP = localIP
        self.pskToken = pskToken
        self.maxMB = maxMB
        self.transportLabel = transportLabel
    }

    private func writeOut(_ data: Data) {
        stdoutLock.lock()
        defer { stdoutLock.unlock() }
        data.withUnsafeBytes { raw in
            guard let base = raw.baseAddress else { return }
            var w = 0
            while w < data.count {
                let n = write(STDOUT_FILENO, base.advanced(by: w), data.count - w)
                if n <= 0 { break }
                w += n
            }
        }
    }

    private func writeOut(_ s: String) {
        if let d = s.data(using: .utf8) { writeOut(d) }
    }

    private func recomputeLayout() {
        var ws = winsize()
        let cols = (ioctl(STDOUT_FILENO, TIOCGWINSZ, &ws) == 0 && ws.ws_col > 0) ? Int(ws.ws_col) : 100
        let rows = (ws.ws_row > 0) ? Int(ws.ws_row) : 35
        let xp = ws.ws_xpixel > 0 ? Int(ws.ws_xpixel) : cols * 10
        let yp = ws.ws_ypixel > 0 ? Int(ws.ws_ypixel) : rows * 20

        let availCols = max(10, cols)
        let availRows = max(5, rows - 1)
        let cellW = max(1.0, Double(xp) / Double(cols))
        let cellH = max(1.0, Double(yp) / Double(rows))
        let availPxW = Double(availCols) * cellW
        let availPxH = Double(availRows) * cellH

        let aspect = max(0.2, videoW / max(1.0, videoH))
        var fitW = availPxW
        var fitH = fitW / aspect
        if fitH > availPxH {
            fitH = availPxH
            fitW = fitH * aspect
        }
        let rCols = max(1, min(availCols, Int(round(fitW / cellW))))
        let rRows = max(1, min(availRows, Int(round(fitH / cellH))))
        // Exact 1:1 2x Retina pixels aligned to terminal cell dimensions (zero resampling blur)
        let exactW = rCols * max(2, Int(round(cellW * 2.0)))
        let exactH = rRows * max(2, Int(round(cellH * 2.0)))
        let maxW = min(2560, Int(videoW))
        let dW = min(maxW, max(320, (exactW / 2) * 2))
        let dH = max(120, min(exactH, (Int(round(Double(dW) / aspect)) / 2) * 2))

        let nx = max(1, min(8, rCols / 10))
        let ny = max(1, min(6, rRows / 5))
        var grid: [(Int, Int, Int, Int, Int, Int, Int, Int, Int)] = []
        for ty in 0..<ny {
            let r0 = (ty * rRows) / ny
            let r1 = ((ty + 1) * rRows) / ny
            let py0 = (r0 * dH) / rRows
            let py1 = (r1 * dH) / rRows
            if r1 <= r0 || py1 <= py0 { continue }
            for tx in 0..<nx {
                let c0 = (tx * rCols) / nx
                let c1 = ((tx + 1) * rCols) / nx
                let px0 = (c0 * dW) / rCols
                let px1 = (c1 * dW) / rCols
                if c1 <= c0 || px1 <= px0 { continue }
                grid.append((10 + ty * nx + tx, 1 + c0, 2 + r0, c1 - c0, r1 - r0, px0, py0, px1 - px0, py1 - py0))
            }
        }

        lock.lock()
        termCols = cols; termRows = rows
        renderCols = rCols; renderRows = rRows
        dstW = dW; dstH = dH
        tiles = grid
        prevHashes = Array(repeating: 0, count: grid.count)
        needsClear = true
        lock.unlock()
    }

    private func statusBarLocked() -> String {
        let mb = Double(totalNetBytes) / (1024.0 * 1024.0)
        let raw = String(format: "rex-screen | %@ | %.1f fps | %.1f Mbps | %.1f MB | %d/%d tiles | Ctrl+]: quit",
                         transportLabel, curFps, curMbps, mb, lastChanged, tiles.count)
        let budget = max(8, termCols - 2)
        let clipped = raw.count > budget ? String(raw.prefix(budget - 1)) + "…" : raw
        return "\u{1B}[1;1H\u{1B}[2K\u{1B}[7m \(clipped) \u{1B}[0m"
    }

    private func enterTerminal() {
        if tcgetattr(STDIN_FILENO, &origTermios) == 0 {
            var raw = origTermios
            cfmakeraw(&raw)
            tcsetattr(STDIN_FILENO, TCSANOW, &raw)
            rawEnabled = true
        }
        writeOut("\u{1B}[?1049h\u{1B}[?25l\u{1B}[2J\u{1B}[H\u{1B}[?1000h\u{1B}[?1002h\u{1B}[?1003h\u{1B}[?1006h\u{1B}[>1u")
    }

    private func leaveTerminal() {
        writeOut("\u{1B}[<u\u{1B}_Ga=d,d=A,q=2;\u{1B}\\\u{1B}[?1006l\u{1B}[?1003l\u{1B}[?1002l\u{1B}[?1000l\u{1B}[?25h\u{1B}[?1049l")
        if rawEnabled {
            tcsetattr(STDIN_FILENO, TCSANOW, &origTermios)
            rawEnabled = false
        }
    }

    func run() -> Never {
        recomputeLayout()
        enterTerminal()
        let stopSem = DispatchSemaphore(value: 0)
        let finish: () -> Void = {
            self.conn?.cancel()
            stopSem.signal()
        }

        signal(SIGINT, SIG_IGN)
        signal(SIGTERM, SIG_IGN)
        let s1 = DispatchSource.makeSignalSource(signal: SIGINT, queue: .global())
        let s2 = DispatchSource.makeSignalSource(signal: SIGTERM, queue: .global())
        s1.setEventHandler { finish() }; s2.setEventHandler { finish() }
        s1.resume(); s2.resume()

        signal(SIGWINCH, SIG_IGN)
        let sw = DispatchSource.makeSignalSource(signal: SIGWINCH, queue: .global(qos: .userInteractive))
        sw.setEventHandler {
            self.recomputeLayout()
            self.lock.lock()
            let cached = self.lastImage
            self.lock.unlock()
            if let img = cached {
                self.renderCGImageToKitty(img)
            }
        }
        sw.resume()

        let ticker = DispatchSource.makeTimerSource(queue: .global())
        ticker.schedule(deadline: .now() + 1, repeating: 1)
        ticker.setEventHandler {
            self.lock.lock()
            let now = Date()
            let dt = now.timeIntervalSince(self.lastStat)
            if dt >= 1.0 {
                self.curFps = Double(self.frames) / dt
                self.curMbps = (Double(self.netBytes) * 8.0 / 1_000_000.0) / dt
                self.frames = 0
                self.netBytes = 0
                self.lastStat = now
                let bar = self.statusBarLocked()
                self.lock.unlock()
                self.writeOut(bar)
            } else {
                self.lock.unlock()
            }
        }
        ticker.resume()

        // Connect
        let params = makeNWParameters(pskToken: pskToken, useQUIC: false)
        if let lip = localIP {
            params.requiredLocalEndpoint = NWEndpoint.hostPort(host: NWEndpoint.Host(lip), port: .any)
        }
        let c = NWConnection(host: NWEndpoint.Host(host), port: NWEndpoint.Port(rawValue: port)!, using: params)
        self.conn = c
        c.stateUpdateHandler = { state in
            switch state {
            case .ready:
                if let token = self.authToken {
                    c.send(content: token, completion: .idempotent)
                }
                self.readNextPacket()
            case .failed, .cancelled:
                finish()
            default:
                break
            }
        }
        c.start(queue: DispatchQueue(label: "rex.kitty.net", qos: .userInteractive))

        // Read stdin for mouse + keyboard -> remote CGEvent packets
        DispatchQueue.global(qos: .userInteractive).async {
            self.inputLoop(onQuit: finish)
        }

        stopSem.wait()
        ticker.cancel()
        leaveTerminal()
        exit(0)
    }

    private func readNextPacket() {
        guard let c = conn else { return }
        c.receive(minimumIncompleteLength: 5, maximumLength: 5) { header, _, isComplete, err in
            guard let header = header, header.count == 5, err == nil, !isComplete else { return }
            let typeRaw = header[0]
            let length = Int(header.readBE(UInt32.self, at: 1))
            c.receive(minimumIncompleteLength: length, maximumLength: length) { payload, _, isComp2, err2 in
                guard let payload = payload, payload.count == length, err2 == nil, !isComp2 else { return }
                self.handlePacket(typeRaw: typeRaw, payload: payload)
                self.readNextPacket()
            }
        }
    }

    private func handlePacket(typeRaw: UInt8, payload: Data) {
        guard let msg = MsgType(rawValue: typeRaw) else { return }
        switch msg {
        case .hello where payload.count >= 8:
            let w = Double(payload.readBE(UInt32.self, at: 0))
            let h = Double(payload.readBE(UInt32.self, at: 4))
            if w > 0 && h > 0 {
                videoW = w; videoH = h
                recomputeLayout()
            }
        case .hevcParams where payload.count >= 1:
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
                ) == noErr, let d = desc {
                    self.formatDesc = d
                    if let old = self.decompressSession { VTDecompressionSessionInvalidate(old) }
                    let dstAttrs: CFDictionary = [kCVPixelBufferPixelFormatTypeKey: kCVPixelFormatType_32BGRA] as CFDictionary
                    var dec: VTDecompressionSession?
                    if VTDecompressionSessionCreate(allocator: kCFAllocatorDefault, formatDescription: d, decoderSpecification: nil, imageBufferAttributes: dstAttrs, outputCallback: nil, decompressionSessionOut: &dec) == noErr {
                        self.decompressSession = dec
                    }
                }
            }
        case .hevcFrame where payload.count > 9:
            lock.lock()
            netBytes += payload.count
            totalNetBytes += Int64(payload.count)
            let totalMB = Double(totalNetBytes) / (1024.0 * 1024.0)
            let capHit = (maxMB != nil && totalMB >= maxMB!)
            lock.unlock()
            if capHit {
                conn?.cancel()
                return
            }

            guard let fmt = formatDesc, let dec = decompressSession else { return }
            let nalu = payload.subdata(in: 9..<payload.count)
            let len = nalu.count
            var bb: CMBlockBuffer?
            guard CMBlockBufferCreateWithMemoryBlock(allocator: kCFAllocatorDefault, memoryBlock: nil, blockLength: len, blockAllocator: kCFAllocatorDefault, customBlockSource: nil, offsetToData: 0, dataLength: len, flags: 0, blockBufferOut: &bb) == kCMBlockBufferNoErr, let block = bb else { return }
            nalu.withUnsafeBytes { raw in
                if let base = raw.baseAddress {
                    CMBlockBufferReplaceDataBytes(with: base, blockBuffer: block, offsetIntoDestination: 0, dataLength: len)
                }
            }
            var sb: CMSampleBuffer?
            var sampleSize = len
            var timing = CMSampleTimingInfo(duration: .invalid, presentationTimeStamp: .zero, decodeTimeStamp: .invalid)
            guard CMSampleBufferCreateReady(allocator: kCFAllocatorDefault, dataBuffer: block, formatDescription: fmt, sampleCount: 1, sampleTimingEntryCount: 1, sampleTimingArray: &timing, sampleSizeEntryCount: 1, sampleSizeArray: &sampleSize, sampleBufferOut: &sb) == noErr, let sample = sb else { return }

            VTDecompressionSessionDecodeFrame(dec, sampleBuffer: sample, flags: [], infoFlagsOut: nil) { status, _, imageBuf, _, _ in
                guard status == noErr, let pb = imageBuf else { return }
                self.renderPixelBufferToKitty(pb)
            }
        default:
            break
        }
    }

    private func renderPixelBufferToKitty(_ pb: CVPixelBuffer) {
        CVPixelBufferLockBaseAddress(pb, .readOnly)
        defer { CVPixelBufferUnlockBaseAddress(pb, .readOnly) }
        let srcW = CVPixelBufferGetWidth(pb)
        let srcH = CVPixelBufferGetHeight(pb)
        let srcBPR = CVPixelBufferGetBytesPerRow(pb)
        guard let srcBase = CVPixelBufferGetBaseAddress(pb) else { return }

        let cs = CGColorSpaceCreateDeviceRGB()
        let bm = CGBitmapInfo.byteOrder32Little.rawValue | CGImageAlphaInfo.premultipliedFirst.rawValue
        guard let srcCtx = CGContext(data: srcBase, width: srcW, height: srcH, bitsPerComponent: 8, bytesPerRow: srcBPR, space: cs, bitmapInfo: bm),
              let srcImg = srcCtx.makeImage() else { return }

        lock.lock()
        lastImage = srcImg
        lock.unlock()
        renderCGImageToKitty(srcImg)
    }

    private func renderCGImageToKitty(_ srcImg: CGImage) {
        lock.lock()
        if isRendering { lock.unlock(); return }
        isRendering = true
        let dW = dstW, dH = dstH, grid = tiles, doClear = needsClear
        var hashes = prevHashes
        lock.unlock()
        defer { lock.lock(); isRendering = false; lock.unlock() }

        let cs = CGColorSpaceCreateDeviceRGB()
        // RGBA (byteOrder32Big + premultipliedLast) matches Kitty Graphics f=32 directly (zero PNG encode!)
        let rgbaBM = CGBitmapInfo.byteOrder32Big.rawValue | CGImageAlphaInfo.premultipliedLast.rawValue
        let dstBPR = dW * 4
        var dstBuf = [UInt8](repeating: 0, count: dstBPR * dH)
        let ok = dstBuf.withUnsafeMutableBytes { raw -> Bool in
            guard let ctx = CGContext(data: raw.baseAddress, width: dW, height: dH, bitsPerComponent: 8, bytesPerRow: dstBPR, space: cs, bitmapInfo: rgbaBM) else { return false }
            ctx.interpolationQuality = .medium
            ctx.draw(srcImg, in: CGRect(x: 0, y: 0, width: dW, height: dH))
            return true
        }
        guard ok else { return }

        if hashes.count != grid.count { hashes = Array(repeating: 0, count: grid.count) }
        var changed: [Int] = []
        dstBuf.withUnsafeBufferPointer { ptr in
            guard let base = ptr.baseAddress else { return }
            for (i, t) in grid.enumerated() {
                var h: UInt64 = 14695981039346656037
                let rowBytes = t.w * 4
                let xOff = t.x * 4
                for y in t.y..<(t.y + t.h) {
                    let rp = base.advanced(by: y * dstBPR + xOff)
                    var x = 0
                    while x + 8 <= rowBytes {
                        var v: UInt64 = 0
                        memcpy(&v, rp.advanced(by: x), 8)
                        h = (h ^ v) &* 1099511628211
                        x += 8
                    }
                }
                if doClear || h != hashes[i] {
                    changed.append(i)
                    hashes[i] = h
                }
            }
        }
        if changed.isEmpty { return }

        var out = Data()
        out.append(contentsOf: "\u{1B}[?2026h".utf8)
        if doClear {
            out.append(contentsOf: "\u{1B}_Ga=d,d=A,q=2;\u{1B}\\\u{1B}[2J".utf8)
        }
        dstBuf.withUnsafeBufferPointer { ptr in
            guard let base = ptr.baseAddress else { return }
            for idx in changed {
                let t = grid[idx]
                let rowBytes = t.w * 4
                var rawTile = Data(capacity: rowBytes * t.h)
                for y in t.y..<(t.y + t.h) {
                    rawTile.append(base.advanced(by: y * dstBPR + t.x * 4), count: rowBytes)
                }
                let pos = "\u{1B}[\(t.r);\(t.c)H"
                out.append(contentsOf: pos.utf8)
                let b64 = Array(rawTile.base64EncodedString().utf8)
                var off = 0
                var first = true
                while off < b64.count {
                    let end = min(off + 4096, b64.count)
                    let more = end < b64.count ? 1 : 0
                    let ctrl = first
                        ? "\u{1B}_Ga=T,f=32,s=\(t.w),v=\(t.h),i=\(t.id),p=1,c=\(t.cols),r=\(t.rows),C=1,q=2,m=\(more);"
                        : "\u{1B}_Gm=\(more);"
                    first = false
                    out.append(contentsOf: ctrl.utf8)
                    out.append(contentsOf: b64[off..<end])
                    out.append(contentsOf: "\u{1B}\\".utf8)
                    off = end
                }
            }
        }

        lock.lock()
        if tiles.count == hashes.count {
            prevHashes = hashes
            needsClear = false
        }
        frames += 1
        lastChanged = changed.count
        let bar = statusBarLocked()
        lock.unlock()

        out.append(contentsOf: bar.utf8)
        out.append(contentsOf: "\u{1B}[?2026l".utf8)
        writeOut(out)
    }

    private func sendMouse(_ kind: UInt8, _ nx: Float32, _ ny: Float32, _ extra: Int32) {
        var p = Data(capacity: 13)
        p.append(kind); p.appendFloat32(nx); p.appendFloat32(ny); p.appendBE(extra)
        conn?.send(content: makePacket(type: .mouse, payload: p), completion: .idempotent)
    }

    private func sendKeyTap(_ code: UInt16, flags: UInt64 = 0) {
        for down in [UInt8(1), UInt8(0)] {
            var p = Data(capacity: 11)
            p.append(down); p.appendBE(code); p.appendBE(flags)
            conn?.send(content: makePacket(type: .key, payload: p), completion: .idempotent)
        }
    }

    private func asciiToKey(_ ch: Character) -> (UInt16, UInt64)? {
        let lower = String(ch).lowercased()
        let isUpper = String(ch) != lower
        let shift: UInt64 = isUpper ? CGEventFlags.maskShift.rawValue : 0
        let map: [String: UInt16] = [
            "a": 0, "s": 1, "d": 2, "f": 3, "h": 4, "g": 5, "z": 6, "x": 7, "c": 8, "v": 9,
            "b": 11, "q": 12, "w": 13, "e": 14, "r": 15, "y": 16, "t": 17, "1": 18, "2": 19,
            "3": 20, "4": 21, "6": 22, "5": 23, "=": 24, "9": 25, "7": 26, "-": 27, "8": 28,
            "0": 29, "]": 30, "o": 31, "u": 32, "[": 33, "i": 34, "p": 35, "l": 37, "j": 38,
            "'": 39, "k": 40, ";": 41, "\\": 42, ",": 43, "/": 44, "n": 45, "m": 46, ".": 47,
            " ": 49, "`": 50,
        ]
        if let vk = map[lower] { return (vk, shift) }
        let shifted: [Character: UInt16] = [
            "!": 18, "@": 19, "#": 20, "$": 21, "%": 23, "^": 22, "&": 26, "*": 28, "(": 25, ")": 29,
            "_": 27, "+": 24, "{": 33, "}": 30, "|": 42, ":": 41, "\"": 39, "<": 43, ">": 47, "?": 44, "~": 50,
        ]
        if let vk = shifted[ch] { return (vk, CGEventFlags.maskShift.rawValue) }
        return nil
    }

    private func inputLoop(onQuit: () -> Void) {
        var buf = [UInt8](repeating: 0, count: 256)
        var esc = ""
        var lastClick = Date.distantPast
        var lastMove = Date.distantPast
        var clicks: Int32 = 1

        while true {
            let n = read(STDIN_FILENO, &buf, buf.count)
            if n <= 0 { onQuit(); return }
            for i in 0..<n {
                let b = buf[i]
                if b == 0x1D { onQuit(); return } // Ctrl+]
                if b == 0x1B { esc = "\u{1B}"; continue }
                if !esc.isEmpty {
                    esc.append(Character(UnicodeScalar(b)))
                    if esc.hasPrefix("\u{1B}[") && esc.count >= 3 && b >= 0x40 && b <= 0x7E {
                        let seq = esc; esc = ""
                        if seq.hasPrefix("\u{1B}[<") && (b == UInt8(ascii: "M") || b == UInt8(ascii: "m")) {
                            let parts = seq.dropFirst(3).dropLast(1).split(separator: ";").compactMap { Int($0) }
                            lock.lock(); let rCols = renderCols, rRows = renderRows; lock.unlock()
                            if parts.count == 3 {
                                let btn = parts[0], col = parts[1], row = parts[2] - 1
                                if row >= 1 && row <= rRows && col >= 1 && col <= rCols {
                                    let nx = Float32((Double(col) - 0.5) / Double(rCols))
                                    let ny = Float32((Double(row) - 0.5) / Double(rRows))
                                    let pressed = (b == UInt8(ascii: "M"))
                                    if btn == 64 { sendMouse(6, nx, ny, 3) }
                                    else if btn == 65 { sendMouse(6, nx, ny, -3) }
                                    else if btn == 0 {
                                        if pressed {
                                            let now = Date()
                                            clicks = now.timeIntervalSince(lastClick) < 0.35 ? (clicks + 1) : 1
                                            lastClick = now
                                            sendMouse(1, nx, ny, clicks)
                                        } else {
                                            sendMouse(2, nx, ny, clicks)
                                        }
                                    } else if btn == 2 { sendMouse(pressed ? 4 : 5, nx, ny, 1) }
                                    else if btn == 32 { sendMouse(3, nx, ny, 0) }
                                    else if btn == 35 {
                                        let now = Date()
                                        if now.timeIntervalSince(lastMove) >= 0.033 {
                                            lastMove = now
                                            sendMouse(0, nx, ny, 0)
                                        }
                                    }
                                }
                            }
                        } else if b == UInt8(ascii: "u") {
                            let body = String(seq.dropFirst(2).dropLast(1))
                            if body.hasPrefix("93;5") { onQuit(); return }
                            let parts = body.split(separator: ";")
                            if let cp = Int(parts.first?.split(separator: ":").first ?? "") {
                                let mod = parts.count >= 2 ? (Int(parts[1].split(separator: ":").first ?? "") ?? 1) : 1
                                let bits = max(0, mod - 1)
                                var cgF: CGEventFlags = []
                                if (bits & 1) != 0 { cgF.insert(.maskShift) }
                                if (bits & 2) != 0 { cgF.insert(.maskAlternate) }
                                if (bits & 4) != 0 { cgF.insert(.maskControl) }
                                if (bits & 8) != 0 { cgF.insert(.maskCommand) }
                                switch cp {
                                case 13: sendKeyTap(36, flags: cgF.rawValue)
                                case 9: sendKeyTap(48, flags: cgF.rawValue)
                                case 127, 8: sendKeyTap(51, flags: cgF.rawValue)
                                case 27: sendKeyTap(53, flags: cgF.rawValue)
                                default:
                                    if let sc = UnicodeScalar(cp), let (vk, sh) = asciiToKey(Character(sc)) {
                                        sendKeyTap(vk, flags: cgF.rawValue | sh)
                                    }
                                }
                            }
                        } else {
                            switch seq {
                            case "\u{1B}[A": sendKeyTap(126)
                            case "\u{1B}[B": sendKeyTap(125)
                            case "\u{1B}[C": sendKeyTap(124)
                            case "\u{1B}[D": sendKeyTap(123)
                            case "\u{1B}[3~": sendKeyTap(117)
                            default: break
                            }
                        }
                    } else if esc.count > 32 { esc = "" }
                    continue
                }
                switch b {
                case 13, 10: sendKeyTap(36)
                case 9: sendKeyTap(48)
                case 127, 8: sendKeyTap(51)
                case 1...26:
                    if let sc = UnicodeScalar(Int(b) + 96), let (vk, _) = asciiToKey(Character(sc)) {
                        sendKeyTap(vk, flags: CGEventFlags.maskControl.rawValue)
                    }
                default:
                    if b >= 32 && b < 127, let sc = UnicodeScalar(Int(b)), let (vk, sh) = asciiToKey(Character(sc)) {
                        sendKeyTap(vk, flags: sh)
                    }
                }
            }
        }
    }
}

// MARK: - Probe Mode (verifies TLS-PSK + HELLO on a candidate in <timeout)

func runProbe(host: String, port: UInt16, localIP: String?, pskToken: String?, authToken: Data?, useQUIC: Bool, timeoutSec: Double) -> Never {
    let params = makeNWParameters(pskToken: pskToken, useQUIC: useQUIC, pinnedCertSHA256: useQUIC ? pskToken : nil)
    if let lip = localIP {
        params.requiredLocalEndpoint = NWEndpoint.hostPort(host: NWEndpoint.Host(lip), port: .any)
    }
    let t0 = Date()
    let c = NWConnection(host: NWEndpoint.Host(host), port: NWEndpoint.Port(rawValue: port)!, using: params)
    let timer = DispatchSource.makeTimerSource(queue: .global())
    timer.schedule(deadline: .now() + timeoutSec)
    timer.setEventHandler {
        c.cancel()
        exit(2)
    }
    timer.resume()

    c.stateUpdateHandler = { state in
        switch state {
        case .ready:
            if let token = authToken {
                c.send(content: token, completion: .idempotent)
            }
            c.receive(minimumIncompleteLength: 5, maximumLength: 5) { hdr, _, _, err in
                if let hdr = hdr, hdr.count == 5, err == nil, hdr[0] == MsgType.hello.rawValue {
                    let ms = Date().timeIntervalSince(t0) * 1000.0
                    print(String(format: "OK %.2f", ms))
                    fflush(stdout)
                    c.cancel()
                    exit(0)
                } else {
                    c.cancel()
                    exit(3)
                }
            }
        case .failed:
            exit(1)
        default:
            break
        }
    }
    c.start(queue: .global(qos: .userInteractive))
    dispatchMain()
}

// MARK: - Entrypoint

@main
struct TBScreenCLI {
    static func main() {
        let args = Array(CommandLine.arguments.dropFirst())
        guard let cmd = args.first else {
            print("""
            rex-screen-hevc: Hardware HEVC Mac screen sharing with QUIC / TLS-PSK & P2P candidate probing

            Usage:
              rex-screen-hevc list-windows-json
              rex-screen-hevc host [--port 0] [--display N] [--app NAME] [--fps 60] [--bitrate 25] [--tls-psk] [--quic] [--handshake-json] [--auth-fd N]
              rex-screen-hevc probe <host:port> [--local-ip IP] [--token HEX] [--auth-fd N] [--quic] [--timeout 0.7]
              rex-screen-hevc view <host:port> [--local-ip IP] [--token HEX] [--auth-fd N] [--quic] [--max-mb N] [--transport LABEL]

            --auth-fd N reads a 64-character hex session token from file descriptor N. The host then
            requires those 32 bytes at the start of every connection, and viewers send them.
            """)
            exit(0)
        }

        if cmd == "list-windows-json" {
            Task {
                do {
                    let content = try await SCShareableContent.excludingDesktopWindows(false, onScreenWindowsOnly: true)
                    struct WinItem: Codable { let id: UInt32; let app: String; let title: String; let width: Int; let height: Int }
                    let items: [WinItem] = content.windows.compactMap { w in
                        guard w.frame.width >= 200 && w.frame.height >= 150 else { return nil }
                        let app = w.owningApplication?.applicationName ?? ""
                        let title = (w.title ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
                        if app.isEmpty || app == "Window Server" || app == "Dock" || app == "Wallpaper" { return nil }
                        return WinItem(id: w.windowID, app: app, title: title, width: Int(w.frame.width), height: Int(w.frame.height))
                    }
                    if let data = try? JSONEncoder().encode(items), let s = String(data: data, encoding: .utf8) {
                        print(s)
                    }
                    exit(0)
                } catch {
                    fputs("[]\n", stdout)
                    exit(1)
                }
            }
            dispatchMain()
        } else if cmd == "host" {
            var port: UInt16 = 17490
            var bindHost: String? = nil
            var fps = 60
            var bitrateMbps = 25
            var scale = 1.0
            var excludeApp: String? = nil
            var appFilter: String? = nil
            var displayIndex = 0
            var pskToken: String? = nil
            var authToken: Data? = nil
            var useQUIC = false
            var handshakeJSON = false

            var i = 1
            while i < args.count {
                switch args[i] {
                case "--port", "-p": i += 1; if i < args.count, let v = UInt16(args[i]) { port = v }
                case "--bind", "-b": i += 1; if i < args.count { bindHost = args[i] }
                case "--fps": i += 1; if i < args.count, let v = Int(args[i]) { fps = v }
                case "--bitrate": i += 1; if i < args.count, let v = Int(args[i]) { bitrateMbps = v }
                case "--scale": i += 1; if i < args.count, let v = Double(args[i]) { scale = v }
                case "--display": i += 1; if i < args.count, let v = Int(args[i]) { displayIndex = v }
                case "--app": i += 1; if i < args.count { appFilter = args[i] }
                case "--exclude-rex": excludeApp = "superlogical.rex"
                case "--tls-psk": if pskToken == nil { pskToken = randomHexToken() }
                case "--token": i += 1; if i < args.count { pskToken = args[i] }
                case "--quic": useQUIC = true; if pskToken == nil { pskToken = randomHexToken() }
                case "--handshake-json": handshakeJSON = true
                case "--auth-fd": authToken = sessionTokenArg(args, &i)
                default: break
                }
                i += 1
            }

            let server = HostServer(
                port: port,
                bindHost: bindHost,
                fps: fps,
                bitrate: bitrateMbps * 1_000_000,
                scale: scale,
                excludeApp: excludeApp,
                appFilter: appFilter,
                displayIndex: displayIndex,
                pskToken: pskToken,
                authToken: authToken,
                useQUIC: useQUIC,
                handshakeJSON: handshakeJSON
            )
            Task {
                do {
                    try await server.start()
                } catch {
                    fputs("error: \(error.localizedDescription)\n", stderr)
                    exit(1)
                }
            }
            dispatchMain()
        } else if cmd == "probe" {
            guard args.count >= 2 else { exit(1) }
            let parts = args[1].split(separator: ":")
            let host = String(parts[0])
            let port = parts.count >= 2 ? (UInt16(parts[1]) ?? 17490) : 17490
            var localIP: String? = nil
            var token: String? = nil
            var authToken: Data? = nil
            var useQUIC = false
            var timeoutSec = 0.7
            var i = 2
            while i < args.count {
                switch args[i] {
                case "--local-ip": i += 1; if i < args.count { localIP = args[i] }
                case "--token": i += 1; if i < args.count { token = args[i] }
                case "--auth-fd": authToken = sessionTokenArg(args, &i)
                case "--quic": useQUIC = true
                case "--timeout": i += 1; if i < args.count, let v = Double(args[i]) { timeoutSec = v }
                default: break
                }
                i += 1
            }
            runProbe(host: host, port: port, localIP: localIP, pskToken: token, authToken: authToken, useQUIC: useQUIC, timeoutSec: timeoutSec)
        } else if cmd == "view" || cmd == "view-kitty" {
            guard args.count >= 2 else {
                fputs("usage: rex-screen-hevc \(cmd) <host[:port]>\n", stderr)
                exit(1)
            }
            let parts = args[1].split(separator: ":")
            let host = String(parts[0])
            let port = parts.count >= 2 ? (UInt16(parts[1]) ?? 17490) : 17490
            var localIP: String? = nil
            var token: String? = nil
            var authToken: Data? = nil
            var useQUIC = false
            var maxMB: Double? = nil
            var transportLabel = "\(host):\(port)"
            var i = 2
            while i < args.count {
                switch args[i] {
                case "--local-ip": i += 1; if i < args.count { localIP = args[i] }
                case "--token": i += 1; if i < args.count { token = args[i] }
                case "--auth-fd": authToken = sessionTokenArg(args, &i)
                case "--quic": useQUIC = true
                case "--max-mb": i += 1; if i < args.count, let v = Double(args[i]) { maxMB = v }
                case "--transport": i += 1; if i < args.count { transportLabel = args[i] }
                default: break
                }
                i += 1
            }

            if cmd == "view-kitty" {
                let kv = KittyHEVCViewer(host: host, port: port, localIP: localIP, pskToken: token, maxMB: maxMB, transportLabel: transportLabel)
                kv.authToken = authToken
                kv.run()
            }

            MainActor.assumeIsolated {
                let app = NSApplication.shared
                app.setActivationPolicy(.regular)
                let delegate = ViewerApp(host: host, port: port, localIP: localIP, pskToken: token, useQUIC: useQUIC, maxMB: maxMB, transportLabel: transportLabel)
                delegate.authToken = authToken
                app.delegate = delegate
                app.run()
            }
        } else {
            fputs("unknown command: \(cmd) (use 'list-windows-json', 'host', 'probe', or 'view')\n", stderr)
            exit(1)
        }
    }
}
