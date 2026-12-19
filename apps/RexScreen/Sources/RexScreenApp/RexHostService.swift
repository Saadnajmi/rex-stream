import Foundation

struct RexHost: Identifiable, Hashable, Codable {
    let id: String
    let label: String
    let status: String
    let endpoint: String?
    let detail: String?

    var isReachable: Bool { status.lowercased() == "reachable" }

    var transportBadge: String {
        guard let ep = endpoint?.lowercased() else { return "offline" }
        if ep.contains("127.0.0.1") { return "Dev Tunnel" }
        if ep.contains(".ts.net") { return "Tailscale" }
        if ep.hasPrefix("ssh://") { return "SSH" }
        return "Direct"
    }
}

struct TunnelReadyInfo: Codable {
    let local_port: Int
    let transport: String
    let width: Int
    let height: Int
    let control: Bool
    let relay: Bool
    let token: String?
}

enum ConnectStage: Int, CaseIterable {
    case syncing = 1
    case handshaking = 2
    case punching = 3
    case streaming = 4

    var title: String {
        switch self {
        case .syncing: return "Syncing"
        case .handshaking: return "Handshaking"
        case .punching: return "Connecting"
        case .streaming: return "Starting"
        }
    }

    var symbol: String {
        switch self {
        case .syncing: return "arrow.triangle.2.circlepath"
        case .handshaking: return "key.fill"
        case .punching: return "bolt.horizontal.fill"
        case .streaming: return "display"
        }
    }
}

struct HostConnectionSettings: Codable, Equatable {
    var allowThunderbolt = true
    var allowLAN = true
    var allowTailscaleRelay = false
    var allowDevTunnelRelay = false
    var appTeleport = ""
}

@MainActor
final class RexHostService: ObservableObject {
    @Published var hosts: [RexHost] = []
    @Published var isLoadingHosts = false
    @Published var connectStage: ConnectStage = .syncing
    @Published var logLines: [String] = []
    @Published var errorMessage: String? = nil
    @Published var hostSettings: [String: HostConnectionSettings] = [:]

    @Published var activeHost: RexHost? = nil
    @Published var activeTunnel: TunnelReadyInfo? = nil
    @Published var isConnecting = false

    private var tunnelProc: Process? = nil
    private static let settingsKey = "rex.stream.hostSettings.v1"

    init() {
        if let data = UserDefaults.standard.data(forKey: Self.settingsKey),
           let decoded = try? JSONDecoder().decode([String: HostConnectionSettings].self, from: data) {
            self.hostSettings = decoded
        }
    }

    func settings(for host: RexHost) -> HostConnectionSettings {
        hostSettings[host.id] ?? HostConnectionSettings()
    }

    func updateSettings(for host: RexHost, _ update: (inout HostConnectionSettings) -> Void) {
        var s = hostSettings[host.id] ?? HostConnectionSettings()
        update(&s)
        hostSettings[host.id] = s
        if let data = try? JSONEncoder().encode(hostSettings) {
            UserDefaults.standard.set(data, forKey: Self.settingsKey)
        }
    }

    static func findRexBinary() -> String {
        let candidates = [
            "/opt/homebrew/bin/rex",
            "/usr/local/bin/rex",
            NSHomeDirectory() + "/Library/Application Support/com.superlogical.rex/RexServer/Versions/Current/Rex Server.app/Contents/MacOS/rex",
        ]
        for p in candidates where FileManager.default.isExecutableFile(atPath: p) {
            return p
        }
        return "rex"
    }

    static func findP2PBinary() -> String? {
        // 1. Inside RexScreen.app/Contents/Resources/rex-p2p
        if let resURL = Bundle.main.resourceURL?.appendingPathComponent("rex-p2p"),
           FileManager.default.isExecutableFile(atPath: resURL.path) {
            return resURL.path
        }
        // 2. Repo bazel-bin or /tmp fallback (when running via `swift run` / Xcode)
        let candidates = [
            NSHomeDirectory() + "/Developer/rex-stream/bazel-bin/core/p2p/rex-p2p_/rex-p2p",
            "/tmp/rex-stream/bin/rex-p2p",
        ]
        for p in candidates where FileManager.default.isExecutableFile(atPath: p) {
            return p
        }
        return nil
    }

    func refreshHosts() {
        isLoadingHosts = true
        errorMessage = nil
        let rexBin = Self.findRexBinary()
        Task.detached(priority: .userInitiated) {
            let proc = Process()
            proc.executableURL = URL(fileURLWithPath: rexBin.hasPrefix("/") ? rexBin : "/usr/bin/env")
            proc.arguments = rexBin.hasPrefix("/") ? ["hosts", "check", "--json"] : ["rex", "hosts", "check", "--json"]
            let outPipe = Pipe()
            let errPipe = Pipe()
            proc.standardOutput = outPipe
            proc.standardError = errPipe
            do {
                try proc.run()
                let data = outPipe.fileHandleForReading.readDataToEndOfFile()
                proc.waitUntilExit()
                struct HostsResp: Codable { let hosts: [RexHost]? }
                let decoded = try JSONDecoder().decode(HostsResp.self, from: data)
                let sorted = (decoded.hosts ?? []).sorted {
                    if $0.isReachable != $1.isReachable { return $0.isReachable }
                    return $0.label.localizedCaseInsensitiveCompare($1.label) == .orderedAscending
                }
                await MainActor.run {
                    self.hosts = sorted
                    self.isLoadingHosts = false
                }
            } catch {
                await MainActor.run {
                    self.errorMessage = "Could not query local Rex server: \(error.localizedDescription)"
                    self.isLoadingHosts = false
                }
            }
        }
    }

    func connect(to host: RexHost) {
        disconnect()
        guard let p2pBin = Self.findP2PBinary() else {
            errorMessage = "rex-p2p not found"
            return
        }

        let cfg = settings(for: host)
        activeHost = host
        isConnecting = true
        connectStage = .syncing
        errorMessage = nil
        logLines = []

        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: p2pBin)
        var args = ["screen", "--tunnel-only"]
        let app = cfg.appTeleport.trimmingCharacters(in: .whitespaces)
        if !app.isEmpty {
            args += ["--app", app]
        }
        if !cfg.allowThunderbolt { args.append("--no-thunderbolt") }
        if !cfg.allowLAN { args.append("--no-lan") }
        let isDT = host.transportBadge == "Dev Tunnel"
        if isDT {
            if cfg.allowDevTunnelRelay {
                args.append("--allow-devtunnel-relay")
            } else {
                args.append("--no-relay")
            }
        } else if !cfg.allowTailscaleRelay {
            args.append("--no-relay")
        }
        args.append(host.label)
        proc.arguments = args

        // Ensure PATH includes Rex CLI
        var env = ProcessInfo.processInfo.environment
        let rexDir = (Self.findRexBinary() as NSString).deletingLastPathComponent
        let oldPath = env["PATH"] ?? "/usr/bin:/bin"
        env["PATH"] = "\(rexDir):/opt/homebrew/bin:/usr/local/bin:\(oldPath)"
        proc.environment = env

        let pipe = Pipe()
        proc.standardOutput = pipe
        proc.standardError = pipe
        self.tunnelProc = proc

        pipe.fileHandleForReading.readabilityHandler = { [weak self] fh in
            let chunk = fh.availableData
            guard !chunk.isEmpty, let text = String(data: chunk, encoding: .utf8) else { return }
            for rawLine in text.split(separator: "\n") {
                let line = String(rawLine)
                if let range = line.range(of: "TUNNEL_READY:") {
                    let jsonStr = String(line[range.upperBound...]).trimmingCharacters(in: .whitespacesAndNewlines)
                    if let data = jsonStr.data(using: .utf8),
                       let info = try? JSONDecoder().decode(TunnelReadyInfo.self, from: data) {
                        Task { @MainActor [weak self] in
                            self?.connectStage = .streaming
                            self?.isConnecting = false
                            self?.activeTunnel = info
                        }
                    }
                } else if !line.trimmingCharacters(in: .whitespaces).isEmpty {
                    let trimmed = line.trimmingCharacters(in: .whitespaces)
                    Task { @MainActor [weak self] in
                        guard let self = self else { return }
                        self.logLines.append(trimmed)
                        if self.logLines.count > 12 { self.logLines.removeFirst() }
                        if trimmed.contains("[1/4]") { self.connectStage = .syncing }
                        else if trimmed.contains("[2/4]") { self.connectStage = .handshaking }
                        else if trimmed.contains("[3/4]") { self.connectStage = .punching }
                        else if trimmed.contains("[4/4]") { self.connectStage = .streaming }
                    }
                }
            }
        }

        proc.terminationHandler = { [weak self] p in
            pipe.fileHandleForReading.readabilityHandler = nil
            Task { @MainActor [weak self] in
                guard let self = self else { return }
                if self.tunnelProc === p {
                    self.isConnecting = false
                    if self.activeTunnel == nil && p.terminationStatus != 0 {
                        self.errorMessage = self.logLines.last ?? "Connection failed"
                    }
                    self.activeTunnel = nil
                    self.tunnelProc = nil
                }
            }
        }

        do {
            try proc.run()
        } catch {
            isConnecting = false
            errorMessage = error.localizedDescription
        }
    }

    func disconnect() {
        if let p = tunnelProc {
            p.terminate()
            tunnelProc = nil
        }
        activeTunnel = nil
        activeHost = nil
        isConnecting = false
    }
}
