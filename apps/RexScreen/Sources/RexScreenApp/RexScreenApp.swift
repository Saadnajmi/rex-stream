import AppKit
import SwiftUI

@main
struct RexScreenApp: App {
    @StateObject private var service = RexHostService()

    var body: some Scene {
        WindowGroup("RexScreen") {
            ContentView(service: service)
                .frame(minWidth: 700, minHeight: 500)
                .background(WindowChromeConfigurator())
                .onAppear {
                    NSApp.setActivationPolicy(.regular)
                    NSApp.activate(ignoringOtherApps: true)
                    service.refreshHosts()
                }
        }
        .windowStyle(.hiddenTitleBar)
        .defaultSize(width: 1040, height: 640)
    }
}

/// Configures the NSWindow like Rex: full-size content view, transparent titlebar,
/// no NSToolbar stealing clicks, centered traffic lights, frosted glass backdrop.
private struct WindowChromeConfigurator: NSViewRepresentable {
    func makeNSView(context: Context) -> NSView {
        let v = NSView()
        DispatchQueue.main.async {
            if let win = v.window {
                win.titleVisibility = .hidden
                win.titlebarAppearsTransparent = true
                win.styleMask.insert(.fullSizeContentView)
                win.isMovableByWindowBackground = false
                // Empty unifiedCompact NSToolbar lets AppKit natively inset & center traffic lights (never reset on resize!),
                // while TitlebarIconButton's local mouse monitor ensures clicks in the top 38pt always fire.
                let tb = NSToolbar(identifier: "RexScreenChromeToolbar")
                tb.showsBaselineSeparator = false
                win.toolbar = tb
                win.toolbarStyle = .unifiedCompact
                win.isOpaque = false
                win.backgroundColor = .clear
            }
        }
        return v
    }
    func updateNSView(_ nsView: NSView, context: Context) {}
}

/// Native AppKit NSButton for the top 38pt titlebar strip so NSTitlebarView never swallows clicks.
private struct TitlebarIconButton: NSViewRepresentable {
    let symbolName: String
    let accessibilityLabel: String
    let action: () -> Void

    final class Coordinator: NSObject {
        var action: () -> Void
        init(action: @escaping () -> Void) { self.action = action }
        @objc func clicked() { action() }
    }

    final class ClickableNSButton: NSButton {
        override var mouseDownCanMoveWindow: Bool { false }
        private var monitor: Any?

        override func viewDidMoveToWindow() {
            super.viewDidMoveToWindow()
            if let m = monitor {
                NSEvent.removeMonitor(m)
                monitor = nil
            }
            guard window != nil else { return }
            monitor = NSEvent.addLocalMonitorForEvents(matching: .leftMouseDown) { [weak self] event in
                guard let self = self, let win = self.window, event.window === win else { return event }
                let localPt = self.convert(event.locationInWindow, from: nil)
                if self.bounds.insetBy(dx: -4, dy: -4).contains(localPt) {
                    self.sendAction(self.action, to: self.target)
                    return nil
                }
                return event
            }
        }

        deinit {
            if let m = monitor { NSEvent.removeMonitor(m) }
        }
    }

    func makeCoordinator() -> Coordinator { Coordinator(action: action) }

    func makeNSView(context: Context) -> NSButton {
        let btn = ClickableNSButton(frame: NSRect(x: 0, y: 0, width: 26, height: 24))
        btn.isBordered = false
        btn.bezelStyle = .inline
        btn.image = NSImage(systemSymbolName: symbolName, accessibilityDescription: accessibilityLabel)
        btn.imagePosition = .imageOnly
        btn.contentTintColor = .secondaryLabelColor
        btn.target = context.coordinator
        btn.action = #selector(Coordinator.clicked)
        btn.toolTip = accessibilityLabel
        btn.setAccessibilityLabel(accessibilityLabel)
        return btn
    }

    func updateNSView(_ nsView: NSButton, context: Context) {
        context.coordinator.action = action
    }
}

/// Native macOS frosted sidebar backdrop.
private struct SidebarGlassBackground: NSViewRepresentable {
    func makeNSView(context: Context) -> NSVisualEffectView {
        let v = NSVisualEffectView()
        v.material = .sidebar
        v.blendingMode = .behindWindow
        v.state = .followsWindowActiveState
        return v
    }
    func updateNSView(_ nsView: NSVisualEffectView, context: Context) {}
}

struct ContentView: View {
    @ObservedObject var service: RexHostService
    @State private var selectedHost: RexHost? = nil
    @State private var showSidebar = !CommandLine.arguments.contains("--collapsed")
    @State private var showSettings = false
    @State private var showLogs = false
    @State private var stats = StreamStats()

    private let sidebarWidth: CGFloat = 245

    private func toggleSidebar() {
        withAnimation(.easeInOut(duration: 0.20)) {
            showSidebar.toggle()
        }
    }

    var body: some View {
        HStack(spacing: 0) {
            sidebar
                .frame(width: sidebarWidth)
                .frame(width: showSidebar ? sidebarWidth : 0, alignment: .trailing)
                .clipped()
                .opacity(showSidebar ? 1 : 0)
                .allowsHitTesting(showSidebar)
                .accessibilityHidden(!showSidebar)

            // Always keep the 6pt concentric floating card (never expands top/bottom/right when collapsed)
            floatingMainPane
                .frame(maxWidth: .infinity, maxHeight: .infinity)
                .clipShape(RoundedRectangle(cornerRadius: 10, style: .continuous))
                .overlay(
                    RoundedRectangle(cornerRadius: 10, style: .continuous)
                        .stroke(Color.primary.opacity(0.09), lineWidth: 1)
                )
                .shadow(color: Color.black.opacity(0.08), radius: 6, x: 0, y: 1)
                .padding(.top, 6)
                .padding(.bottom, 6)
                .padding(.trailing, 6)
                .padding(.leading, showSidebar ? 0 : 6)
        }
        .background(SidebarGlassBackground())
        .ignoresSafeArea(.container, edges: .top)
    }

    // MARK: - Minimal Rex-Style Sidebar

    private var sidebar: some View {
        VStack(spacing: 0) {
            HStack(spacing: 8) {
                Spacer().frame(width: 74)
                TitlebarIconButton(symbolName: "sidebar.left", accessibilityLabel: "Toggle Sidebar") {
                    toggleSidebar()
                }
                .frame(width: 26, height: 24)

                Spacer()

                TitlebarIconButton(symbolName: "arrow.clockwise", accessibilityLabel: "Refresh Rex Hosts") {
                    if !service.isLoadingHosts { service.refreshHosts() }
                }
                .frame(width: 26, height: 24)
            }
            .frame(height: 38)
            .padding(.horizontal, 12)

            ScrollView {
                VStack(alignment: .leading, spacing: 2) {
                    Text("Rex Hosts")
                        .font(.caption.weight(.medium))
                        .foregroundStyle(.secondary)
                        .padding(.horizontal, 12)
                        .padding(.top, 6)
                        .padding(.bottom, 4)

                    ForEach(service.hosts) { host in
                        let isSelected = selectedHost?.id == host.id
                        let isActive = service.activeHost?.id == host.id
                        let isTB = isActive && (service.activeTunnel?.transport.uppercased().contains("THUNDERBOLT") ?? false)

                        HStack(spacing: 9) {
                            Circle()
                                .fill(host.isReachable ? Color.green : Color.secondary.opacity(0.35))
                                .frame(width: 7, height: 7)
                            VStack(alignment: .leading, spacing: 1) {
                                Text(host.label)
                                    .font(.system(size: 13, weight: isSelected ? .semibold : .regular))
                                    .foregroundStyle(.primary)
                                    .lineLimit(1)
                                Text(host.transportBadge)
                                    .font(.system(size: 10.5))
                                    .foregroundStyle(.secondary)
                            }
                            Spacer()
                            if isTB {
                                Image(systemName: "bolt.fill")
                                    .font(.system(size: 11))
                                    .foregroundStyle(.yellow)
                            } else if isActive {
                                Image(systemName: "play.circle.fill")
                                    .font(.system(size: 12))
                                    .foregroundStyle(.blue)
                            }
                        }
                        .padding(.horizontal, 10)
                        .padding(.vertical, 7)
                        .background(
                            RoundedRectangle(cornerRadius: 8, style: .continuous)
                                .fill(isSelected ? Color(nsColor: .windowBackgroundColor) : Color.clear)
                                .shadow(color: isSelected ? Color.black.opacity(0.08) : .clear, radius: 2, y: 1)
                        )
                        .contentShape(Rectangle())
                        .onTapGesture {
                            selectedHost = host
                        }
                        .onTapGesture(count: 2) {
                            selectedHost = host
                            service.connect(to: host)
                        }
                    }
                }
                .padding(.horizontal, 8)
            }
        }
    }

    // MARK: - Floating Rounded Main Pane

    private var floatingMainPane: some View {
        VStack(spacing: 0) {
            HStack(spacing: 10) {
                if !showSidebar {
                    Spacer().frame(width: 70)
                    TitlebarIconButton(symbolName: "sidebar.left", accessibilityLabel: "Toggle Sidebar") {
                        toggleSidebar()
                    }
                    .frame(width: 26, height: 24)
                }

                HStack(spacing: 6) {
                    Image(systemName: "display")
                        .font(.system(size: 12, weight: .semibold))
                        .foregroundStyle(.secondary)
                    Text(service.activeHost?.label ?? selectedHost?.label ?? "RexScreen")
                        .font(.system(size: 12.5, weight: .semibold))
                        .lineLimit(1)
                }

                Spacer()

                if let tunnel = service.activeTunnel {
                    let isTB = tunnel.transport.uppercased().contains("THUNDERBOLT")
                    let isLAN = tunnel.transport.uppercased().contains("LAN")
                    HStack(spacing: 10) {
                        HStack(spacing: 4) {
                            Image(systemName: isTB ? "bolt.fill" : (tunnel.relay ? "arrow.triangle.branch" : "wifi"))
                                .font(.system(size: 10, weight: .bold))
                            Text(isTB ? "THUNDERBOLT" : (tunnel.relay ? "RELAY" : (isLAN ? "QUIC · LAN" : "QUIC")))
                                .font(.system(size: 11, weight: .semibold))
                        }
                        .foregroundStyle(isTB ? Color.black : Color.primary)
                        .padding(.horizontal, 8)
                        .padding(.vertical, 2.5)
                        .background(
                            isTB ? Color.yellow :
                                (tunnel.relay ? Color.orange.opacity(0.26) :
                                    (isLAN ? Color.green.opacity(0.26) : Color.blue.opacity(0.26)))
                        )
                        .clipShape(Capsule())
                        .fixedSize()

                        Text(String(format: "%.0f fps · %.1f Mbps", stats.fps, stats.mbps))
                            .font(.system(size: 11, design: .monospaced))
                            .foregroundStyle(.secondary)
                            .fixedSize()

                        Circle()
                            .fill(tunnel.control ? Color.green : Color.orange)
                            .frame(width: 6, height: 6)
                            .help(tunnel.control ? "Control ON" : "View-Only")
                    }
                }

                Spacer()

                // Per-host connection settings popover
                if let host = service.activeHost ?? selectedHost {
                    Button {
                        showSettings.toggle()
                    } label: {
                        Image(systemName: "slider.horizontal.3")
                            .font(.system(size: 12, weight: .medium))
                            .foregroundStyle(.secondary)
                    }
                    .buttonStyle(.plain)
                    .help("Connection Settings")
                    .popover(isPresented: $showSettings, arrowEdge: .bottom) {
                        HostSettingsPopover(host: host, service: service)
                    }
                }

                if service.activeTunnel != nil || service.isConnecting {
                    Button("Disconnect") {
                        service.disconnect()
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                }
            }
            .frame(height: 32)
            .padding(.horizontal, 14)
            .background(Color(nsColor: .windowBackgroundColor))

            Divider().opacity(service.activeTunnel != nil ? 0.15 : 0.45)

            ZStack {
                if let tunnel = service.activeTunnel {
                    Color.black
                    StreamCanvasView(localPort: tunnel.local_port, token: tunnel.token, stats: $stats)
                } else {
                    Color(nsColor: .windowBackgroundColor)

                    if service.isConnecting {
                        connectingView
                    } else {
                        idleView
                    }
                }
            }
        }
    }

    // MARK: - Animated 4-Stage Connecting View (minimal words, SF Symbol flair)

    private var connectingView: some View {
        VStack(spacing: 0) {
            Spacer(minLength: 16)

            VStack(spacing: 20) {
                Image(systemName: service.connectStage.symbol)
                    .font(.system(size: 38, weight: .light))
                    .foregroundStyle(.tint)
                    .symbolEffect(.pulse, isActive: service.isConnecting)
                    .contentTransition(.symbolEffect(.replace))
                    .frame(height: 46)

                Text(service.connectStage.title)
                    .font(.title3.weight(.semibold))
                    .foregroundStyle(.primary)

                HStack(spacing: 14) {
                    ForEach(ConnectStage.allCases, id: \.rawValue) { stage in
                        let done = stage.rawValue < service.connectStage.rawValue
                        let active = stage == service.connectStage
                        HStack(spacing: 4) {
                            Image(systemName: done ? "checkmark.circle.fill" : stage.symbol)
                                .font(.system(size: 11, weight: .medium))
                            Text(stage.title)
                                .font(.system(size: 11, weight: active ? .semibold : .regular))
                        }
                        .foregroundStyle(done ? Color.green : (active ? Color.primary : Color.secondary.opacity(0.45)))
                    }
                }
            }
            .padding(.horizontal, 24)

            Spacer(minLength: 16)

            // Terminal-style bottom log drawer (fixed height, never overlaps centered UI)
            if !service.logLines.isEmpty {
                Divider().opacity(0.5)
                VStack(spacing: 0) {
                    HStack {
                        Button {
                            withAnimation(.easeInOut(duration: 0.15)) { showLogs.toggle() }
                        } label: {
                            HStack(spacing: 5) {
                                Image(systemName: "terminal")
                                    .font(.system(size: 10.5))
                                Text("Details")
                                    .font(.caption.weight(.medium))
                                Image(systemName: showLogs ? "chevron.down" : "chevron.up")
                                    .font(.system(size: 9, weight: .semibold))
                            }
                            .foregroundStyle(.secondary)
                        }
                        .buttonStyle(.plain)
                        Spacer()
                    }
                    .padding(.horizontal, 12)
                    .frame(height: 28)

                    if showLogs {
                        Divider().opacity(0.35)
                        terminalLogScrollView
                            .frame(height: 115)
                    }
                }
                .background(Color(nsColor: .controlBackgroundColor))
            }
        }
    }

    private var terminalLogScrollView: some View {
        ScrollViewReader { proxy in
            ScrollView {
                LazyVStack(alignment: .leading, spacing: 3) {
                    ForEach(Array(service.logLines.enumerated()), id: \.offset) { idx, line in
                        Text(line)
                            .font(.system(size: 11, design: .monospaced))
                            .foregroundStyle(.secondary)
                            .textSelection(.enabled)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .id(idx)
                    }
                }
                .padding(.horizontal, 12)
                .padding(.vertical, 8)
            }
            .onChange(of: service.logLines.count) { _, newCount in
                if newCount > 0 {
                    proxy.scrollTo(newCount - 1, anchor: .bottom)
                }
            }
        }
    }

    // MARK: - Minimal Idle View

    private var idleView: some View {
        VStack(spacing: 16) {
            Image(systemName: "display")
                .font(.system(size: 40, weight: .ultraLight))
                .foregroundStyle(.secondary)

            Text(selectedHost?.label ?? "RexScreen")
                .font(.title2.weight(.semibold))
                .foregroundStyle(.primary)

            if let err = service.errorMessage {
                Text(err)
                    .font(.caption)
                    .foregroundStyle(.red)
                    .multilineTextAlignment(.center)
                    .frame(maxWidth: 420)
                if !service.logLines.isEmpty {
                    terminalLogScrollView
                        .frame(maxWidth: 500, maxHeight: 115)
                        .background(Color(nsColor: .controlBackgroundColor))
                        .overlay(RoundedRectangle(cornerRadius: 8).stroke(Color.primary.opacity(0.10)))
                        .clipShape(RoundedRectangle(cornerRadius: 8))
                }
            }

            if let host = selectedHost {
                Button("Connect") {
                    service.connect(to: host)
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.large)
                .disabled(!host.isReachable)
            }
        }
        .padding(24)
    }
}

// MARK: - Per-Host Connection Settings Popover

private struct HostSettingsPopover: View {
    let host: RexHost
    @ObservedObject var service: RexHostService

    private func binding<T>(_ keyPath: WritableKeyPath<HostConnectionSettings, T>) -> Binding<T> {
        Binding(
            get: { service.settings(for: host)[keyPath: keyPath] },
            set: { val in service.updateSettings(for: host) { $0[keyPath: keyPath] = val } }
        )
    }

    @ViewBuilder
    private func toggleRow(_ title: String, systemImage: String, badge: String? = nil, isOn: Binding<Bool>) -> some View {
        HStack(spacing: 8) {
            Image(systemName: systemImage)
                .font(.system(size: 12))
                .foregroundStyle(.secondary)
                .frame(width: 16, alignment: .center)
            Text(title)
                .font(.system(size: 12.5))
            if let badge = badge {
                Text(badge)
                    .font(.caption2.weight(.medium))
                    .foregroundStyle(.orange)
                    .padding(.horizontal, 5)
                    .padding(.vertical, 1)
                    .background(Color.orange.opacity(0.14))
                    .clipShape(Capsule())
            }
            Spacer(minLength: 8)
            Toggle("", isOn: isOn)
                .labelsHidden()
                .toggleStyle(.switch)
                .controlSize(.small)
        }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text(host.label)
                .font(.headline)

            VStack(alignment: .leading, spacing: 8) {
                Text("Transports")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.secondary)

                toggleRow("Thunderbolt (QUIC)", systemImage: "bolt.fill", isOn: binding(\.allowThunderbolt))
                toggleRow("Wi-Fi / LAN (QUIC)", systemImage: "wifi", isOn: binding(\.allowLAN))
                toggleRow("Tailscale Relay", systemImage: "arrow.triangle.branch", isOn: binding(\.allowTailscaleRelay))
                toggleRow("Dev Tunnel Relay", systemImage: "cloud", badge: "5 GB/mo", isOn: binding(\.allowDevTunnelRelay))
            }

            Divider()

            VStack(alignment: .leading, spacing: 6) {
                Text("App Teleport")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.secondary)
                TextField("All displays (or e.g. Code, Safari)", text: binding(\.appTeleport))
                    .textFieldStyle(.roundedBorder)
                    .font(.caption)
            }
        }
        .padding(16)
        .frame(width: 285)
    }
}
