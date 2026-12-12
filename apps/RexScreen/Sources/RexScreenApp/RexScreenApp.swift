import AppKit
import SwiftUI

@main
struct RexScreenApp: App {
    @StateObject private var service = RexHostService()

    var body: some Scene {
        WindowGroup("RexScreen") {
            ContentView(service: service)
                .frame(minWidth: 960, minHeight: 620)
                .background(WindowChromeConfigurator())
                .onAppear {
                    NSApp.setActivationPolicy(.regular)
                    NSApp.activate(ignoringOtherApps: true)
                    service.refreshHosts()
                }
        }
        .windowStyle(.hiddenTitleBar)
    }
}

/// Configures the NSWindow exactly like Rex: full-size content view, transparent titlebar,
/// no NSToolbar strip, crisp rounded corners, and zero desktop glass bleed.
private struct WindowChromeConfigurator: NSViewRepresentable {
    func makeNSView(context: Context) -> NSView {
        let v = NSView()
        DispatchQueue.main.async {
            if let win = v.window {
                win.titleVisibility = .hidden
                win.titlebarAppearsTransparent = true
                win.styleMask.insert(.fullSizeContentView)
                win.isMovableByWindowBackground = true
                win.toolbar = nil
                win.isOpaque = false
                win.backgroundColor = .clear
            }
        }
        return v
    }
    func updateNSView(_ nsView: NSView, context: Context) {}
}

/// Native macOS frosted/Liquid Glass sidebar material behind the sidebar and outer window frame.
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
    @State private var showSidebar = true
    @State private var appFilter = ""
    @State private var noRelay = true
    @State private var stats = StreamStats()

    var body: some View {
        HStack(spacing: 0) {
            if showSidebar {
                sidebar
                    .frame(width: 245)
                    .transition(.move(edge: .leading))
            }

            // Floating rounded main pane when sidebar is open; clean edge-to-edge when collapsed so traffic lights never cross a border
            floatingMainPane
                .clipShape(RoundedRectangle(cornerRadius: showSidebar ? 12 : 0, style: .continuous))
                .overlay(
                    RoundedRectangle(cornerRadius: showSidebar ? 12 : 0, style: .continuous)
                        .stroke(Color.primary.opacity(showSidebar ? 0.09 : 0), lineWidth: 1)
                )
                .shadow(color: Color.black.opacity(showSidebar ? 0.08 : 0), radius: 6, x: 0, y: 1)
                .padding(.top, showSidebar ? 8 : 0)
                .padding(.bottom, showSidebar ? 8 : 0)
                .padding(.trailing, showSidebar ? 8 : 0)
                .padding(.leading, 0)
        }
        .background(SidebarGlassBackground())
        .ignoresSafeArea(.container, edges: .top)
    }

    // MARK: - Rex-style Clean Sidebar (no bleed, pill selection)

    private var sidebar: some View {
        VStack(spacing: 0) {
            // Top bar aligned with macOS traffic lights (leading 76pt clears traffic lights)
            HStack(spacing: 8) {
                Spacer().frame(width: 68)
                Button {
                    withAnimation(.easeInOut(duration: 0.16)) { showSidebar.toggle() }
                } label: {
                    Image(systemName: "sidebar.left")
                        .font(.system(size: 13))
                        .foregroundStyle(.secondary)
                }
                .buttonStyle(.plain)
                .help("Toggle Sidebar")

                Spacer()

                Button {
                    service.refreshHosts()
                } label: {
                    Image(systemName: "arrow.clockwise")
                        .font(.system(size: 12, weight: .medium))
                        .foregroundStyle(.secondary)
                }
                .buttonStyle(.plain)
                .disabled(service.isLoadingHosts)
                .help("Refresh Rex Hosts")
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
                            service.connect(to: host, appFilter: appFilter, noRelay: noRelay)
                        }
                    }
                }
                .padding(.horizontal, 8)
            }

            Spacer(minLength: 0)
            Divider().opacity(0.4)

            VStack(alignment: .leading, spacing: 7) {
                TextField("App Teleport (optional, e.g. Code)", text: $appFilter)
                    .textFieldStyle(.roundedBorder)
                    .font(.caption)
                Toggle("QUIC only (no relay fallback)", isOn: $noRelay)
                    .font(.caption)
                Text("Dev Tunnel relay is always off by default (5 GB/mo quota).")
                    .font(.caption2)
                    .foregroundStyle(.secondary)
            }
            .padding(10)
        }
    }

    // MARK: - Floating Rounded Main Pane (Rex-style)

    private var floatingMainPane: some View {
        VStack(spacing: 0) {
            // Minimal 34pt integrated header aligned with traffic lights
            HStack(spacing: 10) {
                if !showSidebar {
                    Spacer().frame(width: 68)
                    Button {
                        withAnimation(.easeInOut(duration: 0.16)) { showSidebar.toggle() }
                    } label: {
                        Image(systemName: "sidebar.left")
                            .font(.system(size: 13))
                            .foregroundStyle(.secondary)
                    }
                    .buttonStyle(.plain)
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
                            Text(isTB ? "THUNDERBOLT · \(tunnel.transport)" : tunnel.transport)
                                .font(.system(size: 11, weight: isTB ? .bold : .medium, design: .monospaced))
                                .lineLimit(1)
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

                        Text(String(format: "%.0f fps · %.1f Mbps · %.1f MB", stats.fps, stats.mbps, stats.totalMB))
                            .font(.system(size: 11, design: .monospaced))
                            .foregroundStyle(.secondary)
                            .fixedSize()

                        Text(tunnel.control ? "Control ON" : "View-Only")
                            .font(.system(size: 11, weight: .medium))
                            .foregroundStyle(tunnel.control ? .green : .orange)
                            .fixedSize()
                    }
                }

                Spacer()

                if service.activeTunnel != nil || service.isConnecting {
                    Button("Disconnect") {
                        service.disconnect()
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                } else if let host = selectedHost {
                    Button("Connect") {
                        service.connect(to: host, appFilter: appFilter, noRelay: noRelay)
                    }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.small)
                    .disabled(!host.isReachable)
                }
            }
            .frame(height: 36)
            .padding(.top, showSidebar ? 0 : 8)
            .padding(.horizontal, 14)
            .background(Color(nsColor: .windowBackgroundColor))

            Divider().opacity(service.activeTunnel != nil ? 0.15 : 0.45)

            ZStack {
                if let tunnel = service.activeTunnel {
                    Color.black
                    StreamCanvasView(localPort: tunnel.local_port, stats: $stats)
                } else {
                    Color(nsColor: .windowBackgroundColor)

                    if service.isConnecting {
                        VStack(spacing: 14) {
                            ProgressView().controlSize(.large)
                            Text(service.statusMessage)
                                .font(.headline)
                                .foregroundStyle(.primary)
                            logBox
                        }
                        .padding(24)
                    } else {
                        VStack(spacing: 14) {
                            Image(systemName: "display.2")
                                .font(.system(size: 44))
                                .foregroundStyle(.secondary)
                            Text(selectedHost?.label ?? "RexScreen")
                                .font(.title2.bold())
                                .foregroundStyle(.primary)
                            Text(service.errorMessage ?? "Pick a Rex host in the sidebar to stream at 60 fps 2× Retina Display P3 HEVC.")
                                .font(.callout)
                                .foregroundStyle(service.errorMessage != nil ? .red : .secondary)
                                .multilineTextAlignment(.center)
                                .frame(maxWidth: 460)
                            logBox
                            if let host = selectedHost {
                                Button("Connect to \(host.label)") {
                                    service.connect(to: host, appFilter: appFilter, noRelay: noRelay)
                                }
                                .buttonStyle(.borderedProminent)
                                .controlSize(.large)
                                .disabled(!host.isReachable)
                            }
                        }
                        .padding(24)
                    }
                }
            }
        }
    }

    @ViewBuilder
    private var logBox: some View {
        if !service.logLines.isEmpty {
            VStack(alignment: .leading, spacing: 4) {
                ForEach(service.logLines, id: \.self) { line in
                    Text(line)
                        .font(.caption.monospaced())
                        .foregroundStyle(.secondary)
                }
            }
            .padding(12)
            .frame(maxWidth: 560, alignment: .leading)
            .background(Color(nsColor: .controlBackgroundColor))
            .overlay(RoundedRectangle(cornerRadius: 8).stroke(Color.primary.opacity(0.12)))
            .clipShape(RoundedRectangle(cornerRadius: 8))
        }
    }
}
