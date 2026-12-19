# rex-stream 🚧 (WIP / Experimental)

> **Status: Work in Progress (Experimental Playground)**  
> This is an early, working prototype for peer-to-peer screen & window streaming built on top of [Rex](https://www.superlogical.com/rex). Things may break, APIs will change, and it's meant for experimenting, benchmarking, and hacking on new Rex streaming plugins.

Stream a Mac's full display or a single app window to another Mac (or iPhone/iPad via Rex) **without macOS Screen Sharing / VNC (`port 5900`)**—useful on MDM-managed Macs where VNC/ARD is disabled, and designed to keep **Microsoft Dev Tunnels** bandwidth usage near zero.

---

## How it works

Instead of pushing video through a cloud relay or VNC daemon, `rex-stream` splits **control** and **media**:

```text
  Control plane (Rex / Dev Tunnels / Tailscale / SSH)
    └─ ~500-byte JSON handshake: ephemeral ECDSA cert SHA-256 pin + one-time session token + candidate IPs

  Data plane (auto-selected in priority order)
    ├─ Tier 1: Direct Thunderbolt (bridge0)  — Go QUIC (TLS 1.3, cert-pinned), ~0 bytes on relay
    ├─ Tier 2: Direct LAN (en0) / Tailscale  — Go QUIC (TLS 1.3, cert-pinned), ~0 bytes on relay
    └─ Tier 3: Fallback via `rex forward`    — TCP over Rex (`rex.data.bytes.v1`), optional `--max-relay-mb` cap
```

- **Capture & Encode (Swift):** `ScreenCaptureKit` → Apple Silicon / Intel **VideoToolbox hardware HEVC Main10 (Display P3)** (~0.7–3.5 Mbps for desktop work, up to 25 Mbps @ 60 fps).
- **Transport & Orchestration (Go):** `core/p2p` (`quic-go`) handles remote binary sync (`rex cp`), on-demand host lifecycle (`rex run` / auto-cleanup on exit), ephemeral TLS 1.3 cert pinning, and candidate racing.
- **Input Control:** Native `NSEvent` / SGR mouse + Kitty keyboard forwarded to `CGEvent` on the host (automatically switches to **view-only** if Accessibility isn't granted on the host).

---

## Viewer modes

| Mode | How to launch | Best for | Tradeoffs |
|---|---|---|---|
| **RexScreen.app (Native Second Rex Client)** *(recommended)* | `bazel build //apps/RexScreen:RexScreen-app` or `open apps/RexScreen/Package.swift` | Daily-driving remote Macs from a real macOS app | Native SwiftUI sidebar reading your local Rex server (Dev Tunnels, Tailscale, SSH) + embedded 60 fps Display P3 Metal `AVSampleBufferDisplayLayer`, self-contained `.app` bundle. |
| **Native GPU Window (CLI / Palette)** | `--native-window` / **Screen Share: Native GPU Window (10-bit P3)…** | Launching straight from Rex `cmd+shift+p` | Same 60 fps zero-copy Metal engine. |
| **Floating Rex Pane (Kitty)** | Default / **Screen Share: Floating Rex Pane (Kitty)…** | Quick peeks, staying inside Rex, **Rex on iPhone/iPad** | Renders inside a floating Rex layer (`session.new_layer`). 8-bit sRGB + PTY blit (always run locally—avoid double-hopping!). |
| **App Teleport (Single Window)** | `--app <name>` / sidebar field in `RexScreen.app` | Pulling just Xcode, Simulator, Safari, or Figma from another Mac | Captures a single window at 2× Retina instead of squishing a full ultrawide desktop. |

---

## Quick Start

### Prerequisites
- macOS 14+ on both Macs (builds **Universal `arm64` + `x86_64`** Swift binaries—works on both Apple Silicon and Intel Mac Pro)
- [Rex](https://www.superlogical.com/rex) configured with your target Mac in `rex hosts`
- Xcode Command Line Tools (`swiftc`, `lipo`)
- [Bazel 9+](https://bazel.build/) (downloads Go 1.24 + `quic-go` hermetically—no global Go install required)

### 1. Build everything (Bazel 9+) or open `RexScreen.app` in Xcode (`Package.swift`)
```bash
git clone https://github.com/Saadnajmi/rex-stream.git ~/Developer/rex-stream
cd ~/Developer/rex-stream
bazel build //...

# Unpack and launch the self-contained native macOS app:
tar -xf bazel-bin/apps/RexScreen/RexScreen.app.tar -C /tmp
open /tmp/RexScreen.app

# Or build/hack on RexScreen in Xcode / SwiftPM:
open apps/RexScreen/Package.swift
# (or: cd apps/RexScreen && swift run)
```

### 2. Install the Rex command palette plugin
```bash
./plugins/screen/install.sh
```
This installs the Lua plugin into `~/.config/rex/plugins/rex-stream`, adds a fenced `-- >>> rex-stream >>>` block to `~/.config/rex/init.lua`, and reloads Rex. Open the command palette (`cmd+shift+p`) and search **Screen Share**:
- **Screen Share: Native GPU Window (10-bit P3)…**
- **Screen Share: Floating Rex Pane (Kitty)…**
- **Screen Share: App Teleport (Single Window)…**

To uninstall:
```bash
./plugins/screen/install.sh --uninstall
```

### 3. Or run from the CLI
```bash
# Native 60 fps Display P3 GPU window (recommended)
./bazel-bin/core/p2p/rex-p2p_/rex-p2p screen --native-window "My Remote Mac"

# Floating/in-pane Kitty mode (Ctrl+] to quit)
./bazel-bin/core/p2p/rex-p2p_/rex-p2p screen "My Remote Mac"

# Single-window App Teleport
./bazel-bin/core/p2p/rex-p2p_/rex-p2p screen --app Safari "My Remote Mac"

# Protect your 5 GB/month Microsoft Dev Tunnels quota
./bazel-bin/core/p2p/rex-p2p_/rex-p2p screen --no-relay "My Remote Mac"
./bazel-bin/core/p2p/rex-p2p_/rex-p2p screen --max-relay-mb 250 --native-window "My Remote Mac"

# Specify a remote Rex session if the host has more than one
./bazel-bin/core/p2p/rex-p2p_/rex-p2p screen -s my-session --native-window "My Remote Mac"

# Standalone Go QUIC throughput benchmark (loopback or direct P2P)
./bazel-bin/core/p2p/rex-p2p_/rex-p2p server --port 0
./bazel-bin/core/p2p/rex-p2p_/rex-p2p bench --pin <cert_sha256> --token <token> <host:port>
```

---

## Security

- **Both sides authenticate the direct QUIC connection.** The viewer pins the host's ephemeral certificate, and the host requires a one-time 32-byte session token at the start of every stream. Both travel only in the handshake over your authenticated Rex connection, so a device that can reach the UDP port (same Wi-Fi, Thunderbolt link, or tailnet) still can't view the screen or send input.
- **Rex device policy is honored.** `rex-p2p` runs `rex server device-policy --json` on both Macs and refuses to stream when `allow_remote_access` / `remote_access.allowed` is `false`, or when the policy can't be trusted.
- **Local ports need the token too.** The host's video encoder listens on `127.0.0.1` and requires the same session token as the first 32 bytes of every connection before it sends video or accepts input. The viewer's local endpoint forwards to it unchanged, so a local process without the token gets nothing on either Mac. `rex-p2p` hands the token to `rex-screen-hevc` on file descriptor 3 (`--auth-fd 3`), never in arguments or the environment, and RexScreen.app reads it from `TUNNEL_READY`.

## macOS Permissions & Firewall Notes

- **Screen Recording (required on the host Mac):** Grant Screen Recording to **Rex** / **Rex Server** in *System Settings → Privacy & Security → Screen & System Audio Recording*.
- **Accessibility (optional, for mouse & keyboard control):** Grant Accessibility to **Rex** / **Rex Server** in *System Settings → Privacy & Security → Accessibility*. Without it, streaming still works in **view-only** mode.
- **macOS Application Firewall & Direct QUIC:** If the host Mac has macOS Application Firewall enabled (`State = 1`), incoming direct QUIC connections to unsigned binaries in `/tmp` may be blocked; `rex-p2p` automatically falls back to `rex forward` (`127.0.0.1`). Code-signing or allowing `rex-p2p` in Firewall unlocks direct Thunderbolt/LAN QUIC.
- **Dev Tunnels 5 GB/month quota:** If your Rex host is connected via `rex-dev-tunnels` (`127.0.0.1:<port>`), falling back to `rex forward` uses your Dev Tunnels quota. Use `--no-relay` or `--max-relay-mb` when on a Dev Tunnel. (Hosts connected over Tailscale or SSH use 0 Dev Tunnels bytes.)

---

## Repo Layout

```text
core/p2p/
  main.go                # Go quic-go cert-pinned P2P transport & Rex orchestrator (//core/p2p:rex-p2p)
  BUILD.bazel
plugins/screen/
  rex_screen_hevc.swift  # Universal Swift HW HEVC host, native Metal viewer, and in-pane Kitty viewer
  rex_screen_kitty.swift # Standalone local tiled Kitty Graphics streamer
  init.lua               # Rex command palette plugin (Native GPU, Floating Pane, App Teleport)
  install.sh             # Installer / uninstaller for ~/.config/rex
  BUILD.bazel
MODULE.bazel / BUILD.bazel
Makefile                 # Optional Swift-only universal build without Bazel
```

---

## Known Limitations & Ideas to Hack On

This is a WIP—great areas to experiment with next:
- **Universal Go binary (`arm64` + `x86_64`)** in Bazel for syncing `rex-p2p` to Intel Macs from Apple Silicon (the Swift binaries are already Universal).
- **STUN + UDP/QUIC NAT hole-punching** for direct P2P across different home/travel networks (note: corp symmetric NAT still needs a relay or Tailscale).
- **Shared clipboard sync** and **remote audio** (Opus over a second QUIC stream).
- **New plugins on `//core/p2p`:** Thunderbolt multi-GB file drop, remote Linux headless browser in a Rex pane, or a virtual display sized 1:1 to a Rex pane for Leaf-sharp in-pane text.

## License

MIT. See `LICENSE`.
