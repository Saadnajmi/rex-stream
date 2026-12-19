package e2e

import (
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
)

func runfilePath(t *testing.T, rel string) string {
	t.Helper()
	candidates := []string{
		filepath.Join("..", rel),
		rel,
	}
	if srcdir := os.Getenv("TEST_SRCDIR"); srcdir != "" {
		candidates = append([]string{filepath.Join(srcdir, "_main", rel)}, candidates...)
	}
	for _, p := range candidates {
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	t.Fatalf("runfile not found: %s", rel)
	return ""
}

func fakeRexEnv(t *testing.T, policyJSON string) []string {
	t.Helper()
	dir := t.TempDir()
	script := "#!/bin/sh\nif [ \"$1 $2\" = \"server device-policy\" ]; then printf '%s\\n' '" + policyJSON + "'; exit 0; fi\nexit 1\n"
	if err := os.WriteFile(filepath.Join(dir, "rex"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return append(os.Environ(), "PATH="+dir+":/usr/bin:/bin")
}

func writePreamble(t *testing.T, w io.Writer, token string, cmd byte) {
	t.Helper()
	raw, err := hex.DecodeString(token)
	if err != nil || len(raw) != 32 {
		t.Fatalf("handshake token is not 32 hex bytes: %q", token)
	}
	if _, err := w.Write(append(raw, cmd)); err != nil {
		t.Fatalf("write stream preamble failed: %v", err)
	}
}

const allowPolicy = `{"remote_access":{"allowed":true}}`

func writeLoopbackToken(t *testing.T, w io.Writer, token string) {
	t.Helper()
	raw, err := hex.DecodeString(token)
	if err != nil || len(raw) != 32 {
		t.Fatalf("handshake token is not 32 hex bytes: %q", token)
	}
	if _, err := w.Write(raw); err != nil {
		t.Fatalf("write loopback session token failed: %v", err)
	}
}

func waitHandshake(t *testing.T, r io.Reader, timeout time.Duration) (map[string]any, []string) {
	t.Helper()
	type res struct {
		hs    map[string]any
		lines []string
	}
	ch := make(chan res, 1)
	go func() {
		sc := bufio.NewScanner(r)
		var lines []string
		for sc.Scan() {
			line := sc.Text()
			lines = append(lines, line)
			if idx := strings.Index(line, "HANDSHAKE_JSON:"); idx >= 0 {
				var hs map[string]any
				if err := json.Unmarshal([]byte(strings.TrimSpace(line[idx+len("HANDSHAKE_JSON:"):])), &hs); err == nil {
					ch <- res{hs: hs, lines: lines}
					return
				}
			}
		}
		ch <- res{lines: lines}
	}()
	select {
	case out := <-ch:
		return out.hs, out.lines
	case <-time.After(timeout):
		return nil, []string{"timeout waiting for HANDSHAKE_JSON"}
	}
}

func dialCertPinnedQUIC(ctx context.Context, addr, expectedPin string) (quic.Connection, *quic.Transport, error) {
	udpConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
	if err != nil {
		return nil, nil, err
	}
	tr := &quic.Transport{Conn: udpConn}
	raddr, err := net.ResolveUDPAddr("udp4", addr)
	if err != nil {
		tr.Close()
		return nil, nil, err
	}
	pin := strings.ToLower(strings.TrimSpace(expectedPin))
	tlsCfg := &tls.Config{
		InsecureSkipVerify: true,
		NextProtos:         []string{"rex-p2p-v1"},
		MinVersion:         tls.VersionTLS13,
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if len(rawCerts) == 0 {
				return errors.New("no peer certificate")
			}
			sum := sha256.Sum256(rawCerts[0])
			if hex.EncodeToString(sum[:]) != pin {
				return errors.New("certificate pin mismatch")
			}
			return nil
		},
	}
	conn, err := tr.Dial(ctx, raddr, tlsCfg, &quic.Config{
		InitialPacketSize:       1200,
		DisablePathMTUDiscovery: true,
	})
	if err != nil {
		tr.Close()
		return nil, nil, err
	}
	return conn, tr, nil
}

type hevcStreamSummary struct {
	width         uint32
	height        uint32
	paramSetCount int
	keyframes     int
	frames        int
	maxFrameBytes int
}

func readHEVCOverReader(r io.Reader, minFrames int) hevcStreamSummary {
	var out hevcStreamSummary
	hdr := make([]byte, 5)
	for out.frames < minFrames {
		if _, err := io.ReadFull(r, hdr); err != nil {
			break
		}
		mtype := hdr[0]
		length := binary.BigEndian.Uint32(hdr[1:5])
		pay := make([]byte, length)
		if _, err := io.ReadFull(r, pay); err != nil {
			break
		}
		switch mtype {
		case 1: // HELLO
			if len(pay) >= 8 {
				out.width = binary.BigEndian.Uint32(pay[0:4])
				out.height = binary.BigEndian.Uint32(pay[4:8])
			}
		case 2: // HEVC_PARAMS (count:1B, then count * [len:2B][bytes])
			if len(pay) >= 1 {
				out.paramSetCount = int(pay[0])
			}
		case 3: // HEVC_FRAME (pts:8B, isKeyframe:1B, HVCC NALUs...)
			if len(pay) > 9 {
				out.frames++
				if pay[8] == 1 {
					out.keyframes++
				}
				naluLen := len(pay) - 9
				if naluLen > out.maxFrameBytes {
					out.maxFrameBytes = naluLen
				}
			}
		}
	}
	return out
}

func jsonInt(v int) string {
	b, _ := json.Marshal(v)
	return string(b)
}

func TestQUICCertPinningEnforcesIdentity(t *testing.T) {
	p2p := runfilePath(t, "core/p2p/rex-p2p_/rex-p2p")
	cmd := exec.Command(p2p, "server", "--port", "0")
	cmd.Env = fakeRexEnv(t, allowPolicy)
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stderr = cmd.Stdout
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()

	hs, lines := waitHandshake(t, out, 5*time.Second)
	if hs == nil {
		t.Fatalf("QUIC server did not emit handshake: %v", lines)
	}
	addr := net.JoinHostPort("127.0.0.1", jsonInt(int(hs["quic_port"].(float64))))
	pin := hs["cert_sha256"].(string)
	token, _ := hs["token"].(string)

	// Happy path: matching ephemeral SHA-256 cert pin and session token succeed
	if out, err := exec.Command(p2p, "bench", "--pin", pin, "--token", token, addr).CombinedOutput(); err != nil {
		t.Fatalf("valid QUIC cert pin rejected: err=%v out=%s", err, string(out))
	}

	// Negative path: mismatched pin must fail to connect
	if _, err := exec.Command(p2p, "bench", "--pin", strings.Repeat("00", 32), "--token", token, addr).CombinedOutput(); err == nil {
		t.Fatalf("expected QUIC handshake to reject mismatched cert pin, but it succeeded")
	}

	// Negative path: a client with the right pin but the wrong session token must be refused
	if _, err := exec.Command(p2p, "bench", "--pin", pin, "--token", strings.Repeat("ab", 32), addr).CombinedOutput(); err == nil {
		t.Fatalf("expected QUIC server to reject a client without the session token, but it succeeded")
	}
}

func TestServeScreenEndToEndOverQUIC(t *testing.T) {
	p2p := runfilePath(t, "core/p2p/rex-p2p_/rex-p2p")
	hevc := runfilePath(t, "plugins/screen/rex-screen-hevc")

	// Exercises the exact remote command RexScreen.app runs: serve-screen -> HEVC -> QUIC 'T' stream
	cmd := exec.Command(p2p, "serve-screen", "--hevc-bin", hevc, "--fps", "30", "--bitrate", "15")
	cmd.Env = fakeRexEnv(t, allowPolicy)
	out, _ := cmd.StdoutPipe()
	cmd.Stderr = cmd.Stdout
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()

	hs, lines := waitHandshake(t, out, 6*time.Second)
	if hs == nil {
		t.Fatalf("serve-screen failed to emit handshake: %v", lines)
	}
	addr := net.JoinHostPort("127.0.0.1", jsonInt(int(hs["quic_port"].(float64))))
	pin := hs["cert_sha256"].(string)
	token, _ := hs["token"].(string)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, tr, err := dialCertPinnedQUIC(ctx, addr, pin)
	if err != nil {
		t.Fatalf("cert-pinned QUIC dial to serve-screen failed: %v", err)
	}
	defer tr.Close()
	defer conn.CloseWithError(0, "done")

	st, err := conn.OpenStreamSync(ctx)
	if err != nil {
		t.Fatalf("open QUIC stream failed: %v", err)
	}
	defer st.Close()
	writePreamble(t, st, token, 'T')
	writeLoopbackToken(t, st, token)
	_ = st.SetReadDeadline(time.Now().Add(4 * time.Second))

	summary := readHEVCOverReader(st, 2)
	if summary.width < 320 || summary.height < 240 {
		t.Fatalf("invalid HELLO dimensions over QUIC: %dx%d", summary.width, summary.height)
	}
	if summary.paramSetCount < 3 {
		t.Fatalf("expected >=3 HEVC parameter sets (VPS/SPS/PPS), got %d", summary.paramSetCount)
	}
	if summary.keyframes < 1 || summary.maxFrameBytes < 64 {
		t.Fatalf("expected valid HEVC keyframe over QUIC, got keyframes=%d frames=%d maxBytes=%d",
			summary.keyframes, summary.frames, summary.maxFrameBytes)
	}
}

func TestAppTeleportOverQUIC(t *testing.T) {
	p2p := runfilePath(t, "core/p2p/rex-p2p_/rex-p2p")
	hevc := runfilePath(t, "plugins/screen/rex-screen-hevc")

	raw, err := exec.Command(hevc, "list-windows-json").Output()
	if err != nil {
		t.Skipf("list-windows-json unavailable (headless?): %v", err)
	}
	var wins []struct {
		App   string `json:"app"`
		Title string `json:"title"`
	}
	if err := json.Unmarshal(raw, &wins); err != nil || len(wins) == 0 {
		t.Skip("no capturable desktop windows available on this runner")
	}
	target := ""
	for _, w := range wins {
		if w.App == "Rex" && strings.TrimSpace(w.Title) != "" {
			target = "Rex"
			break
		}
	}
	if target == "" {
		for _, w := range wins {
			if strings.TrimSpace(w.Title) != "" {
				target = w.App
				break
			}
		}
	}
	if target == "" {
		t.Skip("no titled active window available for App Teleport test")
	}

	cmd := exec.Command(p2p, "serve-screen", "--hevc-bin", hevc, "--app", target, "--fps", "30")
	cmd.Env = fakeRexEnv(t, allowPolicy)
	out, _ := cmd.StdoutPipe()
	cmd.Stderr = cmd.Stdout
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()

	hs, lines := waitHandshake(t, out, 6*time.Second)
	if hs == nil {
		t.Fatalf("App Teleport serve-screen for '%s' failed: %v", target, lines)
	}
	addr := net.JoinHostPort("127.0.0.1", jsonInt(int(hs["quic_port"].(float64))))
	pin := hs["cert_sha256"].(string)
	token, _ := hs["token"].(string)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, tr, err := dialCertPinnedQUIC(ctx, addr, pin)
	if err != nil {
		t.Fatalf("QUIC dial failed: %v", err)
	}
	defer tr.Close()
	defer conn.CloseWithError(0, "done")

	st, err := conn.OpenStreamSync(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	writePreamble(t, st, token, 'T')
	writeLoopbackToken(t, st, token)
	_ = st.SetReadDeadline(time.Now().Add(4 * time.Second))

	summary := readHEVCOverReader(st, 2)
	if summary.width < 320 || summary.height < 240 || summary.paramSetCount < 3 || summary.keyframes < 1 {
		t.Fatalf("App Teleport '%s' over QUIC did not produce valid HEVC keyframe: %+v", target, summary)
	}
}

func TestAppTeleportMissingAppFailsFast(t *testing.T) {
	hevc := runfilePath(t, "plugins/screen/rex-screen-hevc")
	t0 := time.Now()
	out, err := exec.Command(hevc, "host", "--port", "0", "--bind", "127.0.0.1", "--app", "__NoSuchAppXYZ__", "--handshake-json").CombinedOutput()
	if err == nil {
		t.Fatalf("expected non-zero exit for missing app, got success")
	}
	if time.Since(t0) > 3*time.Second {
		t.Fatalf("missing app took too long to fail: %v", time.Since(t0))
	}
	if strings.TrimSpace(string(out)) == "" {
		t.Fatalf("expected diagnostic error output when app is not found")
	}
}

func TestServeScreenRefusesWhenDevicePolicyDisablesRemoteAccess(t *testing.T) {
	p2p := runfilePath(t, "core/p2p/rex-p2p_/rex-p2p")
	hevc := runfilePath(t, "plugins/screen/rex-screen-hevc")
	cmd := exec.Command(p2p, "serve-screen", "--hevc-bin", hevc)
	cmd.Env = fakeRexEnv(t, `{"remote_access":{"allowed":false}}`)
	out, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatalf("serve-screen must refuse when remote access is disabled, got: %s", out)
	}
	if !strings.Contains(string(out), "HOST_ERROR:") || strings.Contains(string(out), "HANDSHAKE_JSON:") {
		t.Fatalf("expected HOST_ERROR without a handshake, got: %s", out)
	}
}

func TestServeScreenVideoHostRequiresLoopbackToken(t *testing.T) {
	p2p := runfilePath(t, "core/p2p/rex-p2p_/rex-p2p")
	hevc := runfilePath(t, "plugins/screen/rex-screen-hevc")
	cmd := exec.Command(p2p, "serve-screen", "--hevc-bin", hevc, "--fps", "30", "--bitrate", "15")
	cmd.Env = fakeRexEnv(t, allowPolicy)
	out, _ := cmd.StdoutPipe()
	cmd.Stderr = cmd.Stdout
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()

	hs, lines := waitHandshake(t, out, 6*time.Second)
	if hs == nil {
		t.Fatalf("serve-screen failed to emit handshake: %v", lines)
	}
	tcp := net.JoinHostPort("127.0.0.1", jsonInt(int(hs["tcp_port"].(float64))))
	conn, err := net.DialTimeout("tcp", tcp, 2*time.Second)
	if err != nil {
		t.Fatalf("dial video host: %v", err)
	}
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(7 * time.Second))
	if n, err := conn.Read(make([]byte, 5)); err == nil && n > 0 {
		t.Fatalf("video host sent %d bytes to a local client without the session token", n)
	}
}
