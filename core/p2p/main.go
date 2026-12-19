package main

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/quic-go/quic-go"
)

const alpnProto = "rex-p2p-v1"

type Candidate struct {
	Kind  string `json:"kind"`
	Iface string `json:"iface"`
	IP    string `json:"ip"`
}

type Handshake struct {
	QUICPort   int         `json:"quic_port"`
	TCPPort    int         `json:"tcp_port,omitempty"`
	Width      int         `json:"width,omitempty"`
	Height     int         `json:"height,omitempty"`
	Control    bool        `json:"control,omitempty"`
	CertSHA256 string      `json:"cert_sha256"`
	Token      string      `json:"token"`
	STUNAddr   string      `json:"stun_addr,omitempty"`
	Candidates []Candidate `json:"candidates"`
}

const sessionTokenBytes = 32

func newSessionToken() (string, error) {
	buf := make([]byte, sessionTokenBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

func decodeSessionToken(token string) ([]byte, error) {
	raw, err := hex.DecodeString(strings.TrimSpace(token))
	if err != nil || len(raw) != sessionTokenBytes {
		return nil, errors.New("session token must be 64 hex characters")
	}
	return raw, nil
}

func writeStreamPreamble(w io.Writer, token string, cmd byte) error {
	raw, err := decodeSessionToken(token)
	if err != nil {
		return err
	}
	_, err = w.Write(append(raw, cmd))
	return err
}

func passSessionToken(cmd *exec.Cmd, token string) (func() error, error) {
	if _, err := decodeSessionToken(token); err != nil {
		return nil, err
	}
	r, w, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	cmd.ExtraFiles = append(cmd.ExtraFiles, r)
	cmd.Args = append(cmd.Args, "--auth-fd", strconv.Itoa(2+len(cmd.ExtraFiles)))
	return func() error {
		_ = r.Close()
		_, werr := io.WriteString(w, token+"\n")
		cerr := w.Close()
		if werr != nil {
			return werr
		}
		return cerr
	}, nil
}

var runPolicyCLI = func(args ...string) (string, string, int, error) {
	bin, err := exec.LookPath("rex")
	if err != nil {
		return "", "", -1, err
	}
	cmd := exec.Command(bin, args...)
	var stdout, stderr strings.Builder
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err = cmd.Run()
	code := 0
	if err != nil {
		var exitErr *exec.ExitError
		if !errors.As(err, &exitErr) {
			return stdout.String(), stderr.String(), -1, err
		}
		code = exitErr.ExitCode()
	}
	return stdout.String(), stderr.String(), code, nil
}

func checkRemoteAccessPolicy() error {
	stdout, stderr, code, err := runPolicyCLI("server", "device-policy", "--json")
	if code == -1 {
		return fmt.Errorf("could not read this Mac's Rex device policy (fail closed): %v", err)
	}
	stderrLow := strings.TrimLeft(strings.ToLower(stderr), " \t\r\n")
	if code == 2 && strings.TrimSpace(stdout) == "" &&
		(strings.HasPrefix(stderrLow, `error: unknown command "device-policy"`) ||
			(strings.HasPrefix(stderrLow, "error: unknown flag: --json") && strings.Contains(stderrLow, "usage:\n  rex server"))) {
		return nil
	}
	if code != 0 {
		return fmt.Errorf("Rex device policy could not be trusted (exit %d, fail closed): %s", code, strings.TrimSpace(stderr+stdout))
	}
	var data map[string]any
	if err := json.Unmarshal([]byte(stdout), &data); err != nil || data == nil {
		return errors.New("Rex device policy output is not a JSON object (fail closed)")
	}
	found := 0
	check := func(obj map[string]any) error {
		if v, ok := obj["allow_remote_access"]; ok {
			found++
			b, isBool := v.(bool)
			if !isBool {
				return errors.New("Rex device policy allow_remote_access is not boolean (fail closed)")
			}
			if !b {
				return errors.New("remote access is disabled by this Mac's Rex device policy")
			}
		}
		if raw, ok := obj["remote_access"]; ok {
			found++
			remote, isMap := raw.(map[string]any)
			if !isMap {
				return errors.New("Rex device policy remote_access is not an object (fail closed)")
			}
			b, isBool := remote["allowed"].(bool)
			if !isBool {
				return errors.New("Rex device policy remote_access.allowed is not boolean (fail closed)")
			}
			if !b {
				return errors.New("remote access is disabled by this Mac's Rex device policy")
			}
		}
		return nil
	}
	if err := check(data); err != nil {
		return err
	}
	for _, k := range []string{"policy", "effective"} {
		if sub, ok := data[k].(map[string]any); ok {
			if err := check(sub); err != nil {
				return err
			}
		}
	}
	if found == 0 {
		return errors.New("Rex device policy output is missing allow_remote_access or remote_access.allowed (fail closed)")
	}
	return nil
}

func querySTUN(conn *net.UDPConn, server string) string {
	raddr, err := net.ResolveUDPAddr("udp4", server)
	if err != nil {
		return ""
	}
	req := make([]byte, 20)
	binary.BigEndian.PutUint16(req[0:2], 0x0001)     // Binding Request
	binary.BigEndian.PutUint16(req[2:4], 0)          // Length
	binary.BigEndian.PutUint32(req[4:8], 0x2112A442) // Magic Cookie
	rand.Read(req[8:20])

	_ = conn.SetReadDeadline(time.Now().Add(1500 * time.Millisecond))
	defer conn.SetReadDeadline(time.Time{})
	if _, err := conn.WriteToUDP(req, raddr); err != nil {
		return ""
	}
	buf := make([]byte, 1500)
	for {
		n, _, err := conn.ReadFromUDP(buf)
		if err != nil {
			return ""
		}
		if n < 20 || binary.BigEndian.Uint32(buf[4:8]) != 0x2112A442 {
			continue
		}
		pos := 20
		for pos+4 <= n {
			atype := binary.BigEndian.Uint16(buf[pos : pos+2])
			alen := int(binary.BigEndian.Uint16(buf[pos+2 : pos+4]))
			if pos+4+alen > n {
				break
			}
			val := buf[pos+4 : pos+4+alen]
			pos += 4 + ((alen + 3) &^ 3)
			if atype == 0x0020 && len(val) >= 8 { // XOR-MAPPED-ADDRESS
				xport := binary.BigEndian.Uint16(val[2:4]) ^ 0x2112
				xip := binary.BigEndian.Uint32(val[4:8]) ^ 0x2112A442
				ip := net.IPv4(byte(xip>>24), byte(xip>>16), byte(xip>>8), byte(xip))
				return fmt.Sprintf("%s:%d", ip.String(), xport)
			}
		}
		return ""
	}
}

func generateEphemeralCert() (tls.Certificate, string, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, "", err
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	tmpl := x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "rex-p2p"},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, "", err
	}
	sum := sha256.Sum256(der)
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  key,
	}, hex.EncodeToString(sum[:]), nil
}

func discoverCandidates() []Candidate {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var tb, lan, ts []Candidate
	for _, ifc := range ifaces {
		if ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, _ := ifc.Addrs()
		for _, a := range addrs {
			ipNet, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			ip4 := ipNet.IP.To4()
			if ip4 == nil {
				continue
			}
			ipStr := ip4.String()
			switch {
			case ifc.Name == "bridge0":
				tb = append(tb, Candidate{Kind: "thunderbolt", Iface: ifc.Name, IP: ipStr})
			case ifc.Name == "en0" && !strings.HasPrefix(ipStr, "169.254."):
				lan = append(lan, Candidate{Kind: "lan", Iface: ifc.Name, IP: ipStr})
			case strings.HasPrefix(ifc.Name, "utun") && strings.HasPrefix(ipStr, "100."):
				ts = append(ts, Candidate{Kind: "tailscale", Iface: ifc.Name, IP: ipStr})
			}
		}
	}
	var out []Candidate
	out = append(out, tb...)
	out = append(out, lan...)
	out = append(out, ts...)
	return out
}

func localBridge0IP() string {
	for _, c := range discoverCandidates() {
		if c.Kind == "thunderbolt" {
			return c.IP
		}
	}
	return ""
}

func startQUICListener(port int) (*quic.Listener, *quic.Transport, *net.UDPConn, int, string, error) {
	cert, pin, err := generateEphemeralCert()
	if err != nil {
		return nil, nil, nil, 0, "", err
	}
	udpConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: port})
	if err != nil {
		return nil, nil, nil, 0, "", err
	}
	tr := &quic.Transport{Conn: udpConn}
	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{alpnProto},
		MinVersion:   tls.VersionTLS13,
	}
	qCfg := &quic.Config{
		MaxIncomingStreams:             64,
		InitialStreamReceiveWindow:     8 * 1024 * 1024,
		MaxStreamReceiveWindow:         32 * 1024 * 1024,
		InitialConnectionReceiveWindow: 16 * 1024 * 1024,
		MaxConnectionReceiveWindow:     64 * 1024 * 1024,
		InitialPacketSize:              1200,
		DisablePathMTUDiscovery:        true,
		KeepAlivePeriod:                5 * time.Second,
	}
	ln, err := tr.Listen(tlsCfg, qCfg)
	if err != nil {
		tr.Close()
		udpConn.Close()
		return nil, nil, nil, 0, "", err
	}
	actualPort := udpConn.LocalAddr().(*net.UDPAddr).Port
	return ln, tr, udpConn, actualPort, pin, nil
}

func serveQUIC(ln *quic.Listener, targetTCP, token string, allowBench bool) {
	want, err := decodeSessionToken(token)
	if err != nil {
		fmt.Fprintf(os.Stderr, "refusing to serve QUIC without a valid session token: %v\n", err)
		return
	}
	for {
		conn, err := ln.Accept(context.Background())
		if err != nil {
			return
		}
		go func(c quic.Connection) {
			defer c.CloseWithError(0, "done")
			for {
				st, err := c.AcceptStream(context.Background())
				if err != nil {
					return
				}
				go func(s quic.Stream) {
					defer s.Close()
					_ = s.SetReadDeadline(time.Now().Add(5 * time.Second))
					preamble := make([]byte, sessionTokenBytes+1)
					if _, err := io.ReadFull(s, preamble); err != nil {
						return
					}
					if subtle.ConstantTimeCompare(preamble[:sessionTokenBytes], want) != 1 {
						_ = c.CloseWithError(0x1, "unauthorized")
						return
					}
					_ = s.SetReadDeadline(time.Time{})
					switch preamble[sessionTokenBytes] {
					case 'P':
						s.Write([]byte("OK"))
					case 'B':
						if !allowBench {
							return
						}
						buf := make([]byte, 256*1024)
						for i := 0; i < 128; i++ {
							if _, err := s.Write(buf); err != nil {
								return
							}
						}
					case 'T': // Tunnel stream to targetTCP
						if targetTCP == "" {
							return
						}
						dst, err := net.DialTimeout("tcp", targetTCP, 3*time.Second)
						if err != nil {
							return
						}
						defer dst.Close()
						done := make(chan struct{}, 2)
						go func() { io.Copy(dst, s); done <- struct{}{} }()
						go func() { io.Copy(s, dst); done <- struct{}{} }()
						<-done
					}
				}(st)
			}
		}(conn)
	}
}

func dialPinnedQUIC(ctx context.Context, addr, pin, localIP string) (quic.Connection, *quic.Transport, error) {
	laddr := &net.UDPAddr{IP: net.IPv4zero, Port: 0}
	if localIP != "" {
		laddr.IP = net.ParseIP(localIP)
	}
	udpConn, err := net.ListenUDP("udp4", laddr)
	if err != nil {
		return nil, nil, err
	}
	tr := &quic.Transport{Conn: udpConn}
	raddr, err := net.ResolveUDPAddr("udp4", addr)
	if err != nil {
		tr.Close()
		udpConn.Close()
		return nil, nil, err
	}
	expectedPin := strings.ToLower(strings.TrimSpace(pin))
	tlsCfg := &tls.Config{
		InsecureSkipVerify: true,
		NextProtos:         []string{alpnProto},
		MinVersion:         tls.VersionTLS13,
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if len(rawCerts) == 0 {
				return errors.New("no peer certificate")
			}
			sum := sha256.Sum256(rawCerts[0])
			got := hex.EncodeToString(sum[:])
			if got != expectedPin {
				return fmt.Errorf("cert pin mismatch: got %s, want %s", got[:12], expectedPin[:12])
			}
			return nil
		},
	}
	qCfg := &quic.Config{
		InitialStreamReceiveWindow:     8 * 1024 * 1024,
		MaxStreamReceiveWindow:         32 * 1024 * 1024,
		InitialConnectionReceiveWindow: 16 * 1024 * 1024,
		MaxConnectionReceiveWindow:     64 * 1024 * 1024,
		InitialPacketSize:              1200,
		DisablePathMTUDiscovery:        true,
		KeepAlivePeriod:                5 * time.Second,
	}
	conn, err := tr.Dial(ctx, raddr, tlsCfg, qCfg)
	if err != nil {
		tr.Close()
		udpConn.Close()
		return nil, nil, err
	}
	return conn, tr, nil
}

// MARK: - Subcommand: serve-screen (runs on remote Mac: starts local HEVC host + QUIC front-end)

func runServeScreen(args []string) {
	fs := flag.NewFlagSet("serve-screen", flag.ExitOnError)
	hevcBin := fs.String("hevc-bin", "/tmp/rex-screen-hevc", "Path to rex-screen-hevc binary")
	fps := fs.Int("fps", 60, "Capture FPS")
	bitrate := fs.Int("bitrate", 35, "Bitrate Mbps")
	display := fs.Int("display", 0, "Display index")
	appFilter := fs.String("app", "", "Optional single app window filter")
	fs.Parse(args)

	if err := checkRemoteAccessPolicy(); err != nil {
		fmt.Printf("HOST_ERROR:%s\n", err.Error())
		os.Exit(2)
	}

	// Clean up any stale ScreenCaptureKit host so we never hit macOS's concurrent SCStream limit
	_ = exec.Command("pkill", "-f", *hevcBin+" host").Run()
	time.Sleep(150 * time.Millisecond)

	hevcArgs := []string{
		"host", "--port", "0", "--bind", "127.0.0.1",
		"--display", fmt.Sprintf("%d", *display),
		"--fps", fmt.Sprintf("%d", *fps),
		"--bitrate", fmt.Sprintf("%d", *bitrate),
		"--handshake-json",
	}
	if *appFilter != "" {
		hevcArgs = append(hevcArgs, "--app", *appFilter)
	}
	token, err := newSessionToken()
	if err != nil {
		fmt.Printf("HOST_ERROR:session token: %v\n", err)
		os.Exit(1)
	}
	cmd := exec.Command(*hevcBin, hevcArgs...)
	sendToken, err := passSessionToken(cmd, token)
	if err != nil {
		fmt.Printf("HOST_ERROR:session token: %v\n", err)
		os.Exit(1)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		fmt.Fprintf(os.Stderr, "pipe err: %v\n", err)
		os.Exit(1)
	}
	cmd.Stderr = cmd.Stdout
	if err := cmd.Start(); err != nil {
		fmt.Fprintf(os.Stderr, "start hevc host err: %v\n", err)
		os.Exit(1)
	}
	if err := sendToken(); err != nil {
		fmt.Printf("HOST_ERROR:passing the session token to the video host: %v\n", err)
		os.Exit(1)
	}
	defer func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	}()

	// Wait for HEVC host handshake JSON to learn its loopback TCP port & dimensions
	var hevcHS struct {
		Port    int  `json:"port"`
		Width   int  `json:"width"`
		Height  int  `json:"height"`
		Control bool `json:"control"`
	}
	sc := bufio.NewScanner(stdout)
	gotHS := false
	var lastErrLine string
	for sc.Scan() {
		line := sc.Text()
		if idx := strings.Index(line, "HANDSHAKE_JSON:"); idx >= 0 {
			raw := strings.TrimSpace(line[idx+len("HANDSHAKE_JSON:"):])
			if err := json.Unmarshal([]byte(raw), &hevcHS); err == nil {
				gotHS = true
				break
			}
		} else if strings.TrimSpace(line) != "" {
			lastErrLine = strings.TrimSpace(line)
		}
	}
	if !gotHS {
		if lastErrLine == "" {
			lastErrLine = "failed to read HEVC host handshake"
		}
		fmt.Printf("HOST_ERROR:%s\n", lastErrLine)
		os.Exit(1)
	}
	go io.Copy(io.Discard, stdout)

	ln, tr, udpConn, qPort, pin, err := startQUICListener(0)
	if err != nil {
		fmt.Fprintf(os.Stderr, "quic listen err: %v\n", err)
		os.Exit(1)
	}
	defer ln.Close()
	defer tr.Close()
	defer udpConn.Close()

	hs := Handshake{
		QUICPort:   qPort,
		TCPPort:    hevcHS.Port,
		Width:      hevcHS.Width,
		Height:     hevcHS.Height,
		Control:    hevcHS.Control,
		CertSHA256: pin,
		Token:      token,
		Candidates: discoverCandidates(),
	}
	b, _ := json.Marshal(hs)
	fmt.Printf("HANDSHAKE_JSON:%s\n", string(b))

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-sigCh
		ln.Close()
	}()

	// Listen for PEER_JSON on stdin to blast simultaneous UDP hole-punch packets through macOS Firewall
	go func() {
		inSc := bufio.NewScanner(os.Stdin)
		for inSc.Scan() {
			line := inSc.Text()
			if idx := strings.Index(line, "PEER_JSON:"); idx >= 0 {
				raw := strings.TrimSpace(line[idx+len("PEER_JSON:"):])
				var peerAddrs []string
				if err := json.Unmarshal([]byte(raw), &peerAddrs); err == nil && len(peerAddrs) > 0 {
					go blastPunch(udpConn, peerAddrs, 20, 40*time.Millisecond)
				}
			}
		}
	}()

	serveQUIC(ln, fmt.Sprintf("127.0.0.1:%d", hevcHS.Port), token, false)
}

// MARK: - Subcommand: screen (runs on local Mac: Rex handshake -> Direct QUIC -> rex-screen-hevc viewer)

func findSiblingBin(name string) string {
	exe, _ := os.Executable()
	exeDir := filepath.Dir(exe)
	candidates := []string{
		filepath.Join(exeDir, name),
		filepath.Join(exeDir, "..", "..", "plugins", "screen", name),
		filepath.Join(exeDir, "..", "..", "..", "plugins", "screen", name),
		filepath.Join(os.Getenv("HOME"), "Developer", "rex-stream", "bazel-bin", "plugins", "screen", name),
		filepath.Join(os.Getenv("HOME"), "Developer", "rex-stream", "bin", name),
		filepath.Join("/tmp", "rex-stream", "bin", name),
	}
	for _, p := range candidates {
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			return p
		}
	}
	return name
}

func runRex(args ...string) (string, error) {
	cmd := exec.Command("rex", args...)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func pickRemoteSession(host, explicit string) []string {
	if explicit != "" {
		return []string{"-s", explicit}
	}
	out, err := runRex("-S", host, "ls", "--json")
	if err != nil {
		return nil
	}
	var parsed struct {
		Sessions []struct {
			ID string `json:"session_id"`
		} `json:"sessions"`
	}
	if json.Unmarshal([]byte(out), &parsed) == nil {
		if len(parsed.Sessions) == 0 {
			// Auto-create a session on freshly booted hosts so `rex cp` and `rex run` always work
			if newOut, err := runRex("-S", host, "new", "rex-stream", "--json"); err == nil {
				var created struct {
					SessionID string `json:"session_id"`
				}
				if json.Unmarshal([]byte(newOut), &created) == nil && created.SessionID != "" {
					return []string{"-s", created.SessionID}
				}
			}
			return nil
		}
		if len(parsed.Sessions) > 1 {
			return []string{"-s", parsed.Sessions[0].ID}
		}
	}
	return nil
}

func isDevTunnelHost(host string) bool {
	low := strings.ToLower(host)
	if strings.Contains(low, "127.0.0.1") || strings.Contains(low, "dev tunnel") || strings.Contains(low, "devtunnel") {
		return true
	}
	out, err := runRex("hosts", "--json")
	if err != nil {
		return false
	}
	var parsed struct {
		Hosts []struct {
			Label     string   `json:"label"`
			Endpoints []string `json:"endpoints"`
		} `json:"hosts"`
	}
	if json.Unmarshal([]byte(out), &parsed) == nil {
		for _, h := range parsed.Hosts {
			if strings.EqualFold(h.Label, host) {
				for _, ep := range h.Endpoints {
					if strings.Contains(ep, "127.0.0.1") {
						return true
					}
				}
			}
		}
	}
	return false
}

func runScreen(args []string) {
	fs := flag.NewFlagSet("screen", flag.ExitOnError)
	sess := fs.String("s", "", "Remote Rex session name or ID")
	fps := fs.Int("fps", 60, "Capture FPS")
	bitrate := fs.Int("bitrate", 35, "Bitrate Mbps")
	display := fs.Int("display", 0, "Display index")
	appFilter := fs.String("app", "", "Optional single app window (App Teleport)")
	nativeWin := fs.Bool("native-window", false, "Open separate native macOS window instead of in-pane Kitty")
	noRelay := fs.Bool("no-relay", false, "QUIC only: fail if direct QUIC is blocked instead of falling back to rex forward")
	noThunderbolt := fs.Bool("no-thunderbolt", false, "Skip Thunderbolt (bridge0) QUIC candidate")
	noLAN := fs.Bool("no-lan", false, "Skip Wi-Fi/LAN (en0) QUIC candidate")
	allowDevTunnelRelay := fs.Bool("allow-devtunnel-relay", false, "Allow falling back to rex forward over a Dev Tunnel (uses 5 GB/mo quota)")
	maxRelayMB := fs.Float64("max-relay-mb", 0, "Optional relay MB cap")
	tunnelOnly := fs.Bool("tunnel-only", false, "Expose local loopback TCP port and print TUNNEL_READY JSON (for RexScreen.app)")
	fs.Parse(args)

	if fs.NArg() < 1 {
		fmt.Fprintln(os.Stderr, "usage: rex-p2p screen [flags] <host>")
		os.Exit(1)
	}
	host := fs.Arg(0)

	if err := checkRemoteAccessPolicy(); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(2)
	}

	selfBin, _ := os.Executable()
	hevcBin := findSiblingBin("rex-screen-hevc")
	if _, err := os.Stat(hevcBin); err != nil {
		fmt.Fprintf(os.Stderr, "error: rex-screen-hevc not found (%s)\n", hevcBin)
		os.Exit(1)
	}

	sessArgs := pickRemoteSession(host, *sess)
	rexPrefix := append([]string{"-S", host}, sessArgs...)

	fmt.Printf("[1/4] Syncing rex-p2p + rex-screen-hevc to '%s' via Rex...\n", host)
	if out, err := runRex(append(append([]string{"-S", host, "cp"}, sessArgs...), selfBin, ":/tmp/rex-p2p")...); err != nil {
		fmt.Fprintf(os.Stderr, "rex cp rex-p2p failed: %v\n%s\n", err, out)
		os.Exit(1)
	}
	if out, err := runRex(append(append([]string{"-S", host, "cp"}, sessArgs...), hevcBin, ":/tmp/rex-screen-hevc")...); err != nil {
		fmt.Fprintf(os.Stderr, "rex cp rex-screen-hevc failed: %v\n%s\n", err, out)
		os.Exit(1)
	}

	fmt.Printf("[2/4] Starting QUIC + HEVC host & exchanging cert-pinned handshake over Rex...\n")
	remoteCmd := []string{
		"/tmp/rex-p2p", "serve-screen",
		"--hevc-bin", "/tmp/rex-screen-hevc",
		"--display", fmt.Sprintf("%d", *display),
		"--fps", fmt.Sprintf("%d", *fps),
		"--bitrate", fmt.Sprintf("%d", *bitrate),
	}
	if *appFilter != "" {
		remoteCmd = append(remoteCmd, "--app", *appFilter)
	}
	runArgs := append([]string{"-S", host, "run"}, sessArgs...)
	runArgs = append(runArgs, "--label", "rex-p2p-screen-host", "--focus=false", "--json", "--")
	runArgs = append(runArgs, remoteCmd...)
	out, err := runRex(runArgs...)
	if err != nil {
		fmt.Fprintf(os.Stderr, "remote host start failed: %v\n%s\n", err, out)
		os.Exit(1)
	}
	var runResp struct {
		BlockIDs []string `json:"block_ids"`
	}
	if err := json.Unmarshal([]byte(out), &runResp); err != nil || len(runResp.BlockIDs) == 0 {
		fmt.Fprintf(os.Stderr, "bad rex run json: %s\n", out)
		os.Exit(1)
	}
	blockID := runResp.BlockIDs[0]
	cleanupRemote := func() {
		closeArgs := append([]string{"-S", host, "block", "close"}, sessArgs...)
		closeArgs = append(closeArgs, blockID)
		_, _ = runRex(closeArgs...)
	}
	defer cleanupRemote()
	_ = rexPrefix

	// Poll remote block for HANDSHAKE_JSON
	var hs Handshake
	gotHS := false
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		capArgs := append([]string{"-S", host, "capture"}, sessArgs...)
		capArgs = append(capArgs, "-b", blockID, "--trim", "--unwrap")
		capOut, _ := runRex(capArgs...)
		for _, line := range strings.Split(capOut, "\n") {
			if idx := strings.Index(line, "HOST_ERROR:"); idx >= 0 {
				fmt.Fprintf(os.Stderr, "%s\n", strings.TrimSpace(line[idx+len("HOST_ERROR:"):]))
				os.Exit(1)
			}
			if idx := strings.Index(line, "HANDSHAKE_JSON:"); idx >= 0 {
				raw := strings.TrimSpace(line[idx+len("HANDSHAKE_JSON:"):])
				if err := json.Unmarshal([]byte(raw), &hs); err == nil {
					gotHS = true
					break
				}
			}
		}
		if gotHS {
			break
		}
		time.Sleep(250 * time.Millisecond)
	}
	if !gotHS {
		fmt.Fprintln(os.Stderr, "timed out waiting for HANDSHAKE_JSON")
		os.Exit(1)
	}
	if _, err := decodeSessionToken(hs.Token); err != nil {
		fmt.Fprintf(os.Stderr, "remote handshake has no valid session token (%v); update rex-p2p on '%s'\n", err, host)
		os.Exit(1)
	}
	fmt.Printf("      Handshake: %dx%d quic=:%d control=%v pin=%s...\n", hs.Width, hs.Height, hs.QUICPort, hs.Control, hs.CertSHA256[:12])

	fmt.Println("[3/4] Blasting simultaneous UDP hole-punch & racing direct QUIC (TLS 1.3 cert-pinned)...")
	localUDP, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
	if err != nil {
		fmt.Fprintf(os.Stderr, "local udp err: %v\n", err)
		os.Exit(1)
	}
	defer localUDP.Close()
	localUDPPort := localUDP.LocalAddr().(*net.UDPAddr).Port

	// Also open a bridge0-bound UDP socket for Thunderbolt (macOS routes 169.254/16 out en3 unless bound to bridge0)
	var tbUDP *net.UDPConn
	var tbPort int
	if myTB := localBridge0IP(); myTB != "" {
		if c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP(myTB), Port: 0}); err == nil {
			tbUDP = c
			defer tbUDP.Close()
			tbPort = c.LocalAddr().(*net.UDPAddr).Port
		}
	}

	var myAddrs []string
	for _, c := range discoverCandidates() {
		if c.Kind == "thunderbolt" && tbPort > 0 {
			myAddrs = append(myAddrs, fmt.Sprintf("%s:%d", c.IP, tbPort))
		} else {
			myAddrs = append(myAddrs, fmt.Sprintf("%s:%d", c.IP, localUDPPort))
		}
	}
	peerJSON, _ := json.Marshal(myAddrs)
	sendArgs := append([]string{"-S", host, "send"}, sessArgs...)
	sendArgs = append(sendArgs, "-b", blockID, fmt.Sprintf("PEER_JSON:%s", string(peerJSON)))
	_, _ = runRex(sendArgs...)
	enterArgs := append([]string{"-S", host, "send-key"}, sessArgs...)
	enterArgs = append(enterArgs, "-b", blockID, "enter")
	_, _ = runRex(enterArgs...)

	var targetAddrs []string
	var tbTargetAddrs []string
	for _, c := range hs.Candidates {
		a := fmt.Sprintf("%s:%d", c.IP, hs.QUICPort)
		if c.Kind == "thunderbolt" {
			tbTargetAddrs = append(tbTargetAddrs, a)
		} else {
			targetAddrs = append(targetAddrs, a)
		}
	}
	if tbUDP != nil && len(tbTargetAddrs) > 0 {
		go blastPunch(tbUDP, tbTargetAddrs, 8, 35*time.Millisecond)
	}
	blastPunch(localUDP, targetAddrs, 8, 35*time.Millisecond)

	qTr := &quic.Transport{Conn: localUDP}
	var tbTr *quic.Transport
	if tbUDP != nil {
		tbTr = &quic.Transport{Conn: tbUDP}
	}
	expectedPin := strings.ToLower(strings.TrimSpace(hs.CertSHA256))
	qTLS := &tls.Config{
		InsecureSkipVerify: true,
		NextProtos:         []string{alpnProto},
		MinVersion:         tls.VersionTLS13,
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if len(rawCerts) == 0 {
				return errors.New("no peer cert")
			}
			sum := sha256.Sum256(rawCerts[0])
			if hex.EncodeToString(sum[:]) != expectedPin {
				return errors.New("cert pin mismatch")
			}
			return nil
		},
	}
	qDialCfg := &quic.Config{
		InitialStreamReceiveWindow:     8 * 1024 * 1024,
		MaxStreamReceiveWindow:         32 * 1024 * 1024,
		InitialConnectionReceiveWindow: 16 * 1024 * 1024,
		MaxConnectionReceiveWindow:     64 * 1024 * 1024,
		InitialPacketSize:              1200,
		DisablePathMTUDiscovery:        true,
		KeepAlivePeriod:                5 * time.Second,
	}

	var qConn quic.Connection
	var winTr *quic.Transport
	var winKind string
	var winMs float64
	for _, c := range hs.Candidates {
		if (*noThunderbolt && c.Kind == "thunderbolt") || (*noLAN && c.Kind == "lan") {
			fmt.Printf("      [SKIP] %-11s %s (disabled in settings)\n", c.Kind, c.IP)
			continue
		}
		addr := fmt.Sprintf("%s:%d", c.IP, hs.QUICPort)
		raddr, err := net.ResolveUDPAddr("udp4", addr)
		if err != nil {
			continue
		}
		useTr := qTr
		if c.Kind == "thunderbolt" && tbTr != nil {
			useTr = tbTr
		}
		ctx, cancel := context.WithTimeout(context.Background(), 1200*time.Millisecond)
		t0 := time.Now()
		conn, err := useTr.Dial(ctx, raddr, qTLS, qDialCfg)
		cancel()
		if err == nil {
			ms := float64(time.Since(t0).Microseconds()) / 1000.0
			fmt.Printf("      [HIT]  %-11s %s -> QUIC TLS 1.3 in %.1f ms\n", c.Kind, addr, ms)
			qConn, winTr, winKind, winMs = conn, useTr, strings.ToUpper(c.Kind), ms
			break
		}
		fmt.Printf("      [MISS] %-11s %s (%v)\n", c.Kind, addr, err)
	}

	var localPort int
	var transportLabel string
	var usedRelay bool
	var fwdCmd *exec.Cmd

	if qConn != nil {
		if winTr != qTr {
			qTr.Close()
		}
		if tbTr != nil && winTr != tbTr {
			tbTr.Close()
		}
		defer winTr.Close()
		defer qConn.CloseWithError(0, "done")
		tcpLn, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			fmt.Fprintf(os.Stderr, "local listen err: %v\n", err)
			os.Exit(1)
		}
		defer tcpLn.Close()
		localPort = tcpLn.Addr().(*net.TCPAddr).Port
		transportLabel = fmt.Sprintf("%s via QUIC/%s (%.1fms)", host, winKind, winMs)
		fmt.Printf("[4/4] Direct QUIC established via %s (%.1fms) — 0 video bytes through Rex/Dev Tunnel!\n", winKind, winMs)

		go func() {
			for {
				c, err := tcpLn.Accept()
				if err != nil {
					return
				}
				go func(local net.Conn) {
					defer local.Close()
					st, err := qConn.OpenStreamSync(context.Background())
					if err != nil {
						return
					}
					defer st.Close()
					if err := writeStreamPreamble(st, hs.Token, 'T'); err != nil {
						return
					}
					done := make(chan struct{}, 2)
					go func() { io.Copy(st, local); done <- struct{}{} }()
					go func() { io.Copy(local, st); done <- struct{}{} }()
					<-done
				}(c)
			}
		}()
	} else {
		qTr.Close()
		if tbTr != nil {
			tbTr.Close()
		}
		if *noRelay {
			fmt.Fprintln(os.Stderr, "[4/4] Direct QUIC blocked and --no-relay (QUIC-only) is enabled.")
			os.Exit(2)
		}
		if isDevTunnelHost(host) && !*allowDevTunnelRelay {
			fmt.Fprintln(os.Stderr, "[4/4] Direct QUIC blocked — refusing to relay video over Dev Tunnel to protect your 5 GB/mo quota (pass --allow-devtunnel-relay to override).")
			os.Exit(2)
		}
		usedRelay = true
		ln, _ := net.Listen("tcp", "127.0.0.1:0")
		localPort = ln.Addr().(*net.TCPAddr).Port
		ln.Close()
		fmt.Printf("[4/4] Direct QUIC blocked -> falling back to rex forward 127.0.0.1:%d -> 127.0.0.1:%d\n", localPort, hs.TCPPort)
		fArgs := append([]string{"-S", host, "forward", "new"}, sessArgs...)
		fArgs = append(fArgs, "-L", fmt.Sprintf("%d:127.0.0.1:%d", localPort, hs.TCPPort))
		fwdCmd = exec.Command("rex", fArgs...)
		if err := fwdCmd.Start(); err != nil {
			fmt.Fprintf(os.Stderr, "rex forward failed: %v\n", err)
			os.Exit(1)
		}
		defer func() {
			_ = fwdCmd.Process.Kill()
			_ = fwdCmd.Wait()
		}()
		time.Sleep(1200 * time.Millisecond)
		transportLabel = fmt.Sprintf("%s via REX-RELAY", host)
	}

	if *tunnelOnly {
		readyPayload, _ := json.Marshal(map[string]any{
			"local_port": localPort,
			"transport":  transportLabel,
			"width":      hs.Width,
			"height":     hs.Height,
			"control":    hs.Control,
			"relay":      usedRelay,
			"token":      hs.Token,
		})
		fmt.Printf("TUNNEL_READY:%s\n", string(readyPayload))
		sigCh := make(chan os.Signal, 1)
		signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
		<-sigCh
		cleanupRemote()
		return
	}

	sub := "view-kitty"
	if *nativeWin {
		sub = "view"
	}
	viewArgs := []string{sub, fmt.Sprintf("127.0.0.1:%d", localPort), "--transport", transportLabel}
	if usedRelay && *maxRelayMB > 0 {
		viewArgs = append(viewArgs, "--max-mb", fmt.Sprintf("%.1f", *maxRelayMB))
	}
	vCmd := exec.Command(hevcBin, viewArgs...)
	vCmd.Stdin = os.Stdin
	vCmd.Stdout = os.Stdout
	vCmd.Stderr = os.Stderr
	sendToken, err := passSessionToken(vCmd, hs.Token)
	if err != nil {
		fmt.Fprintf(os.Stderr, "session token: %v\n", err)
		os.Exit(1)
	}
	if err := vCmd.Start(); err != nil {
		fmt.Fprintf(os.Stderr, "start viewer: %v\n", err)
		os.Exit(1)
	}
	if err := sendToken(); err != nil {
		fmt.Fprintf(os.Stderr, "passing the session token to the viewer: %v\n", err)
		_ = vCmd.Process.Kill()
	}
	_ = vCmd.Wait()
}

func runServer(args []string) {
	fs := flag.NewFlagSet("server", flag.ExitOnError)
	port := fs.Int("port", 0, "UDP port")
	targetTCP := fs.String("target", "", "Optional local TCP target")
	fs.Parse(args)

	if err := checkRemoteAccessPolicy(); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(2)
	}
	token, err := newSessionToken()
	if err != nil {
		fmt.Fprintf(os.Stderr, "session token err: %v\n", err)
		os.Exit(1)
	}

	ln, tr, udpConn, actualPort, pin, err := startQUICListener(*port)
	if err != nil {
		fmt.Fprintf(os.Stderr, "quic listen err: %v\n", err)
		os.Exit(1)
	}
	defer ln.Close()
	defer tr.Close()
	defer udpConn.Close()

	hs := Handshake{QUICPort: actualPort, CertSHA256: pin, Token: token, Candidates: discoverCandidates()}
	b, _ := json.Marshal(hs)
	fmt.Printf("HANDSHAKE_JSON:%s\n", string(b))
	serveQUIC(ln, *targetTCP, token, true)
}

func runBench(args []string) {
	fs := flag.NewFlagSet("bench", flag.ExitOnError)
	pin := fs.String("pin", "", "Expected server cert SHA-256 hex")
	token := fs.String("token", "", "Session token from the server's handshake")
	localIP := fs.String("local-ip", "", "Optional local IP to bind")
	timeout := fs.Duration("timeout", 3*time.Second, "Connect timeout")
	fs.Parse(args)
	if fs.NArg() < 1 || *pin == "" || *token == "" {
		fmt.Fprintln(os.Stderr, "usage: rex-p2p bench --pin <sha256> --token <hex> [--local-ip IP] <host:port>")
		os.Exit(1)
	}
	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()
	t0 := time.Now()
	conn, tr, err := dialPinnedQUIC(ctx, fs.Arg(0), *pin, *localIP)
	if err != nil {
		fmt.Fprintf(os.Stderr, "ERR: %v\n", err)
		os.Exit(1)
	}
	defer tr.Close()
	defer conn.CloseWithError(0, "done")
	connectMs := float64(time.Since(t0).Microseconds()) / 1000.0

	st, err := conn.OpenStreamSync(ctx)
	if err != nil {
		fmt.Fprintf(os.Stderr, "ERR: %v\n", err)
		os.Exit(1)
	}
	tp := time.Now()
	if err := writeStreamPreamble(st, *token, 'P'); err != nil {
		fmt.Fprintf(os.Stderr, "ERR: %v\n", err)
		os.Exit(1)
	}
	var resp [2]byte
	if _, err := io.ReadFull(st, resp[:]); err != nil || string(resp[:]) != "OK" {
		fmt.Fprintf(os.Stderr, "ERR: server rejected ping (bad token?): %v\n", err)
		os.Exit(1)
	}
	rttMs := float64(time.Since(tp).Microseconds()) / 1000.0
	st.Close()

	st2, err := conn.OpenStreamSync(context.Background())
	if err != nil {
		fmt.Fprintf(os.Stderr, "ERR: %v\n", err)
		os.Exit(1)
	}
	tb := time.Now()
	if err := writeStreamPreamble(st2, *token, 'B'); err != nil {
		fmt.Fprintf(os.Stderr, "ERR: %v\n", err)
		os.Exit(1)
	}
	n, _ := io.Copy(io.Discard, st2)
	dt := time.Since(tb).Seconds()
	mbps := (float64(n) * 8.0 / 1e6) / dt
	fmt.Printf("OK connect=%.2fms rtt=%.2fms bytes=%d throughput=%.1f Mbps (%.2f Gbps)\n", connectMs, rttMs, n, mbps, mbps/1000.0)
}

// MARK: - Subcommands: punch-host & punch-test (UDP simultaneous hole-punching + QUIC on same UDPConn)

func blastPunch(conn *net.UDPConn, addrs []string, count int, interval time.Duration) {
	msg := []byte("REX_PUNCH_V1")
	for i := 0; i < count; i++ {
		for _, a := range addrs {
			if ua, err := net.ResolveUDPAddr("udp4", a); err == nil {
				_, _ = conn.WriteToUDP(msg, ua)
			}
		}
		time.Sleep(interval)
	}
}

func runPunchHost(args []string) {
	udpConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
	if err != nil {
		fmt.Fprintf(os.Stderr, "udp listen err: %v\n", err)
		os.Exit(1)
	}
	defer udpConn.Close()

	if err := checkRemoteAccessPolicy(); err != nil {
		fmt.Printf("HOST_ERROR:%s\n", err.Error())
		os.Exit(2)
	}
	token, err := newSessionToken()
	if err != nil {
		fmt.Printf("HOST_ERROR:session token: %v\n", err)
		os.Exit(1)
	}

	stunAddr := querySTUN(udpConn, "stun.cloudflare.com:3478")
	cert, pin, err := generateEphemeralCert()
	if err != nil {
		fmt.Fprintf(os.Stderr, "cert err: %v\n", err)
		os.Exit(1)
	}
	actualPort := udpConn.LocalAddr().(*net.UDPAddr).Port
	hs := Handshake{
		QUICPort:   actualPort,
		CertSHA256: pin,
		Token:      token,
		STUNAddr:   stunAddr,
		Candidates: discoverCandidates(),
	}
	b, _ := json.Marshal(hs)
	fmt.Printf("HANDSHAKE_JSON:%s\n", string(b))

	tr := &quic.Transport{Conn: udpConn}
	defer tr.Close()
	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{alpnProto},
		MinVersion:   tls.VersionTLS13,
	}
	ln, err := tr.Listen(tlsCfg, &quic.Config{KeepAlivePeriod: 5 * time.Second})
	if err != nil {
		fmt.Fprintf(os.Stderr, "quic listen err: %v\n", err)
		os.Exit(1)
	}
	defer ln.Close()
	go serveQUIC(ln, "", token, true)

	// Read PEER_JSON:<json array of ip:port strings> on stdin and immediately blast outbound UDP punches!
	sc := bufio.NewScanner(os.Stdin)
	for sc.Scan() {
		line := sc.Text()
		if idx := strings.Index(line, "PEER_JSON:"); idx >= 0 {
			raw := strings.TrimSpace(line[idx+len("PEER_JSON:"):])
			var peerAddrs []string
			if err := json.Unmarshal([]byte(raw), &peerAddrs); err == nil && len(peerAddrs) > 0 {
				fmt.Printf("PUNCHING:%v\n", peerAddrs)
				go blastPunch(udpConn, peerAddrs, 25, 40*time.Millisecond)
			}
		}
	}
	select {}
}

func runPunchTest(args []string) {
	fs := flag.NewFlagSet("punch-test", flag.ExitOnError)
	sess := fs.String("s", "", "Remote Rex session name or ID")
	fs.Parse(args)
	if fs.NArg() < 1 {
		fmt.Fprintln(os.Stderr, "usage: rex-p2p punch-test [-s session] <host>")
		os.Exit(1)
	}
	host := fs.Arg(0)
	if err := checkRemoteAccessPolicy(); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(2)
	}
	selfBin, _ := os.Executable()
	sessArgs := pickRemoteSession(host, *sess)

	// 1. Bind local UDP socket & query STUN BEFORE starting QUIC
	udpConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
	if err != nil {
		fmt.Fprintf(os.Stderr, "local udp err: %v\n", err)
		os.Exit(1)
	}
	defer udpConn.Close()
	localPort := udpConn.LocalAddr().(*net.UDPAddr).Port
	localSTUN := querySTUN(udpConn, "stun.cloudflare.com:3478")
	var myAddrs []string
	for _, c := range discoverCandidates() {
		myAddrs = append(myAddrs, fmt.Sprintf("%s:%d", c.IP, localPort))
	}
	if localSTUN != "" {
		myAddrs = append(myAddrs, localSTUN)
	}
	fmt.Printf("[1/4] Local UDP :%d | STUN=%s | candidates=%v\n", localPort, localSTUN, myAddrs)

	// 2. Sync binary & start punch-host on remote Mac
	fmt.Printf("[2/4] Syncing rex-p2p & starting punch-host on '%s'...\n", host)
	if out, err := runRex(append(append([]string{"-S", host, "cp"}, sessArgs...), selfBin, ":/tmp/rex-p2p")...); err != nil {
		fmt.Fprintf(os.Stderr, "rex cp failed: %v\n%s\n", err, out)
		os.Exit(1)
	}
	runArgs := append([]string{"-S", host, "run"}, sessArgs...)
	runArgs = append(runArgs, "--label", "rex-p2p-punch-host", "--focus=false", "--json", "--", "/tmp/rex-p2p", "punch-host")
	out, err := runRex(runArgs...)
	if err != nil {
		fmt.Fprintf(os.Stderr, "remote run failed: %v\n%s\n", err, out)
		os.Exit(1)
	}
	var runResp struct {
		BlockIDs []string `json:"block_ids"`
	}
	json.Unmarshal([]byte(out), &runResp)
	blockID := runResp.BlockIDs[0]
	defer func() {
		closeArgs := append([]string{"-S", host, "block", "close"}, sessArgs...)
		closeArgs = append(closeArgs, blockID)
		_, _ = runRex(closeArgs...)
	}()

	var hs Handshake
	gotHS := false
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		capArgs := append([]string{"-S", host, "capture"}, sessArgs...)
		capArgs = append(capArgs, "-b", blockID, "--trim", "--unwrap")
		capOut, _ := runRex(capArgs...)
		for _, line := range strings.Split(capOut, "\n") {
			if idx := strings.Index(line, "HOST_ERROR:"); idx >= 0 {
				fmt.Fprintf(os.Stderr, "%s\n", strings.TrimSpace(line[idx+len("HOST_ERROR:"):]))
				os.Exit(1)
			}
			if idx := strings.Index(line, "HANDSHAKE_JSON:"); idx >= 0 {
				raw := strings.TrimSpace(line[idx+len("HANDSHAKE_JSON:"):])
				if err := json.Unmarshal([]byte(raw), &hs); err == nil {
					gotHS = true
					break
				}
			}
		}
		if gotHS {
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	if !gotHS {
		fmt.Fprintln(os.Stderr, "timed out waiting for HANDSHAKE_JSON")
		os.Exit(1)
	}
	fmt.Printf("      Remote UDP :%d | STUN=%s | candidates=%v\n", hs.QUICPort, hs.STUNAddr, hs.Candidates)

	// 3. Send our candidate list to remote punch-host's stdin via rex send + enter, and simultaneously punch!
	peerJSON, _ := json.Marshal(myAddrs)
	sendArgs := append([]string{"-S", host, "send"}, sessArgs...)
	sendArgs = append(sendArgs, "-b", blockID, fmt.Sprintf("PEER_JSON:%s", string(peerJSON)))
	_, _ = runRex(sendArgs...)
	enterArgs := append([]string{"-S", host, "send-key"}, sessArgs...)
	enterArgs = append(enterArgs, "-b", blockID, "enter")
	_, _ = runRex(enterArgs...)

	type target struct {
		kind string
		addr string
	}
	var targets []target
	for _, c := range hs.Candidates {
		targets = append(targets, target{c.Kind, fmt.Sprintf("%s:%d", c.IP, hs.QUICPort)})
	}
	if hs.STUNAddr != "" {
		targets = append(targets, target{"stun-public", hs.STUNAddr})
	}
	var rawAddrs []string
	for _, t := range targets {
		rawAddrs = append(rawAddrs, t.addr)
	}

	fmt.Printf("[3/4] Blasting simultaneous UDP hole-punch packets to %d candidate(s)...\n", len(targets))
	blastPunch(udpConn, rawAddrs, 8, 40*time.Millisecond)

	// 4. Dial cert-pinned QUIC on the EXACT SAME punched udpConn!
	fmt.Println("[4/4] Dialing cert-pinned Go QUIC on the punched UDP socket...")
	tr := &quic.Transport{Conn: udpConn}
	defer tr.Close()
	expectedPin := strings.ToLower(strings.TrimSpace(hs.CertSHA256))
	tlsCfg := &tls.Config{
		InsecureSkipVerify: true,
		NextProtos:         []string{alpnProto},
		MinVersion:         tls.VersionTLS13,
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if len(rawCerts) == 0 {
				return errors.New("no cert")
			}
			sum := sha256.Sum256(rawCerts[0])
			if hex.EncodeToString(sum[:]) != expectedPin {
				return errors.New("pin mismatch")
			}
			return nil
		},
	}

	for _, t := range targets {
		raddr, err := net.ResolveUDPAddr("udp4", t.addr)
		if err != nil {
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), 1200*time.Millisecond)
		t0 := time.Now()
		conn, err := tr.Dial(ctx, raddr, tlsCfg, &quic.Config{})
		cancel()
		if err != nil {
			fmt.Printf("      [MISS] %-12s %s (%v)\n", t.kind, t.addr, err)
			continue
		}
		ms := float64(time.Since(t0).Microseconds()) / 1000.0
		st, err := conn.OpenStreamSync(context.Background())
		if err != nil {
			conn.CloseWithError(0, "done")
			continue
		}
		tp := time.Now()
		_ = writeStreamPreamble(st, hs.Token, 'P')
		var resp [2]byte
		io.ReadFull(st, resp[:])
		rtt := float64(time.Since(tp).Microseconds()) / 1000.0
		st.Close()

		st2, err := conn.OpenStreamSync(context.Background())
		if err != nil {
			conn.CloseWithError(0, "done")
			continue
		}
		tb := time.Now()
		_ = writeStreamPreamble(st2, hs.Token, 'B')
		n, _ := io.Copy(io.Discard, st2)
		mbps := (float64(n) * 8.0 / 1e6) / time.Since(tb).Seconds()
		conn.CloseWithError(0, "done")
		fmt.Printf("      [PUNCHED!] %-12s %s -> connect=%.1fms rtt=%.2fms throughput=%.1f Mbps\n", t.kind, t.addr, ms, rtt, mbps)
	}
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: rex-p2p <screen|serve-screen|server|bench|punch-host|punch-test> [flags]")
		os.Exit(1)
	}
	switch os.Args[1] {
	case "screen":
		runScreen(os.Args[2:])
	case "serve-screen":
		runServeScreen(os.Args[2:])
	case "server":
		runServer(os.Args[2:])
	case "bench":
		runBench(os.Args[2:])
	case "punch-host":
		runPunchHost(os.Args[2:])
	case "punch-test":
		runPunchTest(os.Args[2:])
	default:
		fmt.Fprintf(os.Stderr, "unknown command: %s\n", os.Args[1])
		os.Exit(1)
	}
}
