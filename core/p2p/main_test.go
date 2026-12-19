package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os/exec"
	"strings"
	"testing"
	"time"
)

func TestIsDevTunnelHost(t *testing.T) {
	cases := []struct {
		host string
		want bool
	}{
		{"http://127.0.0.1:59180", true},
		{"Dark Dev Tunnel", true},
		{"my-devtunnel-box", true},
		{"https://saads-mac-pro-rex.tail965f3b.ts.net", false},
		{"ssh://devbox", false},
	}
	for _, tc := range cases {
		if got := isDevTunnelHost(tc.host); got != tc.want {
			t.Errorf("isDevTunnelHost(%q) = %v, want %v", tc.host, got, tc.want)
		}
	}
}

func startTestQUIC(t *testing.T, target string, allowBench bool) (addr, pin, token string) {
	t.Helper()
	ln, tr, udpConn, port, pin, err := startQUICListener(0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close(); tr.Close(); udpConn.Close() })
	token, err = newSessionToken()
	if err != nil {
		t.Fatal(err)
	}
	go serveQUIC(ln, target, token, allowBench)
	return fmt.Sprintf("127.0.0.1:%d", port), pin, token
}

func pingWithToken(t *testing.T, addr, pin, token string, cmd byte) ([]byte, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	conn, tr, err := dialPinnedQUIC(ctx, addr, pin, "")
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	defer conn.CloseWithError(0, "done")
	st, err := conn.OpenStreamSync(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeStreamPreamble(st, token, cmd); err != nil {
		t.Fatal(err)
	}
	_ = st.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 2)
	_, err = io.ReadFull(st, buf)
	return buf, err
}

func TestQUICStreamsRequireSessionToken(t *testing.T) {
	addr, pin, token := startTestQUIC(t, "", false)

	if got, err := pingWithToken(t, addr, pin, token, 'P'); err != nil || string(got) != "OK" {
		t.Fatalf("valid token ping failed: %q, %v", got, err)
	}
	wrong, _ := newSessionToken()
	if got, err := pingWithToken(t, addr, pin, wrong, 'P'); err == nil {
		t.Fatalf("wrong token must be rejected, got %q", got)
	}
	if got, err := pingWithToken(t, addr, pin, token, 'B'); err == nil {
		t.Fatalf("bench stream must be refused when allowBench=false, got %q", got)
	}
}

func TestQUICTunnelRejectsUnauthenticatedClient(t *testing.T) {
	target, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	accepted := make(chan struct{}, 4)
	go func() {
		for {
			c, err := target.Accept()
			if err != nil {
				return
			}
			accepted <- struct{}{}
			c.Write([]byte("HI"))
			c.Close()
		}
	}()
	addr, pin, token := startTestQUIC(t, target.Addr().String(), false)

	wrong, _ := newSessionToken()
	if _, err := pingWithToken(t, addr, pin, wrong, 'T'); err == nil {
		t.Fatal("tunnel with wrong token must fail")
	}
	select {
	case <-accepted:
		t.Fatal("unauthenticated client reached the local target")
	case <-time.After(200 * time.Millisecond):
	}
	if got, err := pingWithToken(t, addr, pin, token, 'T'); err != nil || string(got) != "HI" {
		t.Fatalf("authenticated tunnel failed: %q, %v", got, err)
	}
}

func TestRemoteAccessPolicy(t *testing.T) {
	orig := runPolicyCLI
	t.Cleanup(func() { runPolicyCLI = orig })
	for _, tc := range []struct {
		name    string
		stdout  string
		stderr  string
		code    int
		allowed bool
	}{
		{"nested-allowed", `{"remote_access":{"allowed":true}}`, "", 0, true},
		{"nested-denied", `{"remote_access":{"allowed":false}}`, "", 0, false},
		{"flat-denied", `{"policy":{"allow_remote_access":false},"remote_access":{"allowed":true}}`, "", 0, false},
		{"missing-key", `{"tailscale":{"allowed":true}}`, "", 0, false},
		{"untrusted-store", `{"remote_access":{"allowed":false}}`, "", 1, false},
		{"older-rex", "", "Error: unknown flag: --json\n\nUsage:\n  rex server [command] [flags]\n", 2, true},
		{"rex-missing", "", "", -1, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			runPolicyCLI = func(...string) (string, string, int, error) {
				if tc.code == -1 {
					return "", "", -1, errors.New("exec: \"rex\": executable file not found in $PATH")
				}
				return tc.stdout, tc.stderr, tc.code, nil
			}
			if err := checkRemoteAccessPolicy(); (err == nil) != tc.allowed {
				t.Fatalf("allowed=%v, err=%v", tc.allowed, err)
			}
		})
	}
}

func TestPassSessionTokenUsesExtraFile(t *testing.T) {
	token, _ := newSessionToken()
	cmd := exec.Command("/bin/sh", "-c", `printf '%s|' "$@"; cat <&3`, "sh")
	send, err := passSessionToken(cmd, token)
	if err != nil {
		t.Fatal(err)
	}
	var out strings.Builder
	cmd.Stdout = &out
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	if err := send(); err != nil {
		t.Fatal(err)
	}
	if err := cmd.Wait(); err != nil {
		t.Fatal(err)
	}
	if got := out.String(); got != "--auth-fd|3|"+token+"\n" {
		t.Fatalf("child saw %q", got)
	}
	if strings.Contains(strings.Join(cmd.Args[:len(cmd.Args)-2], " "), token) {
		t.Fatal("the token must not appear in the child's arguments")
	}
	if _, err := passSessionToken(exec.Command("true"), "nothex"); err == nil {
		t.Fatal("an invalid token must be rejected")
	}
}
