package main

import "testing"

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
