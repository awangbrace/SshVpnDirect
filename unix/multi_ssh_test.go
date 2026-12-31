package main

import (
	"net"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func TestNormalizeCIDRString(t *testing.T) {
	cases := []struct {
		in, want string
		wantErr  bool
	}{
		{"172.16.0.0/12", "172.16.0.0/12", false},
		{" 10.1.2.3 ", "10.1.2.3/32", false},
		{"", "", true},
		{"not-a-cidr", "", true},
		{"172.16.0.0/33", "", true},
	}
	for _, c := range cases {
		got, err := normalizeCIDRString(c.in)
		if (err != nil) != c.wantErr {
			t.Fatalf("normalizeCIDRString(%q) err=%v wantErr=%v", c.in, err, c.wantErr)
		}
		if !c.wantErr && got != c.want {
			t.Fatalf("normalizeCIDRString(%q)=%q want %q", c.in, got, c.want)
		}
	}
}

func TestParseWorkCIDRsSkipsBlankAndComment(t *testing.T) {
	nets, err := parseWorkCIDRs([]string{"172.16.0.0/12", "", "  # comment", "10.0.0.0/8"})
	if err != nil {
		t.Fatal(err)
	}
	if len(nets) != 2 {
		t.Fatalf("got %d nets, want 2", len(nets))
	}
}

func TestMultiSSHIsWorkTarget(t *testing.T) {
	m, err := NewMultiSSH(nil, nil, []string{"172.16.0.0/12", "10.8.0.5"}, []string{"corp.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]bool{
		"172.16.5.5":            true,
		"172.31.255.255":        true,
		"172.32.0.1":            false,
		"10.8.0.5":              true,
		"10.8.0.6":              false,
		"corp.example.com":      true,
		"host.corp.example.com": true,
		"evilcorp.example.com":  false,
		"example.com":           false,
	}
	for host, want := range cases {
		if got := m.IsWorkTarget(host); got != want {
			t.Fatalf("IsWorkTarget(%q)=%v want %v", host, got, want)
		}
	}
}

func TestMultiSSHDialWhenDefaultNil(t *testing.T) {
	m, err := NewMultiSSH(nil, nil, []string{"172.16.0.0/12"}, []string{"corp.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.Dial("tcp", "8.8.8.8:443"); err == nil || !strings.Contains(err.Error(), "主 SSH") {
		t.Fatalf("expected main SSH not ready error, got: %v", err)
	}
}

func TestNewSSHPoolAsyncAndClose(t *testing.T) {
	// Bind and immediately close an ephemeral TCP port so dialOne gets fast ECONNREFUSED.
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()

	cfg := &ssh.ClientConfig{
		User:            "test",
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         500 * time.Millisecond,
	}
	pool := NewSSHPoolAsync(addr, cfg, 0, 2, "主 SSH", func(string, ...any) {}, nil)
	defer pool.Close()

	alive, total := pool.AliveCount()
	if alive != 0 || total != 2 {
		t.Fatalf("AliveCount() = (%d,%d), want (0,2)", alive, total)
	}

	m, err := NewMultiSSH(nil, pool, []string{"172.16.0.0/12"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if a, tot := m.AliveCount(); a != 0 || tot != 2 {
		t.Fatalf("MultiSSH.AliveCount() = (%d,%d), want (0,2)", a, tot)
	}
	// Give background reconnect goroutines a brief moment to exercise retry path under -race
	time.Sleep(50 * time.Millisecond)
	m.Close()
}
