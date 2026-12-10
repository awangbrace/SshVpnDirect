package main

import "testing"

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
