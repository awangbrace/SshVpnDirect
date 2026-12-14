package main

import "testing"

func TestDirectHostsForceDirect(t *testing.T) {
	r := NewChinaIPRouter(0)
	r.SetDirectHosts([]string{"120.26.116.164", "office.example.com", "10.9.0.0/16", "120.26.116.164"})
	cases := []struct {
		host string
		want bool
	}{
		{"120.26.116.164", true},
		{"office.example.com", true},
		{"x.office.example.com", true},
		{"10.9.1.2", true},
		{"8.8.8.8", false},
	}
	for _, c := range cases {
		got, _ := r.ResolveRoute(c.host, false, false)
		if got != c.want {
			t.Fatalf("%s: got %v want %v", c.host, got, c.want)
		}
	}
}

func TestNormalizeDirectHosts(t *testing.T) {
	got := normalizeDirectHosts([]string{" 120.26.116.164 ", "", "120.26.116.164", "a.example.com"})
	if len(got) != 2 || got[0] != "120.26.116.164" || got[1] != "a.example.com" {
		t.Fatalf("unexpected: %#v", got)
	}
}
