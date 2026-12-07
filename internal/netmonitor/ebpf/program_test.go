package ebpf

import (
	"bytes"
	"net"
	"testing"

	"github.com/cilium/ebpf"
)

// Ensures map size overrides are applied at load time.
func TestLoadConnectProgram_MapOverrides(t *testing.T) {
	resetOverrides()
	SetMapSizeOverrides(10, 9, 11, 8, 12)
	spec, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(bpfObjBytes))
	if err != nil {
		t.Fatalf("load spec: %v", err)
	}
	applyMapOverrides(spec)
	check := func(name string, want uint32) {
		m := spec.Maps[name]
		if m == nil {
			t.Fatalf("%s map missing", name)
		}
		if m.MaxEntries != want {
			t.Fatalf("%s MaxEntries=%d want %d", name, m.MaxEntries, want)
		}
	}
	check("allowlist", 10)
	check("lpm4_allow", 11)
	check("lpm6_allow", 11)
	check("denylist", 9)
	check("lpm4_deny", 8)
	check("lpm6_deny", 8)
	check("default_deny", 12)
}

func TestCIDRPrefixLen(t *testing.T) {
	tests := []struct {
		cidr string
		want uint32
	}{
		{"10.0.0.0/8", 8},
		{"127.0.0.1/32", 32},
		{"0.0.0.0/0", 0},
		{"::ffff:10.0.0.0/120", 24}, // IPv4-mapped: 120 - 96
		{"::ffff:127.0.0.1/128", 32},
		{"::ffff:0:0/96", 0},
		{"2001:db8::/32", 32},
		{"::/0", 0},
	}
	for _, tt := range tests {
		_, ipnet, err := net.ParseCIDR(tt.cidr)
		if err != nil {
			t.Fatalf("parse %s: %v", tt.cidr, err)
		}
		if got := CIDRPrefixLen(ipnet); got != tt.want {
			t.Errorf("CIDRPrefixLen(%s) = %d, want %d", tt.cidr, got, tt.want)
		}
	}

	// A hand-built, unmasked mapped prefix wider than the mapping range must
	// clamp to 0 rather than underflow.
	mapped := &net.IPNet{IP: net.ParseIP("::ffff:0:0"), Mask: net.CIDRMask(80, 128)}
	if got := CIDRPrefixLen(mapped); got != 0 {
		t.Errorf("CIDRPrefixLen(::ffff:0:0/80) = %d, want 0", got)
	}
}
