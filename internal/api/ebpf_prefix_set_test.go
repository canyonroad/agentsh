package api

import (
	"math/big"
	"net/netip"
	"testing"
)

func mustPrefix(t *testing.T, s string) netip.Prefix {
	t.Helper()
	p, err := netip.ParsePrefix(s)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func setFromPrefixes(t *testing.T, bits int, prefixes ...string) prefixSet {
	t.Helper()
	var ivs []ipInterval
	for _, p := range prefixes {
		pfx := mustPrefix(t, p)
		if (bits == 32) != pfx.Addr().Is4() {
			t.Fatalf("prefix %s does not match %d-bit family", p, bits)
		}
		ivs = append(ivs, intervalFromPrefix(pfx))
	}
	return normalizeSet(ivs)
}

func setContains(s prefixSet, ip netip.Addr) bool {
	ip = ip.Unmap()
	var raw []byte
	if ip.Is4() {
		a := ip.As4()
		raw = a[:]
	} else {
		a := ip.As16()
		raw = a[:]
	}
	v := new(big.Int).SetBytes(raw)
	for _, iv := range s {
		if v.Cmp(iv.lo) >= 0 && v.Cmp(iv.hi) <= 0 {
			return true
		}
	}
	return false
}

func TestPrefixSet_RoundTrip(t *testing.T) {
	for _, tc := range []struct {
		bits int
		cidr string
	}{
		{32, "10.1.2.0/24"},
		{32, "127.0.0.1/32"},
		{32, "0.0.0.0/0"},
		{128, "2001:db8::/32"},
		{128, "2001:db8::1/128"},
	} {
		set := setFromPrefixes(t, tc.bits, tc.cidr)
		got := set.prefixes(tc.bits)
		if len(got) != 1 || got[0].String() != mustPrefix(t, tc.cidr).Masked().String() {
			t.Fatalf("round trip %s = %v", tc.cidr, got)
		}
	}
}

func TestPrefixSet_SubtractHostFromPrefix(t *testing.T) {
	set := setFromPrefixes(t, 32, "127.0.0.0/8")
	hole := setFromPrefixes(t, 32, "127.0.0.1/32")
	diff := set.subtract(hole)
	if setContains(diff, netip.MustParseAddr("127.0.0.1")) {
		t.Fatal("subtracted address still present")
	}
	if !setContains(diff, netip.MustParseAddr("127.0.0.2")) || !setContains(diff, netip.MustParseAddr("127.255.255.255")) {
		t.Fatal("remaining addresses dropped")
	}
	// The complement of a host inside a /8 grows one sibling prefix per bit
	// down the path: 24 prefixes.
	if got := len(diff.prefixes(32)); got != 24 {
		t.Fatalf("prefix count = %d, want 24", got)
	}
	total := 0
	for _, p := range diff.prefixes(32) {
		total += 1 << (32 - p.Bits())
	}
	if total != (1<<24)-1 {
		t.Fatalf("covered addresses = %d, want %d", total, (1<<24)-1)
	}
}

func TestPrefixSet_UnionCoalescesAndSubtractDisjoint(t *testing.T) {
	a := setFromPrefixes(t, 32, "10.0.0.0/9")
	b := setFromPrefixes(t, 32, "10.128.0.0/9")
	u := a.union(b)
	got := u.prefixes(32)
	if len(got) != 1 || got[0].String() != "10.0.0.0/8" {
		t.Fatalf("union = %v, want 10.0.0.0/8", got)
	}
	if diff := u.subtract(setFromPrefixes(t, 32, "192.168.0.0/16")); len(diff.prefixes(32)) != 1 {
		t.Fatalf("unrelated subtract changed set: %v", diff.prefixes(32))
	}
}

func TestPrefixSet_IPv6Subtract(t *testing.T) {
	set := setFromPrefixes(t, 128, "2001:db8::/32")
	hole := setFromPrefixes(t, 128, "2001:db8:1::/48")
	diff := set.subtract(hole)
	if setContains(diff, netip.MustParseAddr("2001:db8:1::1")) {
		t.Fatal("subtracted IPv6 range still present")
	}
	if !setContains(diff, netip.MustParseAddr("2001:db8:2::1")) {
		t.Fatal("remaining IPv6 range dropped")
	}
}
