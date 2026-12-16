package api

import (
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/agentsh/agentsh/internal/netmonitor/ebpf"
	"github.com/agentsh/agentsh/internal/policy"
)

// sample is one (IPv4 or IPv6 address, port) connect decision point.
type sample struct {
	ip   string
	port uint16
}

type emittedMaps struct {
	allowKeys []ebpf.AllowKey
	allowCIDR []ebpf.AllowCIDR
	denyKeys  []ebpf.AllowKey
	denyCIDR  []ebpf.AllowCIDR
	strict    bool
}

func compileTestRules(t *testing.T, rules []policy.NetworkRule) emittedMaps {
	t.Helper()
	pol := &policy.Policy{NetworkRules: rules}
	engine, err := policy.NewEngine(pol, false, true)
	if err != nil {
		t.Fatal(err)
	}
	keys, cidrs, denyKeys, denyCidrs, strict, _, _ := buildAllowedEndpoints(engine, 30*time.Second)
	return emittedMaps{allowKeys: keys, allowCIDR: cidrs, denyKeys: denyKeys, denyCIDR: denyCidrs, strict: strict}
}

// kernelAllows simulates the eBPF program's matching (deny maps first, then
// default_deny requiring an allow match) for a protocol-agnostic TCP query.
func (m emittedMaps) kernelAllows(s sample) bool {
	addr, err := netip.ParseAddr(s.ip)
	if err != nil {
		panic(err)
	}
	family := uint8(10)
	raw := addr.As16()
	if addr.Is4() {
		family = 2
		a4 := addr.As4()
		raw = [16]byte{a4[0], a4[1], a4[2], a4[3]}
	}

	exactMatch := func(keys []ebpf.AllowKey) bool {
		for _, k := range keys {
			if k.Family == family && k.Dport == s.port && k.Addr == raw {
				return true
			}
		}
		return false
	}
	lpmMatch := func(cidrs []ebpf.AllowCIDR) bool {
		for _, c := range cidrs {
			if c.Family != family {
				continue
			}
			if c.Dport != 0 && c.Dport != s.port {
				continue
			}
			if prefixMatches(c.Addr[:], raw[:], c.PrefixLen, family) {
				return true
			}
		}
		return false
	}

	if exactMatch(m.denyKeys) || lpmMatch(m.denyCIDR) {
		return false
	}
	if exactMatch(m.allowKeys) || lpmMatch(m.allowCIDR) {
		return true
	}
	return !m.strict
}

func prefixMatches(netAddr, addr []byte, prefixLen uint32, family uint8) bool {
	nbits := prefixLen
	if nbits > 128 {
		return false
	}
	for i := uint32(0); i < nbits/8; i++ {
		if netAddr[i] != addr[i] {
			return false
		}
	}
	if rem := nbits % 8; rem != 0 {
		mask := byte(0xff << (8 - rem))
		idx := nbits / 8
		if idx >= uint32(len(addr)) {
			return false
		}
		if netAddr[idx]&mask != addr[idx]&mask {
			return false
		}
	}
	return true
}

// firstMatch walks network rules in order like policy.Engine.CheckNetwork and
// returns allow/deny for a CIDR-only rule set (default deny).
func firstMatchCIDR(rules []policy.NetworkRule, s sample) string {
	ip := net.ParseIP(s.ip)
	for _, r := range rules {
		if len(r.Ports) > 0 {
			matchedPort := false
			for _, p := range r.Ports {
				if uint16(p) == s.port {
					matchedPort = true
					break
				}
			}
			if !matchedPort {
				continue
			}
		}
		matched := false
		for _, cidr := range r.CIDRs {
			_, ipnet, err := net.ParseCIDR(cidr)
			if err != nil || ipnet == nil {
				continue
			}
			if ipnet.Contains(ip) {
				matched = true
				break
			}
		}
		if matched {
			return r.Decision
		}
	}
	return "deny"
}

func assertKernelMatchesPolicy(t *testing.T, m emittedMaps, rules []policy.NetworkRule, samples []sample) {
	t.Helper()
	for _, s := range samples {
		want := firstMatchCIDR(rules, s) == "allow"
		if got := m.kernelAllows(s); got != want {
			t.Errorf("connect %s:%d: kernel allows=%v, policy allows=%v", s.ip, s.port, got, want)
		}
	}
}

// Issue #501 example: an earlier allow for one host:port must survive a later
// deny on the whole subnet.
func TestBuildAllowedEndpoints_OrderAllowBeforeDenySubnet(t *testing.T) {
	rules := []policy.NetworkRule{
		{Name: "allow-llm-proxy", CIDRs: []string{"127.0.0.1/32"}, Ports: []int{9480}, Decision: "allow"},
		{Name: "deny-loopback", CIDRs: []string{"127.0.0.0/8"}, Decision: "deny"},
	}
	m := compileTestRules(t, rules)
	samples := []sample{
		{"127.0.0.1", 9480},
		{"127.0.0.1", 80},
		{"127.0.0.2", 9480},
		{"8.8.8.8", 443},
	}
	assertKernelMatchesPolicy(t, m, rules, samples)
	if !m.kernelAllows(samples[0]) {
		t.Fatal("allowed 127.0.0.1:9480 is still blocked by the later /8 deny")
	}
}

// Reverse order: the earlier deny wins and must also block the later allow.
func TestBuildAllowedEndpoints_OrderDenyBeforeAllow(t *testing.T) {
	rules := []policy.NetworkRule{
		{Name: "deny-loopback", CIDRs: []string{"127.0.0.0/8"}, Decision: "deny"},
		{Name: "allow-llm-proxy", CIDRs: []string{"127.0.0.1/32"}, Ports: []int{9480}, Decision: "allow"},
	}
	m := compileTestRules(t, rules)
	samples := []sample{
		{"127.0.0.1", 9480},
		{"127.0.0.2", 9480},
	}
	assertKernelMatchesPolicy(t, m, rules, samples)
}

// An earlier any-port allow covers a later port-specific deny on the same
// prefix: first match wins, so the port stays allowed.
func TestBuildAllowedEndpoints_AllowAnyPortBeforeSpecificDeny(t *testing.T) {
	rules := []policy.NetworkRule{
		{Name: "allow-subnet", CIDRs: []string{"10.0.0.0/8"}, Decision: "allow"},
		{Name: "deny-port", CIDRs: []string{"10.1.0.0/16"}, Ports: []int{443}, Decision: "deny"},
	}
	m := compileTestRules(t, rules)
	samples := []sample{
		{"10.1.2.3", 443},
		{"10.1.2.3", 80},
		{"10.2.0.1", 443},
		{"11.0.0.1", 443},
	}
	assertKernelMatchesPolicy(t, m, rules, samples)
}

// An earlier port-specific deny preempts a later any-port allow only on that
// port; other ports stay allowed. This exercises the deny carve-out entry.
func TestBuildAllowedEndpoints_DenySpecificPortPreemptsAnyPortAllow(t *testing.T) {
	rules := []policy.NetworkRule{
		{Name: "deny-https", CIDRs: []string{"10.1.0.0/16"}, Ports: []int{443}, Decision: "deny"},
		{Name: "allow-subnet", CIDRs: []string{"10.0.0.0/8"}, Decision: "allow"},
	}
	m := compileTestRules(t, rules)
	samples := []sample{
		{"10.1.2.3", 443},
		{"10.1.2.3", 80},
		{"10.2.0.1", 443},
		{"10.2.0.1", 80},
		{"11.0.0.1", 443},
	}
	assertKernelMatchesPolicy(t, m, rules, samples)
}

func TestBuildAllowedEndpoints_OrderIPv6(t *testing.T) {
	rules := []policy.NetworkRule{
		{Name: "allow-host", CIDRs: []string{"2001:db8::1/128"}, Ports: []int{443}, Decision: "allow"},
		{Name: "deny-prefix", CIDRs: []string{"2001:db8::/32"}, Decision: "deny"},
	}
	m := compileTestRules(t, rules)
	samples := []sample{
		{"2001:db8::1", 443},
		{"2001:db8::1", 80},
		{"2001:db8::2", 443},
		{"2606:4700::1", 443},
	}
	assertKernelMatchesPolicy(t, m, rules, samples)
	if !m.kernelAllows(samples[0]) {
		t.Fatal("allowed 2001:db8::1:443 is still blocked by the later /32 deny")
	}
}

func TestBuildAllowedEndpoints_DenyOnlyPolicyStaysStrict(t *testing.T) {
	rules := []policy.NetworkRule{
		{Name: "deny-subnet", CIDRs: []string{"10.0.0.0/8"}, Decision: "deny"},
	}
	m := compileTestRules(t, rules)
	if !m.strict {
		t.Fatal("deny-only policy must keep default-deny strict")
	}
	assertKernelMatchesPolicy(t, m, rules, []sample{
		{"10.1.2.3", 443},
		{"8.8.8.8", 443},
	})
}

func TestBuildAllowedEndpoints_OrderResolvedDomainBeforeDeny(t *testing.T) {
	t.Cleanup(func() { resolveDomainWithTTL = resolveDomainTTL })
	resolveDomainWithTTL = func(_ string, _ time.Duration) ([]net.IP, time.Duration) {
		return []net.IP{net.ParseIP("1.2.3.4")}, 30 * time.Second
	}
	rules := []policy.NetworkRule{
		{Name: "allow-host", Domains: []string{"a.example.com"}, Ports: []int{443}, Decision: "allow"},
		{Name: "deny-subnet", CIDRs: []string{"1.2.3.0/24"}, Decision: "deny"},
	}
	m := compileTestRules(t, rules)
	if len(m.allowKeys) == 0 {
		t.Fatal("resolved domain should still emit an exact allow key")
	}
	found := false
	for _, k := range m.allowKeys {
		if k.Family == 2 && k.Dport == 443 && k.Addr == [16]byte{1, 2, 3, 4} {
			found = true
		}
	}
	if !found {
		t.Fatalf("exact allow key for 1.2.3.4:443 missing: %+v", m.allowKeys)
	}
	if !m.kernelAllows(sample{"1.2.3.4", 443}) {
		t.Fatal("allowed domain host:443 is blocked by the later /24 deny")
	}
	if m.kernelAllows(sample{"1.2.3.4", 443}) != true ||
		m.kernelAllows(sample{"1.2.3.4", 80}) != false ||
		m.kernelAllows(sample{"1.2.3.5", 443}) != false {
		t.Fatal("kernel decisions for the resolved domain rule disagree with first-match policy")
	}
}

func TestBuildAllowedEndpoints_OrderMixedReference(t *testing.T) {
	rules := []policy.NetworkRule{
		{Name: "r1", CIDRs: []string{"10.0.0.0/8"}, Ports: []int{443, 8443}, Decision: "allow"},
		{Name: "r2", CIDRs: []string{"10.1.0.0/16"}, Decision: "deny"},
		{Name: "r3", CIDRs: []string{"10.2.0.0/16"}, Ports: []int{443}, Decision: "allow"},
		{Name: "r4", CIDRs: []string{"192.168.0.0/16"}, Decision: "allow"},
		{Name: "r5", CIDRs: []string{"192.168.1.0/24"}, Ports: []int{80}, Decision: "deny"},
		{Name: "r6", CIDRs: []string{"172.16.0.0/12"}, Ports: []int{53}, Decision: "deny"},
	}
	m := compileTestRules(t, rules)
	var samples []sample
	for _, ip := range []string{
		"10.0.0.1", "10.1.0.1", "10.1.255.255", "10.2.0.1", "10.3.0.1",
		"192.168.1.1", "192.168.2.1", "172.16.0.1", "172.31.255.255", "8.8.8.8",
	} {
		for _, port := range []uint16{53, 80, 443, 8443, 9999} {
			samples = append(samples, sample{ip, port})
		}
	}
	assertKernelMatchesPolicy(t, m, rules, samples)
}
