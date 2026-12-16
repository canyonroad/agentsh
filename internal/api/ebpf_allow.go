package api

import (
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/agentsh/agentsh/internal/netmonitor/ebpf"
	"github.com/agentsh/agentsh/internal/policy"
	"github.com/agentsh/agentsh/pkg/types"
)

var (
	resolveDomainWithTTL = resolveDomainTTL
)

// buildAllowedEndpoints converts policy/network rules into ebpf allowlist
// entries and CIDRs, honouring the policy engine's first-match rule order.
// Best-effort: expands rules into concrete IP/port tuples and prefix matches.
// Returns: allow entries, allow cidrs, deny entries, deny cidrs, strict flag, hasDomains flag, ttlHint (min TTL observed, 0 if none).
func buildAllowedEndpoints(p *policy.Engine, maxTTL time.Duration) ([]ebpf.AllowKey, []ebpf.AllowCIDR, []ebpf.AllowKey, []ebpf.AllowCIDR, bool, bool, time.Duration) {
	if p == nil {
		return nil, nil, nil, nil, false, false, 0
	}

	var (
		out            []ebpf.AllowKey
		cidrOut        []ebpf.AllowCIDR
		denyOut        []ebpf.AllowKey
		denyCIDRs      []ebpf.AllowCIDR
		canDefaultDeny = true
		hasDomains     = false
		ttlHint        time.Duration
	)

	// Pre-resolve all literal domains in parallel so the loop below hits the cache.
	rules := p.NetworkRules()
	{
		seen := make(map[string]struct{})
		var domains []string
		for _, r := range rules {
			for _, d := range r.Domains {
				if strings.ContainsAny(d, "*?[") {
					continue
				}
				if _, ok := seen[d]; !ok {
					seen[d] = struct{}{}
					domains = append(domains, d)
				}
			}
		}
		if len(domains) > 1 {
			var wg sync.WaitGroup
			wg.Add(len(domains))
			for _, d := range domains {
				go func(domain string) {
					defer wg.Done()
					resolveDomainWithTTL(domain, maxTTL)
				}(d)
			}
			wg.Wait()
		}
	}

	// Compile rules in policy order.
	var compiled []ebpfNetRule
	for _, r := range rules {
		isAllow := strings.EqualFold(r.Decision, string(types.DecisionAllow))
		isDeny := strings.EqualFold(r.Decision, string(types.DecisionDeny))
		if !isAllow && !isDeny {
			continue
		}

		cr := ebpfNetRule{
			allow:    isAllow,
			allPorts: len(r.Ports) == 0,
			ports:    make(map[uint16]struct{}),
		}
		for _, port := range r.Ports {
			if port == 0 {
				// Kernel LPM entries use dport 0 for "any port".
				cr.allPorts = true
				continue
			}
			cr.ports[uint16(port)] = struct{}{}
		}

		var v4Intervals, v6Intervals []ipInterval
		addPrefix := func(pfx netip.Prefix) {
			if pfx.Addr().Is4() {
				v4Intervals = append(v4Intervals, intervalFromPrefix(pfx))
				return
			}
			v6Intervals = append(v6Intervals, intervalFromPrefix(pfx))
		}

		for _, d := range r.Domains {
			if strings.ContainsAny(d, "*?[") {
				if isAllow {
					canDefaultDeny = false
				}
				hasDomains = true
				continue
			}
			hasDomains = true
			ips, ttl := resolveDomainWithTTL(d, maxTTL)
			if ttlHint == 0 || (ttl > 0 && ttl < ttlHint) {
				ttlHint = ttl
			}
			if len(ips) == 0 && isAllow {
				canDefaultDeny = false
			}
			for _, ip := range ips {
				if ip4 := ip.To4(); ip4 != nil {
					if addr, ok := netip.AddrFromSlice(ip4); ok {
						addPrefix(netip.PrefixFrom(addr, 32))
					}
					continue
				}
				if ip16 := ip.To16(); ip16 != nil {
					if addr, ok := netip.AddrFromSlice(ip16); ok {
						addPrefix(netip.PrefixFrom(addr, 128))
					}
				}
			}
		}

		for _, cidr := range r.CIDRs {
			_, ipnet, err := net.ParseCIDR(cidr)
			if err != nil || ipnet == nil {
				continue
			}
			ones := ebpf.CIDRPrefixLen(ipnet)
			if ip4 := ipnet.IP.To4(); ip4 != nil {
				if addr, ok := netip.AddrFromSlice(ip4); ok {
					addPrefix(netip.PrefixFrom(addr, int(ones)))
				}
				continue
			}
			if ip16 := ipnet.IP.To16(); ip16 != nil {
				if addr, ok := netip.AddrFromSlice(ip16); ok {
					addPrefix(netip.PrefixFrom(addr, int(ones)))
				}
			}
		}

		cr.v4 = normalizeSet(v4Intervals)
		cr.v6 = normalizeSet(v6Intervals)
		if len(cr.v4) == 0 && len(cr.v6) == 0 {
			continue
		}
		if cr.allPorts {
			cr.ports = nil
		}
		compiled = append(compiled, cr)
	}

	// Distinct specific ports mentioned by any compiled rule. Port 0 stands
	// for the "other ports" atom (any-port entries use dport 0).
	portSet := make(map[uint16]struct{})
	for _, r := range compiled {
		for port := range r.ports {
			portSet[port] = struct{}{}
		}
	}
	ports := make([]uint16, 0, len(portSet))
	for port := range portSet {
		ports = append(ports, port)
	}
	sort.Slice(ports, func(i, j int) bool { return ports[i] < ports[j] })

	if canDefaultDeny {
		// The kernel checks deny maps before allow maps and then default
		// deny, so the effective decision is allowed = A \ D. For each port
		// atom compute the first-match allowed address set, emit it as
		// allow entries, and emit a deny carve-out for addresses that the
		// any-port allow entry admits at a port where policy denies them.
		for _, family := range []uint8{2, 10} {
			byPort := computeAllowedByPort(compiled, family, ports)
			if allowedAll := byPort[0]; len(allowedAll) > 0 {
				appendPrefixEntries(family, 0, allowedAll, &out, &cidrOut)
			}
			for _, port := range ports {
				allowed := byPort[port]
				appendPrefixEntries(family, port, allowed, &out, &cidrOut)
				deniedCarveout := byPort[0].subtract(allowed)
				appendPrefixEntries(family, port, deniedCarveout, &denyOut, &denyCIDRs)
			}
		}
	} else {
		// Wildcard-domain policies cannot be compiled to exact rules; keep
		// the legacy expansion with default-deny disabled.
		for _, r := range compiled {
			rulePorts := []uint16{0}
			if !r.allPorts {
				rulePorts = rulePorts[:0]
				for port := range r.ports {
					rulePorts = append(rulePorts, port)
				}
				sort.Slice(rulePorts, func(i, j int) bool { return rulePorts[i] < rulePorts[j] })
			}
			for _, family := range []uint8{2, 10} {
				var set prefixSet
				if family == 2 {
					set = r.v4
				} else {
					set = r.v6
				}
				if len(set) == 0 {
					continue
				}
				for _, port := range rulePorts {
					if r.allow {
						appendPrefixEntries(family, port, set, &out, &cidrOut)
					} else {
						appendPrefixEntries(family, port, set, &denyOut, &denyCIDRs)
					}
				}
			}
		}
	}

	// Deduplicate entries.
	out = dedupAllowKeys(out)
	cidrOut = dedupCIDRs(cidrOut)
	denyOut = dedupAllowKeys(denyOut)
	denyCIDRs = dedupCIDRs(denyCIDRs)

	// Enable default-deny only if coverage is exact; canDefaultDeny is false
	// for wildcard or unresolved allow domains.
	return out, cidrOut, denyOut, denyCIDRs, canDefaultDeny, hasDomains, ttlHint
}

// ebpfNetRule is one compiled network rule in policy order.
type ebpfNetRule struct {
	allow    bool
	v4, v6   prefixSet
	allPorts bool
	ports    map[uint16]struct{} // specific ports; nil when allPorts
}

func (r ebpfNetRule) familySet(family uint8) prefixSet {
	if family == 2 {
		return r.v4
	}
	return r.v6
}

// computeAllowedByPort returns, per port atom (0 = any/other ports, else a
// specific port), the address set whose first matching rule is allow.
func computeAllowedByPort(rules []ebpfNetRule, family uint8, ports []uint16) map[uint16]prefixSet {
	atoms := make([]uint16, 0, len(ports)+1)
	atoms = append(atoms, 0)
	atoms = append(atoms, ports...)
	out := make(map[uint16]prefixSet, len(atoms))
	for _, atom := range atoms {
		var covered, allowed prefixSet
		for _, r := range rules {
			if atom == 0 {
				if !r.allPorts {
					continue
				}
			} else if !r.allPorts {
				if _, ok := r.ports[atom]; !ok {
					continue
				}
			}
			set := r.familySet(family)
			if len(set) == 0 {
				continue
			}
			residual := set.subtract(covered)
			if len(residual) == 0 {
				continue
			}
			if r.allow {
				allowed = allowed.union(residual)
			}
			covered = covered.union(residual)
		}
		out[atom] = allowed
	}
	return out
}

// appendPrefixEntries emits a prefix set as entries at the given port: a
// full-length prefix with a specific port uses the exact hash map, anything
// else (partial prefix or dport 0 any-port) uses the LPM maps.
func appendPrefixEntries(family uint8, port uint16, set prefixSet, keysOut *[]ebpf.AllowKey, cidrsOut *[]ebpf.AllowCIDR) {
	if len(set) == 0 {
		return
	}
	bits := 128
	if family == 2 {
		bits = 32
	}
	for _, pfx := range set.prefixes(bits) {
		addr := pfx.Addr()
		if port != 0 && pfx.Bits() == bits {
			var k ebpf.AllowKey
			k.Family = family
			k.Dport = port
			if family == 2 {
				a := addr.As4()
				copy(k.Addr[:4], a[:])
			} else {
				a := addr.As16()
				copy(k.Addr[:], a[:])
			}
			*keysOut = append(*keysOut, k)
			continue
		}
		var c ebpf.AllowCIDR
		c.Family = family
		c.PrefixLen = uint32(pfx.Bits())
		c.Dport = port
		if family == 2 {
			a := addr.As4()
			copy(c.Addr[:4], a[:])
		} else {
			a := addr.As16()
			copy(c.Addr[:], a[:])
		}
		*cidrsOut = append(*cidrsOut, c)
	}
}

func dedupAllowKeys(in []ebpf.AllowKey) []ebpf.AllowKey {
	seen := make(map[string]struct{}, len(in))
	out := make([]ebpf.AllowKey, 0, len(in))
	for _, k := range in {
		key := fmt.Sprintf("%d-%d-%x", k.Family, k.Dport, k.Addr)
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, k)
	}
	return out
}

func dedupCIDRs(in []ebpf.AllowCIDR) []ebpf.AllowCIDR {
	seen := make(map[string]struct{}, len(in))
	out := make([]ebpf.AllowCIDR, 0, len(in))
	for _, k := range in {
		key := fmt.Sprintf("%d-%d-%d-%x", k.Family, k.PrefixLen, k.Dport, k.Addr)
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, k)
	}
	return out
}
