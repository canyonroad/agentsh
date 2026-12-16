package api

import (
	"math/big"
	"net/netip"
	"sort"
)

// ipInterval is an inclusive address range over one family's integer space
// (32 bits for IPv4, 128 bits for IPv6).
type ipInterval struct {
	lo, hi *big.Int
}

// prefixSet is a sorted, disjoint, coalesced set of address intervals.
type prefixSet []ipInterval

func cloneInterval(iv ipInterval) ipInterval {
	return ipInterval{lo: new(big.Int).Set(iv.lo), hi: new(big.Int).Set(iv.hi)}
}

// intervalFromPrefix converts a masked CIDR prefix to an inclusive range.
func intervalFromPrefix(p netip.Prefix) ipInterval {
	p = p.Masked()
	bits := 128
	var raw []byte
	if p.Addr().Is4() {
		bits = 32
		a := p.Addr().As4()
		raw = a[:]
	} else {
		a := p.Addr().As16()
		raw = a[:]
	}
	start := new(big.Int).SetBytes(raw)
	hostBits := bits - p.Bits()
	if hostBits <= 0 {
		return ipInterval{lo: start, hi: new(big.Int).Set(start)}
	}
	size := new(big.Int).Lsh(big.NewInt(1), uint(hostBits))
	end := new(big.Int).Add(start, size)
	end.Sub(end, big.NewInt(1))
	return ipInterval{lo: start, hi: end}
}

// prefixesFromInterval decomposes an interval into the minimal set of CIDR
// prefixes covering exactly that range.
func prefixesFromInterval(iv ipInterval, bits int) []netip.Prefix {
	var out []netip.Prefix
	one := big.NewInt(1)
	lo := new(big.Int).Set(iv.lo)
	for lo.Cmp(iv.hi) <= 0 {
		block := bits
		if lo.Sign() != 0 {
			if tz := int(lo.TrailingZeroBits()); tz < block {
				block = tz
			}
		}
		remaining := new(big.Int).Sub(iv.hi, lo)
		remaining.Add(remaining, one)
		if bl := remaining.BitLen() - 1; bl < block {
			block = bl
		}
		if block < 0 {
			block = 0
		}
		size := new(big.Int).Lsh(one, uint(block))
		buf := make([]byte, bits/8)
		new(big.Int).Set(lo).FillBytes(buf)
		addr, ok := netip.AddrFromSlice(buf)
		if !ok {
			panic("invalid address bytes")
		}
		out = append(out, netip.PrefixFrom(addr, bits-block))
		lo.Add(lo, size)
	}
	return out
}

// normalizeSet sorts, coalesces and clones intervals so callers never share
// big.Int values.
func normalizeSet(in []ipInterval) prefixSet {
	if len(in) == 0 {
		return nil
	}
	cloned := make([]ipInterval, len(in))
	for i, iv := range in {
		cloned[i] = cloneInterval(iv)
	}
	sort.Slice(cloned, func(i, j int) bool {
		return cloned[i].lo.Cmp(cloned[j].lo) < 0
	})
	out := make(prefixSet, 0, len(cloned))
	one := big.NewInt(1)
	for _, iv := range cloned {
		if len(out) == 0 {
			out = append(out, iv)
			continue
		}
		last := out[len(out)-1]
		nextLo := new(big.Int).Add(last.hi, one)
		if iv.lo.Cmp(nextLo) <= 0 {
			if iv.hi.Cmp(last.hi) > 0 {
				last.hi = new(big.Int).Set(iv.hi)
				out[len(out)-1] = last
			}
		} else {
			out = append(out, iv)
		}
	}
	return out
}

// union returns the merged set of both sets.
func (s prefixSet) union(other prefixSet) prefixSet {
	combined := make([]ipInterval, 0, len(s)+len(other))
	combined = append(combined, s...)
	combined = append(combined, other...)
	return normalizeSet(combined)
}

// subtract returns the part of s not covered by other.
func (s prefixSet) subtract(other prefixSet) prefixSet {
	if len(s) == 0 || len(other) == 0 {
		return normalizeSet(s)
	}
	one := big.NewInt(1)
	var out []ipInterval
	j := 0
	for _, iv := range s {
		lo := new(big.Int).Set(iv.lo)
		hi := new(big.Int).Set(iv.hi)
		k := j
		for k < len(other) && other[k].lo.Cmp(hi) <= 0 {
			o := other[k]
			if o.hi.Cmp(lo) < 0 {
				k++
				continue
			}
			if o.lo.Cmp(lo) > 0 {
				out = append(out, ipInterval{
					lo: new(big.Int).Set(lo),
					hi: new(big.Int).Sub(o.lo, one),
				})
			}
			if o.hi.Cmp(hi) >= 0 {
				lo = nil
				break
			}
			lo = new(big.Int).Add(o.hi, one)
			k++
		}
		if lo != nil && lo.Cmp(hi) <= 0 {
			out = append(out, ipInterval{lo: lo, hi: hi})
		}
		j = k
	}
	return normalizeSet(out)
}

// prefixes returns the minimal CIDR decomposition of the set.
func (s prefixSet) prefixes(bits int) []netip.Prefix {
	var out []netip.Prefix
	for _, iv := range s {
		out = append(out, prefixesFromInterval(iv, bits)...)
	}
	return out
}
