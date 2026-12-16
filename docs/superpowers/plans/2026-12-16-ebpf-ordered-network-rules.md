# Ordered eBPF Network Rules Implementation Plan

**Goal:** Make eBPF network enforcement match the policy engine's first-match rule order by normalizing ordered rules into the existing allow/deny maps, without changing the BPF object.

**Spec:** `docs/superpowers/specs/2026-12-16-ebpf-ordered-network-rules-design.md`

## Global Constraints

- Do not change `internal/netmonitor/ebpf/connect.bpf.c` or the `.o` objects.
- Keep `buildAllowedEndpoints`'s signature and return meaning (`out, cidrOut, denyOut, denyCIDRs, strict, hasDomains, ttlHint`).
- Keep `strict = false` and legacy expansion when `canDefaultDeny` is false (wildcard allow domains / unresolved allow domain).
- Keep exact-key emission for full-length prefixes with a specific port; everything else uses LPM entries.
- Every behavior change needs a test observed failing before the change.

## Task 1: Prefix-set algebra

Files: `internal/api/ebpf_prefix_set.go`, `internal/api/ebpf_prefix_set_test.go`.

- `ipInterval{lo, hi *big.Int}` inclusive ranges over the family's integer space (32 or 128 bits).
- `prefixSet []ipInterval` sorted, disjoint, coalesced.
- Operations: interval from `netip.Prefix`, `union`, `subtract`, `prefixes(bits)` minimal CIDR decomposition, `equal`.
- Tests: union/subtract cases (issue example 127/8 minus 127.0.0.1/32), prefix round-trip, IPv6 /64 minus /128, empty/full cases.

## Task 2: Ordered rule compilation

Files: `internal/api/ebpf_allow.go`, `internal/api/ebpf_allow_test.go`, `internal/api/cgroups.go`.

1. Resolve literal domains and wildcard flags first (same TTL/`hasDomains`/`canDefaultDeny` rules as today).
2. If `canDefaultDeny`: build ordered rule list (allow/deny, v4/v6 prefix sets, port set or any-port), collect distinct specific ports, compute per-atom allowed sets, emit allow entries per port + any-port and deny carve-outs `allowedAny \ allowed[p]` per specific port. Return `strict = true`.
3. If `!canDefaultDeny`: legacy expansion into allow and deny maps, `strict = false`.
4. Drop the dead exact loopback injection; drop the cgroups `len(ep)==0 && len(cidrs)==0` strict override.
5. Tests: issue #501 example; reverse order; allow-before-deny overlap at any port; deny-before-allow per specific port (carve-out); any-port deny + specific allow; IPv6; resolved domain emitted as exact key; reference simulation comparing emitted maps under kernel semantics against first-match rule walk.

## Task 3: Verify

- `go test ./internal/api/ ./internal/netmonitor/ebpf/ -count=1`
- `go test ./... ` baseline failures only (fsmonitor FUSE test, watchtower goldens).
- `go vet ./internal/api/`, gofmt, and cross builds.
