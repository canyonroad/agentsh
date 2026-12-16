# Ordered eBPF Network Rules Design

Issue: canyonroad/agentsh#501

## Intent

Make eBPF network enforcement agree with the policy engine for rule order. The
policy engine evaluates `network_rules` in order and the first matching rule
wins; the eBPF program splits rules into allow and deny maps and checks deny
first, so an earlier allow rule cannot override a later deny rule. A policy
that says "allow X:9480, deny X's subnet" is enforced as "deny the subnet",
silently blocking traffic the policy allows.

## Goals

- Kernel decision equals the policy engine's first-match decision for the
  address/port patterns the eBPF maps can express (CIDR prefixes, resolved
  literal domains, specific ports, any-port).
- Keep the existing eBPF program and map ABI (`connect_bpfel.o` unchanged);
  the fix is userspace compilation of rules into the existing maps.
- Keep the current behavior for policies with wildcard-domain allow rules
  (default-deny already disabled there).
- Add regression tests that fail on the current compiler.

## Non-goals

- No new BPF program or map layout; no object rebuild.
- No change to protocol handling (rules are protocol-agnostic today).
- No change to FUSE, ptrace, or declared-service enforcement.
- No change to how domains are resolved or refreshed (TTL handling unchanged).

## Approaches

### A. Normalize rule order in userspace into the existing maps (chosen)

The kernel's effective decision with default-deny on is
`allowed = A \ D` where `A` is the union of allow-map matches and `D` the
union of deny-map matches (deny is checked first). Any first-match policy
over prefix × port rectangles can be written in this form:

1. Collect the distinct specific ports mentioned by any compiled rule. The
   port space partitions into those specific ports plus one "other ports"
   atom.
2. For each port atom, walk rules in order and compute the set of addresses
   whose first matching rule is `allow`. Address sets are unions of CIDR
   prefixes; use interval arithmetic (inclusive ranges over the IPv4/IPv6
   integer space) with union/difference and minimal prefix decomposition.
3. Emit:
   - allow entries for each specific port's allowed set, with that port;
   - allow entries for the "other ports" allowed set with `dport = 0`
     (any-port LPM entry);
   - deny entries for `allowedAny \ allowed[p]` with port `p`, so an
     any-port allow entry that over-permits port `p` is carved back.
   Default-deny handles everything not allowed, so no other deny entries
   are needed.

Properties: at a specific port `p` the kernel computes
`(allowedAny ∪ allowed[p]) \ (allowedAny \ allowed[p]) = allowed[p]`; at
other ports the any-port allow entry alone applies. Deny-first ordering is
exactly what makes the carve-out work.

The previous always-allow loopback injection was an exact-map key with
`dport = 0`, which the kernel never matches (hash lookups use the actual
destination port; only the LPM path has an any-port fallback). It is dropped;
policies allow loopback via explicit rules (the default policies do).

### B. Ordered rule array in the BPF program (rejected)

Storing rules in a single ordered map and looping in the kernel would need a
new BPF program and rebuilt `.o` objects, a bounded loop with verifier risk,
and a per-cgroup rule layout that scales with session count. Rejected as
larger risk for the same result.

### C. Detect overlaps and reject or warn (rejected)

Rejecting overlapping rules fails session setup and disables eBPF enforcement
(fail-open when not required); warning keeps silently blocking allowed
traffic. Both leave the bug in place.

## Chosen design

- New prefix-set arithmetic over IPv4 (32-bit) and IPv6 (128-bit) interval
  space using `math/big` for endpoint math: union, difference, and minimal
  prefix decomposition.
- `buildAllowedEndpoints` compiles ordered rule structs (decision, prefix
  sets per family, port set or any-port) after resolving domains as today.
- When `canDefaultDeny` is true (no wildcard allow domains, every allow domain
  resolved), emit entries via the port-atom normalization above and return
  `strict = true`. Entry shape: a full-length prefix (`/32` IPv4, `/128`
  IPv6) with a specific port is emitted as an exact `AllowKey`/deny key (as
  before, preserving existing receivers); everything else (partial prefixes,
  any-port) is emitted as an `AllowCIDR` entry in the LPM maps.
- When `canDefaultDeny` is false, keep the legacy expansion (all allow rules
  to allow maps, all deny rules to deny maps) and `strict = false`, matching
  today's behavior for wildcard domains.
- `cgroups.go`: drop the `len(ep)==0 && len(cidrs)==0` override that forced
  `strict=false`; `canDefaultDeny` already captures unresolved allow domains,
  and a deny-only or rule-less policy must still default-deny like the policy
  engine. `EnforceWithoutDNS` semantics are unchanged from before (the flag
  did not affect `canDefaultDeny`).
- `ttlHint` and `hasDomains` keep their current meaning.

## Verification

- New tests fail on `main`: issue #501 example (allow host before deny
  subnet), reverse order, allow-before-deny overlap, deny-preempts-allow per
  port (carve-out), any-port deny plus specific allow, IPv6, domain entries
  still emitted as exact keys.
- A reference-simulation test classifies sample addresses/ports with the
  emitted entries under the kernel's deny-first + default-deny semantics and
  compares against a first-match walk of the policy rules.
- Existing eBPF allow tests, `internal/netmonitor/ebpf` tests, and the full
  suite stay green.
