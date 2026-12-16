# Fail-Closed Seccomp Strict Mutations Design

Issue: canyonroad/agentsh#498

## Intent

Make `sandbox.seccomp.file_monitor` strict mode keep its fail-closed promise. The current guard trusts mutable kernel inputs after the policy check: numeric fds, user-space pathname contents, and the `openat2` `open_how` struct can all change before `SECCOMP_USER_NOTIF_FLAG_CONTINUE` executes the syscall.

This change removes those unsafe exceptions. It does not try to preserve unsafe operations through a more complicated userspace emulation scheme.

## Goals

- Under strict enforcement, never authorize a mutation based on a fd number, an empty-path observation, or an `openat2` flag snapshot.
- Keep `allow_racy_mutations=true` as the explicit compatibility escape hatch.
- Preserve FUSE-managed path handling, audit-only behavior, pseudo-path handling, and the existing read-only `openat` path.
- Cover every fd-number mutation and both `AT_EMPTY_PATH`/`linkat` cases with regression tests.

## Non-goals

- Do not build a new kernel-object-pinning or syscall-emulation mechanism.
- Do not fix the older read-policy pathname race for plain read-only `openat`.
- Do not change generic FUSE, Linux `fsmonitor`, ptrace, policygen, or shim credential code.
- Do not alter read-only syscall handling except where a read-looking `openat2` can turn into a mutation through mutable `open_how` state.

## Anti-goals

- Do not silently downgrade compatibility to an unsafe mode.
- Do not return a misleading success or fallback errno that would make a caller retry through a less-protected path without policy enforcement.
- Do not add a new configuration knob; `allow_racy_mutations` already exists.

## Constraints

- `SECCOMP_USER_NOTIF_FLAG_CONTINUE` resumes the syscall with the original arguments. The kernel later resolves pointer arguments and fd numbers.
- `FileHandler` handles policy after FUSE, pseudo-path, and no-policy early paths. Strict checks belong after those paths, not in front of them.
- emulable `openat` write opens are already denied before AddFD under strict mode; do not use emulation as a reason to re-enable them.
- `allow_racy_mutations=true` must retain the pre-guard behavior for compatibility.
- Tests must be written first and fail against the current implementation.

## Approaches

### A. Fail closed in strict mode (chosen)

Remove the `FileRequest.RaceFree` escape hatch and deny every mutating syscall under strict mode, including fd-number operations and `AT_EMPTY_PATH` forms. Also deny policy-evaluated `openat2` operations, including read-looking ones, because `open_how` can change between the policy check and execution.

This is the smallest coherent security fix. The compatibility cost is explicit: strict seccomp-only mode no longer supports fd-number mutations or `openat2`; operators who require legacy behavior must set `allow_racy_mutations=true` and accept the documented race.

### B. Pin or emulate each operation (rejected)

Duplicate fds and emulate fd-number operations, and make `openat2` resolution supervisor-side. Rejected for this change because the existing AddFD path opens a pathname later and does not bind the checked inode, fd-table races require atomic handling beyond a simple dup, and `openat2` resolve semantics are not safely reproducible with the current design. Kernel-version-specific pinning would add substantial risk and is YAGNI until a caller needs the operations under strict mode.

### C. Revert strict mutation enforcement (rejected)

Removing the guard would preserve compatibility but restores the original false sense of security and leaves issue #481 unaddressed.

## Chosen design

1. Remove `FileRequest.RaceFree`, all handler code that computes it, and `isFdBoundFileOperation`.
2. In `FileHandler.HandleContext`, after the existing FUSE/pseudo/no-policy paths, strict mode denies when the request is `openat2` or is not read-only:
   - `openat2` is treated as unbindable regardless of its sampled flags because `open_how` is mutable.
   - all mutating fd-number and empty-path forms are denied because their operands are not pinned.
3. Preserve the existing `h.enforce && h.strictMutations` gate, so audit-only and `allow_racy_mutations=true` retain legacy behavior.
4. Preserve FUSE early handling and the existing invalid-`openat2` kernel-error paths.
5. Update `docs/seccomp.md` and config comments to describe fd-number, `AT_EMPTY_PATH`, `linkat`, and `openat2` behavior accurately.

## Verification

- New tests fail before the production change and pass afterward.
- Cover direct fd-number mutations (`ftruncate`, `fchmod`, `fchown`, `futimens`, fd xattrs), `openat2` read-looking requests, `AT_EMPTY_PATH`, and dual-path `linkat`.
- Keep FUSE, no-policy, audit-only, read-only `openat`, strict-opt-out, and ordinary path-mutation coverage green.
- Run focused package tests, the broader Go test suite, and Windows/macOS/Linux-arm64 cross-builds.

## Left to the builder

Use the existing test style in `internal/netmonitor/unix/file_handler_test.go` and `file_syscalls_test.go`. Do not expand into generic read-path TOCTOU fixes or FUSE changes. If a test exposes a behavior change outside strict mode, stop and re-evaluate instead of adding a new configuration path.