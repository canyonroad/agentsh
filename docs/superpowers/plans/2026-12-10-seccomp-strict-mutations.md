# Fail-Closed Seccomp Strict Mutations Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Make strict seccomp mutation enforcement fail closed for fd-number operations, mutable empty-path/`linkat` cases, and `openat2`, without changing FUSE, audit-only, no-policy, or explicit `allow_racy_mutations=true` behavior.

**Architecture:** Delete the `FileRequest.RaceFree` escape hatch and make the existing strict check in `FileHandler.HandleContext` reject any mutating syscall plus all policy-evaluated `openat2` requests. Remove the old fd-bound classifier that incorrectly marked mutable kernel inputs as safe.

**Tech Stack:** Go, Linux seccomp user notification, `golang.org/x/sys/unix`, `github.com/seccomp/libseccomp-golang`, Go tests.

**Spec:** `docs/superpowers/specs/2026-12-10-seccomp-strict-mutations-design.md`

## Global Constraints

- Work in `/home/eran/work/agentsh/.worktrees/498-seccomp-mutation-races` on branch `fix/498-seccomp-mutation-races`.
- Do not add a new config knob; `allow_racy_mutations` is the existing opt-out.
- Do not change FUSE, pseudo-path, no-policy, audit-only, invalid-`openat2`, plain read-only `openat`, or AddFD path-write behavior.
- Do not keep `RaceFree` or `isFdBoundFileOperation` as compatibility helpers; remove all references.
- Every test for a changed security decision must be observed failing before the production change that makes it pass. FUSE/opt-out tests preserve existing behavior and should pass before and after.
- The full-suite baseline currently has two unrelated failures: `internal/fsmonitor` `TestFUSE_FsyncFlushLseekPassthrough` and `internal/store/watchtower/cmd/gen-wire-goldens/fixtures` `TestWireGoldens_GeneratorReproducible/event_batch_gzip.bin`. Do not fix them in this branch.

## Review Focus

- A `CLONE_FILES` sibling replacing an fd after the policy check must result in strict denial; `allow_racy_mutations=true` must still continue.
- A caller presenting `O_RDONLY` in a mutable `open_how` must not get an `openat2` mutation through the strict guard.
- An empty `AT_EMPTY_PATH` pathname that changes after the check must result in denial, and `linkat` must never be considered bound while its destination is path-based.
- FUSE-managed paths must remain delegated to FUSE even for `openat2` and fd-number mutations.
- Audit-only, no-policy, and invalid-`openat2` paths must retain their existing behavior.

These cases are covered in Task 1.

---

### Task 1: Remove the false race-free exemptions

**Files:**
- Create: `internal/netmonitor/unix/strict_mutations_linux_test.go`
- Modify: `internal/netmonitor/unix/file_handler.go`
- Modify: `internal/netmonitor/unix/handler.go`
- Modify: `internal/netmonitor/unix/file_syscalls.go`
- Modify: `internal/netmonitor/unix/file_handler_test.go`
- Modify: `internal/netmonitor/unix/file_syscalls_test.go`

**Interfaces:**
- Consumes: `FileRequest{PID, Syscall, Path, Path2, Operation, Flags, Mode, SessionID}` and `NewFileHandler(policy, registry, emitter, enforce).SetStrictMutations(bool)`.
- Produces: `(*FileHandler).Handle` denying mutating operations in strict mode solely from syscall identity/flags, with no `RaceFree` input. `isFdBoundFileOperation` no longer exists.

- [ ] **Step 1: Write the failing strict-mutation tests**

Create `internal/netmonitor/unix/strict_mutations_linux_test.go` with `//go:build linux && cgo` and:

```go
package unix

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	seccomp "github.com/seccomp/libseccomp-golang"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func TestFileHandler_StrictMutations_OpenAt2(t *testing.T) {
	cases := []struct {
		name   string
		flags  uint32
		strict bool
	}{
		{name: "read-looking flags can become a write", flags: unix.O_RDONLY, strict: true},
		{name: "write flags", flags: unix.O_WRONLY, strict: true},
		{name: "opt-out preserves legacy behavior", flags: unix.O_RDONLY, strict: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := NewFileHandler(&mockFilePolicy{}, nil, nil, true)
			h.SetStrictMutations(tc.strict)
			res, _ := h.Handle(FileRequest{
				PID: 1, Syscall: int32(unix.SYS_OPENAT2), Path: "/tmp/x",
				Operation: "open", Flags: tc.flags,
			})
			want := ActionContinue
			if tc.strict {
				want = ActionDeny
			}
			assert.Equal(t, want, res.Action)
		})
	}
}

func TestStrictMutationHandlers_DenyFdNumberOperations(t *testing.T) {
	file, err := os.CreateTemp(t.TempDir(), "fd")
	require.NoError(t, err)
	defer file.Close()

	modes := []struct {
		name     string
		emulated bool
	}{
		{name: "continue", emulated: false},
		{name: "emulated", emulated: true},
	}
	for _, mode := range modes {
		t.Run(mode.name, func(t *testing.T) {
			emitter := &mockFileEmitter{}
			h := NewFileHandler(&mockFilePolicy{}, nil, emitter, true)
			h.SetStrictMutations(true)
			req := &seccomp.ScmpNotifReq{Pid: uint32(os.Getpid())}
			req.Data.Syscall = seccomp.ScmpSyscall(unix.SYS_FTRUNCATE)
			req.Data.Args = []uint64{uint64(file.Fd()), 0, 0, 0, 0, 0}
			if mode.emulated {
				handleFileNotificationEmulated(context.Background(), seccomp.ScmpFd(-1), req, h, "test")
			} else {
				handleFileNotification(context.Background(), seccomp.ScmpFd(-1), req, h, "test")
			}
			require.Len(t, emitter.events, 1)
			assert.Equal(t, "blocked", emitter.events[0].EffectiveAction)
		})
	}
}

func TestStrictMutationHandlers_DenyEmptyPathAndLinkat(t *testing.T) {
	dir := t.TempDir()
	source, err := os.OpenFile(filepath.Join(dir, "source"), os.O_CREATE|os.O_RDONLY, 0o600)
	require.NoError(t, err)
	defer source.Close()
	empty := pathToPtr(t, "")
	destination := pathToPtr(t, filepath.Join(dir, "destination"))

	cases := []struct {
		name string
		nr   int
		args []uint64
	}{
		{
			name: "fchmodat2 AT_EMPTY_PATH",
			nr:   unix.SYS_FCHMODAT2,
			args: []uint64{uint64(source.Fd()), empty, 0o600, unix.AT_EMPTY_PATH, 0, 0},
		},
		{
			name: "linkat empty source with path destination",
			nr:   unix.SYS_LINKAT,
			args: []uint64{uint64(source.Fd()), empty, fdcwdUint64(), destination, unix.AT_EMPTY_PATH, 0},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			for _, emulated := range []bool{false, true} {
				emitter := &mockFileEmitter{}
				h := NewFileHandler(&mockFilePolicy{}, nil, emitter, true)
				h.SetStrictMutations(true)
				req := &seccomp.ScmpNotifReq{Pid: uint32(os.Getpid())}
				req.Data.Syscall = seccomp.ScmpSyscall(tc.nr)
				req.Data.Args = tc.args
				if emulated {
					handleFileNotificationEmulated(context.Background(), seccomp.ScmpFd(-1), req, h, "test")
				} else {
					handleFileNotification(context.Background(), seccomp.ScmpFd(-1), req, h, "test")
				}
				require.Len(t, emitter.events, 1)
				assert.Equal(t, "blocked", emitter.events[0].EffectiveAction)
			}
		})
	}
}

func TestFileHandler_StrictMutations_FUSEAndOptOut(t *testing.T) {
	registry := NewMountRegistry()
	registry.Register("sess-1", "/workspace")
	h := NewFileHandler(&mockFilePolicy{}, registry, nil, true)
	h.SetStrictMutations(true)

	fuseCases := []FileRequest{
		{PID: 1, Syscall: int32(unix.SYS_OPENAT2), Path: "/workspace/x", Operation: "open", Flags: unix.O_RDONLY, SessionID: "sess-1"},
		{PID: 1, Syscall: int32(unix.SYS_FTRUNCATE), Path: "/workspace/x", Operation: "write", SessionID: "sess-1"},
	}
	for _, req := range fuseCases {
		res, _ := h.Handle(req)
		assert.Equal(t, ActionContinue, res.Action, "FUSE path must remain delegated")
	}

	optOut := NewFileHandler(&mockFilePolicy{}, nil, nil, true)
	optOut.SetStrictMutations(false)
	for _, req := range []FileRequest{
		{PID: 1, Syscall: int32(unix.SYS_OPENAT2), Path: "/tmp/x", Operation: "open", Flags: unix.O_RDONLY},
		{PID: 1, Syscall: int32(unix.SYS_FTRUNCATE), Path: "/tmp/x", Operation: "write"},
		{PID: 1, Syscall: int32(unix.SYS_UNLINKAT), Path: "/tmp/x", Operation: "delete"},
	} {
		res, _ := optOut.Handle(req)
		assert.Equal(t, ActionContinue, res.Action, "allow_racy_mutations must preserve legacy behavior")
	}
}

func TestStrictMutationHandlers_InvalidOpenat2BypassesPolicy(t *testing.T) {
	path := pathToPtr(t, "/tmp/not-checked")
	how := pathToPtr(t, string(make([]byte, 24)))
	for _, mode := range []struct {
		name     string
		emulated bool
	}{
		{name: "continue", emulated: false},
		{name: "emulated", emulated: true},
	} {
		t.Run(mode.name, func(t *testing.T) {
			emitter := &mockFileEmitter{}
			h := NewFileHandler(&mockFilePolicy{}, nil, emitter, true)
			h.SetStrictMutations(true)
			req := &seccomp.ScmpNotifReq{Pid: uint32(os.Getpid())}
			req.Data.Syscall = seccomp.ScmpSyscall(unix.SYS_OPENAT2)
			req.Data.Args = []uint64{fdcwdUint64(), path, how, 8, 0, 0} // short open_how: kernel returns EINVAL
			if mode.emulated {
				handleFileNotificationEmulated(context.Background(), seccomp.ScmpFd(-1), req, h, "test")
			} else {
				handleFileNotification(context.Background(), seccomp.ScmpFd(-1), req, h, "test")
			}
			assert.Empty(t, emitter.events, "invalid openat2 must reach the kernel for its normal error")
		})
	}
}
```

Also update the existing `TestFileHandler_StrictMutations` in `file_handler_test.go`: remove `RaceFree: true` from its fd-bound case and change its expectation from `ActionContinue` to `ActionDeny`.

- [ ] **Step 2: Run the new tests to verify they fail**

Run:

```bash
go test -count=1 ./internal/netmonitor/unix -run 'TestFileHandler_StrictMutations_OpenAt2|TestStrictMutationHandlers|TestFileHandler_StrictMutations_FUSEAndOptOut' -v
```

Expected: FAIL. The read-only `openat2` case currently continues, fd-number/`AT_EMPTY_PATH`/linkat handler paths emit `allowed` instead of `blocked`, and the non-emulated invalid-`openat2` case reaches policy instead of returning to the kernel.

- [ ] **Step 3: Implement the strict policy change**

1. In `internal/netmonitor/unix/file_handler.go`:
   - Delete `RaceFree bool` and its comment from `FileRequest`.
   - Change the strict guard to:
     ```go
     if h.enforce && h.strictMutations &&
     	(req.Syscall == sysunix.SYS_OPENAT2 || !isReadOnlyFileOp(req.Syscall, req.Flags)) {
     	dec.EffectiveDecision = "deny"
     	dec.Rule = "seccomp-race-free-mutation"
     	dec.Message = "mutating operations cannot be safely bound to the policy-checked object"
     	return FileResult{Action: ActionDeny, Errno: int32(sysunix.EACCES)}, h.buildFileEvent(req, dec, true, false)
     }
     ```
2. In `internal/netmonitor/unix/handler.go`, delete both `raceFree := ...` calculations and both `RaceFree: raceFree` request fields. Also add the same invalid-`openat2` early kernel-error path to `handleFileNotification` that `handleFileNotificationEmulated` already has: when `HowPtr == 0` or `Arg3 < 24`, respond `CONTINUE` and return before policy evaluation.
3. In `internal/netmonitor/unix/file_syscalls.go`, delete `isFdBoundFileOperation`; keep `fileSyscallAllowsEmptyPath`, which is still used by path resolution.
4. In `internal/netmonitor/unix/file_syscalls_test.go`, delete `TestIsFdBoundFileOperation`.
5. Search with `rg 'RaceFree|isFdBoundFileOperation' internal` and remove any remaining references.

- [ ] **Step 4: Run focused tests to verify they pass**

Run:

```bash
go test -count=1 ./internal/netmonitor/unix ./internal/api ./internal/session ./internal/cli ./cmd/agentsh-shell-shim
```

Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add internal/netmonitor/unix/file_handler.go internal/netmonitor/unix/handler.go internal/netmonitor/unix/file_syscalls.go internal/netmonitor/unix/strict_mutations_linux_test.go internal/netmonitor/unix/file_handler_test.go internal/netmonitor/unix/file_syscalls_test.go
git commit -m "fix(seccomp): fail closed for unbindable mutation operands"
```

### Task 2: Document the strict behavior and verify the branch

**Files:**
- Modify: `docs/seccomp.md`
- Modify: `internal/config/config.go`

**Interfaces:**
- Consumes: the strict policy behavior from Task 1.
- Produces: user-facing documentation matching the implementation; no code interface changes.

- [ ] **Step 1: Update the seccomp documentation**

In `docs/seccomp.md`, replace the paragraph beginning `When enforcement is active, path-based mutations...` with a paragraph stating:

```text
When strict mutation enforcement is active outside FUSE-managed paths, all mutating syscalls fail closed because seccomp cannot pin their operands: path strings, fd numbers, AT_EMPTY_PATH directory descriptors, and openat2's open_how struct can change after the policy check. Policy-evaluated openat2 requests are denied even when their sampled flags look read-only. Plain read-only open/stat/access/readlink operations and FUSE-managed paths keep their existing behavior. Set allow_racy_mutations: true only when compatibility is more important than this boundary; it restores the previous mutable-operand behavior.
```

- [ ] **Step 2: Update the config comment**

In `internal/config/config.go`, replace the `AllowRacyMutations` comment with:

```go
	// AllowRacyMutations restores legacy CONTINUE behavior for mutations
	// whose operands cannot be pinned (paths, fd numbers, AT_EMPTY_PATH,
	// and openat2). The default (false) fails them closed when enforcement
	// is active outside FUSE-managed paths.
	AllowRacyMutations *bool `yaml:"allow_racy_mutations"`
```

- [ ] **Step 3: Run focused tests**

```bash
go test -count=1 ./internal/netmonitor/unix ./internal/api ./internal/session ./internal/cli ./cmd/agentsh-shell-shim
```

Expected: PASS.

- [ ] **Step 4: Run the full suite and compare to baseline**

```bash
go test -count=1 ./...
```

Expected: the only failures are the two baseline failures named in Global Constraints. Any additional failure is a regression and must be fixed before proceeding.

- [ ] **Step 5: Cross-compile**

```bash
GOOS=windows go build ./...
GOOS=darwin go build ./...
GOOS=linux GOARCH=arm64 go build ./...
```

Expected: all three commands exit 0.

- [ ] **Step 6: Commit**

```bash
git add docs/seccomp.md internal/config/config.go
git commit -m "docs(seccomp): describe fail-closed strict mutations"
```
