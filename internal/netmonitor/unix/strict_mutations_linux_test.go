//go:build linux && cgo

package unix

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"unsafe"

	seccomp "github.com/seccomp/libseccomp-golang"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

// hookPolicy calls onCheck while the policy check runs, to simulate a sibling
// thread changing kernel-readable input (open_how memory, fd table) after the
// supervisor snapshotted it and before the kernel executes the syscall.
type hookPolicy struct {
	onCheck func()
}

func (p *hookPolicy) CheckFile(path, operation string) FilePolicyDecision {
	if p.onCheck != nil {
		p.onCheck()
	}
	return FilePolicyDecision{Decision: "allow", EffectiveDecision: "allow", Rule: "allow-all"}
}

func strictHandler(pol FilePolicyChecker, em *mockFileEmitter) *FileHandler {
	h := NewFileHandler(pol, nil, em, true)
	h.SetStrictMutations(true)
	return h
}

func runFileNotification(t *testing.T, emulated bool, req *seccomp.ScmpNotifReq, h *FileHandler) {
	t.Helper()
	if emulated {
		handleFileNotificationEmulated(context.Background(), seccomp.ScmpFd(-1), req, h, "test")
	} else {
		handleFileNotification(context.Background(), seccomp.ScmpFd(-1), req, h, "test")
	}
}

func assertRaceGuardDenied(t *testing.T, em *mockFileEmitter) {
	t.Helper()
	require.Len(t, em.events, 1)
	ev := em.events[0]
	assert.Equal(t, "blocked", ev.EffectiveAction)
	require.NotNil(t, ev.Policy)
	assert.Equal(t, "seccomp-race-free-mutation", ev.Policy.Rule)
}

// A read-only openat2 snapshot must not authorize CONTINUE: its flags live in
// mutable tracee memory (open_how) and a sibling can turn the open into a
// write between the snapshot and the kernel copying the struct.
func TestHandleFileNotification_Openat2ReadOnlySnapshotCannotAuthorizeContinue(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target")
	require.NoError(t, os.WriteFile(target, []byte("original"), 0o600))
	path, err := unix.BytePtrFromString(target)
	require.NoError(t, err)
	how := unix.OpenHow{Flags: unix.O_RDONLY}

	for _, emulated := range []bool{false, true} {
		t.Run(fmt.Sprint("emulated=", emulated), func(t *testing.T) {
			how.Flags = unix.O_RDONLY
			emitter := &mockFileEmitter{}
			pol := &hookPolicy{onCheck: func() { how.Flags = unix.O_WRONLY | unix.O_TRUNC }}
			h := strictHandler(pol, emitter)
			req := &seccomp.ScmpNotifReq{Pid: uint32(os.Getpid())}
			req.Data.Syscall = seccomp.ScmpSyscall(unix.SYS_OPENAT2)
			req.Data.Args = []uint64{
				fdcwdUint64(),
				uint64(uintptr(unsafe.Pointer(path))),
				uint64(uintptr(unsafe.Pointer(&how))),
				uint64(unsafe.Sizeof(how)),
				0, 0,
			}
			runFileNotification(t, emulated, req, h)
			assertRaceGuardDenied(t, emitter)
		})
	}
	runtime.KeepAlive(path)
	runtime.KeepAlive(&how)
}

func TestFileHandler_StrictMutationsDeniesOpenat2ReadOnly(t *testing.T) {
	h := strictHandler(&hookPolicy{}, &mockFileEmitter{})
	req := FileRequest{PID: 1, Syscall: int32(unix.SYS_OPENAT2), Path: "/tmp/x", Operation: "open", Flags: unix.O_RDONLY}
	res, _ := h.Handle(req)
	assert.Equal(t, ActionDeny, res.Action, "openat2 flags are mutable memory, so read-only cannot be trusted")

	h.SetStrictMutations(false)
	res, _ = h.Handle(req)
	assert.Equal(t, ActionContinue, res.Action, "racy mode keeps the previous behavior")
}

func TestFileResolutionFailureResult_StrictOpenat2Denies(t *testing.T) {
	h := strictHandler(&hookPolicy{}, &mockFileEmitter{})
	res := fileResolutionFailureResult(h, unix.SYS_OPENAT2, FileArgs{Flags: unix.O_RDONLY})
	assert.Equal(t, ActionDeny, res.Action)
}

// seccomp notify runs before the kernel's fd lookup, so a numeric fd is not
// pinned: a sibling sharing the fd table can dup2 another file onto the slot
// after policy checked the first one.
func TestHandleFileNotification_FdSwapCannotAuthorizeMutation(t *testing.T) {
	for _, emulated := range []bool{false, true} {
		t.Run(fmt.Sprint("emulated=", emulated), func(t *testing.T) {
			dir := t.TempDir()
			allowed := filepath.Join(dir, "allowed")
			denied := filepath.Join(dir, "denied")
			require.NoError(t, os.WriteFile(allowed, []byte("a"), 0o600))
			require.NoError(t, os.WriteFile(denied, []byte("b"), 0o600))
			allowedFile, err := os.OpenFile(allowed, os.O_RDWR, 0)
			require.NoError(t, err)
			defer allowedFile.Close()
			deniedFile, err := os.OpenFile(denied, os.O_RDWR, 0)
			require.NoError(t, err)
			defer deniedFile.Close()

			emitter := &mockFileEmitter{}
			pol := &hookPolicy{onCheck: func() {
				// Simulate the sibling's CLONE_FILES fd-table swap.
				require.NoError(t, unix.Dup3(int(deniedFile.Fd()), int(allowedFile.Fd()), 0))
			}}
			h := strictHandler(pol, emitter)
			req := &seccomp.ScmpNotifReq{Pid: uint32(os.Getpid())}
			req.Data.Syscall = seccomp.ScmpSyscall(unix.SYS_FCHMOD)
			req.Data.Args = []uint64{uint64(allowedFile.Fd()), 0o600, 0, 0, 0, 0}
			runFileNotification(t, emulated, req, h)
			assertRaceGuardDenied(t, emitter)
		})
	}
}

// linkat(AT_EMPTY_PATH) with an empty source pathname still has a path-based
// destination, and the observed empty string can change after the check.
func TestHandleFileNotification_LinkatEmptyPathCannotAuthorizeRaceFree(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "src"), []byte("x"), 0o600))
	dirFile, err := os.Open(dir)
	require.NoError(t, err)
	defer dirFile.Close()
	empty, err := unix.BytePtrFromString("")
	require.NoError(t, err)
	newPath, err := unix.BytePtrFromString(filepath.Join(dir, "alias"))
	require.NoError(t, err)

	for _, emulated := range []bool{false, true} {
		t.Run(fmt.Sprint("emulated=", emulated), func(t *testing.T) {
			emitter := &mockFileEmitter{}
			h := strictHandler(&hookPolicy{}, emitter)
			req := &seccomp.ScmpNotifReq{Pid: uint32(os.Getpid())}
			req.Data.Syscall = seccomp.ScmpSyscall(unix.SYS_LINKAT)
			req.Data.Args = []uint64{
				uint64(dirFile.Fd()),
				uint64(uintptr(unsafe.Pointer(empty))),
				fdcwdUint64(),
				uint64(uintptr(unsafe.Pointer(newPath))),
				unix.AT_EMPTY_PATH,
				0,
			}
			runFileNotification(t, emulated, req, h)
			assertRaceGuardDenied(t, emitter)
		})
	}
	runtime.KeepAlive(empty)
	runtime.KeepAlive(newPath)
}

func TestFileHandler_StrictMutations_FUSEAndOptOut(t *testing.T) {
	registry := NewMountRegistry()
	registry.Register("sess-1", "/workspace")
	h := NewFileHandler(&hookPolicy{}, registry, &mockFileEmitter{}, true)
	h.SetStrictMutations(true)

	fuseCases := []FileRequest{
		{PID: 1, Syscall: int32(unix.SYS_OPENAT2), Path: "/workspace/x", Operation: "open", Flags: unix.O_RDONLY, SessionID: "sess-1"},
		{PID: 1, Syscall: int32(unix.SYS_FTRUNCATE), Path: "/workspace/x", Operation: "write", SessionID: "sess-1"},
	}
	for _, req := range fuseCases {
		res, _ := h.Handle(req)
		assert.Equal(t, ActionContinue, res.Action, "FUSE path must remain delegated")
	}

	optOut := NewFileHandler(&hookPolicy{}, nil, nil, true)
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
	for _, emulated := range []bool{false, true} {
		t.Run(fmt.Sprint("emulated=", emulated), func(t *testing.T) {
			emitter := &mockFileEmitter{}
			h := strictHandler(&hookPolicy{}, emitter)
			req := &seccomp.ScmpNotifReq{Pid: uint32(os.Getpid())}
			req.Data.Syscall = seccomp.ScmpSyscall(unix.SYS_OPENAT2)
			req.Data.Args = []uint64{fdcwdUint64(), path, how, 8, 0, 0} // short open_how: kernel returns EINVAL
			runFileNotification(t, emulated, req, h)
			assert.Empty(t, emitter.events, "invalid openat2 must reach the kernel for its normal error")
		})
	}
}
