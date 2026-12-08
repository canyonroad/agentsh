//go:build linux && cgo

package unix

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
	"unsafe"

	"github.com/agentsh/agentsh/pkg/types"
	seccomp "github.com/seccomp/libseccomp-golang"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

func TestHandleFileNotificationEmulated_NoFollowDoesNotTruncateTarget(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target")
	contents := []byte("must not be truncated")
	require.NoError(t, os.WriteFile(target, contents, 0o600))
	link := filepath.Join(dir, "link")
	require.NoError(t, os.Symlink(target, link))
	path, err := unix.BytePtrFromString(link)
	require.NoError(t, err)

	req := &seccomp.ScmpNotifReq{Pid: uint32(os.Getpid())}
	req.Data.Syscall = seccomp.ScmpSyscall(unix.SYS_OPENAT)
	req.Data.Args = make([]uint64, 6)
	req.Data.Args[0] = fdcwdUint64()
	req.Data.Args[1] = uint64(uintptr(unsafe.Pointer(path)))
	req.Data.Args[2] = unix.O_WRONLY | unix.O_TRUNC | unix.O_NOFOLLOW
	h := NewFileHandler(&mockFilePolicy{}, nil, nil, true)
	// A non-seccomp fd rejects responses but still exposes supervisor open side effects.
	handleFileNotificationEmulated(context.Background(), seccomp.ScmpFd(-1), req, h, "test")
	runtime.KeepAlive(path)

	got, err := os.ReadFile(target)
	require.NoError(t, err)
	assert.Equal(t, contents, got)
	assert.True(t, shouldFallbackToContinue(unix.SYS_OPENAT, uint32(req.Data.Args[2]), 0),
		"the kernel must enforce O_NOFOLLOW on the original pathname")
}

func TestHandleFileNotification_Openat2NoSymlinksNoFollowChecksLeaf(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target")
	require.NoError(t, os.WriteFile(target, nil, 0o600))
	link := filepath.Join(dir, "link")
	require.NoError(t, os.Symlink(target, link))
	path, err := unix.BytePtrFromString(link)
	require.NoError(t, err)
	how := unix.OpenHow{Flags: unix.O_PATH | unix.O_NOFOLLOW, Resolve: unix.RESOLVE_NO_SYMLINKS}

	for _, emulated := range []bool{false, true} {
		t.Run(fmt.Sprint("emulated=", emulated), func(t *testing.T) {
			emitter := &mockFileEmitter{}
			h := NewFileHandler(&mockFilePolicy{}, nil, emitter, true)
			req := &seccomp.ScmpNotifReq{Pid: uint32(os.Getpid())}
			req.Data.Syscall = seccomp.ScmpSyscall(unix.SYS_OPENAT2)
			req.Data.Args = []uint64{fdcwdUint64(), uint64(uintptr(unsafe.Pointer(path))), uint64(uintptr(unsafe.Pointer(&how))), uint64(unsafe.Sizeof(how)), 0, 0}
			if emulated {
				handleFileNotificationEmulated(context.Background(), seccomp.ScmpFd(-1), req, h, "test")
			} else {
				handleFileNotification(context.Background(), seccomp.ScmpFd(-1), req, h, "test")
			}
			require.Len(t, emitter.events, 1)
			assert.Equal(t, link, emitter.events[0].Path)
		})
	}
	runtime.KeepAlive(path)
	runtime.KeepAlive(&how)
}

func TestHandleFileNotificationEmulated_DanglingSymlinkCannotCreateTarget(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "denied-target")
	link := filepath.Join(dir, "allowed-link")
	require.NoError(t, os.Symlink(target, link))
	path, err := unix.BytePtrFromString(link)
	require.NoError(t, err)
	req := &seccomp.ScmpNotifReq{Pid: uint32(os.Getpid())}
	req.Data.Syscall = seccomp.ScmpSyscall(unix.SYS_OPENAT)
	req.Data.Args = []uint64{fdcwdUint64(), uint64(uintptr(unsafe.Pointer(path))), unix.O_WRONLY | unix.O_CREAT, 0o600, 0, 0}
	policy := &mockFilePolicy{decisions: map[string]FilePolicyDecision{
		target: {Decision: "deny", EffectiveDecision: "deny"},
	}}
	handleFileNotificationEmulated(context.Background(), seccomp.ScmpFd(-1), req,
		NewFileHandler(policy, nil, nil, true), "test")
	runtime.KeepAlive(path)
	_, err = os.Stat(target)
	assert.True(t, os.IsNotExist(err), "create through a dangling leaf must not bypass target policy")
}

func TestHandleFileNotification_FutimensUsesFDPolicy(t *testing.T) {
	file, err := os.CreateTemp(t.TempDir(), "futimens")
	require.NoError(t, err)
	defer file.Close()
	for _, emulated := range []bool{false, true} {
		t.Run(fmt.Sprint("emulated=", emulated), func(t *testing.T) {
			emitter := &mockFileEmitter{}
			policy := &mockFilePolicy{decisions: map[string]FilePolicyDecision{
				file.Name(): {Decision: "deny", EffectiveDecision: "deny", Rule: "deny-timestamps"},
			}}
			h := NewFileHandler(policy, nil, emitter, true)
			req := &seccomp.ScmpNotifReq{Pid: uint32(os.Getpid())}
			req.Data.Syscall = seccomp.ScmpSyscall(unix.SYS_UTIMENSAT)
			req.Data.Args = []uint64{uint64(file.Fd()), 0, 0, 0, 0, 0}
			if emulated {
				handleFileNotificationEmulated(context.Background(), seccomp.ScmpFd(-1), req, h, "test")
			} else {
				handleFileNotification(context.Background(), seccomp.ScmpFd(-1), req, h, "test")
			}
			require.Len(t, emitter.events, 1, "futimens must reach policy evaluation, not fail reading NULL")
			assert.Equal(t, file.Name(), emitter.events[0].Path)
			assert.Equal(t, "blocked", emitter.events[0].EffectiveAction)
			require.NotNil(t, emitter.events[0].Policy)
			assert.Equal(t, "deny-timestamps", emitter.events[0].Policy.Rule)
		})
	}
}

func TestServeNotify_RoutesExecve(t *testing.T) {
	// Verify the routing logic is correct
	assert.True(t, IsExecveSyscall(unix.SYS_EXECVE))
	assert.True(t, IsExecveSyscall(unix.SYS_EXECVEAT))
	assert.False(t, IsExecveSyscall(unix.SYS_CONNECT))
	assert.False(t, IsExecveSyscall(unix.SYS_SOCKET))
}

func TestGetParentPID(t *testing.T) {
	// Test with current process - parent should be non-zero
	ppid := getParentPID(unix.Getpid())
	assert.Greater(t, ppid, 0, "parent PID should be non-zero for current process")

	// Test with invalid PID - should return 0
	ppid = getParentPID(-1)
	assert.Equal(t, 0, ppid, "parent PID should be 0 for invalid PID")

	// Test with non-existent PID - should return 0
	ppid = getParentPID(999999999)
	assert.Equal(t, 0, ppid, "parent PID should be 0 for non-existent PID")
}

func TestServeNotify_RoutesFileSyscalls(t *testing.T) {
	assert.True(t, isFileSyscall(unix.SYS_OPENAT))
	assert.True(t, isFileSyscall(unix.SYS_UNLINKAT))
	assert.True(t, isFileSyscall(unix.SYS_MKDIRAT))
	assert.True(t, isFileSyscall(unix.SYS_RENAMEAT2))
	assert.False(t, isFileSyscall(unix.SYS_EXECVE))
	assert.False(t, isFileSyscall(unix.SYS_CONNECT))
}

func TestServeNotify_RoutesNewFileSyscalls(t *testing.T) {
	assert.True(t, isFileSyscall(unix.SYS_STATX))
	assert.True(t, isFileSyscall(unix.SYS_NEWFSTATAT))
	assert.True(t, isFileSyscall(unix.SYS_FACCESSAT2))
	assert.True(t, isFileSyscall(unix.SYS_READLINKAT))
	assert.True(t, isFileSyscall(unix.SYS_MKNODAT))
}

// handlerTestEmitter is a no-op emitter for handler lifecycle tests.
type handlerTestEmitter struct{}

func (e *handlerTestEmitter) AppendEvent(_ context.Context, _ types.Event) error { return nil }
func (e *handlerTestEmitter) Publish(_ types.Event)                              {}

func TestServeNotifyWithExecve_DoesNotHangOnCancelledContext(t *testing.T) {
	// Verify the serve loop does not hang when given a pre-cancelled context.
	// Note: with pipe FDs, NotifReceive returns an ioctl error immediately,
	// so this also exits via the error branch. Testing the ctx.Done() select
	// path specifically requires real seccomp notify FDs (privileged integration test).
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("pipe: %v", err)
	}
	defer r.Close()
	defer w.Close()

	ctx, cancel := context.WithCancel(context.Background())
	cancel() // Cancel before calling

	done := make(chan struct{})
	go func() {
		ServeNotifyWithExecve(ctx, r, "test-cancelled", nil, &handlerTestEmitter{}, nil, nil, nil)
		close(done)
	}()

	select {
	case <-done:
		// Good — exited promptly.
	case <-time.After(1 * time.Second):
		t.Fatal("ServeNotifyWithExecve did not exit with cancelled context")
	}
}

func TestServeNotifyWithExecve_DoesNotHangOnNonSeccompFD(t *testing.T) {
	// When given a pipe FD (not a real seccomp notify FD), NotifReceive
	// returns an error. The handler should exit via the error branch,
	// not spin forever.
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("pipe: %v", err)
	}
	defer r.Close()
	defer w.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan struct{})
	go func() {
		ServeNotifyWithExecve(ctx, r, "test-bad-fd", nil, &handlerTestEmitter{}, nil, nil, nil)
		close(done)
	}()

	select {
	case <-done:
		// Good — exited on ioctl error.
	case <-time.After(1 * time.Second):
		t.Fatal("ServeNotifyWithExecve did not exit with non-seccomp FD")
	}
}

// TestServeNotifyWithExecve_NilEmitterAllowed is a regression guard against
// reintroducing the emit==nil short-circuit that roborev flagged HIGH on
// commit 8f641891. The notify loop MUST keep serving notifications even
// without an emitter so block-list enforcement (SIGKILL under log_and_kill)
// still runs; only audit event emission should be conditional. If anyone
// re-adds `|| emit == nil` to the entry guard, block-list enforcement
// silently stops working in production.
//
// The test distinguishes the fixed path from the broken path by capturing
// slog output and asserting that seccomp.NotifReceive was actually invoked
// (which produces a "NotifReceive error" warning when called on a non-seccomp
// pipe fd). If the short-circuit is reintroduced, that log is absent because
// the function returns before reaching the loop, and the test fails.
func TestServeNotifyWithExecve_NilEmitterAllowed(t *testing.T) {
	var logBuf bytes.Buffer
	origLogger := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug})))
	defer slog.SetDefault(origLogger)

	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("pipe: %v", err)
	}
	defer r.Close()
	defer w.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan struct{})
	go func() {
		// nil emit must be accepted — NotifReceive will still error on the
		// pipe fd and exit via the error branch, but the function must not
		// panic or return before attempting the receive.
		ServeNotifyWithExecve(ctx, r, "test-nil-emit", nil, nil, nil, nil, nil)
		close(done)
	}()

	select {
	case <-done:
		// Good — exited cleanly (via NotifReceive error on pipe fd).
	case <-time.After(1 * time.Second):
		t.Fatal("ServeNotifyWithExecve did not exit with nil emitter")
	}

	// Prove NotifReceive was actually called. The fixed path emits this warn;
	// the broken path (emit==nil short-circuit) returns before the loop and
	// never logs it. A timing-only check cannot distinguish the two.
	logs := logBuf.String()
	if !strings.Contains(logs, "NotifReceive error") {
		t.Fatalf("expected NotifReceive error log (proves loop was entered despite nil emitter), got logs: %s", logs)
	}
}

func TestServeNotify_DoesNotHangOnCancelledContext(t *testing.T) {
	// Same as above for the non-execve ServeNotify variant.
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("pipe: %v", err)
	}
	defer r.Close()
	defer w.Close()

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	done := make(chan struct{})
	go func() {
		ServeNotify(ctx, r, "test-cancelled", nil, &handlerTestEmitter{})
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(1 * time.Second):
		t.Fatal("ServeNotify did not exit with cancelled context")
	}
}

func TestHandleFileNotification_Openat2InRootUsesDirfdPolicy(t *testing.T) {
	sandbox := t.TempDir()
	allowed := filepath.Join(string(filepath.Separator), "allowed", "file")
	subject := filepath.Join(sandbox, allowed)
	require.NoError(t, os.MkdirAll(filepath.Dir(subject), 0o700))
	require.NoError(t, os.WriteFile(subject, []byte("keep"), 0o600))
	dir, err := os.Open(sandbox)
	require.NoError(t, err)
	defer dir.Close()
	probe, err := unix.Openat2(int(dir.Fd()), ".", &unix.OpenHow{Flags: unix.O_PATH})
	if err == unix.ENOSYS {
		t.Skip("kernel does not support openat2; flagged lookups fail closed")
	}
	require.NoError(t, err)
	require.NoError(t, unix.Close(probe))
	ptr := pathToPtr(t, allowed)
	how := unix.OpenHow{Flags: unix.O_TRUNC, Resolve: unix.RESOLVE_IN_ROOT}
	for _, emulated := range []bool{false, true} {
		t.Run(fmt.Sprint("emulated=", emulated), func(t *testing.T) {
			emitter := &mockFileEmitter{}
			policy := &mockFilePolicy{decisions: map[string]FilePolicyDecision{
				allowed: {Decision: "allow", EffectiveDecision: "allow", Rule: "host-allowed"},
				subject: {Decision: "deny", EffectiveDecision: "deny", Rule: "sandbox-denied"},
			}}
			h := NewFileHandler(policy, nil, emitter, true)
			req := &seccomp.ScmpNotifReq{Pid: uint32(os.Getpid())}
			req.Data.Syscall = seccomp.ScmpSyscall(unix.SYS_OPENAT2)
			req.Data.Args = []uint64{uint64(dir.Fd()), ptr, uint64(uintptr(unsafe.Pointer(&how))), uint64(unsafe.Sizeof(how)), 0, 0}
			if emulated {
				handleFileNotificationEmulated(context.Background(), seccomp.ScmpFd(-1), req, h, "test")
			} else {
				handleFileNotification(context.Background(), seccomp.ScmpFd(-1), req, h, "test")
			}
			require.Len(t, emitter.events, 1)
			assert.Equal(t, subject, emitter.events[0].Path)
			assert.Equal(t, "blocked", emitter.events[0].EffectiveAction)
		})
	}
	runtime.KeepAlive(&how)
	contents, err := os.ReadFile(subject)
	require.NoError(t, err)
	assert.Equal(t, "keep", string(contents))
}

func TestHandleFileNotification_EmptyPathStatsDanglingDescriptor(t *testing.T) {
	link := filepath.Join(t.TempDir(), "dangling")
	require.NoError(t, os.Symlink("missing", link))
	fd, err := unix.Open(link, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	require.NoError(t, err)
	defer unix.Close(fd)
	ptr := pathToPtr(t, "")
	for _, emulated := range []bool{false, true} {
		t.Run(fmt.Sprint("emulated=", emulated), func(t *testing.T) {
			emitter := &mockFileEmitter{}
			h := NewFileHandler(&mockFilePolicy{}, nil, emitter, true)
			req := &seccomp.ScmpNotifReq{Pid: uint32(os.Getpid())}
			req.Data.Syscall = seccomp.ScmpSyscall(unix.SYS_NEWFSTATAT)
			req.Data.Args = []uint64{uint64(fd), ptr, 0, unix.AT_EMPTY_PATH, 0, 0}
			if emulated {
				handleFileNotificationEmulated(context.Background(), seccomp.ScmpFd(-1), req, h, "test")
			} else {
				handleFileNotification(context.Background(), seccomp.ScmpFd(-1), req, h, "test")
			}
			require.Len(t, emitter.events, 1, "descriptor stats must reach policy without re-following their leaf")
			assert.Equal(t, link, emitter.events[0].Path)
			assert.Equal(t, "allowed", emitter.events[0].EffectiveAction)
		})
	}
}
