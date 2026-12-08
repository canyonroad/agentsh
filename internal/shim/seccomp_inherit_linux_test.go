//go:build linux
// +build linux

package shim_test

import (
	"runtime"
	"testing"
	"unsafe"

	"golang.org/x/sys/unix"
)

// installAllowAllSeccompFilter installs a trivial allow-all seccomp filter in the
// test process. Children inherit it across execve, which is what makes the shim's
// "inherited filter" check (Seccomp_filters > 0) true for the subprocess under
// test. The filter allows everything, so it cannot change test behaviour.
//
// Seccomp filters are per-thread, so the calling goroutine is pinned to its OS
// thread for the rest of the test: an unpinned goroutine can resume on another
// thread, where the filter is absent and the child would fork without it.
func installAllowAllSeccompFilter(t *testing.T) {
	t.Helper()
	runtime.LockOSThread()
	t.Cleanup(runtime.UnlockOSThread)

	prog := []unix.SockFilter{{Code: unix.BPF_RET | unix.BPF_K, K: unix.SECCOMP_RET_ALLOW}}
	fprog := unix.SockFprog{Len: uint16(len(prog)), Filter: &prog[0]}

	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		t.Skipf("PR_SET_NO_NEW_PRIVS unavailable: %v", err)
	}
	if err := unix.Prctl(unix.PR_SET_SECCOMP, unix.SECCOMP_MODE_FILTER, uintptr(unsafe.Pointer(&fprog)), 0, 0); err != nil {
		t.Skipf("seccomp filter install unavailable: %v", err)
	}
}
