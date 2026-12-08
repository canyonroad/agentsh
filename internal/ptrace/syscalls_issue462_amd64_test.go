//go:build linux && amd64

package ptrace

import (
	"testing"

	"golang.org/x/sys/unix"
)

func TestMissingMutatingSyscallsAreTraced(t *testing.T) {
	traced := make(map[int]bool)
	for _, nr := range narrowTracedSyscallNumbers(&TracerConfig{TraceFile: true}) {
		traced[nr] = true
	}

	for _, nr := range []int{
		unix.SYS_RENAMEAT,
		unix.SYS_MKNOD,
		unix.SYS_FCHMOD,
		unix.SYS_FCHOWN,
		unix.SYS_UTIMENSAT,
		unix.SYS_SETXATTR,
	} {
		if !isFileSyscall(nr) {
			t.Errorf("syscall %d is not routed to the file handler", nr)
		}
		if !traced[nr] {
			t.Errorf("syscall %d is missing from the traced syscall set", nr)
		}
	}
}
