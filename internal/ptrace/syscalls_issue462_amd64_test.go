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

func TestMutationVariantSyscallsAreTraced(t *testing.T) {
	traced := make(map[int]bool)
	for _, nr := range narrowTracedSyscallNumbers(&TracerConfig{TraceFile: true}) {
		traced[nr] = true
	}
	legacy := make(map[int]bool)
	for _, nr := range legacyFileSyscalls() {
		legacy[nr] = true
	}

	for _, tt := range []struct {
		name string
		nr   int
		op   string
	}{
		{name: "fchmodat2", nr: unix.SYS_FCHMODAT2, op: "chmod"},
		{name: "lsetxattr", nr: unix.SYS_LSETXATTR, op: "write"},
		{name: "fsetxattr", nr: unix.SYS_FSETXATTR, op: "write"},
		{name: "removexattr", nr: unix.SYS_REMOVEXATTR, op: "write"},
		{name: "lremovexattr", nr: unix.SYS_LREMOVEXATTR, op: "write"},
		{name: "fremovexattr", nr: unix.SYS_FREMOVEXATTR, op: "write"},
		{name: "lchown", nr: unix.SYS_LCHOWN, op: "chown"},
		{name: "utime", nr: unix.SYS_UTIME, op: "write"},
		{name: "utimes", nr: unix.SYS_UTIMES, op: "write"},
		{name: "futimesat", nr: unix.SYS_FUTIMESAT, op: "write"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if !isFileSyscall(tt.nr) {
				t.Errorf("syscall %d is not routed to the file handler", tt.nr)
			}
			if !traced[tt.nr] {
				t.Errorf("syscall %d is missing from the traced syscall set", tt.nr)
			}
			if got := syscallToOperation(tt.nr, 0); got != tt.op {
				t.Errorf("operation = %q, want %q", got, tt.op)
			}
		})
	}

	for _, nr := range []int{unix.SYS_LCHOWN, unix.SYS_UTIME, unix.SYS_UTIMES, unix.SYS_FUTIMESAT} {
		if !legacy[nr] {
			t.Errorf("legacy syscall %d missing from legacyFileSyscalls", nr)
		}
	}
}

func TestLegacyMutationVariantLeafSemantics(t *testing.T) {
	if !isLegacyNoFollowChownSyscall(unix.SYS_LCHOWN) {
		t.Fatal("lchown must not follow the final symlink")
	}
	if isLegacyChmodChownSyscall(unix.SYS_LCHOWN) {
		t.Fatal("lchown must not use follow-leaf chmod/chown extraction")
	}
	for _, nr := range []int{unix.SYS_CHMOD, unix.SYS_CHOWN, unix.SYS_UTIME, unix.SYS_UTIMES} {
		if !isLegacyChmodChownSyscall(nr) {
			t.Errorf("syscall %d should use follow-leaf extraction", nr)
		}
	}
}

func TestMutationVariantPathArgIndex(t *testing.T) {
	for _, tt := range []struct {
		nr   int
		want int
	}{
		{nr: unix.SYS_FCHMODAT2, want: 1},
		{nr: unix.SYS_SETXATTR, want: 0},
		{nr: unix.SYS_LSETXATTR, want: 0},
		{nr: unix.SYS_REMOVEXATTR, want: 0},
		{nr: unix.SYS_LREMOVEXATTR, want: 0},
		{nr: unix.SYS_FSETXATTR, want: -1},    // fd operand, not a pathname
		{nr: unix.SYS_FREMOVEXATTR, want: -1}, // fd operand, not a pathname
		{nr: unix.SYS_LCHOWN, want: 0},
		{nr: unix.SYS_UTIME, want: 0},
		{nr: unix.SYS_UTIMES, want: 0},
		{nr: unix.SYS_FUTIMESAT, want: 1},
	} {
		if got := filePathArgIndex(tt.nr); got != tt.want {
			t.Errorf("filePathArgIndex(%d) = %d, want %d", tt.nr, got, tt.want)
		}
	}
}
