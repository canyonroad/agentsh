//go:build linux && cgo && amd64

package unix

import (
	"testing"

	seccomp "github.com/seccomp/libseccomp-golang"
	"golang.org/x/sys/unix"
)

func TestMissingMutatingSyscallsAreNotified(t *testing.T) {
	recorder := &recordingFileRuleAdder{}
	if _, err := installFileMonitorRules(recorder, seccomp.ActNotify, false); err != nil {
		t.Fatal(err)
	}

	for _, nr := range []int{
		unix.SYS_RENAMEAT,
		unix.SYS_MKNOD,
		unix.SYS_FCHMOD,
		unix.SYS_FCHOWN,
		unix.SYS_UTIMENSAT,
		unix.SYS_SETXATTR,
		unix.SYS_FCHMODAT2,
		unix.SYS_LSETXATTR,
		unix.SYS_FSETXATTR,
		unix.SYS_REMOVEXATTR,
		unix.SYS_LREMOVEXATTR,
		unix.SYS_FREMOVEXATTR,
		unix.SYS_LCHOWN,
		unix.SYS_UTIME,
		unix.SYS_UTIMES,
		unix.SYS_FUTIMESAT,
	} {
		if !isFileSyscall(int32(nr)) {
			t.Errorf("syscall %d is not routed to the file handler", nr)
		}
		if !recorder.hasUnconditional(nr) {
			t.Errorf("syscall %d is missing from the notify rule set", nr)
		}
	}
}
