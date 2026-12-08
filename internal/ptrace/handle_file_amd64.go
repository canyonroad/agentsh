//go:build linux && amd64

package ptrace

import "golang.org/x/sys/unix"

func syscallToOperationLegacy(nr int, flags int) string {
	switch nr {
	case unix.SYS_OPEN:
		return openatOperation(flags)
	case unix.SYS_CREAT:
		return "create"
	case unix.SYS_UNLINK:
		return "delete"
	case unix.SYS_RMDIR:
		return "rmdir"
	case unix.SYS_RENAME:
		return "rename"
	case unix.SYS_MKDIR:
		return "mkdir"
	case unix.SYS_MKNOD:
		return "mknod"
	case unix.SYS_LINK:
		return "link"
	case unix.SYS_SYMLINK:
		return "symlink"
	case unix.SYS_CHMOD:
		return "chmod"
	case unix.SYS_CHOWN, unix.SYS_LCHOWN:
		return "chown"
	case unix.SYS_UTIME, unix.SYS_UTIMES, unix.SYS_FUTIMESAT:
		return "write"
	default:
		return "unknown"
	}
}

func isLegacyOpenSyscall(nr int) bool {
	return nr == unix.SYS_OPEN
}

func isLegacyCreatSyscall(nr int) bool {
	return nr == unix.SYS_CREAT
}

func isLegacyTwoPathSyscall(nr int) bool {
	return nr == unix.SYS_RENAME || nr == unix.SYS_LINK
}

func isLegacySymlinkSyscall(nr int) bool {
	return nr == unix.SYS_SYMLINK
}

func isLegacyChmodChownSyscall(nr int) bool {
	return nr == unix.SYS_CHMOD || nr == unix.SYS_CHOWN ||
		nr == unix.SYS_UTIME || nr == unix.SYS_UTIMES
}

func isLegacyNoFollowChownSyscall(nr int) bool {
	return nr == unix.SYS_LCHOWN
}

func isLegacyFutimesatSyscall(nr int) bool {
	return nr == unix.SYS_FUTIMESAT
}
