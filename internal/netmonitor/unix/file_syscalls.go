//go:build linux && cgo

package unix

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"unsafe"

	"golang.org/x/sys/unix"
)

// isOpenSyscall returns true if nr is an open-family syscall that returns a
// file descriptor. These are the syscalls eligible for AddFD emulation.
func isOpenSyscall(nr int32) bool {
	switch nr {
	case unix.SYS_OPENAT, unix.SYS_OPENAT2:
		return true
	default:
		return isLegacyOpenSyscallNr(nr)
	}
}

// isFileSyscall returns true if nr is a file I/O syscall we monitor.
func isFileSyscall(nr int32) bool {
	switch nr {
	case unix.SYS_OPENAT, unix.SYS_OPENAT2,
		unix.SYS_UNLINKAT, unix.SYS_MKDIRAT,
		unix.SYS_RENAMEAT, unix.SYS_RENAMEAT2, unix.SYS_LINKAT, unix.SYS_SYMLINKAT,
		unix.SYS_FCHMOD, unix.SYS_FCHMODAT, unix.SYS_FCHMODAT2,
		unix.SYS_FCHOWN, unix.SYS_FCHOWNAT,
		unix.SYS_STATX, unix.SYS_NEWFSTATAT, unix.SYS_FACCESSAT2,
		unix.SYS_READLINKAT, unix.SYS_MKNODAT,
		unix.SYS_TRUNCATE, unix.SYS_FTRUNCATE,
		unix.SYS_UTIMENSAT, unix.SYS_SETXATTR, unix.SYS_LSETXATTR,
		unix.SYS_FSETXATTR, unix.SYS_REMOVEXATTR, unix.SYS_LREMOVEXATTR,
		unix.SYS_FREMOVEXATTR:
		return true
	default:
		return isLegacyFileSyscall(nr)
	}
}

// shouldFallbackToContinue returns true when an open-family syscall should
// use CONTINUE instead of AddFD emulation. This applies when:
//   - openat2 has non-zero RESOLVE_* flags (the supervisor cannot replicate
//     these resolution semantics).
//   - O_TMPFILE is used (file has no path to open via /proc/<pid>/root).
//
// emulableFlagMask is the set of open flags the supervisor can faithfully replicate.
const emulableFlagMask = unix.O_RDONLY | unix.O_WRONLY | unix.O_RDWR |
	unix.O_APPEND | unix.O_TRUNC | unix.O_CREAT | unix.O_EXCL |
	unix.O_NOFOLLOW | unix.O_DIRECTORY | unix.O_PATH | unix.O_NOCTTY |
	unix.O_CLOEXEC | unix.O_NONBLOCK | unix.O_SYNC | unix.O_DSYNC

// openatWriteMask defines flags that indicate a write/create operation.
// Built from unix constants for cross-architecture correctness.
// __O_TMPFILE is O_TMPFILE without O_DIRECTORY (O_TMPFILE = __O_TMPFILE|O_DIRECTORY).
const openatWriteMask = unix.O_WRONLY | unix.O_RDWR | unix.O_CREAT |
	unix.O_TRUNC | unix.O_APPEND | (unix.O_TMPFILE &^ unix.O_DIRECTORY)

// isReadOnlyOpen returns true if the flags indicate a read-only open
// (no write, create, truncate, append, or tmpfile flags set).
func isReadOnlyOpen(flags uint32) bool {
	return flags&openatWriteMask == 0
}

// isReadOnlyFileOp returns true if the syscall+flags combination represents
// a read-only file operation. For open-family syscalls this checks the open
// flags; for non-open syscalls it checks whether the syscall itself is
// inherently read-only (stat, access, readlink) vs mutating.
func isReadOnlyFileOp(nr int32, flags uint32) bool {
	switch nr {
	case unix.SYS_OPENAT, unix.SYS_OPENAT2:
		return isReadOnlyOpen(flags)
	case unix.SYS_STATX, unix.SYS_NEWFSTATAT, unix.SYS_FACCESSAT2, unix.SYS_READLINKAT:
		return true
	default:
		if isLegacyOpenSyscallNr(nr) {
			return isReadOnlyOpen(flags)
		}
		// All other file syscalls (unlinkat, mkdirat, renameat2, linkat,
		// symlinkat, fchmodat, fchownat, mknodat, and legacy equivalents)
		// are mutating operations.
		return false
	}
}

// shouldFallbackToContinue returns true when an open-family syscall should
// use CONTINUE instead of AddFD emulation. openat2 is ALWAYS routed to
// CONTINUE because its extended semantics (RESOLVE_* flags, how_size
// versioning, mode validation) cannot be faithfully replicated by the
// supervisor. Only plain openat/open/creat are emulated.
func shouldFallbackToContinue(nr int32, flags uint32, resolveFlags uint64) bool {
	// openat2: always CONTINUE — too many semantic edge cases to emulate safely.
	if nr == unix.SYS_OPENAT2 {
		return true
	}
	// Let the kernel enforce O_NOFOLLOW on the original leaf, not a resolved target.
	if flags&unix.O_NOFOLLOW != 0 || flags&unix.O_TMPFILE == unix.O_TMPFILE {
		return true
	}
	// If the child passed flags the supervisor can't replicate, fall back
	// to CONTINUE rather than silently dropping bits.
	if flags & ^uint32(emulableFlagMask) != 0 {
		return true
	}
	return false
}

// FileArgs holds parsed file syscall arguments.
type FileArgs struct {
	Dirfd   int32
	PathPtr uint64
	Flags   uint32
	Mode    uint32

	// For rename/link syscalls that operate on two paths.
	HasSecondPath bool
	Dirfd2        int32
	PathPtr2      uint64

	// For openat2: pointer to open_how struct in tracee memory.
	HowPtr       uint64
	ResolveFlags uint64

	// HasFdPath means Arg0 is a file descriptor whose path must be resolved
	// from /proc/<pid>/fd/<n> (ftruncate), not a path pointer.
	HasFdPath bool
	FdPath    int32
}

// extractFileArgs extracts file arguments based on syscall number.
func extractFileArgs(args SyscallArgs) FileArgs {
	switch args.Nr {
	case unix.SYS_OPENAT:
		// openat(dirfd, path, flags, mode)
		return FileArgs{
			Dirfd:   int32(args.Arg0),
			PathPtr: args.Arg1,
			Flags:   uint32(args.Arg2),
			Mode:    uint32(args.Arg3),
		}

	case unix.SYS_OPENAT2:
		// openat2(dirfd, path, how, size)
		// Arg2 is a pointer to struct open_how in tracee memory.
		// Actual flags/mode must be read at runtime via ProcessVMReadv.
		return FileArgs{
			Dirfd:   int32(args.Arg0),
			PathPtr: args.Arg1,
			HowPtr:  args.Arg2,
		}

	case unix.SYS_UNLINKAT:
		// unlinkat(dirfd, path, flags)
		return FileArgs{
			Dirfd:   int32(args.Arg0),
			PathPtr: args.Arg1,
			Flags:   uint32(args.Arg2),
		}

	case unix.SYS_MKDIRAT:
		// mkdirat(dirfd, path, mode)
		return FileArgs{
			Dirfd:   int32(args.Arg0),
			PathPtr: args.Arg1,
			Mode:    uint32(args.Arg2),
		}

	case unix.SYS_RENAMEAT, unix.SYS_RENAMEAT2:
		// renameat(2)(olddirfd, oldpath, newdirfd, newpath[, flags])
		return FileArgs{
			Dirfd:         int32(args.Arg0),
			PathPtr:       args.Arg1,
			Flags:         uint32(args.Arg4),
			HasSecondPath: true,
			Dirfd2:        int32(args.Arg2),
			PathPtr2:      args.Arg3,
		}

	case unix.SYS_LINKAT:
		// linkat(olddirfd, oldpath, newdirfd, newpath, flags)
		return FileArgs{
			Dirfd:         int32(args.Arg0),
			PathPtr:       args.Arg1,
			Flags:         uint32(args.Arg4),
			HasSecondPath: true,
			Dirfd2:        int32(args.Arg2),
			PathPtr2:      args.Arg3,
		}

	case unix.SYS_SYMLINKAT:
		// symlinkat(target, newdirfd, linkpath)
		// Primary path is the linkpath (where the symlink is created).
		return FileArgs{
			Dirfd:   int32(args.Arg1), // newdirfd
			PathPtr: args.Arg2,        // linkpath
		}

	case unix.SYS_FCHMODAT:
		// fchmodat(dirfd, path, mode, flags)
		return FileArgs{
			Dirfd:   int32(args.Arg0),
			PathPtr: args.Arg1,
			Mode:    uint32(args.Arg2),
			Flags:   uint32(args.Arg3),
		}

	case unix.SYS_FCHMODAT2:
		return FileArgs{
			Dirfd:   int32(args.Arg0),
			PathPtr: args.Arg1,
			Mode:    uint32(args.Arg2),
			Flags:   uint32(args.Arg3),
		}

	case unix.SYS_FCHOWNAT:
		// fchownat(dirfd, path, owner, group, flags)
		return FileArgs{
			Dirfd:   int32(args.Arg0),
			PathPtr: args.Arg1,
			Flags:   uint32(args.Arg4),
		}

	case unix.SYS_STATX:
		return FileArgs{Dirfd: int32(args.Arg0), PathPtr: args.Arg1, Flags: uint32(args.Arg2)}
	case unix.SYS_NEWFSTATAT:
		return FileArgs{Dirfd: int32(args.Arg0), PathPtr: args.Arg1, Flags: uint32(args.Arg3)}
	case unix.SYS_FACCESSAT2:
		return FileArgs{Dirfd: int32(args.Arg0), PathPtr: args.Arg1, Flags: uint32(args.Arg3)}
	case unix.SYS_READLINKAT:
		return FileArgs{Dirfd: int32(args.Arg0), PathPtr: args.Arg1}
	case unix.SYS_MKNODAT:
		return FileArgs{Dirfd: int32(args.Arg0), PathPtr: args.Arg1, Mode: uint32(args.Arg2)}
	case unix.SYS_UTIMENSAT:
		// futimens uses utimensat(fd, NULL, times, 0), without AT_EMPTY_PATH.
		if args.Arg1 == 0 {
			return FileArgs{HasFdPath: true, FdPath: int32(args.Arg0), Flags: uint32(args.Arg3)}
		}
		return FileArgs{Dirfd: int32(args.Arg0), PathPtr: args.Arg1, Flags: uint32(args.Arg3)}
	case unix.SYS_SETXATTR, unix.SYS_LSETXATTR,
		unix.SYS_REMOVEXATTR, unix.SYS_LREMOVEXATTR:
		return FileArgs{Dirfd: int32(unix.AT_FDCWD), PathPtr: args.Arg0}

	case unix.SYS_FSETXATTR, unix.SYS_FREMOVEXATTR:
		return FileArgs{HasFdPath: true, FdPath: int32(args.Arg0)}

	case unix.SYS_TRUNCATE:
		// truncate(path, length) — no dirfd, follows symlinks.
		return FileArgs{Dirfd: int32(unix.AT_FDCWD), PathPtr: args.Arg0}

	case unix.SYS_FTRUNCATE, unix.SYS_FCHMOD, unix.SYS_FCHOWN:
		// These syscalls operate on the file named by fd.
		return FileArgs{HasFdPath: true, FdPath: int32(args.Arg0)}

	default:
		return extractLegacyFileArgs(args)
	}
}

// readOpenHow reads the open_how struct from tracee memory for openat2 syscalls.
// struct open_how { __u64 flags; __u64 mode; __u64 resolve; }
func readOpenHow(pid int, howPtr uint64) (flags uint64, mode uint64, err error) {
	if howPtr == 0 {
		return 0, 0, ErrNullPtr
	}

	// open_how is 24 bytes: flags(8) + mode(8) + resolve(8)
	var buf [24]byte
	liov := unix.Iovec{Base: &buf[0], Len: 24}
	riov := unix.RemoteIovec{Base: uintptr(howPtr), Len: 24}

	n, err := unix.ProcessVMReadv(pid, []unix.Iovec{liov}, []unix.RemoteIovec{riov}, 0)
	if err != nil || n != 24 {
		if err != nil {
			return 0, 0, fmt.Errorf("%w: open_how: %v", ErrReadMemory, err)
		}
		return 0, 0, fmt.Errorf("%w: open_how: short read (%d/24 bytes)", ErrReadMemory, n)
	}

	// Parse little-endian uint64s
	flags = *(*uint64)(unsafe.Pointer(&buf[0]))
	mode = *(*uint64)(unsafe.Pointer(&buf[8]))
	return flags, mode, nil
}

// readOpenHowWithFallback is like readOpenHow but falls back to /proc/<pid>/mem
// when ProcessVMReadv fails. Use when openat2 flag parsing must succeed to
// evaluate file policy (deny rules cannot be checked without knowing the flags).
func readOpenHowWithFallback(pid int, howPtr uint64) (flags uint64, mode uint64, resolve uint64, err error) {
	if howPtr == 0 {
		return 0, 0, 0, ErrNullPtr
	}

	var buf [24]byte
	liov := unix.Iovec{Base: &buf[0], Len: 24}
	riov := unix.RemoteIovec{Base: uintptr(howPtr), Len: 24}

	n, err := unix.ProcessVMReadv(pid, []unix.Iovec{liov}, []unix.RemoteIovec{riov}, 0)
	if err != nil || n != 24 {
		n, ferr := readProcMemStrict(pid, howPtr, buf[:])
		if ferr != nil || n != 24 {
			return 0, 0, 0, fmt.Errorf("%w: open_how: process_vm_readv: %v, /proc/mem: %v", ErrReadMemory, err, ferr)
		}
	}

	flags = *(*uint64)(unsafe.Pointer(&buf[0]))
	mode = *(*uint64)(unsafe.Pointer(&buf[8]))
	resolve = *(*uint64)(unsafe.Pointer(&buf[16]))
	return flags, mode, resolve, nil
}

// readOpenHowResolve reads only the resolve field (offset 16) from the
// openat2 open_how struct in tracee memory. Returns the resolve flags and
// an error. On error, the caller must force CONTINUE fallback — never
// emulate when resolve flags are unknown.
func readOpenHowResolve(pid int, howPtr uint64) (uint64, error) {
	if howPtr == 0 {
		return 0, nil
	}
	var buf [8]byte
	liov := unix.Iovec{Base: &buf[0], Len: 8}
	riov := unix.RemoteIovec{Base: uintptr(howPtr + 16), Len: 8}
	_, err := unix.ProcessVMReadv(pid, []unix.Iovec{liov}, []unix.RemoteIovec{riov}, 0)
	if err != nil {
		return 0, fmt.Errorf("read open_how resolve: %w", err)
	}
	return *(*uint64)(unsafe.Pointer(&buf[0])), nil
}

// syscallToOperation maps a file syscall number and flags to a policy operation string.
func syscallToOperation(nr int32, flags uint32) string {
	switch nr {
	case unix.SYS_OPENAT, unix.SYS_OPENAT2:
		// O_TMPFILE creates an unnamed temporary inode — always "create".
		if flags&unix.O_TMPFILE == unix.O_TMPFILE {
			return "create"
		}
		// O_CREAT|O_EXCL is atomic exclusive creation (fails if file exists) — "create".
		// Plain O_CREAT without O_EXCL is open-or-create: behaves as "write" for
		// existing files, which is the shell-redirection pattern (> /dev/null).
		if flags&(unix.O_CREAT|unix.O_EXCL) == (unix.O_CREAT | unix.O_EXCL) {
			return "create"
		}
		if flags&(unix.O_WRONLY|unix.O_RDWR|unix.O_APPEND|unix.O_TRUNC|unix.O_CREAT) != 0 {
			return "write"
		}
		return "open"

	case unix.SYS_UNLINKAT:
		if flags&unix.AT_REMOVEDIR != 0 {
			return "rmdir"
		}
		return "delete"

	case unix.SYS_MKDIRAT:
		return "mkdir"
	case unix.SYS_RENAMEAT, unix.SYS_RENAMEAT2:
		return "rename"
	case unix.SYS_LINKAT:
		return "link"
	case unix.SYS_SYMLINKAT:
		return "symlink"
	case unix.SYS_FCHMOD, unix.SYS_FCHMODAT, unix.SYS_FCHMODAT2:
		return "chmod"
	case unix.SYS_FCHOWN, unix.SYS_FCHOWNAT:
		return "chown"
	case unix.SYS_STATX, unix.SYS_NEWFSTATAT:
		return "stat"
	case unix.SYS_FACCESSAT2:
		return "access"
	case unix.SYS_READLINKAT:
		return "readlink"
	case unix.SYS_MKNODAT:
		return "mknod"
	case unix.SYS_TRUNCATE, unix.SYS_FTRUNCATE, unix.SYS_UTIMENSAT,
		unix.SYS_SETXATTR, unix.SYS_LSETXATTR, unix.SYS_FSETXATTR,
		unix.SYS_REMOVEXATTR, unix.SYS_LREMOVEXATTR, unix.SYS_FREMOVEXATTR:
		return "write"
	default:
		return legacySyscallToOperation(nr, flags)
	}
}

// fileSyscallName returns the human-readable name for a file syscall number.
func fileSyscallName(nr int32) string {
	switch nr {
	case unix.SYS_OPENAT:
		return "openat"
	case unix.SYS_OPENAT2:
		return "openat2"
	case unix.SYS_UNLINKAT:
		return "unlinkat"
	case unix.SYS_MKDIRAT:
		return "mkdirat"
	case unix.SYS_RENAMEAT:
		return "renameat"
	case unix.SYS_RENAMEAT2:
		return "renameat2"
	case unix.SYS_LINKAT:
		return "linkat"
	case unix.SYS_SYMLINKAT:
		return "symlinkat"
	case unix.SYS_FCHMOD:
		return "fchmod"
	case unix.SYS_FCHMODAT:
		return "fchmodat"
	case unix.SYS_FCHMODAT2:
		return "fchmodat2"
	case unix.SYS_FCHOWN:
		return "fchown"
	case unix.SYS_FCHOWNAT:
		return "fchownat"
	case unix.SYS_STATX:
		return "statx"
	case unix.SYS_NEWFSTATAT:
		return "newfstatat"
	case unix.SYS_FACCESSAT2:
		return "faccessat2"
	case unix.SYS_READLINKAT:
		return "readlinkat"
	case unix.SYS_MKNODAT:
		return "mknodat"
	case unix.SYS_TRUNCATE:
		return "truncate"
	case unix.SYS_FTRUNCATE:
		return "ftruncate"
	case unix.SYS_UTIMENSAT:
		return "utimensat"
	case unix.SYS_SETXATTR:
		return "setxattr"
	case unix.SYS_LSETXATTR:
		return "lsetxattr"
	case unix.SYS_FSETXATTR:
		return "fsetxattr"
	case unix.SYS_REMOVEXATTR:
		return "removexattr"
	case unix.SYS_LREMOVEXATTR:
		return "lremovexattr"
	case unix.SYS_FREMOVEXATTR:
		return "fremovexattr"
	default:
		return legacyFileSyscallName(nr)
	}
}

// resolveFileArgsPath resolves the subject path of a file syscall, using the fd
// when the syscall carries one (e.g. ftruncate or futimens) instead of a path pointer.
func resolveFileArgsPath(pid int, fileArgs FileArgs) (string, error) {
	if !fileArgs.HasFdPath {
		return resolvePathAt(pid, fileArgs.Dirfd, fileArgs.PathPtr)
	}
	if fileArgs.FdPath == int32(unix.AT_FDCWD) {
		return os.Readlink(fmt.Sprintf("/proc/%d/cwd", pid))
	}
	return os.Readlink(fmt.Sprintf("/proc/%d/fd/%d", pid, fileArgs.FdPath))
}

func isKernelPseudoPath(path string) bool {
	for _, prefix := range []string{"pipe:[", "socket:[", "anon_inode:["} {
		if strings.HasPrefix(path, prefix) {
			return true
		}
	}
	return false
}

// resolveTraceeSymlink follows symlinks in the tracee's filesystem view, so a
// rule matches the inode the kernel actually touches. A path that does not
// exist yet resolves through its parent, keeping the basename.
func resolveTraceeSymlink(pid int, path string, followLeaf bool) (string, error) {
	if !filepath.IsAbs(path) {
		return path, nil
	}
	root, err := os.Readlink(filepath.Join(string(filepath.Separator), "proc", strconv.Itoa(pid), "root"))
	if err != nil {
		return "", err
	}
	separator := string(filepath.Separator)
	resolved := separator
	pending := strings.Split(path, separator)
	links := 0
	allowMissing := true
	for len(pending) > 0 {
		component := pending[0]
		pending = pending[1:]
		switch component {
		case "", ".":
			continue
		case "..":
			// Pop only resolved components: a preceding symlink may have changed the parent.
			resolved = filepath.Dir(resolved)
			if _, err := os.Lstat(filepath.Join(root, resolved)); err != nil {
				return "", err
			}
			continue
		}
		if resolved == filepath.Join(separator, "proc") && (component == "self" || component == "thread-self") {
			component = strconv.Itoa(pid)
		}
		next := filepath.Join(resolved, component)
		info, err := os.Lstat(filepath.Join(root, next))
		if err != nil {
			if os.IsNotExist(err) && len(pending) == 0 && allowMissing {
				return next, nil
			}
			return "", err
		}
		if len(pending) == 0 && !followLeaf {
			return next, nil
		}
		if info.Mode()&os.ModeSymlink != 0 {
			links++
			if links > 40 {
				return "", unix.ELOOP
			}
			procPath := filepath.Join(root, next)
			target, err := os.Readlink(procPath)
			if err != nil {
				return "", err
			}
			// Magic links for pipes and sockets have non-filesystem targets.
			// Surface the pseudo-path so the file handler can allow it instead
			// of treating it as a missing path under /proc/<pid>/fd.
			if isKernelPseudoPath(target) {
				if targetInfo, statErr := os.Stat(procPath); statErr == nil {
					mode := targetInfo.Mode()
					if mode&os.ModeSocket != 0 || mode&os.ModeNamedPipe != 0 {
						return target, nil
					}
				}
			}
			// shortcut: deny dangling leaves; resolve intended targets if symlink creates must be supported.
			if len(pending) == 0 {
				allowMissing = false
			}
			if filepath.IsAbs(target) {
				resolved = separator
			}
			pending = append(strings.Split(target, separator), pending...)
			continue
		}
		if len(pending) > 0 && !info.IsDir() {
			return "", unix.ENOTDIR
		}
		resolved = next
	}
	return resolved, nil
}

func fileSyscallFollowsLeaf(nr int32, flags uint32, resolveFlags uint64) bool {
	if follow, ok := legacyFileSyscallFollowsLeaf(nr, flags); ok {
		return follow
	}
	if isOpenSyscall(nr) {
		return flags&unix.O_NOFOLLOW == 0 && flags&(unix.O_CREAT|unix.O_EXCL) != unix.O_CREAT|unix.O_EXCL &&
			(nr != unix.SYS_OPENAT2 || resolveFlags&unix.RESOLVE_NO_SYMLINKS == 0)
	}
	switch nr {
	case unix.SYS_READLINKAT:
		return false
	case unix.SYS_LINKAT:
		return flags&unix.AT_SYMLINK_FOLLOW != 0
	case unix.SYS_STATX, unix.SYS_NEWFSTATAT, unix.SYS_FACCESSAT2,
		unix.SYS_FCHOWNAT, unix.SYS_FCHMODAT2, unix.SYS_UTIMENSAT:
		return flags&unix.AT_SYMLINK_NOFOLLOW == 0
	case unix.SYS_LSETXATTR, unix.SYS_LREMOVEXATTR:
		return false
	}
	switch syscallToOperation(nr, flags) {
	case "delete", "rmdir", "rename", "link", "mkdir", "mknod", "symlink":
		return false
	default:
		return true
	}
}

// resolveOpenat2Path uses a side-effect-free kernel lookup so RESOLVE_* policy
// subjects obey the same dirfd root, mount and symlink constraints as the tracee.
func resolveOpenat2Path(pid int, fileArgs FileArgs) (string, error) {
	path, err := readStringWithFallback(pid, fileArgs.PathPtr, 4096)
	if err != nil {
		return "", err
	}
	separator := string(filepath.Separator)
	proc := filepath.Join(separator, "proc", strconv.Itoa(pid))
	root, err := os.Readlink(filepath.Join(proc, "root"))
	if err != nil {
		return "", err
	}
	if root != separator && fileArgs.ResolveFlags&(unix.RESOLVE_IN_ROOT|unix.RESOLVE_BENEATH) == 0 {
		return "", fmt.Errorf("cannot replicate unrooted openat2 lookup in tracee root %q", root)
	}
	anchor := filepath.Join(proc, "cwd")
	if filepath.IsAbs(path) && fileArgs.ResolveFlags&unix.RESOLVE_IN_ROOT == 0 {
		anchor = filepath.Join(proc, "root")
	} else if fileArgs.Dirfd != unix.AT_FDCWD {
		anchor = filepath.Join(proc, "fd", strconv.Itoa(int(fileArgs.Dirfd)))
	}
	dirfd, err := unix.Open(anchor, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return "", err
	}
	defer unix.Close(dirfd)
	how := &unix.OpenHow{Flags: uint64(unix.O_PATH | unix.O_CLOEXEC | int(fileArgs.Flags&unix.O_NOFOLLOW)), Resolve: fileArgs.ResolveFlags}
	resolvedFD, err := unix.Openat2(dirfd, path, how)
	var leaf string
	if err == unix.ENOENT {
		// A missing create leaf is valid, but a dangling symlink must not be
		// mistaken for a new entry at the link's pathname.
		how.Flags |= unix.O_NOFOLLOW
		probe, probeErr := unix.Openat2(dirfd, path, how)
		if probeErr == nil {
			unix.Close(probe)
			return "", fmt.Errorf("openat2 dangling leaf %q", path)
		}
		if probeErr != unix.ENOENT {
			return "", probeErr
		}
		var parent string
		parent, leaf = filepath.Split(path)
		if leaf == "" {
			return "", err
		}
		if parent == "" {
			parent = "."
		}
		how.Flags = unix.O_PATH | unix.O_DIRECTORY | unix.O_CLOEXEC
		resolvedFD, err = unix.Openat2(dirfd, parent, how)
	}
	if err != nil {
		return "", err
	}
	defer unix.Close(resolvedFD)
	resolved, err := os.Readlink(filepath.Join(separator, "proc", "self", "fd", strconv.Itoa(resolvedFD)))
	if err != nil {
		return "", err
	}
	rel, err := filepath.Rel(root, resolved)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+separator) {
		return "", fmt.Errorf("openat2 subject %q escapes tracee root %q", resolved, root)
	}
	return filepath.Join(separator, rel, leaf), nil
}

func fileSyscallAllowsEmptyPath(nr int32, flags uint32) bool {
	switch nr {
	case unix.SYS_READLINKAT:
		return true // readlinkat supports an empty pathname without AT_EMPTY_PATH.
	case unix.SYS_STATX, unix.SYS_NEWFSTATAT, unix.SYS_FACCESSAT2,
		unix.SYS_FCHOWNAT, unix.SYS_FCHMODAT2, unix.SYS_LINKAT,
		unix.SYS_UTIMENSAT:
		return flags&unix.AT_EMPTY_PATH != 0
	default:
		return false
	}
}

func isFdBoundFileOperation(pid int, nr int32, fileArgs FileArgs) bool {
	if fileArgs.HasFdPath {
		return true
	}
	if !fileSyscallAllowsEmptyPath(nr, fileArgs.Flags) {
		return false
	}
	name, err := readStringWithFallback(pid, fileArgs.PathPtr, 4096)
	return err == nil && name == ""
}

func resolveFileSymlinks(pid int, syscall int32, fileArgs FileArgs, path, path2 string) (string, string, bool, error) {
	if syscall == unix.SYS_OPENAT2 && fileArgs.ResolveFlags != 0 {
		resolved, err := resolveOpenat2Path(pid, fileArgs)
		return resolved, "", false, err
	}
	descriptorPath := fileArgs.HasFdPath
	if !descriptorPath && fileSyscallAllowsEmptyPath(syscall, fileArgs.Flags) {
		name, err := readStringWithFallback(pid, fileArgs.PathPtr, 4096)
		if err != nil {
			return "", "", false, err
		}
		if name == "" {
			var err error
			path, err = resolveFileArgsPath(pid, FileArgs{HasFdPath: true, FdPath: fileArgs.Dirfd})
			if err != nil {
				return "", "", false, err
			}
			descriptorPath = true
		}
	}
	// Descriptor operations already name an inode, even an O_PATH symlink inode.
	resolved := path
	if !descriptorPath {
		var err error
		resolved, err = resolveTraceeSymlink(pid, path, fileSyscallFollowsLeaf(syscall, fileArgs.Flags, fileArgs.ResolveFlags))
		if err != nil {
			return "", "", false, err
		}
	}
	symlinkSnapshot := syscall == unix.SYS_TRUNCATE && resolved != path
	if path2 == "" {
		return resolved, "", symlinkSnapshot, nil
	}
	resolved2, err := resolveTraceeSymlink(pid, path2, false)
	if err != nil {
		return "", "", false, err
	}
	return resolved, resolved2, symlinkSnapshot, nil
}

// resolvePathAt reads a path string from tracee memory and resolves it
// relative to the given dirfd, preserving components for symlink traversal.
// If relative, it is resolved against:
//   - /proc/<pid>/cwd when dirfd == AT_FDCWD (-100)
//   - /proc/<pid>/fd/<dirfd> otherwise
func resolvePathAt(pid int, dirfd int32, pathPtr uint64) (string, error) {
	return resolvePathAtImpl(pid, dirfd, pathPtr, false)
}

// resolvePathAtWithFallback is like resolvePathAt but uses /proc/<pid>/mem
// as a fallback when ProcessVMReadv fails. Use this only for write operations
// where the path must be resolved to evaluate deny rules.
func resolvePathAtWithFallback(pid int, dirfd int32, pathPtr uint64) (string, error) {
	return resolvePathAtImpl(pid, dirfd, pathPtr, true)
}

func resolvePathAtImpl(pid int, dirfd int32, pathPtr uint64, useFallback bool) (string, error) {
	var path string
	var err error
	if useFallback {
		path, err = readStringWithFallback(pid, pathPtr, 4096)
	} else {
		path, err = readString(pid, pathPtr, 4096)
	}
	if err != nil {
		return "", fmt.Errorf("read path from tracee: %w", err)
	}

	// Do not clean before symlink traversal: link/.. need not name its lexical parent.
	if filepath.IsAbs(path) {
		return path, nil
	}

	// Relative path: resolve against dirfd
	const atFDCWD = -100
	if dirfd == atFDCWD {
		cwd, err := os.Readlink(fmt.Sprintf("/proc/%d/cwd", pid))
		if err != nil {
			return "", fmt.Errorf("resolve cwd for pid %d: %w", pid, err)
		}
		return cwd + string(filepath.Separator) + path, nil
	}

	// Resolve relative to dirfd
	dirPath, err := os.Readlink(fmt.Sprintf("/proc/%d/fd/%d", pid, dirfd))
	if err != nil {
		return "", fmt.Errorf("resolve fd %d for pid %d: %w", dirfd, pid, err)
	}
	return dirPath + string(filepath.Separator) + path, nil
}

// resolveProcFD detects and resolves /proc/self/fd/N, /proc/thread-self/fd/N,
// /proc/<pid>/fd/N, /dev/fd/N, and /dev/stdin|stdout|stderr paths to their
// actual targets. This prevents policy bypass by re-deriving paths from file
// descriptors.
//
// For /proc/<pid>/fd/N, accepts both the TID (task ID from seccomp notify)
// and the TGID (thread-group leader PID), since multi-threaded processes may
// reference either.
//
// Only substitutes the path when the resolved target is an absolute filesystem
// path. Pseudo-paths (pipe:[...], socket:[...], anon_inode:[...]) are left
// as-is since they are not subject to file policy.
func resolveProcFD(pid int, path string) (string, bool) {
	var fdStr string

	switch {
	case strings.HasPrefix(path, "/proc/self/fd/"):
		fdStr = path[len("/proc/self/fd/"):]
	case strings.HasPrefix(path, "/proc/thread-self/fd/"):
		fdStr = path[len("/proc/thread-self/fd/"):]
	case strings.HasPrefix(path, "/dev/fd/"):
		fdStr = path[len("/dev/fd/"):]
	case path == "/dev/stdin":
		fdStr = "0"
	case path == "/dev/stdout":
		fdStr = "1"
	case path == "/dev/stderr":
		fdStr = "2"
	default:
		if !matchesProcPidFD(pid, path, &fdStr) {
			return path, false
		}
	}

	// Split fd number from any trailing path components.
	// E.g., "/proc/self/fd/3/subpath" → fdNum="3", suffix="/subpath"
	var suffix string
	if slashIdx := strings.IndexByte(fdStr, '/'); slashIdx >= 0 {
		suffix = fdStr[slashIdx:]
		fdStr = fdStr[:slashIdx]
	}

	if _, err := strconv.Atoi(fdStr); err != nil {
		return path, false
	}

	target, err := os.Readlink(fmt.Sprintf("/proc/%d/fd/%s", pid, fdStr))
	if err != nil {
		return path, false
	}

	// Only substitute when the resolved target is an absolute filesystem path.
	// Pseudo-paths like pipe:[12345], socket:[...], anon_inode:[...] are not
	// subject to file policy evaluation.
	if !strings.HasPrefix(target, "/") {
		return path, false
	}
	// When a suffix exists (e.g., /proc/self/fd/3/subpath), verify that the
	// fd target is a directory. For non-directory fds, the kernel would return
	// ENOTDIR — don't rewrite the path (let the kernel handle it via CONTINUE).
	if suffix != "" {
		fi, err := os.Stat(target)
		if err != nil || !fi.IsDir() {
			return path, false
		}
		target += suffix // Preserve unresolved symlink/.. components.
	}
	return target, true
}

// matchesProcPidFD checks if path matches /proc/<N>/fd/<M> where N is either
// the given pid (TID) or the thread-group leader (TGID) of that pid.
func matchesProcPidFD(pid int, path string, fdStr *string) bool {
	// Try exact TID match first.
	prefix := fmt.Sprintf("/proc/%d/fd/", pid)
	if strings.HasPrefix(path, prefix) {
		*fdStr = path[len(prefix):]
		return true
	}

	// Try TGID match — in multi-threaded processes, the TID from seccomp
	// notify may differ from the process-level PID (TGID).
	tgid := readTGID(pid)
	if tgid > 0 && tgid != pid {
		prefix = fmt.Sprintf("/proc/%d/fd/", tgid)
		if strings.HasPrefix(path, prefix) {
			*fdStr = path[len(prefix):]
			return true
		}
	}

	return false
}

// readTGID reads the thread group ID (Tgid) from /proc/<tid>/status.
func readTGID(tid int) int {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", tid))
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "Tgid:") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				v, err := strconv.Atoi(fields[1])
				if err == nil {
					return v
				}
			}
			break
		}
	}
	return 0
}
