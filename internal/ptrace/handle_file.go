//go:build linux

package ptrace

import (
	"context"
	"encoding/binary"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

// syscallToOperation maps a file syscall number and flags to an operation string.
func syscallToOperation(nr int, flags int) string {
	switch nr {
	case unix.SYS_OPENAT, unix.SYS_OPENAT2:
		return openatOperation(flags)
	case unix.SYS_UNLINKAT:
		if flags&unix.AT_REMOVEDIR != 0 {
			return "rmdir"
		}
		return "delete"
	case unix.SYS_MKDIRAT:
		return "mkdir"
	case unix.SYS_RENAMEAT, unix.SYS_RENAMEAT2:
		return "rename"
	case unix.SYS_TRUNCATE, unix.SYS_FTRUNCATE, unix.SYS_UTIMENSAT,
		unix.SYS_SETXATTR, unix.SYS_LSETXATTR, unix.SYS_FSETXATTR,
		unix.SYS_REMOVEXATTR, unix.SYS_LREMOVEXATTR, unix.SYS_FREMOVEXATTR:
		return "write"
	case unix.SYS_MKNODAT:
		return "mknod"
	case unix.SYS_LINKAT:
		return "link"
	case unix.SYS_SYMLINKAT:
		return "symlink"
	case unix.SYS_FCHMOD, unix.SYS_FCHMODAT, unix.SYS_FCHMODAT2:
		return "chmod"
	case unix.SYS_FCHOWN, unix.SYS_FCHOWNAT:
		return "chown"
	default:
		return syscallToOperationLegacy(nr, flags)
	}
}

func openatOperation(flags int) string {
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
}

// resolveDirFD resolves the base directory for a *at syscall.
// AT_FDCWD (-100) returns the tracee's cwd. Otherwise reads /proc/<tid>/fd/<dirfd>.
func resolveDirFD(tid int, dirfd int) (string, error) {
	if dirfd == unix.AT_FDCWD {
		return os.Readlink(fmt.Sprintf("/proc/%d/cwd", tid))
	}
	return os.Readlink(fmt.Sprintf("/proc/%d/fd/%d", tid, dirfd))
}

// resolvePath resolves a path from a *at syscall to an absolute canonical path.
// This follows symlinks on the final component (suitable for openat, fchmodat
// without AT_SYMLINK_NOFOLLOW, etc.). For nonexistent files (e.g. create
// operations), resolves the parent directory and appends the basename.
func resolvePath(tid int, dirfd int, path string) (string, error) {
	full, err := resolveToAbsolute(tid, dirfd, path)
	if err != nil {
		return "", err
	}

	// Resolve through the tracee's filesystem view via /proc/<tid>/root
	// to correctly handle symlinks visible only to the tracee.
	resolved, err := resolveViaProc(tid, full)
	if err == nil {
		return resolved, nil
	}

	// Only fall back for nonexistent files (e.g. create operations).
	// For other errors (EACCES, ELOOP, ENOTDIR), propagate them so
	// callers can fail closed rather than operating on an unresolved path.
	if !os.IsNotExist(err) {
		return "", fmt.Errorf("resolve path %q: %w", full, err)
	}

	// Guard against dangling symlinks: if the leaf itself exists as a symlink
	// but its target doesn't, Lstat will succeed. The kernel would follow the
	// symlink on O_CREAT, potentially creating a file in a forbidden directory.
	// Fail closed because we can't determine the real target path.
	procPath := fmt.Sprintf("/proc/%d/root%s", tid, full)
	if fi, lstatErr := os.Lstat(procPath); lstatErr == nil && fi.Mode()&os.ModeSymlink != 0 {
		return "", fmt.Errorf("resolve path %q: dangling symlink", full)
	}

	return resolveParentViaProc(tid, full)
}

// resolvePathNoFollow resolves a path without following the final symlink
// component. Used for syscalls that operate on directory entries rather than
// their targets (e.g. unlinkat, renameat2, linkat newpath).
func resolvePathNoFollow(tid int, dirfd int, path string) (string, error) {
	full, err := resolveToAbsolute(tid, dirfd, path)
	if err != nil {
		return "", err
	}
	return resolveParentViaProc(tid, full)
}

// resolveToAbsolute converts a potentially relative path to an absolute path
// using the dirfd for resolution. Does NOT clean the path (no filepath.Join)
// to preserve ".." components for correct symlink traversal semantics.
func resolveToAbsolute(tid int, dirfd int, path string) (string, error) {
	if filepath.IsAbs(path) {
		return path, nil
	}
	base, err := resolveDirFD(tid, dirfd)
	if err != nil {
		return "", fmt.Errorf("resolve dirfd %d: %w", dirfd, err)
	}
	return base + "/" + path, nil
}

// resolveViaProc resolves a path through /proc/<tid>/root by walking each
// component manually.  Unlike filepath.EvalSymlinks, this never resolves the
// /proc/<tid>/root magic link itself — it uses it only as a prefix for Lstat
// and Readlink, so symlinks inside the tracee's mount namespace are followed
// correctly (important on gVisor where the magic link doesn't resolve the
// same way as on native Linux).
func resolveViaProc(tid int, path string) (string, error) {
	procRoot := fmt.Sprintf("/proc/%d/root", tid)
	const maxLinks = 255

	// Preserve raw components: the kernel resolves a symlink before applying
	// a following "..", so cleaning the whole path first changes the subject.
	resolved := string(filepath.Separator)
	pending := strings.Split(path, string(filepath.Separator))
	linkCount := 0

	for len(pending) > 0 {
		part := pending[0]
		pending = pending[1:]

		switch part {
		case "", ".":
			continue
		case "..":
			resolved = filepath.Dir(resolved)
			continue
		}

		candidate := filepath.Join(resolved, part)
		fi, err := os.Lstat(procRoot + candidate)
		if err != nil {
			return "", err
		}

		if fi.Mode()&os.ModeSymlink != 0 {
			linkCount++
			if linkCount > maxLinks {
				return "", fmt.Errorf("resolveViaProc: too many symlinks resolving %q", path)
			}
			target, err := os.Readlink(procRoot + candidate)
			if err != nil {
				return "", err
			}
			if filepath.IsAbs(target) {
				resolved = string(filepath.Separator)
			}
			// Prepend raw target components so target ".." is applied after
			// any symlink that precedes it, not before.
			targetParts := strings.Split(target, string(filepath.Separator))
			pending = append(targetParts, pending...)
			continue
		}

		if len(pending) > 0 && !fi.IsDir() {
			return "", unix.ENOTDIR
		}
		resolved = candidate
	}

	return filepath.Clean(resolved), nil
}

// resolveParentViaProc resolves the parent directory through /proc/<tid>/root
// and joins with the basename.
func resolveParentViaProc(tid int, full string) (string, error) {
	// Split without cleaning: filepath.Dir would collapse symlink/..
	// components before the parent is resolved.
	dir, base := filepath.Split(full)
	resolvedDir, err := resolveViaProc(tid, dir)
	if err != nil {
		if os.IsNotExist(err) {
			return full, nil // Parent doesn't exist either; use best-effort path
		}
		return "", fmt.Errorf("resolve parent %q: %w", dir, err)
	}
	return filepath.Join(resolvedDir, base), nil
}

// handleFile intercepts file syscalls for policy evaluation.
func (t *Tracer) handleFile(ctx context.Context, tid int, sc *SyscallContext) {
	if t.cfg.FileHandler == nil || !t.cfg.TraceFile {
		t.allowSyscall(tid)
		return
	}

	nr := sc.Info.Nr

	path, path2, flags, err := t.extractFileArgs(tid, nr, sc.Info.Args)
	if err != nil {
		slog.Warn("handleFile: cannot extract args, denying", "tid", tid, "nr", nr, "error", err)
		t.denySyscall(tid, int(unix.EACCES))
		return
	}

	operation := syscallToOperation(nr, flags)

	t.mu.Lock()
	state := t.tracees[tid]
	var tgid int
	var sessionID string
	if state != nil {
		tgid = state.TGID
		sessionID = state.SessionID
		// Stash flags/operation for exit-time verification (event-loop-only fields).
		if nr == unix.SYS_OPENAT || nr == unix.SYS_OPENAT2 {
			state.LastOpenFlags = flags
			state.LastOpenOp = operation
		}
	}
	t.mu.Unlock()

	// Reset scratch page so redirect/soft-delete operations start fresh.
	t.resetScratchIfPresent(tgid)

	result := t.cfg.FileHandler.HandleFile(ctx, FileContext{
		PID:       tgid,
		SessionID: sessionID,
		Syscall:   nr,
		Path:      path,
		Path2:     path2,
		Operation: operation,
		Flags:     flags,
	})

	// Dispatch based on Action field (new path) or Allow field (legacy path).
	action := result.Action
	if action == "" {
		if result.Allow {
			action = "allow"
		} else {
			action = "deny"
		}
	}

	// Stash entry-time action for exit-time verification (event-loop-only).
	// Exit-time verification only re-checks when entry allowed, since
	// redirect/soft-delete modify the syscall and the exit path reflects
	// the modified operation, not a symlink bypass.
	if nr == unix.SYS_OPENAT || nr == unix.SYS_OPENAT2 {
		// state was read above under mutex; LastFileAction is event-loop-only.
		if state != nil {
			state.LastFileAction = action
		}
	}

	switch action {
	case "allow", "continue":
		t.allowSyscall(tid)
	case "deny":
		errno := result.Errno
		if errno == 0 {
			errno = int32(unix.EACCES)
		}
		t.denySyscall(tid, int(errno))
	case "redirect":
		regs, err := sc.Regs()
		if err != nil {
			slog.Warn("handleFile: cannot load regs for redirect, denying", "tid", tid, "error", err)
			t.denySyscall(tid, int(unix.EACCES))
			return
		}
		t.redirectFile(ctx, tid, regs, nr, result)
	case "soft-delete":
		regs, err := sc.Regs()
		if err != nil {
			slog.Warn("handleFile: cannot load regs for soft-delete, denying", "tid", tid, "error", err)
			t.denySyscall(tid, int(unix.EACCES))
			return
		}
		t.softDeleteFile(ctx, tid, regs, path, result)
	default:
		slog.Warn("handleFile: unknown action, denying", "tid", tid, "action", action)
		t.denySyscall(tid, int(unix.EACCES))
	}
}

// extractFileArgs reads file syscall arguments from registers and tracee memory.
func (t *Tracer) extractFileArgs(tid int, nr int, args [6]uint64) (path, path2 string, flags int, err error) {
	switch nr {
	case unix.SYS_OPENAT:
		dirfd := int(int32(args[0]))
		pathPtr := args[1]
		flags = int(int32(args[2]))
		rawPath, err := t.readString(tid, pathPtr, 4096)
		if err != nil {
			return "", "", 0, err
		}
		if flags&unix.O_NOFOLLOW != 0 {
			path, err = resolvePathNoFollow(tid, dirfd, rawPath)
		} else {
			path, err = resolvePath(tid, dirfd, rawPath)
		}
		return path, "", flags, err

	case unix.SYS_OPENAT2:
		// openat2(dirfd, path, how, size): how is a pointer to struct open_how
		// struct open_how { __u64 flags; __u64 mode; __u64 resolve; }
		dirfd := int(int32(args[0]))
		pathPtr := args[1]
		howPtr := args[2]
		howSize := args[3]
		// The kernel requires at least 24 bytes (OPEN_HOW_SIZE_VER0).
		// Future kernels may extend the struct, so allow larger sizes.
		if howSize < 24 {
			return "", "", 0, fmt.Errorf("openat2 size too small: %d", howSize)
		}
		rawPath, err := t.readString(tid, pathPtr, 4096)
		if err != nil {
			return "", "", 0, err
		}
		// Read at least the first 24 bytes (flags + mode + resolve).
		readSize := howSize
		if readSize > 64 {
			readSize = 64 // Cap read to avoid excessive memory allocation
		}
		howBuf := make([]byte, readSize)
		if err := t.readBytes(tid, howPtr, howBuf); err != nil {
			return "", "", 0, fmt.Errorf("read open_how: %w", err)
		}
		flags = int(binary.NativeEndian.Uint64(howBuf[0:8]))
		// If resolve flags are set, the kernel applies restricted path
		// resolution (RESOLVE_IN_ROOT, RESOLVE_BENEATH, etc.) that we
		// cannot replicate. Fail closed.
		resolve := binary.NativeEndian.Uint64(howBuf[16:24])
		if resolve != 0 {
			return "", "", 0, fmt.Errorf("openat2 resolve flags 0x%x not supported", resolve)
		}
		if flags&unix.O_NOFOLLOW != 0 {
			path, err = resolvePathNoFollow(tid, dirfd, rawPath)
		} else {
			path, err = resolvePath(tid, dirfd, rawPath)
		}
		return path, "", flags, err

	case unix.SYS_TRUNCATE:
		// truncate(path, length) — no dirfd, follows symlinks.
		rawPath, err := t.readString(tid, args[0], 4096)
		if err != nil {
			return "", "", 0, err
		}
		path, err = resolvePath(tid, unix.AT_FDCWD, rawPath)
		return path, "", 0, err

	case unix.SYS_FTRUNCATE, unix.SYS_FCHMOD, unix.SYS_FCHOWN,
		unix.SYS_FSETXATTR, unix.SYS_FREMOVEXATTR:
		// These syscalls operate on the file named by fd.
		path, err := resolveDirFD(tid, int(int32(args[0])))
		return path, "", 0, err

	case unix.SYS_SETXATTR, unix.SYS_REMOVEXATTR:
		rawPath, err := t.readString(tid, args[0], 4096)
		if err != nil {
			return "", "", 0, err
		}
		path, err = resolvePath(tid, unix.AT_FDCWD, rawPath)
		return path, "", 0, err

	case unix.SYS_LSETXATTR, unix.SYS_LREMOVEXATTR:
		rawPath, err := t.readString(tid, args[0], 4096)
		if err != nil {
			return "", "", 0, err
		}
		path, err = resolvePathNoFollow(tid, unix.AT_FDCWD, rawPath)
		return path, "", 0, err

	case unix.SYS_UTIMENSAT:
		dirfd := int(int32(args[0]))
		if args[1] == 0 {
			// futimens(fd, times) reaches the kernel as utimensat(fd, NULL, ...).
			path, err = resolveDirFD(tid, dirfd)
			return path, "", 0, err
		}
		rawPath, err := t.readString(tid, args[1], 4096)
		if err != nil {
			return "", "", 0, err
		}
		atFlags := int(int32(args[3]))
		if rawPath == "" && atFlags&unix.AT_EMPTY_PATH != 0 {
			path, err = resolveDirFD(tid, dirfd)
		} else if atFlags&unix.AT_SYMLINK_NOFOLLOW != 0 {
			path, err = resolvePathNoFollow(tid, dirfd, rawPath)
		} else {
			path, err = resolvePath(tid, dirfd, rawPath)
		}
		return path, "", 0, err

	case unix.SYS_MKNODAT:
		// mknodat(dirfd, path, mode, dev)
		dirfd := int(int32(args[0]))
		rawPath, err := t.readString(tid, args[1], 4096)
		if err != nil {
			return "", "", 0, err
		}
		path, err = resolvePathNoFollow(tid, dirfd, rawPath)
		return path, "", 0, err

	case unix.SYS_UNLINKAT, unix.SYS_MKDIRAT:
		dirfd := int(int32(args[0]))
		pathPtr := args[1]
		flags = int(int32(args[2])) // AT_REMOVEDIR for unlinkat
		rawPath, err := t.readString(tid, pathPtr, 4096)
		if err != nil {
			return "", "", 0, err
		}
		// These syscalls operate on directory entries, not symlink targets.
		path, err = resolvePathNoFollow(tid, dirfd, rawPath)
		return path, "", flags, err

	case unix.SYS_FCHMODAT:
		// fchmodat(dirfd, path, mode) — 3-arg syscall, always follows symlinks.
		dirfd := int(int32(args[0]))
		pathPtr := args[1]
		rawPath, err := t.readString(tid, pathPtr, 4096)
		if err != nil {
			return "", "", 0, err
		}
		path, err = resolvePath(tid, dirfd, rawPath)
		return path, "", 0, err

	case unix.SYS_FCHMODAT2:
		// fchmodat2(dirfd, path, mode, flags) — 4-arg syscall with flag support.
		dirfd := int(int32(args[0]))
		pathPtr := args[1]
		atFlags := int(int32(args[3]))
		rawPath, err := t.readString(tid, pathPtr, 4096)
		if err != nil {
			return "", "", 0, err
		}
		if rawPath == "" && atFlags&unix.AT_EMPTY_PATH != 0 {
			path, err = resolveDirFD(tid, dirfd)
			return path, "", 0, err
		}
		if atFlags&unix.AT_SYMLINK_NOFOLLOW != 0 {
			path, err = resolvePathNoFollow(tid, dirfd, rawPath)
		} else {
			path, err = resolvePath(tid, dirfd, rawPath)
		}
		return path, "", 0, err

	case unix.SYS_FCHOWNAT:
		dirfd := int(int32(args[0]))
		pathPtr := args[1]
		// fchownat(dirfd, path, owner, group, flags): flags in arg4
		atFlags := int(int32(args[4]))
		rawPath, err := t.readString(tid, pathPtr, 4096)
		if err != nil {
			return "", "", 0, err
		}
		if rawPath == "" && atFlags&unix.AT_EMPTY_PATH != 0 {
			path, err = resolveDirFD(tid, dirfd)
			return path, "", 0, err
		}
		if atFlags&unix.AT_SYMLINK_NOFOLLOW != 0 {
			path, err = resolvePathNoFollow(tid, dirfd, rawPath)
		} else {
			path, err = resolvePath(tid, dirfd, rawPath)
		}
		return path, "", 0, err

	case unix.SYS_RENAMEAT, unix.SYS_RENAMEAT2:
		oldDirfd := int(int32(args[0]))
		oldPathPtr := args[1]
		newDirfd := int(int32(args[2]))
		newPathPtr := args[3]

		rawOld, err := t.readString(tid, oldPathPtr, 4096)
		if err != nil {
			return "", "", 0, err
		}
		rawNew, err := t.readString(tid, newPathPtr, 4096)
		if err != nil {
			return "", "", 0, err
		}
		// rename operates on directory entries, not symlink targets.
		path, err = resolvePathNoFollow(tid, oldDirfd, rawOld)
		if err != nil {
			return "", "", 0, err
		}
		path2, err = resolvePathNoFollow(tid, newDirfd, rawNew)
		return path, path2, 0, err

	case unix.SYS_LINKAT:
		oldDirfd := int(int32(args[0]))
		oldPathPtr := args[1]
		newDirfd := int(int32(args[2]))
		newPathPtr := args[3]
		linkFlags := int(int32(args[4]))

		rawOld, err := t.readString(tid, oldPathPtr, 4096)
		if err != nil {
			return "", "", 0, err
		}
		rawNew, err := t.readString(tid, newPathPtr, 4096)
		if err != nil {
			return "", "", 0, err
		}
		// AT_EMPTY_PATH: old path is "" and references the inode via olddirfd.
		if rawOld == "" && linkFlags&unix.AT_EMPTY_PATH != 0 {
			path, err = resolveDirFD(tid, oldDirfd)
		} else if linkFlags&unix.AT_SYMLINK_FOLLOW != 0 {
			path, err = resolvePath(tid, oldDirfd, rawOld)
		} else {
			path, err = resolvePathNoFollow(tid, oldDirfd, rawOld)
		}
		if err != nil {
			return "", "", 0, err
		}
		// New path is always a directory entry.
		path2, err = resolvePathNoFollow(tid, newDirfd, rawNew)
		return path, path2, 0, err

	case unix.SYS_SYMLINKAT:
		targetPtr := args[0]
		newDirfd := int(int32(args[1]))
		linkPathPtr := args[2]

		target, err := t.readString(tid, targetPtr, 4096)
		if err != nil {
			return "", "", 0, err
		}
		rawLink, err := t.readString(tid, linkPathPtr, 4096)
		if err != nil {
			return "", "", 0, err
		}
		// The link path is a new directory entry.
		path, err = resolvePathNoFollow(tid, newDirfd, rawLink)
		return path, target, 0, err

	default:
		return t.extractLegacyFileArgs(tid, nr, args)
	}
}

// extractLegacyFileArgs handles legacy (non-at) file syscalls.
// On arm64 this is never called because isLegacyFileSyscall returns false.
func (t *Tracer) extractLegacyFileArgs(tid int, nr int, args [6]uint64) (path, path2 string, flags int, err error) {
	// For symlink(target, linkpath), arg0 is the raw target string which
	// should NOT be resolved — it can be an arbitrary string including
	// nonexistent or unresolvable paths. Handle it before resolving arg0.
	if isLegacySymlinkSyscall(nr) {
		targetPtr := args[0]
		target, err := t.readString(tid, targetPtr, 4096)
		if err != nil {
			return "", "", 0, err
		}
		linkPathPtr := args[1]
		rawLinkPath, err := t.readString(tid, linkPathPtr, 4096)
		if err != nil {
			return "", "", 0, err
		}
		// The link path is a new directory entry.
		linkPath, err := resolvePathNoFollow(tid, unix.AT_FDCWD, rawLinkPath)
		if err != nil {
			return "", "", 0, err
		}
		return linkPath, target, 0, nil
	}

	if isLegacyFutimesatSyscall(nr) {
		dirfd := int(int32(args[0]))
		if args[1] == 0 {
			path, err := resolveDirFD(tid, dirfd)
			return path, "", 0, err
		}
		rawPath, err := t.readString(tid, args[1], 4096)
		if err != nil {
			return "", "", 0, err
		}
		path, err = resolvePath(tid, dirfd, rawPath)
		return path, "", 0, err
	}

	pathPtr := args[0]
	rawPath, err := t.readString(tid, pathPtr, 4096)
	if err != nil {
		return "", "", 0, err
	}

	switch {
	case isLegacyOpenSyscall(nr):
		flags = int(int32(args[1]))
		if flags&unix.O_NOFOLLOW != 0 {
			path, err = resolvePathNoFollow(tid, unix.AT_FDCWD, rawPath)
		} else {
			path, err = resolvePath(tid, unix.AT_FDCWD, rawPath)
		}
		if err != nil {
			return "", "", 0, err
		}
		return path, "", flags, nil
	case isLegacyCreatSyscall(nr):
		// creat(path, mode) is O_CREAT|O_WRONLY|O_TRUNC — always creates.
		path, err = resolvePath(tid, unix.AT_FDCWD, rawPath)
		if err != nil {
			return "", "", 0, err
		}
		return path, "", unix.O_CREAT | unix.O_WRONLY | unix.O_TRUNC, nil
	case isLegacyTwoPathSyscall(nr):
		// rename(old, new), link(old, new) — operate on entries, not targets.
		path, err = resolvePathNoFollow(tid, unix.AT_FDCWD, rawPath)
		if err != nil {
			return "", "", 0, err
		}
		path2Ptr := args[1]
		rawPath2, err := t.readString(tid, path2Ptr, 4096)
		if err != nil {
			return path, "", 0, err
		}
		path2, err = resolvePathNoFollow(tid, unix.AT_FDCWD, rawPath2)
		return path, path2, 0, err
	case isLegacyNoFollowChownSyscall(nr):
		// lchown acts on the directory entry, not the symlink target.
		path, err = resolvePathNoFollow(tid, unix.AT_FDCWD, rawPath)
		if err != nil {
			return "", "", 0, err
		}
		return path, "", 0, nil
	case isLegacyChmodChownSyscall(nr):
		// chmod/chown/utime/utimes follow symlinks on the final component.
		path, err = resolvePath(tid, unix.AT_FDCWD, rawPath)
		if err != nil {
			return "", "", 0, err
		}
		return path, "", 0, nil
	default:
		// unlink, rmdir, mkdir — operate on directory entries.
		path, err = resolvePathNoFollow(tid, unix.AT_FDCWD, rawPath)
		if err != nil {
			return "", "", 0, err
		}
		return path, "", 0, nil
	}
}
