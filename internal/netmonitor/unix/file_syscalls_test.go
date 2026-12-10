//go:build linux && cgo

package unix

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unsafe"

	"github.com/seccomp/libseccomp-golang"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

// fdcwdUint64 returns AT_FDCWD (-100) as it appears in syscall register args (sign-extended to uint64).
func fdcwdUint64() uint64 {
	v := int32(unix.AT_FDCWD)
	return uint64(int64(v))
}

func TestIsFileSyscall(t *testing.T) {
	fileSyscalls := []int32{
		unix.SYS_OPENAT,
		unix.SYS_OPENAT2,
		unix.SYS_UNLINKAT,
		unix.SYS_MKDIRAT,
		unix.SYS_RENAMEAT2,
		unix.SYS_LINKAT,
		unix.SYS_SYMLINKAT,
		unix.SYS_FCHMODAT,
		unix.SYS_FCHOWNAT,
		unix.SYS_STATX,
		unix.SYS_NEWFSTATAT,
		unix.SYS_FACCESSAT2,
		unix.SYS_READLINKAT,
		unix.SYS_MKNODAT,
		unix.SYS_TRUNCATE,
		unix.SYS_FTRUNCATE,
	}

	for _, nr := range fileSyscalls {
		assert.True(t, isFileSyscall(nr), "expected true for syscall %d", nr)
	}

	// Non-file syscalls should return false
	nonFileSyscalls := []int32{
		unix.SYS_EXECVE,
		unix.SYS_EXECVEAT,
		unix.SYS_CONNECT,
		unix.SYS_SOCKET,
		unix.SYS_READ,
		unix.SYS_WRITE,
	}

	for _, nr := range nonFileSyscalls {
		assert.False(t, isFileSyscall(nr), "expected false for syscall %d", nr)
	}
}

func TestSyscallToOperation(t *testing.T) {
	tests := []struct {
		name     string
		nr       int32
		flags    uint32
		expected string
	}{
		// openat operations
		{"openat read-only", unix.SYS_OPENAT, 0, "open"},
		{"openat O_CREAT", unix.SYS_OPENAT, unix.O_CREAT, "write"},
		{"openat O_CREAT|O_EXCL", unix.SYS_OPENAT, unix.O_CREAT | unix.O_EXCL, "create"},
		{"openat O_TMPFILE", unix.SYS_OPENAT, unix.O_TMPFILE, "create"},
		{"openat O_WRONLY", unix.SYS_OPENAT, unix.O_WRONLY, "write"},
		{"openat O_RDWR", unix.SYS_OPENAT, unix.O_RDWR, "write"},
		{"openat O_APPEND", unix.SYS_OPENAT, unix.O_APPEND, "write"},
		{"openat O_TRUNC", unix.SYS_OPENAT, unix.O_TRUNC, "write"},
		{"openat O_WRONLY|O_CREAT", unix.SYS_OPENAT, unix.O_WRONLY | unix.O_CREAT, "write"},
		{"openat O_WRONLY|O_CREAT|O_TRUNC", unix.SYS_OPENAT, unix.O_WRONLY | unix.O_CREAT | unix.O_TRUNC, "write"},
		{"openat O_WRONLY|O_CREAT|O_EXCL", unix.SYS_OPENAT, unix.O_WRONLY | unix.O_CREAT | unix.O_EXCL, "create"},

		// openat2 operations (same logic)
		{"openat2 read-only", unix.SYS_OPENAT2, 0, "open"},
		{"openat2 O_CREAT", unix.SYS_OPENAT2, unix.O_CREAT, "write"},
		{"openat2 O_CREAT|O_EXCL", unix.SYS_OPENAT2, unix.O_CREAT | unix.O_EXCL, "create"},
		{"openat2 O_WRONLY", unix.SYS_OPENAT2, unix.O_WRONLY, "write"},

		// unlinkat operations
		{"unlinkat file", unix.SYS_UNLINKAT, 0, "delete"},
		{"unlinkat AT_REMOVEDIR", unix.SYS_UNLINKAT, unix.AT_REMOVEDIR, "rmdir"},

		// Simple operations
		{"mkdirat", unix.SYS_MKDIRAT, 0, "mkdir"},
		{"renameat2", unix.SYS_RENAMEAT2, 0, "rename"},
		{"linkat", unix.SYS_LINKAT, 0, "link"},
		{"symlinkat", unix.SYS_SYMLINKAT, 0, "symlink"},
		{"fchmodat", unix.SYS_FCHMODAT, 0, "chmod"},
		{"fchownat", unix.SYS_FCHOWNAT, 0, "chown"},
		{"statx", unix.SYS_STATX, 0, "stat"},
		{"newfstatat", unix.SYS_NEWFSTATAT, 0, "stat"},
		{"faccessat2", unix.SYS_FACCESSAT2, 0, "access"},
		{"readlinkat", unix.SYS_READLINKAT, 0, "readlink"},
		{"mknodat", unix.SYS_MKNODAT, 0, "mknod"},

		// Unknown syscall
		{"unknown", unix.SYS_READ, 0, ""},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := syscallToOperation(tt.nr, tt.flags)
			assert.Equal(t, tt.expected, result)
		})
	}
}

func TestExtractFileArgs_Openat(t *testing.T) {
	// openat(dirfd, path, flags, mode)
	args := SyscallArgs{
		Nr:   unix.SYS_OPENAT,
		Arg0: fdcwdUint64(),         // dirfd
		Arg1: 0x7fff1000,            // path pointer
		Arg2: uint64(unix.O_RDONLY), // flags
		Arg3: 0644,                  // mode
	}

	fa := extractFileArgs(args)
	assert.Equal(t, int32(unix.AT_FDCWD), fa.Dirfd)
	assert.Equal(t, uint64(0x7fff1000), fa.PathPtr)
	assert.Equal(t, uint32(unix.O_RDONLY), fa.Flags)
	assert.Equal(t, uint32(0644), fa.Mode)
	assert.False(t, fa.HasSecondPath)
}

func TestExtractFileArgs_Openat2(t *testing.T) {
	// openat2(dirfd, path, how, size)
	// Arg2 is a pointer to struct open_how in tracee memory.
	args := SyscallArgs{
		Nr:   unix.SYS_OPENAT2,
		Arg0: fdcwdUint64(), // dirfd
		Arg1: 0x7fff2000,    // path pointer
		Arg2: 0x7fff3000,    // how struct pointer
		Arg3: 24,            // size
	}

	fa := extractFileArgs(args)
	assert.Equal(t, int32(unix.AT_FDCWD), fa.Dirfd)
	assert.Equal(t, uint64(0x7fff2000), fa.PathPtr)
	// For openat2, Flags should be 0 (resolved at runtime from open_how struct)
	assert.Equal(t, uint32(0), fa.Flags)
	// HowPtr should hold the pointer to the open_how struct
	assert.Equal(t, uint64(0x7fff3000), fa.HowPtr)
	assert.False(t, fa.HasSecondPath)
}

func TestExtractFileArgs_Unlinkat(t *testing.T) {
	// unlinkat(dirfd, path, flags)
	args := SyscallArgs{
		Nr:   unix.SYS_UNLINKAT,
		Arg0: 5,          // dirfd
		Arg1: 0x7fff4000, // path pointer
		Arg2: uint64(unix.AT_REMOVEDIR),
	}

	fa := extractFileArgs(args)
	assert.Equal(t, int32(5), fa.Dirfd)
	assert.Equal(t, uint64(0x7fff4000), fa.PathPtr)
	assert.Equal(t, uint32(unix.AT_REMOVEDIR), fa.Flags)
	assert.False(t, fa.HasSecondPath)
}

func TestExtractFileArgs_Mkdirat(t *testing.T) {
	// mkdirat(dirfd, path, mode)
	args := SyscallArgs{
		Nr:   unix.SYS_MKDIRAT,
		Arg0: fdcwdUint64(),
		Arg1: 0x7fff5000,
		Arg2: 0755,
	}

	fa := extractFileArgs(args)
	assert.Equal(t, int32(unix.AT_FDCWD), fa.Dirfd)
	assert.Equal(t, uint64(0x7fff5000), fa.PathPtr)
	assert.Equal(t, uint32(0755), fa.Mode)
	assert.False(t, fa.HasSecondPath)
}

func TestExtractFileArgs_Renameat2(t *testing.T) {
	// renameat2(olddirfd, oldpath, newdirfd, newpath, flags)
	args := SyscallArgs{
		Nr:   unix.SYS_RENAMEAT2,
		Arg0: fdcwdUint64(), // olddirfd
		Arg1: 0x7fff6000,    // oldpath
		Arg2: 10,            // newdirfd
		Arg3: 0x7fff7000,    // newpath
		Arg4: 0,             // flags
	}

	fa := extractFileArgs(args)
	assert.Equal(t, int32(unix.AT_FDCWD), fa.Dirfd)
	assert.Equal(t, uint64(0x7fff6000), fa.PathPtr)
	assert.True(t, fa.HasSecondPath)
	assert.Equal(t, int32(10), fa.Dirfd2)
	assert.Equal(t, uint64(0x7fff7000), fa.PathPtr2)
	assert.Equal(t, uint32(0), fa.Flags)
}

func TestExtractFileArgs_Linkat(t *testing.T) {
	// linkat(olddirfd, oldpath, newdirfd, newpath, flags)
	args := SyscallArgs{
		Nr:   unix.SYS_LINKAT,
		Arg0: fdcwdUint64(), // olddirfd
		Arg1: 0x7fff8000,    // oldpath
		Arg2: 7,             // newdirfd
		Arg3: 0x7fff9000,    // newpath
		Arg4: 0,             // flags
	}

	fa := extractFileArgs(args)
	assert.Equal(t, int32(unix.AT_FDCWD), fa.Dirfd)
	assert.Equal(t, uint64(0x7fff8000), fa.PathPtr)
	assert.True(t, fa.HasSecondPath)
	assert.Equal(t, int32(7), fa.Dirfd2)
	assert.Equal(t, uint64(0x7fff9000), fa.PathPtr2)
}

func TestExtractFileArgs_Symlinkat(t *testing.T) {
	// symlinkat(target, newdirfd, linkpath)
	// Primary path is linkpath: Dirfd=Arg1(newdirfd), PathPtr=Arg2(linkpath)
	args := SyscallArgs{
		Nr:   unix.SYS_SYMLINKAT,
		Arg0: 0x7fffA000,    // target string pointer
		Arg1: fdcwdUint64(), // newdirfd
		Arg2: 0x7fffB000,    // linkpath pointer
	}

	fa := extractFileArgs(args)
	assert.Equal(t, int32(unix.AT_FDCWD), fa.Dirfd)
	assert.Equal(t, uint64(0x7fffB000), fa.PathPtr)
	assert.False(t, fa.HasSecondPath)
}

func TestExtractFileArgs_Fchmodat(t *testing.T) {
	// fchmodat(dirfd, path, mode, flags)
	args := SyscallArgs{
		Nr:   unix.SYS_FCHMODAT,
		Arg0: fdcwdUint64(),
		Arg1: 0x7fffC000,
		Arg2: 0755,
		Arg3: 0,
	}

	fa := extractFileArgs(args)
	assert.Equal(t, int32(unix.AT_FDCWD), fa.Dirfd)
	assert.Equal(t, uint64(0x7fffC000), fa.PathPtr)
	assert.Equal(t, uint32(0755), fa.Mode)
	assert.Equal(t, uint32(0), fa.Flags)
}

func TestExtractFileArgs_Fchownat(t *testing.T) {
	// fchownat(dirfd, path, owner, group, flags)
	args := SyscallArgs{
		Nr:   unix.SYS_FCHOWNAT,
		Arg0: fdcwdUint64(),
		Arg1: 0x7fffD000,
		Arg2: 1000, // owner
		Arg3: 1000, // group
		Arg4: uint64(unix.AT_SYMLINK_NOFOLLOW),
	}

	fa := extractFileArgs(args)
	assert.Equal(t, int32(unix.AT_FDCWD), fa.Dirfd)
	assert.Equal(t, uint64(0x7fffD000), fa.PathPtr)
	assert.Equal(t, uint32(unix.AT_SYMLINK_NOFOLLOW), fa.Flags)
}

func TestExtractFileArgs_Statx(t *testing.T) {
	args := SyscallArgs{Nr: unix.SYS_STATX, Arg0: fdcwdUint64(), Arg1: 0x7fff2000, Arg2: 0}
	fa := extractFileArgs(args)
	assert.Equal(t, int32(unix.AT_FDCWD), fa.Dirfd)
	assert.Equal(t, uint64(0x7fff2000), fa.PathPtr)
}

func TestExtractFileArgs_Newfstatat(t *testing.T) {
	args := SyscallArgs{Nr: unix.SYS_NEWFSTATAT, Arg0: fdcwdUint64(), Arg1: 0x7fff3000, Arg3: uint64(unix.AT_SYMLINK_NOFOLLOW)}
	fa := extractFileArgs(args)
	assert.Equal(t, int32(unix.AT_FDCWD), fa.Dirfd)
	assert.Equal(t, uint64(0x7fff3000), fa.PathPtr)
	assert.Equal(t, uint32(unix.AT_SYMLINK_NOFOLLOW), fa.Flags)
}

func TestExtractFileArgs_Faccessat2(t *testing.T) {
	args := SyscallArgs{Nr: unix.SYS_FACCESSAT2, Arg0: fdcwdUint64(), Arg1: 0x7fff4000}
	fa := extractFileArgs(args)
	assert.Equal(t, int32(unix.AT_FDCWD), fa.Dirfd)
	assert.Equal(t, uint64(0x7fff4000), fa.PathPtr)
}

func TestExtractFileArgs_Readlinkat(t *testing.T) {
	args := SyscallArgs{Nr: unix.SYS_READLINKAT, Arg0: fdcwdUint64(), Arg1: 0x7fff5000}
	fa := extractFileArgs(args)
	assert.Equal(t, int32(unix.AT_FDCWD), fa.Dirfd)
	assert.Equal(t, uint64(0x7fff5000), fa.PathPtr)
}

func TestExtractFileArgs_Mknodat(t *testing.T) {
	args := SyscallArgs{Nr: unix.SYS_MKNODAT, Arg0: fdcwdUint64(), Arg1: 0x7fff6000, Arg2: 0o100644}
	fa := extractFileArgs(args)
	assert.Equal(t, int32(unix.AT_FDCWD), fa.Dirfd)
	assert.Equal(t, uint64(0x7fff6000), fa.PathPtr)
	assert.Equal(t, uint32(0o100644), fa.Mode)
}

func TestFileSyscallName(t *testing.T) {
	tests := []struct {
		nr       int32
		expected string
	}{
		{unix.SYS_OPENAT, "openat"},
		{unix.SYS_OPENAT2, "openat2"},
		{unix.SYS_UNLINKAT, "unlinkat"},
		{unix.SYS_MKDIRAT, "mkdirat"},
		{unix.SYS_RENAMEAT2, "renameat2"},
		{unix.SYS_LINKAT, "linkat"},
		{unix.SYS_SYMLINKAT, "symlinkat"},
		{unix.SYS_FCHMODAT, "fchmodat"},
		{unix.SYS_FCHOWNAT, "fchownat"},
		{unix.SYS_READ, ""},
	}

	for _, tt := range tests {
		t.Run(tt.expected, func(t *testing.T) {
			result := fileSyscallName(tt.nr)
			assert.Equal(t, tt.expected, result)
		})
	}
}

// pathToPtr creates a NUL-terminated path buffer in mapped memory so its raw
// address stays valid while the test asks ProcessVMReadv to read this process.
func pathToPtr(t *testing.T, s string) uint64 {
	t.Helper()

	buf, err := unix.Mmap(-1, 0, len(s)+1, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_ANON|unix.MAP_PRIVATE)
	if err != nil {
		t.Fatalf("unix.Mmap() error = %v", err)
	}
	copy(buf, s)
	buf[len(s)] = 0
	t.Cleanup(func() {
		if err := unix.Munmap(buf); err != nil {
			t.Fatalf("unix.Munmap() error = %v", err)
		}
	})
	return uint64(uintptr(unsafe.Pointer(&buf[0])))
}

func TestResolvePathAt_Absolute(t *testing.T) {
	pid := os.Getpid()
	ptr := pathToPtr(t, "/usr/bin/ls")

	result, err := resolvePathAt(pid, -100, ptr)
	assert.NoError(t, err)
	assert.Equal(t, "/usr/bin/ls", result)
}

func TestResolvePathAt_AbsolutePreservesComponents(t *testing.T) {
	pid := os.Getpid()
	ptr := pathToPtr(t, "/usr/bin/../lib/test")

	result, err := resolvePathAt(pid, -100, ptr)
	assert.NoError(t, err)
	assert.Equal(t, "/usr/bin/../lib/test", result)
}

func TestResolvePathAt_RelativeATFDCWD(t *testing.T) {
	pid := os.Getpid()
	ptr := pathToPtr(t, "somefile.txt")

	cwd, err := os.Getwd()
	assert.NoError(t, err)

	result, err := resolvePathAt(pid, -100, ptr) // AT_FDCWD = -100
	assert.NoError(t, err)
	assert.Equal(t, filepath.Join(cwd, "somefile.txt"), result)
}

func TestResolvePathAt_RelativeToDirfd(t *testing.T) {
	pid := os.Getpid()

	// Open a directory to get a real dirfd
	dir, err := os.Open("/tmp")
	assert.NoError(t, err)
	defer dir.Close()

	ptr := pathToPtr(t, "testfile.txt")

	result, err := resolvePathAt(pid, int32(dir.Fd()), ptr)
	assert.NoError(t, err)
	assert.Equal(t, "/tmp/testfile.txt", result)
}

func TestResolvePathAt_InvalidPid(t *testing.T) {
	ptr := pathToPtr(t, "/some/path")

	// Use a PID that certainly doesn't exist
	_, err := resolvePathAt(999999999, -100, ptr)
	assert.Error(t, err)
}

func TestResolvePathAt_NullPtr(t *testing.T) {
	pid := os.Getpid()
	_, err := resolvePathAt(pid, -100, 0)
	assert.Error(t, err)
}

func TestIsOpenSyscall(t *testing.T) {
	assert.True(t, isOpenSyscall(unix.SYS_OPENAT))
	assert.True(t, isOpenSyscall(unix.SYS_OPENAT2))
	assert.False(t, isOpenSyscall(unix.SYS_UNLINKAT))
	assert.False(t, isOpenSyscall(unix.SYS_STATX))
	assert.False(t, isOpenSyscall(unix.SYS_MKNODAT))
}

func TestShouldFallbackToContinue(t *testing.T) {
	assert.False(t, shouldFallbackToContinue(unix.SYS_OPENAT, unix.O_RDONLY, 0))
	assert.True(t, shouldFallbackToContinue(unix.SYS_OPENAT, unix.O_TMPFILE, 0))
	// openat2 always falls back to CONTINUE (too many semantic edge cases)
	assert.True(t, shouldFallbackToContinue(unix.SYS_OPENAT2, unix.O_RDONLY, 0x01))
	assert.True(t, shouldFallbackToContinue(unix.SYS_OPENAT2, unix.O_RDONLY, 0))
}

func TestReadOpenHowResolve_NullPtr(t *testing.T) {
	// A null howPtr should return 0 without error.
	result, err := readOpenHowResolve(os.Getpid(), 0)
	assert.NoError(t, err)
	assert.Equal(t, uint64(0), result)
}

func TestResolveProcFD(t *testing.T) {
	pid := os.Getpid()

	tests := []struct {
		name      string
		path      string
		wasProcFD bool
	}{
		{"proc self fd", "/proc/self/fd/0", true},
		{"proc pid fd", fmt.Sprintf("/proc/%d/fd/0", pid), true},
		{"dev fd", "/dev/fd/0", true},
		{"thread-self fd", "/proc/thread-self/fd/0", true},
		{"normal path", "/tmp/foo", false},
		{"proc but not fd", "/proc/self/status", false},
		{"proc other pid fd", "/proc/1/fd/0", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resolved, wasProcFD := resolveProcFD(pid, tt.path)
			assert.Equal(t, tt.wasProcFD, wasProcFD, "wasProcFD mismatch for %s", tt.path)
			if wasProcFD {
				assert.NotContains(t, resolved, "/proc/")
			}
		})
	}
}

func TestResolveProcFD_DevStdio(t *testing.T) {
	// /dev/stdin, /dev/stdout, /dev/stderr resolve to fd 0/1/2.
	// Whether resolveProcFD returns true depends on whether the fd
	// points to a filesystem path (true) or a pipe/socket (false).
	// In Go test, stderr is typically a pipe, so we test with a
	// known-filesystem fd instead.
	tmpFile, err := os.CreateTemp("", "procfd-stdio-test")
	if err != nil {
		t.Skip("cannot create temp file")
	}
	defer os.Remove(tmpFile.Name())
	defer tmpFile.Close()

	pid := os.Getpid()
	// Use the temp file's fd via /dev/fd/N
	devFDPath := fmt.Sprintf("/dev/fd/%d", tmpFile.Fd())
	resolved, wasProcFD := resolveProcFD(pid, devFDPath)
	assert.True(t, wasProcFD, "/dev/fd/<N> pointing to a file should resolve")
	assert.Equal(t, tmpFile.Name(), resolved)

	// /dev/stdin may or may not resolve depending on environment
	_, stdinResolved := resolveProcFD(pid, "/dev/stdin")
	// Just verify it doesn't panic — result depends on whether stdin is a file
	_ = stdinResolved
}

func TestResolveProcFD_PseudoPath(t *testing.T) {
	// Verify that fds pointing to pipes/sockets are NOT resolved.
	// Create a pipe to get an fd that resolves to "pipe:[N]".
	r, w, err := os.Pipe()
	if err != nil {
		t.Skip("cannot create pipe")
	}
	defer r.Close()
	defer w.Close()

	pid := os.Getpid()
	pipePath := fmt.Sprintf("/proc/%d/fd/%d", pid, r.Fd())
	_, wasProcFD := resolveProcFD(pid, pipePath)
	assert.False(t, wasProcFD, "pipe fd should not be treated as procfd bypass")
}

func TestResolveProcFD_WithSuffix(t *testing.T) {
	// /proc/self/fd/N/subpath should resolve to <target>/subpath
	tmpDir, err := os.MkdirTemp("", "procfd-suffix-test")
	if err != nil {
		t.Skip("cannot create temp dir")
	}
	defer os.RemoveAll(tmpDir)

	// Open the directory to get an fd
	dir, err := os.Open(tmpDir)
	if err != nil {
		t.Skip("cannot open temp dir")
	}
	defer dir.Close()

	pid := os.Getpid()
	// /proc/self/fd/<dirfd>/subpath
	suffixPath := fmt.Sprintf("/proc/%d/fd/%d/subpath", pid, dir.Fd())
	resolved, wasProcFD := resolveProcFD(pid, suffixPath)
	assert.True(t, wasProcFD, "procfd with suffix should resolve")
	assert.Equal(t, filepath.Join(tmpDir, "subpath"), resolved)
}

func TestIsReadOnlyOpen(t *testing.T) {
	tests := []struct {
		name     string
		flags    uint32
		expected bool
	}{
		{"O_RDONLY", unix.O_RDONLY, true},
		{"O_RDONLY|O_CLOEXEC", unix.O_RDONLY | unix.O_CLOEXEC, true},
		{"O_RDONLY|O_NOFOLLOW", unix.O_RDONLY | unix.O_NOFOLLOW, true},
		{"O_RDONLY|O_DIRECTORY", unix.O_RDONLY | unix.O_DIRECTORY, true},
		{"O_RDONLY|O_NONBLOCK", unix.O_RDONLY | unix.O_NONBLOCK, true},
		{"O_WRONLY", unix.O_WRONLY, false},
		{"O_RDWR", unix.O_RDWR, false},
		{"O_RDONLY|O_CREAT", unix.O_RDONLY | unix.O_CREAT, false},
		{"O_RDONLY|O_TRUNC", unix.O_RDONLY | unix.O_TRUNC, false},
		{"O_RDONLY|O_APPEND", unix.O_RDONLY | unix.O_APPEND, false},
		{"O_TMPFILE", unix.O_TMPFILE, false},
		{"O_WRONLY|O_CREAT|O_TRUNC", unix.O_WRONLY | unix.O_CREAT | unix.O_TRUNC, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.expected, isReadOnlyOpen(tt.flags), "flags=0x%x", tt.flags)
		})
	}
}

func TestIsReadOnlyFileOp(t *testing.T) {
	tests := []struct {
		name     string
		nr       int32
		flags    uint32
		expected bool
	}{
		// Open-family: delegates to isReadOnlyOpen
		{"openat O_RDONLY", unix.SYS_OPENAT, unix.O_RDONLY, true},
		{"openat O_WRONLY", unix.SYS_OPENAT, unix.O_WRONLY, false},
		{"openat O_CREAT", unix.SYS_OPENAT, unix.O_RDONLY | unix.O_CREAT, false},
		{"openat2 O_RDONLY", unix.SYS_OPENAT2, unix.O_RDONLY, true},
		{"openat2 O_RDWR", unix.SYS_OPENAT2, unix.O_RDWR, false},

		// Read-only metadata syscalls
		{"statx", unix.SYS_STATX, 0, true},
		{"newfstatat", unix.SYS_NEWFSTATAT, 0, true},
		{"faccessat2", unix.SYS_FACCESSAT2, 0, true},
		{"readlinkat", unix.SYS_READLINKAT, 0, true},

		// Mutating syscalls (flags=0, still mutating)
		{"unlinkat", unix.SYS_UNLINKAT, 0, false},
		{"unlinkat AT_REMOVEDIR", unix.SYS_UNLINKAT, unix.AT_REMOVEDIR, false},
		{"mkdirat", unix.SYS_MKDIRAT, 0, false},
		{"renameat2", unix.SYS_RENAMEAT2, 0, false},
		{"linkat", unix.SYS_LINKAT, 0, false},
		{"symlinkat", unix.SYS_SYMLINKAT, 0, false},
		{"fchmodat", unix.SYS_FCHMODAT, 0, false},
		{"fchownat", unix.SYS_FCHOWNAT, 0, false},
		{"mknodat", unix.SYS_MKNODAT, 0, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.expected, isReadOnlyFileOp(tt.nr, tt.flags),
				"nr=%d flags=0x%x", tt.nr, tt.flags)
		})
	}
}

// truncate/ftruncate were not trapped at all, so a deny-write rule could be
// evaded by zeroing the file instead of opening it.
func TestTruncateSyscalls(t *testing.T) {
	for _, nr := range []int32{unix.SYS_TRUNCATE, unix.SYS_FTRUNCATE} {
		assert.True(t, isFileSyscall(nr), "syscall %d must be a file syscall", nr)
		assert.Equal(t, "write", syscallToOperation(nr, 0), "syscall %d must map to write", nr)
		assert.False(t, isReadOnlyFileOp(nr, 0), "syscall %d must not be read-only", nr)
	}

	fargs := extractFileArgs(SyscallArgs{Nr: unix.SYS_FTRUNCATE, Arg0: 7})
	assert.True(t, fargs.HasFdPath)
	assert.Equal(t, int32(7), fargs.FdPath)

	pargs := extractFileArgs(SyscallArgs{Nr: unix.SYS_TRUNCATE, Arg0: 0x1000})
	assert.False(t, pargs.HasFdPath)
	assert.Equal(t, uint64(0x1000), pargs.PathPtr)
	assert.Equal(t, int32(unix.AT_FDCWD), pargs.Dirfd)
}

func TestExtractFileArgs_UtimensatNullPath(t *testing.T) {
	file, err := os.CreateTemp(t.TempDir(), "futimens")
	require.NoError(t, err)
	defer file.Close()
	args := extractFileArgs(SyscallArgs{Nr: unix.SYS_UTIMENSAT, Arg0: uint64(file.Fd())})
	assert.True(t, args.HasFdPath)
	assert.Equal(t, int32(file.Fd()), args.FdPath)
	path, err := resolveFileArgsPath(os.Getpid(), args)
	require.NoError(t, err)
	assert.Equal(t, file.Name(), path)

	args = extractFileArgs(SyscallArgs{Nr: unix.SYS_UTIMENSAT, Arg0: fdcwdUint64(), Arg1: 0x1000, Arg3: unix.AT_SYMLINK_NOFOLLOW})
	assert.False(t, args.HasFdPath, "non-NULL pathnames still use path-based resolution")
	assert.Equal(t, uint64(0x1000), args.PathPtr)
	assert.Equal(t, uint32(unix.AT_SYMLINK_NOFOLLOW), args.Flags)
}

// The root prefix must not be stripped into a relative path: the file handler
// allows non-absolute paths without evaluating them.
func TestResolveTraceeSymlinkKeepsAbsolute(t *testing.T) {
	target, err := resolveTraceeSymlink(os.Getpid(), "/etc/hostname", true)
	if err != nil {
		t.Fatal(err)
	}
	if target != "/etc/hostname" {
		t.Fatalf("resolved %q, want /etc/hostname", target)
	}
}

func TestResolveFileSymlinks_SyscallLeafSemantics(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target")
	if err := os.WriteFile(target, []byte("test"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	parent := filepath.Join(t.TempDir(), "parent")
	if err := os.Symlink(dir, parent); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(parent, "link")

	tests := []struct {
		name    string
		nr      int32
		flags   uint32
		resolve uint64
		follow  bool
		second  bool
	}{
		{"openat", unix.SYS_OPENAT, 0, 0, true, false},
		{"openat nofollow", unix.SYS_OPENAT, unix.O_NOFOLLOW, 0, false, false},
		{"openat exclusive create", unix.SYS_OPENAT, unix.O_CREAT | unix.O_EXCL, 0, false, false},
		{"openat2", unix.SYS_OPENAT2, 0, 0, true, false},
		{"openat2 nofollow", unix.SYS_OPENAT2, unix.O_NOFOLLOW, 0, false, false},
		{"unlinkat", unix.SYS_UNLINKAT, 0, 0, false, false},
		{"unlinkat removedir", unix.SYS_UNLINKAT, unix.AT_REMOVEDIR, 0, false, false},
		{"mkdirat", unix.SYS_MKDIRAT, 0, 0, false, false},
		{"renameat", unix.SYS_RENAMEAT, 0, 0, false, true},
		{"renameat2", unix.SYS_RENAMEAT2, 0, 0, false, true},
		{"linkat", unix.SYS_LINKAT, 0, 0, false, true},
		{"linkat follow source", unix.SYS_LINKAT, unix.AT_SYMLINK_FOLLOW, 0, true, true},
		{"symlinkat", unix.SYS_SYMLINKAT, 0, 0, false, false},
		{"mknodat", unix.SYS_MKNODAT, 0, 0, false, false},
		{"fchmodat", unix.SYS_FCHMODAT, 0, 0, true, false},
		{"fchownat", unix.SYS_FCHOWNAT, 0, 0, true, false},
		{"fchownat nofollow", unix.SYS_FCHOWNAT, unix.AT_SYMLINK_NOFOLLOW, 0, false, false},
		{"statx", unix.SYS_STATX, 0, 0, true, false},
		{"statx nofollow", unix.SYS_STATX, unix.AT_SYMLINK_NOFOLLOW, 0, false, false},
		{"newfstatat", unix.SYS_NEWFSTATAT, 0, 0, true, false},
		{"newfstatat nofollow", unix.SYS_NEWFSTATAT, unix.AT_SYMLINK_NOFOLLOW, 0, false, false},
		{"faccessat2", unix.SYS_FACCESSAT2, 0, 0, true, false},
		{"faccessat2 nofollow", unix.SYS_FACCESSAT2, unix.AT_SYMLINK_NOFOLLOW, 0, false, false},
		{"readlinkat", unix.SYS_READLINKAT, 0, 0, false, false},
		{"utimensat", unix.SYS_UTIMENSAT, 0, 0, true, false},
		{"utimensat nofollow", unix.SYS_UTIMENSAT, unix.AT_SYMLINK_NOFOLLOW, 0, false, false},
		{"truncate", unix.SYS_TRUNCATE, 0, 0, true, false},
		{"ftruncate", unix.SYS_FTRUNCATE, 0, 0, true, false},
		{"fchmod", unix.SYS_FCHMOD, 0, 0, true, false},
		{"fchown", unix.SYS_FCHOWN, 0, 0, true, false},
		{"setxattr", unix.SYS_SETXATTR, 0, 0, true, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var path2 string
			if tt.second {
				path2 = path
			}
			resolved, resolved2, _, err := resolveFileSymlinks(os.Getpid(), tt.nr, FileArgs{Flags: tt.flags, ResolveFlags: tt.resolve, PathPtr: pathToPtr(t, path)}, path, path2)
			if err != nil {
				t.Fatal(err)
			}
			want := link
			if tt.follow {
				want = target
			}
			assert.Equal(t, want, resolved)
			if tt.second {
				assert.Equal(t, link, resolved2, "destination must not follow the leaf")
			}
		})
	}
	for _, nr := range legacyFileSyscallList() {
		t.Run(fileSyscallName(nr), func(t *testing.T) {
			resolved, resolved2, _, err := resolveFileSymlinks(os.Getpid(), nr, FileArgs{}, path, path)
			assert.NoError(t, err)
			want := link
			switch fileSyscallName(nr) {
			case "open", "creat", "chmod", "chown", "utime", "utimes", "futimesat":
				want = target
			}
			assert.Equal(t, want, resolved)
			assert.Equal(t, link, resolved2)
		})
	}
}

func TestResolveFileSymlinks_ProcFDLeafSemantics(t *testing.T) {
	file, err := os.CreateTemp(t.TempDir(), "target")
	require.NoError(t, err)
	defer file.Close()
	alias := filepath.Join("/proc", "self", "fd", fmt.Sprint(file.Fd()))
	entry := filepath.Join("/proc", fmt.Sprint(os.Getpid()), "fd", fmt.Sprint(file.Fd()))
	for _, tt := range []struct {
		nr   int32
		want string
	}{
		{unix.SYS_OPENAT, file.Name()},
		{unix.SYS_UNLINKAT, entry},
		{unix.SYS_READLINKAT, entry},
	} {
		t.Run(fileSyscallName(tt.nr), func(t *testing.T) {
			got, _, _, err := resolveFileSymlinks(os.Getpid(), tt.nr, FileArgs{PathPtr: pathToPtr(t, alias)}, alias, "")
			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestResolveFileSymlinks_DanglingLeafFailsClosed(t *testing.T) {
	for _, targetKind := range []string{"absolute", "relative", "chain", "loop"} {
		t.Run(targetKind, func(t *testing.T) {
			dir := t.TempDir()
			link := filepath.Join(dir, "link")
			target := filepath.Join(dir, "missing")
			switch targetKind {
			case "relative":
				target = "missing"
			case "chain":
				second := filepath.Join(dir, "second")
				require.NoError(t, os.Symlink(target, second))
				target = second
			case "loop":
				target = link
			}
			require.NoError(t, os.Symlink(target, link))
			_, _, _, err := resolveFileSymlinks(os.Getpid(), unix.SYS_OPENAT,
				FileArgs{Flags: unix.O_WRONLY | unix.O_CREAT}, link, "")
			assert.Error(t, err, "must not fall back to the link's pathname for a create")

			resolved, _, _, err := resolveFileSymlinks(os.Getpid(), unix.SYS_UNLINKAT, FileArgs{}, link, "")
			require.NoError(t, err, "entry operations must still be able to remove a dangling link")
			assert.Equal(t, link, resolved)
		})
	}
}

func TestResolveFileSymlinks_ReportsResolutionFailure(t *testing.T) {
	_, _, _, err := resolveFileSymlinks(-1, unix.SYS_OPENAT, FileArgs{}, filepath.Join(t.TempDir(), "link"), "")
	if err == nil {
		t.Fatal("expected resolution error")
	}
}

func TestResolveFileSymlinks_SymlinkThenDotDot(t *testing.T) {
	dir := t.TempDir()
	allowed := filepath.Join(dir, "allowed")
	denied := filepath.Join(dir, "denied")
	require.NoError(t, os.MkdirAll(filepath.Join(denied, "subdir"), 0o700))
	require.NoError(t, os.Mkdir(allowed, 0o700))
	require.NoError(t, os.Symlink(filepath.Join(denied, "subdir"), filepath.Join(allowed, "jump")))
	parent := filepath.Join(dir, "parent")
	require.NoError(t, os.Symlink(filepath.Join(denied, "subdir"), parent))
	victim := filepath.Join(denied, "victim")
	require.NoError(t, os.WriteFile(victim, []byte("keep"), 0o600))
	dirfd, err := os.Open(allowed)
	require.NoError(t, err)
	defer dirfd.Close()
	policy := &mockFilePolicy{decisions: map[string]FilePolicyDecision{
		victim: {Decision: "deny", EffectiveDecision: "deny", Rule: "denied"},
	}}
	handler := NewFileHandler(policy, NewMountRegistry(), nil, true)
	for _, input := range []struct {
		name string
		path string
		fd   int32
	}{
		{"absolute", allowed + string(filepath.Separator) + strings.Join([]string{"jump", "..", "victim"}, string(filepath.Separator)), unix.AT_FDCWD},
		{"dirfd relative", strings.Join([]string{"jump", "..", "victim"}, string(filepath.Separator)), int32(dirfd.Fd())},
		{"symlinked parent", parent + string(filepath.Separator) + strings.Join([]string{"..", "victim"}, string(filepath.Separator)), unix.AT_FDCWD},
	} {
		t.Run(input.name, func(t *testing.T) {
			for _, fallback := range []bool{false, true} {
				path, err := resolvePathAtImpl(os.Getpid(), input.fd, pathToPtr(t, input.path), fallback)
				require.NoError(t, err)
				for _, operand := range []string{"unlink", "rename source", "rename destination", "open"} {
					t.Run(fmt.Sprintf("%s/fallback=%v", operand, fallback), func(t *testing.T) {
						nr := int32(unix.SYS_UNLINKAT)
						primary, second := path, ""
						switch operand {
						case "rename source":
							nr, second = unix.SYS_RENAMEAT, filepath.Join(allowed, "new")
						case "rename destination":
							nr, primary, second = unix.SYS_RENAMEAT2, filepath.Join(allowed, "old"), path
						case "open":
							nr = unix.SYS_OPENAT
						}
						resolved, resolved2, _, err := resolveFileSymlinks(os.Getpid(), nr, FileArgs{}, primary, second)
						require.NoError(t, err)
						if operand == "rename destination" {
							assert.Equal(t, victim, resolved2)
						} else {
							assert.Equal(t, victim, resolved)
						}
						result, _ := handler.Handle(FileRequest{PID: os.Getpid(), Syscall: nr,
							Path: resolved, Path2: resolved2, Operation: syscallToOperation(nr, 0)})
						assert.Equal(t, ActionDeny, result.Action)
					})
				}
			}
		})
	}
}

func TestResolveTraceeSymlink_DotDotRequiresDirectory(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "file")
	require.NoError(t, os.WriteFile(file, nil, 0o600))
	for _, component := range []string{"file", "missing"} {
		path := filepath.Join(dir, component) + string(filepath.Separator) + ".." + string(filepath.Separator) + "victim"
		_, err := resolveTraceeSymlink(os.Getpid(), path, false)
		assert.Error(t, err, "the component preceding .. must exist and be a directory")
	}
}

func TestResolveFileSymlinks_Openat2RootedPolicySubject(t *testing.T) {
	sandbox := t.TempDir()
	allowed := filepath.Join(string(filepath.Separator), "allowed", "file")
	subject := filepath.Join(sandbox, allowed)
	require.NoError(t, os.MkdirAll(filepath.Dir(subject), 0o700))
	require.NoError(t, os.WriteFile(subject, []byte("keep"), 0o600))
	require.NoError(t, os.Symlink(allowed, filepath.Join(sandbox, "absolute")))
	require.NoError(t, os.Symlink(filepath.Join("allowed", "file"), filepath.Join(sandbox, "relative")))
	dir, err := os.Open(sandbox)
	require.NoError(t, err)
	defer dir.Close()
	probe, err := unix.Openat2(int(dir.Fd()), ".", &unix.OpenHow{Flags: unix.O_PATH})
	if err == unix.ENOSYS {
		t.Skip("kernel does not support openat2; flagged lookups fail closed")
	}
	require.NoError(t, err)
	require.NoError(t, unix.Close(probe))
	handler := NewFileHandler(&mockFilePolicy{decisions: map[string]FilePolicyDecision{
		allowed: {Decision: "allow", EffectiveDecision: "allow", Rule: "host-allowed"},
		subject: {Decision: "deny", EffectiveDecision: "deny", Rule: "sandbox-denied"},
	}}, NewMountRegistry(), nil, true)
	for _, tt := range []struct {
		name    string
		path    string
		resolve uint64
	}{
		{"in root absolute", allowed, unix.RESOLVE_IN_ROOT},
		{"in root absolute symlink", "absolute", unix.RESOLVE_IN_ROOT},
		{"in root relative symlink", "relative", unix.RESOLVE_IN_ROOT},
		{"in root no xdev", allowed, unix.RESOLVE_IN_ROOT | unix.RESOLVE_NO_XDEV},
		{"in root no symlinks", allowed, unix.RESOLVE_IN_ROOT | unix.RESOLVE_NO_SYMLINKS},
		{"beneath relative", filepath.Join("allowed", "file"), unix.RESOLVE_BENEATH},
		{"beneath relative symlink", "relative", unix.RESOLVE_BENEATH},
		{"no xdev", filepath.Join("allowed", "file"), unix.RESOLVE_NO_XDEV},
	} {
		t.Run(tt.name, func(t *testing.T) {
			args := FileArgs{Dirfd: int32(dir.Fd()), PathPtr: pathToPtr(t, tt.path), Flags: unix.O_TRUNC, ResolveFlags: tt.resolve}
			path, err := resolveFileArgsPath(os.Getpid(), args)
			require.NoError(t, err)
			path, _, _, err = resolveFileSymlinks(os.Getpid(), unix.SYS_OPENAT2, args, path, "")
			require.NoError(t, err)
			assert.Equal(t, subject, path)
			result, _ := handler.Handle(FileRequest{PID: os.Getpid(), Syscall: unix.SYS_OPENAT2,
				Path: path, Flags: args.Flags, Operation: syscallToOperation(unix.SYS_OPENAT2, args.Flags)})
			assert.Equal(t, ActionDeny, result.Action)
			contents, err := os.ReadFile(subject)
			require.NoError(t, err)
			assert.Equal(t, "keep", string(contents), "policy lookup must not truncate")
		})
	}
}

func TestResolveFileSymlinks_Openat2FailsClosed(t *testing.T) {
	sandbox := t.TempDir()
	require.NoError(t, os.Symlink(filepath.Join(string(filepath.Separator), "outside"), filepath.Join(sandbox, "absolute")))
	require.NoError(t, os.Symlink("missing", filepath.Join(sandbox, "dangling")))
	dir, err := os.Open(sandbox)
	require.NoError(t, err)
	defer dir.Close()
	for _, tt := range []struct {
		name    string
		path    string
		resolve uint64
	}{
		{"beneath absolute path", sandbox, unix.RESOLVE_BENEATH},
		{"beneath absolute symlink", "absolute", unix.RESOLVE_BENEATH},
		{"beneath escape", filepath.Join("..", "outside"), unix.RESOLVE_BENEATH},
		{"conflicting roots", ".", unix.RESOLVE_IN_ROOT | unix.RESOLVE_BENEATH},
		{"unknown flag", ".", 1 << 63},
		{"dangling leaf", "dangling", unix.RESOLVE_IN_ROOT},
	} {
		t.Run(tt.name, func(t *testing.T) {
			args := FileArgs{Dirfd: int32(dir.Fd()), PathPtr: pathToPtr(t, tt.path), Flags: unix.O_CREAT | unix.O_WRONLY, ResolveFlags: tt.resolve}
			_, _, _, err := resolveFileSymlinks(os.Getpid(), unix.SYS_OPENAT2, args, "", "")
			assert.Error(t, err)
		})
	}
}

func TestResolveFileSymlinks_Openat2MissingCreateLeaf(t *testing.T) {
	sandbox := t.TempDir()
	dir, err := os.Open(sandbox)
	require.NoError(t, err)
	defer dir.Close()
	args := FileArgs{Dirfd: int32(dir.Fd()), PathPtr: pathToPtr(t, "new"), Flags: unix.O_CREAT | unix.O_WRONLY, ResolveFlags: unix.RESOLVE_IN_ROOT}
	path, _, _, err := resolveFileSymlinks(os.Getpid(), unix.SYS_OPENAT2, args, "", "")
	if err == unix.ENOSYS {
		t.Skip("kernel does not support openat2; flagged lookups fail closed")
	}
	require.NoError(t, err)
	assert.Equal(t, filepath.Join(sandbox, "new"), path)
	_, err = os.Lstat(path)
	assert.True(t, os.IsNotExist(err), "policy lookup must not create a file")
}

func TestResolveFileSymlinks_EmptyPathDescriptor(t *testing.T) {
	dir := t.TempDir()
	link := filepath.Join(dir, "dangling")
	require.NoError(t, os.Symlink("missing", link))
	fd, err := unix.Open(link, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	require.NoError(t, err)
	defer unix.Close(fd)
	var stat unix.Stat_t
	require.NoError(t, unix.Fstatat(fd, "", &stat, unix.AT_EMPTY_PATH))
	require.Equal(t, uint32(unix.S_IFLNK), stat.Mode&unix.S_IFMT, "the kernel stats the descriptor's symlink inode")
	for _, nr := range []int32{unix.SYS_NEWFSTATAT, unix.SYS_STATX, unix.SYS_FACCESSAT2,
		unix.SYS_FCHOWNAT, unix.SYS_LINKAT, unix.SYS_UTIMENSAT, unix.SYS_READLINKAT} {
		t.Run(fileSyscallName(nr), func(t *testing.T) {
			flags := uint32(unix.AT_EMPTY_PATH)
			if nr == unix.SYS_READLINKAT {
				flags = 0
			}
			args := FileArgs{Dirfd: int32(fd), PathPtr: pathToPtr(t, ""), Flags: flags}
			path, err := resolveFileArgsPath(os.Getpid(), args)
			require.NoError(t, err)
			var second string
			if nr == unix.SYS_LINKAT {
				second = filepath.Join(dir, "new")
			}
			resolved, resolved2, _, err := resolveFileSymlinks(os.Getpid(), nr, args, path, second)
			require.NoError(t, err, "must not re-follow a dangling descriptor leaf")
			assert.Equal(t, link, resolved)
			assert.Equal(t, second, resolved2)
			for _, deny := range []bool{false, true} {
				policy := &mockFilePolicy{}
				want := ActionContinue
				if deny {
					policy.decisions = map[string]FilePolicyDecision{link: {Decision: "deny", EffectiveDecision: "deny", Rule: "deny-link"}}
					want = ActionDeny
				}
				handler := NewFileHandler(policy, NewMountRegistry(), nil, true)
				result, _ := handler.Handle(FileRequest{PID: os.Getpid(), Syscall: nr, Path: resolved,
					Path2: resolved2, Flags: flags, Operation: syscallToOperation(nr, flags)})
				assert.Equal(t, want, result.Action, "descriptor paths must still be evaluated against policy")
			}
		})
	}
}

func TestResolveFileSymlinks_NonemptyPathWithEmptyPathFlag(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target")
	link := filepath.Join(dir, "link")
	require.NoError(t, os.WriteFile(target, nil, 0o600))
	require.NoError(t, os.Symlink(target, link))
	for _, nr := range []int32{unix.SYS_NEWFSTATAT, unix.SYS_STATX, unix.SYS_FACCESSAT2,
		unix.SYS_FCHOWNAT, unix.SYS_LINKAT, unix.SYS_UTIMENSAT} {
		t.Run(fileSyscallName(nr), func(t *testing.T) {
			flags := uint32(unix.AT_EMPTY_PATH)
			if nr == unix.SYS_LINKAT {
				flags |= unix.AT_SYMLINK_FOLLOW
			}
			args := FileArgs{Dirfd: unix.AT_FDCWD, PathPtr: pathToPtr(t, link), Flags: flags}
			path, _, _, err := resolveFileSymlinks(os.Getpid(), nr, args, link, "")
			require.NoError(t, err)
			assert.Equal(t, target, path, "AT_EMPTY_PATH must not suppress traversal for nonempty pathnames")
		})
	}
}

func TestResolveFileSymlinks_DescriptorDoesNotFollowLeaf(t *testing.T) {
	link := filepath.Join(t.TempDir(), "dangling")
	require.NoError(t, os.Symlink("missing", link))
	fd, err := unix.Open(link, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	require.NoError(t, err)
	defer unix.Close(fd)
	args := extractFileArgs(SyscallArgs{Nr: unix.SYS_UTIMENSAT, Arg0: uint64(fd)})
	path, err := resolveFileArgsPath(os.Getpid(), args)
	require.NoError(t, err)
	resolved, _, _, err := resolveFileSymlinks(os.Getpid(), unix.SYS_UTIMENSAT, args, path, "")
	require.NoError(t, err)
	assert.Equal(t, link, resolved)
}

func TestMutationVariantFileSyscallCoverage(t *testing.T) {
	for _, tt := range []struct {
		name string
		nr   int32
		op   string
	}{
		{name: "fchmodat2", nr: unix.SYS_FCHMODAT2, op: "chmod"},
		{name: "lsetxattr", nr: unix.SYS_LSETXATTR, op: "write"},
		{name: "fsetxattr", nr: unix.SYS_FSETXATTR, op: "write"},
		{name: "removexattr", nr: unix.SYS_REMOVEXATTR, op: "write"},
		{name: "lremovexattr", nr: unix.SYS_LREMOVEXATTR, op: "write"},
		{name: "fremovexattr", nr: unix.SYS_FREMOVEXATTR, op: "write"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			assert.True(t, isFileSyscall(tt.nr), "not routed to the file handler")
			assert.Equal(t, tt.op, syscallToOperation(tt.nr, 0))
			assert.Equal(t, tt.name, fileSyscallName(tt.nr))
		})
	}
}

func TestExtractMutationVariantFileArgs(t *testing.T) {
	t.Run("fchmodat2", func(t *testing.T) {
		fa := extractFileArgs(SyscallArgs{
			Nr: unix.SYS_FCHMODAT2, Arg0: uint64(int64(int32(3))), Arg1: 0x1000, Arg2: 0o755, Arg3: unix.AT_SYMLINK_NOFOLLOW,
		})
		assert.Equal(t, int32(3), fa.Dirfd)
		assert.Equal(t, uint64(0x1000), fa.PathPtr)
		assert.Equal(t, uint32(0o755), fa.Mode)
		assert.Equal(t, uint32(unix.AT_SYMLINK_NOFOLLOW), fa.Flags)
	})
	for _, tt := range []struct {
		name string
		nr   int32
	}{
		{name: "lsetxattr", nr: unix.SYS_LSETXATTR},
		{name: "removexattr", nr: unix.SYS_REMOVEXATTR},
		{name: "lremovexattr", nr: unix.SYS_LREMOVEXATTR},
	} {
		t.Run(tt.name, func(t *testing.T) {
			fa := extractFileArgs(SyscallArgs{Nr: tt.nr, Arg0: 0x2000})
			assert.Equal(t, int32(unix.AT_FDCWD), fa.Dirfd)
			assert.Equal(t, uint64(0x2000), fa.PathPtr)
		})
	}
	for _, tt := range []struct {
		name string
		nr   int32
	}{
		{name: "fsetxattr", nr: unix.SYS_FSETXATTR},
		{name: "fremovexattr", nr: unix.SYS_FREMOVEXATTR},
	} {
		t.Run(tt.name, func(t *testing.T) {
			fa := extractFileArgs(SyscallArgs{Nr: tt.nr, Arg0: 7})
			assert.True(t, fa.HasFdPath)
			assert.Equal(t, int32(7), fa.FdPath)
		})
	}
}

func TestMutationVariantNotifyRules(t *testing.T) {
	recorder := &recordingFileRuleAdder{}
	_, err := installFileMonitorRules(recorder, seccomp.ActNotify, false)
	require.NoError(t, err)
	for _, nr := range []int{
		unix.SYS_FCHMODAT2,
		unix.SYS_LSETXATTR,
		unix.SYS_FSETXATTR,
		unix.SYS_REMOVEXATTR,
		unix.SYS_LREMOVEXATTR,
		unix.SYS_FREMOVEXATTR,
	} {
		assert.True(t, recorder.hasUnconditional(nr), "%s missing notify rule", fileSyscallName(int32(nr)))
	}
}

func TestResolveFileSymlinks_PseudoFDTargets(t *testing.T) {
	pipeR, pipeW, err := os.Pipe()
	require.NoError(t, err)
	defer pipeR.Close()
	defer pipeW.Close()
	pipePath := filepath.Join(string(filepath.Separator), "proc", "self", "fd", fmt.Sprint(pipeR.Fd()))
	resolved, _, _, err := resolveFileSymlinks(os.Getpid(), unix.SYS_OPENAT, FileArgs{PathPtr: pathToPtr(t, pipePath)}, pipePath, "")
	require.NoError(t, err)
	assert.True(t, strings.HasPrefix(resolved, "pipe:["), "pipe target = %q", resolved)

	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	require.NoError(t, err)
	defer unix.Close(fds[0])
	defer unix.Close(fds[1])
	socketPath := filepath.Join(string(filepath.Separator), "proc", "self", "fd", fmt.Sprint(fds[0]))
	resolved, _, _, err = resolveFileSymlinks(os.Getpid(), unix.SYS_OPENAT, FileArgs{PathPtr: pathToPtr(t, socketPath)}, socketPath, "")
	require.NoError(t, err)
	assert.True(t, strings.HasPrefix(resolved, "socket:["), "socket target = %q", resolved)
}

func TestResolveFileSymlinks_SymbolicLinkToUnixSocketStaysPath(t *testing.T) {
	socketDir := t.TempDir()
	linkDir := t.TempDir()
	socketPath := filepath.Join(socketDir, "daemon.sock")
	listener, err := net.Listen("unix", socketPath)
	require.NoError(t, err)
	defer listener.Close()
	target, err := filepath.Rel(linkDir, socketPath)
	require.NoError(t, err)
	link := filepath.Join(linkDir, "socket-link")
	require.NoError(t, os.Symlink(target, link))

	resolved, _, _, err := resolveFileSymlinks(os.Getpid(), unix.SYS_OPENAT, FileArgs{PathPtr: pathToPtr(t, link)}, link, "")
	require.NoError(t, err)
	assert.Equal(t, socketPath, resolved)
}

func TestIsFdBoundFileOperation(t *testing.T) {
	assert.True(t, isFdBoundFileOperation(os.Getpid(), unix.SYS_FTRUNCATE, FileArgs{HasFdPath: true, FdPath: 3}))
	assert.False(t, isFdBoundFileOperation(os.Getpid(), unix.SYS_UNLINKAT, FileArgs{PathPtr: pathToPtr(t, "/tmp/x")}))
	assert.True(t, isFdBoundFileOperation(os.Getpid(), unix.SYS_FCHMODAT2, FileArgs{
		PathPtr: pathToPtr(t, ""), Flags: unix.AT_EMPTY_PATH,
	}))
	assert.False(t, isFdBoundFileOperation(os.Getpid(), unix.SYS_FCHMODAT2, FileArgs{
		PathPtr: pathToPtr(t, "file"), Flags: unix.AT_EMPTY_PATH,
	}))
}

func TestMutationVariantLeafSemantics(t *testing.T) {
	for _, tt := range []struct {
		name   string
		nr     int32
		flags  uint32
		follow bool
	}{
		{name: "fchmodat2 follows", nr: unix.SYS_FCHMODAT2, follow: true},
		{name: "fchmodat2 nofollow", nr: unix.SYS_FCHMODAT2, flags: unix.AT_SYMLINK_NOFOLLOW, follow: false},
		{name: "removexattr follows", nr: unix.SYS_REMOVEXATTR, follow: true},
		{name: "lsetxattr nofollow", nr: unix.SYS_LSETXATTR, follow: false},
		{name: "lremovexattr nofollow", nr: unix.SYS_LREMOVEXATTR, follow: false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.follow, fileSyscallFollowsLeaf(tt.nr, tt.flags, 0))
		})
	}
}
