//go:build linux

package ptrace

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestSyscallToOperation(t *testing.T) {
	tests := []struct {
		name  string
		nr    int
		flags int
		want  string
	}{
		{"openat read-only", unix.SYS_OPENAT, unix.O_RDONLY, "open"},
		{"openat write-only", unix.SYS_OPENAT, unix.O_WRONLY, "write"},
		{"openat read-write", unix.SYS_OPENAT, unix.O_RDWR, "write"},
		{"openat create", unix.SYS_OPENAT, unix.O_WRONLY | unix.O_CREAT, "write"},
		{"openat create rdwr", unix.SYS_OPENAT, unix.O_RDWR | unix.O_CREAT, "write"},
		{"openat excl create", unix.SYS_OPENAT, unix.O_WRONLY | unix.O_CREAT | unix.O_EXCL, "create"},
		{"openat redirect", unix.SYS_OPENAT, unix.O_WRONLY | unix.O_CREAT | unix.O_TRUNC, "write"},
		{"openat trunc", unix.SYS_OPENAT, unix.O_WRONLY | unix.O_TRUNC, "write"},
		{"openat tmpfile", unix.SYS_OPENAT, unix.O_TMPFILE | unix.O_RDWR, "create"},
		{"openat2 read-only", unix.SYS_OPENAT2, unix.O_RDONLY, "open"},
		{"openat2 write", unix.SYS_OPENAT2, unix.O_WRONLY, "write"},
		{"openat2 create", unix.SYS_OPENAT2, unix.O_WRONLY | unix.O_CREAT, "write"},
		{"openat2 excl create", unix.SYS_OPENAT2, unix.O_WRONLY | unix.O_CREAT | unix.O_EXCL, "create"},
		{"unlinkat", unix.SYS_UNLINKAT, 0, "delete"},
		{"unlinkat removedir", unix.SYS_UNLINKAT, unix.AT_REMOVEDIR, "rmdir"},
		{"mkdirat", unix.SYS_MKDIRAT, 0, "mkdir"},
		{"renameat2", unix.SYS_RENAMEAT2, 0, "rename"},
		{"linkat", unix.SYS_LINKAT, 0, "link"},
		{"symlinkat", unix.SYS_SYMLINKAT, 0, "symlink"},
		{"fchmodat", unix.SYS_FCHMODAT, 0, "chmod"},
		{"fchmodat2", unix.SYS_FCHMODAT2, 0, "chmod"},
		{"fchownat", unix.SYS_FCHOWNAT, 0, "chown"},
		{"unknown", 99999, 0, "unknown"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := syscallToOperation(tt.nr, tt.flags)
			if got != tt.want {
				t.Errorf("syscallToOperation(%d, %d) = %q, want %q", tt.nr, tt.flags, got, tt.want)
			}
		})
	}
}

func TestResolvePath_NonexistentFile(t *testing.T) {
	// resolvePath should succeed for a nonexistent file in an existing directory
	// (e.g. create operations).
	tid := os.Getpid()
	dir := t.TempDir()
	path, err := resolvePath(tid, unix.AT_FDCWD, filepath.Join(dir, "newfile"))
	if err != nil {
		t.Fatalf("resolvePath for nonexistent file: unexpected error: %v", err)
	}
	if path != filepath.Join(dir, "newfile") {
		t.Errorf("resolvePath = %q, want %q", path, filepath.Join(dir, "newfile"))
	}
}

func TestResolvePath_SymlinkLoop(t *testing.T) {
	// resolvePath should return an error for a symlink loop (ELOOP),
	// not silently fall back to an unresolved path.
	tid := os.Getpid()
	dir := t.TempDir()
	link1 := filepath.Join(dir, "loop1")
	link2 := filepath.Join(dir, "loop2")
	os.Symlink(link2, link1)
	os.Symlink(link1, link2)

	_, err := resolvePath(tid, unix.AT_FDCWD, link1)
	if err == nil {
		t.Fatal("resolvePath for symlink loop: expected error, got nil")
	}
}

func TestResolvePath_NotDir(t *testing.T) {
	// resolvePath should return an error when a path component is not a directory.
	tid := os.Getpid()
	dir := t.TempDir()
	file := filepath.Join(dir, "afile")
	os.WriteFile(file, []byte("x"), 0o644)

	// Try to resolve a path through a regular file as if it were a directory.
	_, err := resolvePath(tid, unix.AT_FDCWD, filepath.Join(file, "child"))
	if err == nil {
		t.Fatal("resolvePath through non-directory: expected error, got nil")
	}
}

func TestResolvePath_FollowsSymlink(t *testing.T) {
	tid := os.Getpid()
	dir := t.TempDir()
	target := filepath.Join(dir, "target")
	os.WriteFile(target, []byte("x"), 0o644)
	link := filepath.Join(dir, "link")
	os.Symlink(target, link)

	resolved, err := resolvePath(tid, unix.AT_FDCWD, link)
	if err != nil {
		t.Fatalf("resolvePath: %v", err)
	}
	if resolved != target {
		t.Errorf("resolvePath(%q) = %q, want %q", link, resolved, target)
	}
}

func TestResolvePath_ChainedSymlinks(t *testing.T) {
	tid := os.Getpid()
	dir := t.TempDir()
	target := filepath.Join(dir, "final")
	os.WriteFile(target, []byte("x"), 0o644)
	link1 := filepath.Join(dir, "link1")
	link2 := filepath.Join(dir, "link2")
	os.Symlink(target, link1)
	os.Symlink(link1, link2)

	resolved, err := resolvePath(tid, unix.AT_FDCWD, link2)
	if err != nil {
		t.Fatalf("resolvePath: %v", err)
	}
	if resolved != target {
		t.Errorf("resolvePath(%q) = %q, want %q (through chain)", link2, resolved, target)
	}
}

func TestResolvePath_DanglingSymlink(t *testing.T) {
	// A dangling symlink should cause resolvePath to fail, not silently
	// return the symlink path. The kernel would follow the symlink on
	// O_CREAT, potentially creating a file in a forbidden directory.
	tid := os.Getpid()
	dir := t.TempDir()
	link := filepath.Join(dir, "dangling")
	os.Symlink("/nonexistent/target/file", link)

	_, err := resolvePath(tid, unix.AT_FDCWD, link)
	if err == nil {
		t.Fatal("resolvePath for dangling symlink: expected error, got nil")
	}
}

// truncate/ftruncate must reach the file handler and map to a write.
func TestTruncateCoverage(t *testing.T) {
	for _, nr := range []int{unix.SYS_TRUNCATE, unix.SYS_FTRUNCATE} {
		if !isFileSyscall(nr) {
			t.Fatalf("syscall %d is not a file syscall", nr)
		}
		if got := syscallToOperation(nr, 0); got != "write" {
			t.Fatalf("syscall %d maps to %q, want write", nr, got)
		}
	}
	found := map[int]bool{}
	for _, nr := range narrowTracedSyscallNumbers(&TracerConfig{TraceFile: true}) {
		found[nr] = true
	}
	if !found[int(unix.SYS_TRUNCATE)] || !found[int(unix.SYS_FTRUNCATE)] {
		t.Fatal("truncate/ftruncate missing from the traced syscall set")
	}
}

// A redirect decision on the newly intercepted truncate/mknodat must be able to
// rewrite their path argument, or it degrades to EACCES.
func TestFilePathArgIndexTruncateMknodat(t *testing.T) {
	if got := filePathArgIndex(unix.SYS_TRUNCATE); got != 0 {
		t.Fatalf("truncate path arg index = %d, want 0", got)
	}
	if got := filePathArgIndex(unix.SYS_MKNODAT); got != 1 {
		t.Fatalf("mknodat path arg index = %d, want 1", got)
	}
}

func TestExtractFileArgs_FutimensNullPathUsesFD(t *testing.T) {
	file, err := os.CreateTemp(t.TempDir(), "futimens")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	tr := &Tracer{}
	args := [6]uint64{uint64(file.Fd()), 0, 0, 0, 0, 0}
	path, path2, _, err := tr.extractFileArgs(os.Getpid(), unix.SYS_UTIMENSAT, args)
	if err != nil {
		t.Fatalf("extractFileArgs with NULL pathname: %v", err)
	}
	if path2 != "" {
		t.Fatalf("path2 = %q, want empty", path2)
	}
	if path != file.Name() {
		t.Fatalf("path = %q, want fd target %q", path, file.Name())
	}
}

func TestResolvePath_SymlinkThenDotDotUsesKernelOrder(t *testing.T) {
	dir := t.TempDir()
	allowed := filepath.Join(dir, "allowed")
	denied := filepath.Join(dir, "denied")
	if err := os.MkdirAll(filepath.Join(denied, "subdir"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(allowed, 0o700); err != nil {
		t.Fatal(err)
	}
	victim := filepath.Join(denied, "victim")
	if err := os.WriteFile(victim, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}

	for _, tt := range []struct {
		name   string
		target string
	}{
		{name: "absolute symlink target", target: filepath.Join(denied, "subdir")},
		{name: "relative symlink target", target: filepath.Join("..", "denied", "subdir")},
	} {
		t.Run(tt.name, func(t *testing.T) {
			link := filepath.Join(allowed, "jump")
			_ = os.Remove(link)
			if err := os.Symlink(tt.target, link); err != nil {
				t.Fatal(err)
			}
			// Do not filepath.Join/Clean the final path: the whole point is that
			// the kernel resolves "jump" before applying the following "..".
			raw := strings.Join([]string{allowed, "jump", "..", "victim"}, string(filepath.Separator))
			for _, resolve := range []struct {
				name string
				fn   func(int, int, string) (string, error)
			}{
				{name: "follow leaf", fn: resolvePath},
				{name: "no-follow leaf", fn: resolvePathNoFollow},
			} {
				t.Run(resolve.name, func(t *testing.T) {
					got, err := resolve.fn(os.Getpid(), unix.AT_FDCWD, raw)
					if err != nil {
						t.Fatalf("resolve: %v", err)
					}
					if got != victim {
						t.Fatalf("resolved path = %q, want %q", got, victim)
					}
				})
			}
		})
	}
}
