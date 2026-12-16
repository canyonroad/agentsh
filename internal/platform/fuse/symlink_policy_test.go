//go:build cgo

package fuse

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/agentsh/agentsh/internal/platform"
	"github.com/winfsp/cgofuse/fuse"
)

// opPathPolicy denies per path and operation; an entry with an empty operation
// denies every operation on that path.
type opPathPolicy map[string]map[platform.FileOperation]platform.Decision

func (p opPathPolicy) CheckFile(path string, op platform.FileOperation) platform.Decision {
	ops, ok := p[path]
	if !ok {
		return platform.DecisionAllow
	}
	if d, ok := ops[op]; ok {
		return d
	}
	if d, ok := ops[""]; ok {
		return d
	}
	return platform.DecisionAllow
}

func (p opPathPolicy) CheckNetwork(string, int, string) platform.Decision {
	return platform.DecisionAllow
}
func (p opPathPolicy) CheckCommand(string, []string) platform.Decision {
	return platform.DecisionAllow
}
func (p opPathPolicy) CheckEnv(string, platform.EnvOperation) platform.Decision {
	return platform.DecisionAllow
}
func (p opPathPolicy) CheckRegistry(string, string) platform.Decision {
	return platform.DecisionAllow
}

func evalFuseSetup(t *testing.T) (root, outside string) {
	t.Helper()
	parent := t.TempDir()
	root = filepath.Join(parent, "workspace")
	outside = filepath.Join(parent, "outside")
	for _, dir := range []string{root, outside} {
		if err := os.Mkdir(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return root, outside
}

// In evaluate mode (SymlinkEscapeDeny false), opening a symlink must evaluate
// the resolved target path against file_rules, not the symlink path.
func TestFuse_EvaluateModeOpenResolvesSymlinkTargetPolicy(t *testing.T) {
	root, outside := evalFuseSetup(t)
	secret := filepath.Join(outside, "secret")
	if err := os.WriteFile(secret, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	public := filepath.Join(outside, "public")
	if err := os.WriteFile(public, []byte("public"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(secret, filepath.Join(root, "denied-link")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(public, filepath.Join(root, "allowed-link")); err != nil {
		t.Fatal(err)
	}
	resolvedSecret, err := filepath.EvalSymlinks(secret)
	if err != nil {
		t.Fatal(err)
	}

	fs := newFuseFS(Config{FSConfig: platform.FSConfig{
		SourcePath:   root,
		PolicyEngine: opPathPolicy{resolvedSecret: {"": platform.DecisionDeny}},
	}})

	if got, _ := fs.Open("/denied-link", os.O_RDONLY); got != -fuse.EACCES {
		t.Fatalf("Open through symlink to denied target = %d, want EACCES", got)
	}
	got, fh := fs.Open("/allowed-link", os.O_RDONLY)
	if got != 0 {
		t.Fatalf("Open through symlink to allowed target = %d, want success", got)
	}
	defer fs.Release("/allowed-link", fh)
}

// A symlink inside the workspace pointing at a denied file inside the
// workspace must also be evaluated on the target.
func TestFuse_EvaluateModeOpenInRootSymlinkTargetPolicy(t *testing.T) {
	root, _ := evalFuseSetup(t)
	secret := filepath.Join(root, "secret")
	if err := os.WriteFile(secret, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("secret", filepath.Join(root, "link")); err != nil {
		t.Fatal(err)
	}

	fs := newFuseFS(Config{FSConfig: platform.FSConfig{
		SourcePath:   root,
		PolicyEngine: opPathPolicy{secret: {"": platform.DecisionDeny}},
	}})

	if got, _ := fs.Open("/link", os.O_RDONLY); got != -fuse.EACCES {
		t.Fatalf("Open through in-root symlink to denied target = %d, want EACCES", got)
	}
}

// Creating through dangling symlinks or an escaping parent directory must
// evaluate the resolved target path.
func TestFuse_EvaluateModeCreateResolvesSymlinkTargetPolicy(t *testing.T) {
	root, outside := evalFuseSetup(t)
	outsideNew := filepath.Join(outside, "new")
	if err := os.Symlink(outsideNew, filepath.Join(root, "dangling-link")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "outside-dir")); err != nil {
		t.Fatal(err)
	}
	resolvedOutside, err := filepath.EvalSymlinks(outside)
	if err != nil {
		t.Fatal(err)
	}

	fs := newFuseFS(Config{FSConfig: platform.FSConfig{
		SourcePath: root,
		PolicyEngine: opPathPolicy{
			filepath.Join(resolvedOutside, "new"):   {"": platform.DecisionDeny},
			filepath.Join(resolvedOutside, "newer"): {"": platform.DecisionDeny},
		},
	}})

	if got, _ := fs.Create("/dangling-link", os.O_RDWR, 0o600); got != -fuse.EACCES {
		t.Fatalf("Create through dangling symlink to denied target = %d, want EACCES", got)
	}
	if _, err := os.Lstat(outsideNew); !os.IsNotExist(err) {
		t.Fatalf("denied target was created: %v", err)
	}
	if got, _ := fs.Create("/outside-dir/newer", os.O_RDWR, 0o600); got != -fuse.EACCES {
		t.Fatalf("Create through escaping parent symlink = %d, want EACCES", got)
	}
	if _, err := os.Lstat(filepath.Join(outside, "newer")); !os.IsNotExist(err) {
		t.Fatalf("file through escaping parent symlink was created: %v", err)
	}
}

// A dangling symlink to an allowed in-root target still creates the target.
func TestFuse_EvaluateModeCreateDanglingInRootAllowed(t *testing.T) {
	root, _ := evalFuseSetup(t)
	target := filepath.Join(root, "created")
	if err := os.Symlink("created", filepath.Join(root, "dangling-link")); err != nil {
		t.Fatal(err)
	}
	fs := newFuseFS(Config{FSConfig: platform.FSConfig{
		SourcePath:   root,
		PolicyEngine: opPathPolicy{},
	}})

	got, fh := fs.Create("/dangling-link", os.O_RDWR, 0o600)
	if got != 0 {
		t.Fatalf("Create through in-root dangling symlink = %d, want success", got)
	}
	fs.Release("/dangling-link", fh)
	if _, err := os.Stat(target); err != nil {
		t.Fatalf("target was not created: %v", err)
	}
}

// Write re-checks policy on the opened file; it must use the same resolved
// target path as Open, not the symlink path.
func TestFuse_WriteChecksPolicyOnResolvedTarget(t *testing.T) {
	root, _ := evalFuseSetup(t)
	target := filepath.Join(root, "target")
	if err := os.WriteFile(target, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("target", filepath.Join(root, "link")); err != nil {
		t.Fatal(err)
	}
	fs := newFuseFS(Config{FSConfig: platform.FSConfig{
		SourcePath: root,
		PolicyEngine: opPathPolicy{
			target: {platform.FileOpWrite: platform.DecisionDeny},
		},
	}})

	got, fh := fs.Open("/link", os.O_RDONLY)
	if got != 0 {
		t.Fatalf("Open = %d, want success (read allowed)", got)
	}
	defer fs.Release("/link", fh)
	if got := fs.Write("/link", []byte("y"), 0, fh); got != -fuse.EACCES {
		t.Fatalf("Write through symlink to write-denied target = %d, want EACCES", got)
	}
	if got, err := os.ReadFile(target); err != nil || string(got) != "x" {
		t.Fatalf("target changed: %q, %v", got, err)
	}
}

// Chmod, Truncate and Utimens follow symlinks in the backing syscall, so
// policy must judge the resolved target path in evaluate mode too.
func TestFuse_EvaluateModeChmodTruncateUtimensUseResolvedTarget(t *testing.T) {
	root, outside := evalFuseSetup(t)
	secret := filepath.Join(outside, "secret")
	inSecret := filepath.Join(root, "in-secret")
	for _, p := range []string{secret, inSecret} {
		if err := os.WriteFile(p, []byte("secret"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(secret, filepath.Join(root, "link")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("in-secret", filepath.Join(root, "inlink")); err != nil {
		t.Fatal(err)
	}
	resolvedSecret, err := filepath.EvalSymlinks(secret)
	if err != nil {
		t.Fatal(err)
	}
	fs := newFuseFS(Config{FSConfig: platform.FSConfig{
		SourcePath: root,
		PolicyEngine: opPathPolicy{
			resolvedSecret: {platform.FileOpWrite: platform.DecisionDeny},
			inSecret:       {platform.FileOpWrite: platform.DecisionDeny},
		},
	}})
	times := []fuse.Timespec{{Sec: 1, Nsec: 0}, {Sec: 1, Nsec: 0}}
	for _, tc := range []struct {
		name string
		op   func() int
	}{
		{"Chmod outside", func() int { return fs.Chmod("/link", 0o600) }},
		{"Truncate outside", func() int { return fs.Truncate("/link", 0, 0) }},
		{"Utimens outside", func() int { return fs.Utimens("/link", times) }},
		{"Chmod in-root", func() int { return fs.Chmod("/inlink", 0o600) }},
		{"Truncate in-root", func() int { return fs.Truncate("/inlink", 0, 0) }},
		{"Utimens in-root", func() int { return fs.Utimens("/inlink", times) }},
	} {
		if got := tc.op(); got != -fuse.EACCES {
			t.Fatalf("%s through symlink to denied target = %d, want EACCES", tc.name, got)
		}
	}
	for _, p := range []string{secret, inSecret} {
		if got, err := os.ReadFile(p); err != nil || string(got) != "secret" {
			t.Fatalf("denied target %s changed: %q, %v", p, got, err)
		}
	}
}

func TestFuse_ChownChecksResolvedTargetPolicy(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Chown is a no-op on Windows")
	}
	root, outside := evalFuseSetup(t)
	secret := filepath.Join(outside, "secret")
	allowed := filepath.Join(root, "allowed")
	for _, p := range []string{secret, allowed} {
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(secret, filepath.Join(root, "link")); err != nil {
		t.Fatal(err)
	}
	resolvedSecret, err := filepath.EvalSymlinks(secret)
	if err != nil {
		t.Fatal(err)
	}
	fs := newFuseFS(Config{FSConfig: platform.FSConfig{
		SourcePath: root,
		PolicyEngine: opPathPolicy{
			resolvedSecret: {platform.FileOpWrite: platform.DecisionDeny},
		},
	}})
	if got := fs.Chown("/link", uint32(os.Getuid()), uint32(os.Getgid())); got != -fuse.EACCES {
		t.Fatalf("Chown through symlink to denied target = %d, want EACCES", got)
	}
	if got := fs.Chown("/allowed", uint32(os.Getuid()), uint32(os.Getgid())); got != 0 {
		t.Fatalf("Chown on allowed path = %d, want success", got)
	}
}
