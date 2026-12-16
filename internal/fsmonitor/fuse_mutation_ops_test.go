//go:build linux

package fsmonitor

import (
	"context"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/agentsh/agentsh/internal/policy"
	"github.com/agentsh/agentsh/pkg/types"
	"github.com/hanwen/go-fuse/v2/fuse"
	"golang.org/x/sys/unix"
)

type eventCapture struct {
	mu     sync.Mutex
	events []types.Event
}

func (c *eventCapture) AppendEvent(_ context.Context, ev types.Event) error {
	c.mu.Lock()
	c.events = append(c.events, ev)
	c.mu.Unlock()
	return nil
}

func (c *eventCapture) Publish(ev types.Event) {}

func (c *eventCapture) ofType(evType string) []types.Event {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []types.Event
	for _, ev := range c.events {
		if ev.Type == evType {
			out = append(out, ev)
		}
	}
	return out
}

func lastEvent(t *testing.T, em *eventCapture, evType string) types.Event {
	t.Helper()
	evs := em.ofType(evType)
	if len(evs) == 0 {
		t.Fatalf("no %q event emitted; got %v", evType, evTypes(em))
	}
	return evs[len(evs)-1]
}

func evTypes(em *eventCapture) []string {
	em.mu.Lock()
	defer em.mu.Unlock()
	var out []string
	for _, ev := range em.events {
		out = append(out, ev.Type)
	}
	return out
}

// mountPolicyFS mounts backing at a FUSE mountpoint with the given file rules.
func mountPolicyFS(t *testing.T, backing string, rules []policy.FileRule) (string, *eventCapture) {
	t.Helper()
	if _, err := os.Stat("/dev/fuse"); err != nil {
		t.Skipf("fuse not available: %v", err)
	}
	engine, err := policy.NewEngine(&policy.Policy{Version: 1, Name: "test", FileRules: rules}, false, true)
	if err != nil {
		t.Fatal(err)
	}
	em := &eventCapture{}
	mountPoint := filepath.Join(t.TempDir(), "mnt")
	m, err := MountWorkspace(context.Background(), backing, mountPoint, &Hooks{
		SessionID: "session-mut",
		Policy:    engine,
		Emit:      em,
	})
	if err != nil {
		t.Skipf("mount failed (skipping): %v", err)
	}
	t.Cleanup(func() { _ = m.Unmount() })
	return mountPoint, em
}

func allowBacking(backing string) policy.FileRule {
	return policy.FileRule{
		Name:       "allow-backing",
		Paths:      []string{backing, filepath.Join(backing, "**")},
		Operations: []string{"*"},
		Decision:   "allow",
	}
}

// denyUnderOps denies the named policy operations only, so a test proves the
// operation itself is checked (a "*" deny would also block stat/open).
func denyUnderOps(backing, rel string, ops ...string) policy.FileRule {
	p := filepath.Join(backing, rel)
	return policy.FileRule{
		Name:       "deny-" + rel,
		Paths:      []string{p, filepath.Join(p, "**")},
		Operations: ops,
		Decision:   "deny",
	}
}

func TestFUSE_LinkSourcePolicyDeny(t *testing.T) {
	backing := t.TempDir()
	if err := os.MkdirAll(filepath.Join(backing, "secret"), 0o755); err != nil {
		t.Fatal(err)
	}
	secret := filepath.Join(backing, "secret", "data.txt")
	if err := os.WriteFile(secret, []byte("top-secret"), 0o644); err != nil {
		t.Fatal(err)
	}
	mp, em := mountPolicyFS(t, backing, []policy.FileRule{denyUnderOps(backing, "secret", "link"), allowBacking(backing)})

	alias := filepath.Join(mp, "alias.txt")
	if err := os.Link(filepath.Join(mp, "secret", "data.txt"), alias); err == nil {
		t.Fatalf("link from denied source succeeded; alias now exposes the denied inode")
	} else if !os.IsPermission(err) {
		t.Fatalf("link from denied source error = %v, want permission denied", err)
	}
	if _, err := os.Stat(alias); !os.IsNotExist(err) {
		t.Fatalf("alias exists after denied link: stat err = %v", err)
	}

	ev := lastEvent(t, em, "file_link")
	if blocked, _ := ev.Fields["blocked"].(bool); !blocked {
		t.Fatalf("file_link event blocked = %v, want true", ev.Fields["blocked"])
	}
	if ev.Fields["from_path"] != "/workspace/secret/data.txt" {
		t.Fatalf("file_link from_path = %v, want /workspace/secret/data.txt", ev.Fields["from_path"])
	}
}

func TestFUSE_LinkAllowedEmitsEvent(t *testing.T) {
	backing := t.TempDir()
	src := filepath.Join(backing, "a.txt")
	if err := os.WriteFile(src, []byte("hello"), 0o644); err != nil {
		t.Fatal(err)
	}
	mp, em := mountPolicyFS(t, backing, []policy.FileRule{allowBacking(backing)})

	if err := os.Link(filepath.Join(mp, "a.txt"), filepath.Join(mp, "b.txt")); err != nil {
		t.Fatalf("link: %v", err)
	}
	got, err := os.ReadFile(filepath.Join(mp, "b.txt"))
	if err != nil || string(got) != "hello" {
		t.Fatalf("alias read = %q, %v", got, err)
	}
	ev := lastEvent(t, em, "file_link")
	if blocked, _ := ev.Fields["blocked"].(bool); blocked {
		t.Fatalf("file_link event blocked = true, want false")
	}
}

func TestFUSE_MknodPolicyDeny(t *testing.T) {
	backing := t.TempDir()
	if err := os.MkdirAll(filepath.Join(backing, "denied"), 0o755); err != nil {
		t.Fatal(err)
	}
	mp, em := mountPolicyFS(t, backing, []policy.FileRule{denyUnderOps(backing, "denied", "mknod"), allowBacking(backing)})

	if err := unix.Mkfifo(filepath.Join(mp, "denied", "fifo"), 0o600); err == nil {
		t.Fatalf("mknod under denied path succeeded")
	} else if !os.IsPermission(err) {
		t.Fatalf("mknod under denied path error = %v, want permission denied", err)
	}
	if _, err := os.Lstat(filepath.Join(mp, "denied", "fifo")); !os.IsNotExist(err) {
		t.Fatalf("fifo exists after denied mknod: %v", err)
	}
	ev := lastEvent(t, em, "file_mknod")
	if blocked, _ := ev.Fields["blocked"].(bool); !blocked {
		t.Fatalf("file_mknod event blocked = %v, want true", ev.Fields["blocked"])
	}

	if err := unix.Mkfifo(filepath.Join(mp, "ok.fifo"), 0o600); err != nil {
		t.Fatalf("mknod under allowed path: %v", err)
	}
	ev = lastEvent(t, em, "file_mknod")
	if blocked, _ := ev.Fields["blocked"].(bool); blocked {
		t.Fatalf("allowed file_mknod event blocked = true, want false")
	}
}

func TestFUSE_XattrPolicy(t *testing.T) {
	backing := t.TempDir()
	secret := filepath.Join(backing, "secret.txt")
	allowed := filepath.Join(backing, "a.txt")
	for _, p := range []string{secret, allowed} {
		if err := os.WriteFile(p, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := unix.Setxattr(secret, "user.pre", []byte("v"), 0); err != nil {
		t.Fatalf("seed xattr on backing file: %v", err)
	}
	mp, em := mountPolicyFS(t, backing, []policy.FileRule{denyUnderOps(backing, "secret.txt", "write"), allowBacking(backing)})

	if err := unix.Setxattr(filepath.Join(mp, "secret.txt"), "user.test", []byte("v"), 0); !os.IsPermission(err) {
		t.Fatalf("setxattr on denied path error = %v, want permission denied", err)
	}
	ev := lastEvent(t, em, "file_xattr")
	if blocked, _ := ev.Fields["blocked"].(bool); !blocked || ev.Operation != "setxattr" {
		t.Fatalf("denied setxattr event = %+v, want blocked setxattr", ev)
	}
	if err := unix.Removexattr(filepath.Join(mp, "secret.txt"), "user.pre"); !os.IsPermission(err) {
		t.Fatalf("removexattr on denied path error = %v, want permission denied", err)
	}
	ev = lastEvent(t, em, "file_xattr")
	if blocked, _ := ev.Fields["blocked"].(bool); !blocked || ev.Operation != "removexattr" {
		t.Fatalf("denied removexattr event = %+v, want blocked removexattr", ev)
	}

	am := filepath.Join(mp, "a.txt")
	if err := unix.Setxattr(am, "user.test", []byte("v"), 0); err != nil {
		t.Fatalf("setxattr on allowed path: %v", err)
	}
	buf := make([]byte, 8)
	if n, err := unix.Getxattr(am, "user.test", buf); err != nil || string(buf[:n]) != "v" {
		t.Fatalf("getxattr after allowed setxattr = %q, %v", buf[:n], err)
	}
	if err := unix.Removexattr(am, "user.test"); err != nil {
		t.Fatalf("removexattr on allowed path: %v", err)
	}
}

func TestFUSE_SetattrUtimesPolicy(t *testing.T) {
	backing := t.TempDir()
	secret := filepath.Join(backing, "secret.txt")
	allowed := filepath.Join(backing, "a.txt")
	for _, p := range []string{secret, allowed} {
		if err := os.WriteFile(p, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	mp, em := mountPolicyFS(t, backing, []policy.FileRule{denyUnderOps(backing, "secret.txt", "write"), allowBacking(backing)})

	ts := time.Unix(1700000000, 0)
	if err := os.Chtimes(filepath.Join(mp, "secret.txt"), ts, ts); !os.IsPermission(err) {
		t.Fatalf("chtimes on denied path error = %v, want permission denied", err)
	}
	ev := lastEvent(t, em, "file_utimens")
	if blocked, _ := ev.Fields["blocked"].(bool); !blocked {
		t.Fatalf("file_utimens blocked = %v, want true", ev.Fields["blocked"])
	}

	if err := os.Chtimes(filepath.Join(mp, "a.txt"), ts, ts); err != nil {
		t.Fatalf("chtimes on allowed path: %v", err)
	}
	ev = lastEvent(t, em, "file_utimens")
	if blocked, _ := ev.Fields["blocked"].(bool); blocked {
		t.Fatalf("allowed file_utimens blocked = true, want false")
	}
}

func TestFUSE_SetattrChownPolicy(t *testing.T) {
	backing := t.TempDir()
	secret := filepath.Join(backing, "secret.txt")
	allowed := filepath.Join(backing, "a.txt")
	for _, p := range []string{secret, allowed} {
		if err := os.WriteFile(p, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	mp, em := mountPolicyFS(t, backing, []policy.FileRule{denyUnderOps(backing, "secret.txt", "chown"), allowBacking(backing)})

	if err := os.Chown(filepath.Join(mp, "secret.txt"), os.Getuid(), os.Getgid()); !os.IsPermission(err) {
		t.Fatalf("chown on denied path error = %v, want permission denied", err)
	}
	ev := lastEvent(t, em, "file_chown")
	if blocked, _ := ev.Fields["blocked"].(bool); !blocked {
		t.Fatalf("file_chown blocked = %v, want true", ev.Fields["blocked"])
	}

	if err := os.Chown(filepath.Join(mp, "a.txt"), os.Getuid(), os.Getgid()); err != nil {
		t.Fatalf("chown on allowed path: %v", err)
	}
	ev = lastEvent(t, em, "file_chown")
	if blocked, _ := ev.Fields["blocked"].(bool); blocked {
		t.Fatalf("allowed file_chown blocked = true, want false")
	}
}

// A single Setattr call can carry several attributes; every one of them must
// be policy-checked, not just the first one seen.
func TestSetattrChecks_CoversEveryAttribute(t *testing.T) {
	in := &fuse.SetAttrIn{SetAttrInCommon: fuse.SetAttrInCommon{
		Valid: fuse.FATTR_MODE | fuse.FATTR_SIZE | fuse.FATTR_UID | fuse.FATTR_GID |
			fuse.FATTR_ATIME | fuse.FATTR_MTIME,
		Mode:  0o600,
		Size:  12,
		Owner: fuse.Owner{Uid: 1000, Gid: 1000},
	}}
	got := map[string]bool{}
	for _, c := range setattrChecks(in) {
		got[c.policyOp+"/"+c.evType] = true
	}
	for _, want := range []string{"chmod/file_chmod", "write/file_truncate", "chown/file_chown", "write/file_utimens"} {
		if !got[want] {
			t.Errorf("setattr checks missing %q; got %v", want, got)
		}
	}
}
