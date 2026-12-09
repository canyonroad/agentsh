// internal/platform/fuse/ops_test.go
//go:build cgo

package fuse

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/agentsh/agentsh/internal/platform"
	"github.com/winfsp/cgofuse/fuse"
)

func TestEmitEvent_WithChannel(t *testing.T) {
	eventChan := make(chan platform.IOEvent, 10)

	fs := &fuseFS{
		cfg: Config{
			FSConfig: platform.FSConfig{
				SessionID:    "test-session",
				MountPoint:   "/workspace",
				EventChannel: eventChan,
				CommandIDFunc: func() string {
					return "test-cmd"
				},
			},
		},
	}

	fs.emitEvent("file_open", "/workspace/test.txt", platform.FileOpRead, platform.DecisionAllow, false)

	// Should have received an event
	select {
	case event := <-eventChan:
		if event.SessionID != "test-session" {
			t.Errorf("SessionID = %q, want test-session", event.SessionID)
		}
		if event.CommandID != "test-cmd" {
			t.Errorf("CommandID = %q, want test-cmd", event.CommandID)
		}
		if event.Path != "/workspace/test.txt" {
			t.Errorf("Path = %q, want /workspace/test.txt", event.Path)
		}
		if event.Operation != platform.FileOpRead {
			t.Errorf("Operation = %v, want FileOpRead", event.Operation)
		}
		if event.Decision != platform.DecisionAllow {
			t.Errorf("Decision = %v, want DecisionAllow", event.Decision)
		}
		if event.Platform != "fuse" {
			t.Errorf("Platform = %q, want fuse", event.Platform)
		}
		if event.Type != "file_open" {
			t.Errorf("Type = %q, want file_open", event.Type)
		}
	case <-time.After(100 * time.Millisecond):
		t.Error("Expected event but none received")
	}

	// Check stats were updated
	if fs.totalOps.Load() != 1 {
		t.Errorf("totalOps = %d, want 1", fs.totalOps.Load())
	}
	if fs.allowedOps.Load() != 1 {
		t.Errorf("allowedOps = %d, want 1", fs.allowedOps.Load())
	}
	if fs.deniedOps.Load() != 0 {
		t.Errorf("deniedOps = %d, want 0", fs.deniedOps.Load())
	}
}

func TestEmitEvent_Blocked(t *testing.T) {
	eventChan := make(chan platform.IOEvent, 10)

	fs := &fuseFS{
		cfg: Config{
			FSConfig: platform.FSConfig{
				EventChannel: eventChan,
			},
		},
	}

	fs.emitEvent("file_write", "/workspace/test.txt", platform.FileOpWrite, platform.DecisionDeny, true)

	// Stats should reflect blocked operation
	if fs.totalOps.Load() != 1 {
		t.Errorf("totalOps = %d, want 1", fs.totalOps.Load())
	}
	if fs.allowedOps.Load() != 0 {
		t.Errorf("allowedOps = %d, want 0", fs.allowedOps.Load())
	}
	if fs.deniedOps.Load() != 1 {
		t.Errorf("deniedOps = %d, want 1", fs.deniedOps.Load())
	}

	// Should have received an event with deny decision
	select {
	case event := <-eventChan:
		if event.Decision != platform.DecisionDeny {
			t.Errorf("Decision = %v, want DecisionDeny", event.Decision)
		}
	case <-time.After(100 * time.Millisecond):
		t.Error("Expected event but none received")
	}
}

func TestEmitEvent_NoChannel(t *testing.T) {
	fs := &fuseFS{
		cfg: Config{
			FSConfig: platform.FSConfig{
				// No EventChannel configured
			},
		},
	}

	// Should not panic
	fs.emitEvent("file_open", "/workspace/test.txt", platform.FileOpRead, platform.DecisionAllow, false)

	// Stats should still be updated
	if fs.totalOps.Load() != 1 {
		t.Errorf("totalOps = %d, want 1", fs.totalOps.Load())
	}
}

func TestEmitEvent_FullChannel(t *testing.T) {
	// Create a full channel (capacity 1, already has 1 item)
	eventChan := make(chan platform.IOEvent, 1)
	eventChan <- platform.IOEvent{} // Fill the channel

	fs := &fuseFS{
		cfg: Config{
			FSConfig: platform.FSConfig{
				EventChannel: eventChan,
			},
		},
	}

	// Should not block even though channel is full
	done := make(chan bool)
	go func() {
		fs.emitEvent("file_open", "/workspace/test.txt", platform.FileOpRead, platform.DecisionAllow, false)
		done <- true
	}()

	select {
	case <-done:
		// Good, didn't block
	case <-time.After(100 * time.Millisecond):
		t.Error("emitEvent blocked on full channel")
	}

	// Stats should still be updated
	if fs.totalOps.Load() != 1 {
		t.Errorf("totalOps = %d, want 1", fs.totalOps.Load())
	}
}

func TestEmitEvent_NoCommandIDFunc(t *testing.T) {
	eventChan := make(chan platform.IOEvent, 10)

	fs := &fuseFS{
		cfg: Config{
			FSConfig: platform.FSConfig{
				SessionID:    "test-session",
				EventChannel: eventChan,
				// No CommandIDFunc
			},
		},
	}

	fs.emitEvent("file_open", "/workspace/test.txt", platform.FileOpRead, platform.DecisionAllow, false)

	select {
	case event := <-eventChan:
		if event.CommandID != "" {
			t.Errorf("CommandID = %q, want empty", event.CommandID)
		}
	case <-time.After(100 * time.Millisecond):
		t.Error("Expected event but none received")
	}
}

// fakePolicy returns a fixed decision, so the approve path can be tested.
type fakePolicy struct{ decision platform.Decision }

func (f fakePolicy) CheckFile(path string, op platform.FileOperation) platform.Decision {
	return f.decision
}
func (f fakePolicy) CheckNetwork(addr string, port int, protocol string) platform.Decision {
	return platform.DecisionAllow
}
func (f fakePolicy) CheckCommand(cmd string, args []string) platform.Decision {
	return platform.DecisionAllow
}
func (f fakePolicy) CheckEnv(name string, op platform.EnvOperation) platform.Decision {
	return platform.DecisionAllow
}
func (f fakePolicy) CheckRegistry(path string, op string) platform.Decision {
	return platform.DecisionAllow
}

type fakeApprover struct {
	err   error
	calls int
	last  platform.ApprovalRequest
}

func (f *fakeApprover) RequestApproval(ctx context.Context, req platform.ApprovalRequest) error {
	f.calls++
	f.last = req
	return f.err
}

func TestCheckPolicy_ApproveFailsClosedWithoutApprover(t *testing.T) {
	fs := &fuseFS{cfg: Config{FSConfig: platform.FSConfig{
		SessionID:    "s1",
		MountPoint:   "/workspace",
		PolicyEngine: fakePolicy{decision: platform.DecisionApprove},
	}}}
	if got, _ := fs.checkPolicy("/.env", platform.FileOpWrite); got != platform.DecisionDeny {
		t.Fatalf("checkPolicy = %q, want deny", got)
	}
}

func TestCheckPolicy_ApproveResolvedByApprover(t *testing.T) {
	ap := &fakeApprover{}
	fs := &fuseFS{cfg: Config{FSConfig: platform.FSConfig{
		SessionID:     "s1",
		MountPoint:    "/workspace",
		PolicyEngine:  fakePolicy{decision: platform.DecisionApprove},
		Approver:      ap,
		CommandIDFunc: func() string { return "cmd-7" },
	}}}
	if got, _ := fs.checkPolicy("/.env", platform.FileOpWrite); got != platform.DecisionAllow {
		t.Fatalf("checkPolicy = %q, want allow", got)
	}
	if ap.calls != 1 || ap.last.CommandID != "cmd-7" || ap.last.Target != "/workspace/.env" || ap.last.Op != "write" {
		t.Fatalf("approval request not forwarded: %+v (calls=%d)", ap.last, ap.calls)
	}
}

func TestCheckPolicy_ApproveDeniedByApprover(t *testing.T) {
	fs := &fuseFS{cfg: Config{FSConfig: platform.FSConfig{
		SessionID:    "s1",
		MountPoint:   "/workspace",
		PolicyEngine: fakePolicy{decision: platform.DecisionApprove},
		Approver:     &fakeApprover{err: errors.New("no")},
	}}}
	if got, _ := fs.checkPolicy("/.env", platform.FileOpWrite); got != platform.DecisionDeny {
		t.Fatalf("checkPolicy = %q, want deny", got)
	}
}

// A rename into a denied destination must not spend an approval on the source.
func TestRename_DeniedDestinationDoesNotRequestApproval(t *testing.T) {
	ap := &fakeApprover{}
	fs := &fuseFS{cfg: Config{FSConfig: platform.FSConfig{
		SessionID:    "s1",
		MountPoint:   "/workspace",
		PolicyEngine: pathPolicy{"/a": platform.DecisionApprove, "/b": platform.DecisionDeny},
		Approver:     ap,
	}}}
	if got := fs.Rename("/a", "/b"); got != -fuse.EACCES {
		t.Fatalf("Rename = %d, want EACCES", got)
	}
	if ap.calls != 0 {
		t.Fatalf("approver called %d times, want 0", ap.calls)
	}
}

// An approve on either side triggers exactly one approval.
func TestRename_ApproveRequestsOnce(t *testing.T) {
	ap := &fakeApprover{}
	fs := &fuseFS{cfg: Config{FSConfig: platform.FSConfig{
		SessionID:    "s1",
		MountPoint:   "/workspace",
		PolicyEngine: pathPolicy{"/a": platform.DecisionApprove, "/b": platform.DecisionAllow},
		Approver:     ap,
	}}}
	// The rename itself will fail (paths do not exist); the approval count is
	// what matters here.
	_ = fs.Rename("/a", "/b")
	if ap.calls != 1 {
		t.Fatalf("approver called %d times, want 1", ap.calls)
	}
	if ap.last.ID == "" || ap.last.Rule == "" {
		t.Fatalf("approval request lost ID/rule: %+v", ap.last)
	}
}

// pathPolicy maps a real path to a decision for rename tests.
type pathPolicy map[string]platform.Decision

func (p pathPolicy) lookup(paths ...string) platform.Decision {
	for _, path := range paths {
		if d, ok := p[path]; ok {
			return d
		}
	}
	return platform.DecisionAllow
}

func (p pathPolicy) CheckFile(path string, op platform.FileOperation) platform.Decision {
	return p.lookup(path)
}
func (p pathPolicy) CheckNetwork(addr string, port int, protocol string) platform.Decision {
	return platform.DecisionAllow
}
func (p pathPolicy) CheckCommand(cmd string, args []string) platform.Decision {
	return platform.DecisionAllow
}
func (p pathPolicy) CheckEnv(name string, op platform.EnvOperation) platform.Decision {
	return platform.DecisionAllow
}
func (p pathPolicy) CheckRegistry(path string, op string) platform.Decision {
	return platform.DecisionAllow
}

// The event for an approve-gated operation must carry the approval id that was
// requested, so the approval record and the file event correlate.
func TestCheckPolicy_ApprovalIDReachesEvent(t *testing.T) {
	ap := &fakeApprover{}
	ch := make(chan platform.IOEvent, 1)
	fs := &fuseFS{cfg: Config{FSConfig: platform.FSConfig{
		SessionID:    "s1",
		MountPoint:   "/workspace",
		EventChannel: ch,
		PolicyEngine: fakePolicy{decision: platform.DecisionApprove},
		Approver:     ap,
	}}}
	decision, approvalID := fs.checkPolicy("/.env", platform.FileOpWrite)
	fs.emitEvent("file_open", "/workspace/.env", platform.FileOpWrite, decision, false, approvalID)

	select {
	case ev := <-ch:
		if ev.ApprovalID == "" || ev.ApprovalID != ap.last.ID {
			t.Fatalf("event approval id = %q, request id = %q", ev.ApprovalID, ap.last.ID)
		}
	default:
		t.Fatal("no event emitted")
	}
}

// Rename: an approval needed only for the destination must land on the rename
// event, and concurrent approvals on the same path must not interfere (no
// shared lookup table any more).
func TestRename_DestinationApprovalIDOnEvent(t *testing.T) {
	ap := &fakeApprover{}
	ch := make(chan platform.IOEvent, 1)
	fs := &fuseFS{cfg: Config{FSConfig: platform.FSConfig{
		SessionID:    "s1",
		MountPoint:   "/workspace",
		EventChannel: ch,
		PolicyEngine: pathPolicy{"/b": platform.DecisionApprove},
		Approver:     ap,
	}}}
	_ = fs.Rename("/a", "/b") // fails on the missing files; the event still fires
	select {
	case ev := <-ch:
		if ev.ApprovalID == "" || ev.ApprovalID != ap.last.ID {
			t.Fatalf("rename event approval id = %q, request id = %q", ev.ApprovalID, ap.last.ID)
		}
	default:
		t.Fatal("no event emitted")
	}
}

func TestCheckPolicy_TwoApprovalsSamePathKeepOwnIDs(t *testing.T) {
	ap := &fakeApprover{}
	fs := &fuseFS{cfg: Config{FSConfig: platform.FSConfig{
		SessionID:    "s1",
		MountPoint:   "/workspace",
		PolicyEngine: fakePolicy{decision: platform.DecisionApprove},
		Approver:     ap,
	}}}
	_, id1 := fs.checkPolicy("/.env", platform.FileOpWrite)
	_, id2 := fs.checkPolicy("/.env", platform.FileOpWrite)
	if id1 == "" || id2 == "" || id1 == id2 {
		t.Fatalf("ids = %q, %q; want two distinct ids", id1, id2)
	}
}

func TestSymlinkEscapeDeny_RejectsOutsideTarget(t *testing.T) {
	parent := t.TempDir()
	root := filepath.Join(parent, "workspace")
	outside := filepath.Join(parent, "outside")
	if err := os.Mkdir(root, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(outside, 0o755); err != nil {
		t.Fatal(err)
	}

	fs := newFuseFS(Config{FSConfig: platform.FSConfig{
		SourcePath:        root,
		SymlinkEscapeDeny: true,
	}})

	for name, target := range map[string]string{
		"absolute": filepath.Join(outside, "secret"),
		"relative": filepath.Join("..", "outside", "secret"),
	} {
		t.Run(name, func(t *testing.T) {
			if got := fs.Symlink(target, "/"+name); got != -fuse.EACCES {
				t.Fatalf("Symlink(%q) = %d, want EACCES", target, got)
			}
		})
	}
}

func TestSymlinkEscapeDeny_RejectsOpenAndCreateThroughOutsideLink(t *testing.T) {
	parent := t.TempDir()
	root := filepath.Join(parent, "workspace")
	outside := filepath.Join(parent, "outside")
	if err := os.Mkdir(root, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(outside, 0o755); err != nil {
		t.Fatal(err)
	}
	outsideFile := filepath.Join(outside, "secret")
	if err := os.WriteFile(outsideFile, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideFile, filepath.Join(root, "escape")); err != nil {
		t.Fatal(err)
	}

	fs := newFuseFS(Config{FSConfig: platform.FSConfig{
		SourcePath:        root,
		SymlinkEscapeDeny: true,
	}})

	if got, _ := fs.Open("/escape", os.O_RDONLY); got != -fuse.EACCES {
		t.Fatalf("Open through escaping symlink = %d, want EACCES", got)
	}
	if got, _ := fs.Create("/escape", os.O_RDWR, 0o600); got != -fuse.EACCES {
		t.Fatalf("Create through escaping symlink = %d, want EACCES", got)
	}
}

func newSymlinkEscapeTestFS(t *testing.T) (*fuseFS, string, string) {
	t.Helper()
	parent := t.TempDir()
	root := filepath.Join(parent, "workspace")
	outside := filepath.Join(parent, "outside")
	for _, dir := range []string{root, outside} {
		if err := os.Mkdir(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return newFuseFS(Config{FSConfig: platform.FSConfig{
		SourcePath:        root,
		SymlinkEscapeDeny: true,
	}}), root, outside
}

func TestSymlinkEscapeDeny_CreateRequiresResolvedParentAndLeaf(t *testing.T) {
	fs, root, outside := newSymlinkEscapeTestFS(t)
	inside := filepath.Join(root, "inside")
	if err := os.Mkdir(inside, 0o755); err != nil {
		t.Fatal(err)
	}
	for name, target := range map[string]string{
		"inside-parent":    inside,
		"outside-parent":   outside,
		"dangling-outside": filepath.Join(outside, "new"),
		"dangling-inside":  filepath.Join(inside, "missing"),
		"loop":             filepath.Join(root, "loop"),
	} {
		if err := os.Symlink(target, filepath.Join(root, name)); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(root, "file"), nil, 0o600); err != nil {
		t.Fatal(err)
	}

	for _, tt := range []struct {
		name  string
		path  string
		allow bool
	}{
		{"new_file", filepath.Join("inside", "new"), true},
		{"in_root_parent_symlink", filepath.Join("inside-parent", "another"), true},
		{"dangling_outside_leaf", "dangling-outside", false},
		{"dangling_inside_leaf", "dangling-inside", false},
		{"outside_parent", filepath.Join("outside-parent", "new"), false},
		{"missing_parent", filepath.Join("missing", "new"), false},
		{"non_directory_parent", filepath.Join("file", "new"), false},
		{"symlink_loop", "loop", false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			path := string(filepath.Separator) + tt.path
			got, fh := fs.Create(path, os.O_RDWR, 0o600)
			if got == 0 {
				defer fs.Release(path, fh)
			}
			want := -fuse.EACCES
			if tt.allow {
				want = 0
			}
			if got != want {
				t.Fatalf("Create(%q) = %d, want %d", path, got, want)
			}
		})
	}
	if _, err := os.Lstat(filepath.Join(outside, "new")); !os.IsNotExist(err) {
		t.Fatalf("outside file was created: %v", err)
	}
}

func TestSymlinkEscapeDeny_MutationCallbacksStayInsideRoot(t *testing.T) {
	fs, root, outside := newSymlinkEscapeTestFS(t)
	outsideVictim := filepath.Join(outside, "victim")
	if err := os.WriteFile(outsideVictim, []byte("safe"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(outside, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "inside"), []byte("inside"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "escape")); err != nil {
		t.Fatal(err)
	}

	assertDenied := func(name string, got int) {
		t.Helper()
		if got != -fuse.EACCES {
			t.Fatalf("%s = %d, want EACCES", name, got)
		}
	}
	assertDenied("Unlink", fs.Unlink("/escape/victim"))
	assertDenied("Mkdir", fs.Mkdir("/escape/newdir", 0o755))
	assertDenied("Rmdir", fs.Rmdir("/escape/sub"))
	assertDenied("Truncate", fs.Truncate("/escape/victim", 0, 0))
	assertDenied("Chmod", fs.Chmod("/escape/victim", 0o600))
	assertDenied("Utimens", fs.Utimens("/escape/victim", []fuse.Timespec{{Sec: 1, Nsec: 0}, {Sec: 1, Nsec: 0}}))
	assertDenied("Rename source", fs.Rename("/escape/victim", "/renamed"))
	assertDenied("Rename destination", fs.Rename("/inside", "/escape/moved"))
	assertDenied("Link source", fs.Link("/escape/victim", "/hard"))
	assertDenied("Link destination", fs.Link("/inside", "/escape/hard"))

	if got, err := os.ReadFile(outsideVictim); err != nil || string(got) != "safe" {
		t.Fatalf("outside file changed: %q, %v", got, err)
	}
	for _, path := range []string{
		filepath.Join(outside, "newdir"),
		filepath.Join(outside, "moved"),
		filepath.Join(outside, "hard"),
		filepath.Join(root, "renamed"),
		filepath.Join(root, "hard"),
	} {
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			t.Fatalf("unexpected filesystem change at %s: %v", path, err)
		}
	}
}

func TestFuse_LinkChecksSourcePolicy(t *testing.T) {
	parent := t.TempDir()
	root := filepath.Join(parent, "workspace")
	if err := os.Mkdir(root, 0o755); err != nil {
		t.Fatal(err)
	}
	secret := filepath.Join(root, "secret")
	if err := os.WriteFile(secret, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	fs := newFuseFS(Config{FSConfig: platform.FSConfig{
		SourcePath:   root,
		PolicyEngine: pathPolicy{secret: platform.DecisionDeny},
	}})

	if got := fs.Link("/secret", "/public"); got != -fuse.EACCES {
		t.Fatalf("Link with denied source = %d, want EACCES", got)
	}
	if _, err := os.Lstat(filepath.Join(root, "public")); !os.IsNotExist(err) {
		t.Fatalf("hardlink to denied source was created: %v", err)
	}
}

func TestFuse_UtimensChecksPolicy(t *testing.T) {
	parent := t.TempDir()
	root := filepath.Join(parent, "workspace")
	if err := os.Mkdir(root, 0o755); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(root, "secret")
	if err := os.WriteFile(target, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	before, err := os.Stat(target)
	if err != nil {
		t.Fatal(err)
	}
	fs := newFuseFS(Config{FSConfig: platform.FSConfig{
		SourcePath:   root,
		PolicyEngine: pathPolicy{target: platform.DecisionDeny},
	}})

	if got := fs.Utimens("/secret", []fuse.Timespec{{Sec: 1, Nsec: 0}, {Sec: 1, Nsec: 0}}); got != -fuse.EACCES {
		t.Fatalf("Utimens with denied policy = %d, want EACCES", got)
	}
	after, err := os.Stat(target)
	if err != nil {
		t.Fatal(err)
	}
	if !after.ModTime().Equal(before.ModTime()) {
		t.Fatalf("mtime changed from %v to %v despite denial", before.ModTime(), after.ModTime())
	}
}

func TestEscapesRealRoot_RejectsUnresolvedRoot(t *testing.T) {
	root := filepath.Join(t.TempDir(), "missing")
	fs := newFuseFS(Config{FSConfig: platform.FSConfig{SourcePath: root}})
	if !fs.escapesRealRoot(filepath.Join(root, "new"), false) {
		t.Fatal("unresolved root must fail closed")
	}
}

func TestEscapesRealRoot_RejectsPermissionErrors(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("requires POSIX directory permissions")
	}
	fs, root, _ := newSymlinkEscapeTestFS(t)
	locked := filepath.Join(root, "locked")
	if err := os.Mkdir(locked, 0o700); err != nil {
		t.Fatal(err)
	}
	existing := filepath.Join(locked, "existing")
	if err := os.WriteFile(existing, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(locked, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(locked, 0o700) })
	if _, err := os.Lstat(existing); !os.IsPermission(err) {
		t.Skipf("directory permissions not enforced: %v", err)
	}
	for _, mustExist := range []bool{false, true} {
		if !fs.escapesRealRoot(existing, mustExist) {
			t.Errorf("permission error must fail closed (mustExist=%v)", mustExist)
		}
	}
	if !fs.escapesRealRoot(filepath.Join(locked, "new"), false) {
		t.Error("unresolved parent must fail closed")
	}
}

func TestSymlinkEscapeDeny_ChecksDestinationParent(t *testing.T) {
	fs, root, outside := newSymlinkEscapeTestFS(t)
	if err := os.Symlink(outside, filepath.Join(root, "exit")); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(root, "target")
	if got := fs.Symlink(target, filepath.Join(string(filepath.Separator), "exit", "new")); got != -fuse.EACCES {
		t.Fatalf("Symlink through outside destination parent = %d, want EACCES", got)
	}
	if _, err := os.Lstat(filepath.Join(outside, "new")); !os.IsNotExist(err) {
		t.Fatalf("outside symlink was created: %v", err)
	}
	if err := os.Symlink(root, filepath.Join(root, "inside")); err != nil {
		t.Fatal(err)
	}
	if got := fs.Symlink("target", filepath.Join(string(filepath.Separator), "inside", "new")); got != 0 {
		t.Fatalf("Symlink through in-root destination parent = %d, want success", got)
	}
	if got, err := os.Readlink(filepath.Join(root, "new")); err != nil || got != "target" {
		t.Fatalf("in-root symlink target = %q, %v; want target", got, err)
	}
}

func TestSymlinkEscapeDeny_PreservesTargetTraversal(t *testing.T) {
	fs, root, _ := newSymlinkEscapeTestFS(t)
	if err := os.Symlink(".", filepath.Join(root, "dir")); err != nil {
		t.Fatal(err)
	}
	// Keep .. uncleaned so the OS resolves dir's symlink first.
	relative := strings.Join([]string{"dir", "..", "outside"}, string(filepath.Separator))
	for name, target := range map[string]string{
		"relative": relative,
		"absolute": root + string(filepath.Separator) + relative,
	} {
		t.Run(name, func(t *testing.T) {
			if got := fs.Symlink(target, filepath.Join(string(filepath.Separator), name)); got != -fuse.EACCES {
				t.Fatalf("Symlink(%q) = %d, want EACCES", target, got)
			}
		})
	}
}
