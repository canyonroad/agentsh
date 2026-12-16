//go:build linux && cgo

package unix

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/agentsh/agentsh/pkg/types"
	"github.com/stretchr/testify/assert"
	"golang.org/x/sys/unix"
)

// mockFilePolicy implements FilePolicyChecker for testing.
type mockFilePolicy struct {
	decisions map[string]FilePolicyDecision // path -> decision
}

func (m *mockFilePolicy) CheckFile(path, operation string) FilePolicyDecision {
	if dec, ok := m.decisions[path]; ok {
		return dec
	}
	// Default: allow if path not found
	return FilePolicyDecision{
		Decision:          "allow",
		EffectiveDecision: "allow",
		Rule:              "default_allow",
	}
}

// mockFileEmitter captures events for verification.
type mockFileEmitter struct {
	events []types.Event
}

type mockFileApprover struct {
	approved bool
	err      error
	request  FileApprovalRequest
}

func (m *mockFileApprover) RequestFileApproval(_ context.Context, req FileApprovalRequest) (bool, error) {
	m.request = req
	return m.approved, m.err
}

func (m *mockFileEmitter) AppendEvent(_ context.Context, ev types.Event) error {
	m.events = append(m.events, ev)
	return nil
}

func (m *mockFileEmitter) Publish(ev types.Event) {}

func TestFileHandler_AllowWithoutFUSE(t *testing.T) {
	policy := &mockFilePolicy{
		decisions: map[string]FilePolicyDecision{
			"/home/user/file.txt": {
				Decision:          "allow",
				EffectiveDecision: "allow",
				Rule:              "allow_home",
			},
		},
	}
	emitter := &mockFileEmitter{}
	registry := NewMountRegistry()
	handler := NewFileHandler(policy, registry, emitter, true)

	req := FileRequest{
		PID:       1234,
		Syscall:   int32(unix.SYS_OPENAT),
		Path:      "/home/user/file.txt",
		Operation: "open",
		SessionID: "sess-1",
	}

	result, ev := handler.Handle(req)
	if ev != nil {
		_ = emitter.AppendEvent(context.Background(), *ev)
	}

	if result.Action != ActionContinue {
		t.Errorf("expected ActionContinue, got %s", result.Action)
	}
	if result.Errno != 0 {
		t.Errorf("expected Errno 0, got %d", result.Errno)
	}
	if len(emitter.events) != 1 {
		t.Fatalf("expected 1 event, got %d", len(emitter.events))
	}
	ev0 := emitter.events[0]
	if ev0.Source != "seccomp" {
		t.Errorf("expected Source 'seccomp', got %q", ev0.Source)
	}
	if ev0.Type != "file_open" {
		t.Errorf("expected Type 'file_open', got %q", ev0.Type)
	}
	if ev0.Path != "/home/user/file.txt" {
		t.Errorf("expected Path '/home/user/file.txt', got %q", ev0.Path)
	}
	if ev0.SessionID != "sess-1" {
		t.Errorf("expected SessionID 'sess-1', got %q", ev0.SessionID)
	}
	if ev0.Policy == nil {
		t.Fatal("expected non-nil Policy")
	}
	if ev0.Policy.Decision != "allow" {
		t.Errorf("expected policy decision 'allow', got %q", ev0.Policy.Decision)
	}
}

func TestFileHandler_DenyWithoutFUSE(t *testing.T) {
	policy := &mockFilePolicy{
		decisions: map[string]FilePolicyDecision{
			"/etc/shadow": {
				Decision:          "deny",
				EffectiveDecision: "deny",
				Rule:              "deny_etc",
				Message:           "access denied",
			},
		},
	}
	emitter := &mockFileEmitter{}
	registry := NewMountRegistry()
	handler := NewFileHandler(policy, registry, emitter, true) // enforce=true

	req := FileRequest{
		PID:       1234,
		Syscall:   int32(unix.SYS_OPENAT),
		Path:      "/etc/shadow",
		Operation: "open",
		SessionID: "sess-1",
	}

	result, ev := handler.Handle(req)
	if ev != nil {
		_ = emitter.AppendEvent(context.Background(), *ev)
	}

	if result.Action != ActionDeny {
		t.Errorf("expected ActionDeny, got %s", result.Action)
	}
	if result.Errno != int32(unix.EACCES) {
		t.Errorf("expected Errno EACCES (%d), got %d", unix.EACCES, result.Errno)
	}
	if len(emitter.events) != 1 {
		t.Fatalf("expected 1 event, got %d", len(emitter.events))
	}
	ev0 := emitter.events[0]
	if ev0.EffectiveAction != "blocked" {
		t.Errorf("expected EffectiveAction 'blocked', got %q", ev0.EffectiveAction)
	}
}

func TestFileHandler_ApproveRequiresApproval(t *testing.T) {
	policy := &mockFilePolicy{decisions: map[string]FilePolicyDecision{
		"/workspace/output.txt": {
			Decision:          "approve",
			EffectiveDecision: "approve",
			Rule:              "approve-writes",
			Message:           "confirm write",
		},
	}}
	req := FileRequest{
		PID:       1234,
		Syscall:   int32(unix.SYS_OPENAT),
		Path:      "/workspace/output.txt",
		Operation: "write",
		Flags:     unix.O_WRONLY,
		SessionID: "sess-1",
	}

	tests := []struct {
		name     string
		approver *mockFileApprover
		want     string
	}{
		{name: "nil manager denies", want: ActionDeny},
		{name: "timeout denies", approver: &mockFileApprover{err: errors.New("timeout")}, want: ActionDeny},
		{name: "rejection denies", approver: &mockFileApprover{}, want: ActionDeny},
		{name: "approval allows", approver: &mockFileApprover{approved: true}, want: ActionContinue},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := NewFileHandler(policy, nil, nil, true)
			if tt.approver != nil {
				h.SetApprover(tt.approver)
			}
			result, _ := h.HandleContext(context.Background(), req)
			assert.Equal(t, tt.want, result.Action)
			if tt.approver != nil {
				assert.Equal(t, req.Path, tt.approver.request.Path)
				assert.Equal(t, req.SessionID, tt.approver.request.SessionID)
			}
		})
	}
}

func TestFileHandler_DualPathApprovalPreservesOperands(t *testing.T) {
	source := filepath.Join(t.TempDir(), "source")
	destination := filepath.Join(filepath.Dir(source), "destination")
	for _, operation := range []string{"rename", "link"} {
		t.Run(operation, func(t *testing.T) {
			for _, tt := range []struct {
				name         string
				source       string
				destination  string
				approvalPath string
				rule         string
				want         string
			}{
				{name: "source approval", source: "approve", destination: "allow", approvalPath: source, rule: "source-rule", want: ActionContinue},
				{name: "destination approval", source: "allow", destination: "approve", approvalPath: destination, rule: "destination-rule", want: ActionContinue},
				{name: "both approvals retain source rule", source: "approve", destination: "approve", approvalPath: source, rule: "source-rule", want: ActionContinue},
				{name: "source deny wins", source: "deny", destination: "approve", want: ActionDeny},
				{name: "destination deny wins", source: "approve", destination: "deny", want: ActionDeny},
			} {
				t.Run(tt.name, func(t *testing.T) {
					policy := &mockFilePolicy{decisions: map[string]FilePolicyDecision{
						source:      {Decision: tt.source, EffectiveDecision: tt.source, Rule: "source-rule", Message: "source message"},
						destination: {Decision: tt.destination, EffectiveDecision: tt.destination, Rule: "destination-rule", Message: "destination message"},
					}}
					approver := &mockFileApprover{approved: true}
					h := NewFileHandler(policy, nil, nil, true)
					h.SetApprover(approver)
					nr := int32(unix.SYS_RENAMEAT2)
					if operation == "link" {
						nr = int32(unix.SYS_LINKAT)
					}
					result, _ := h.HandleContext(context.Background(), FileRequest{
						Path: source, Path2: destination, Operation: operation, Syscall: nr, SessionID: "session",
					})
					assert.Equal(t, tt.want, result.Action)
					if tt.approvalPath == "" {
						assert.Empty(t, approver.request)
						return
					}
					assert.Equal(t, source, approver.request.Path)
					assert.Equal(t, destination, approver.request.Path2)
					assert.Equal(t, tt.approvalPath, approver.request.ApprovalPath)
					assert.Equal(t, tt.rule, approver.request.Rule)
					assert.Equal(t, policy.decisions[tt.approvalPath].Message, approver.request.Message)
					assert.Equal(t, operation, approver.request.Operation)
					assert.Equal(t, "session", approver.request.SessionID)
				})
			}
		})
	}
}

func TestFileHandler_AuditOnlyUnderFUSE(t *testing.T) {
	policy := &mockFilePolicy{
		decisions: map[string]FilePolicyDecision{
			"/home/user/project/secret.key": {
				Decision:          "deny",
				EffectiveDecision: "deny",
				Rule:              "deny_secrets",
				Message:           "secrets blocked",
			},
		},
	}
	emitter := &mockFileEmitter{}
	registry := NewMountRegistry()
	registry.Register("sess-1", "/home/user/project")
	handler := NewFileHandler(policy, registry, emitter, true) // enforce=true

	req := FileRequest{
		PID:       1234,
		Syscall:   int32(unix.SYS_OPENAT),
		Path:      "/home/user/project/secret.key",
		Operation: "open",
		SessionID: "sess-1",
	}

	result, ev := handler.Handle(req)
	if ev != nil {
		_ = emitter.AppendEvent(context.Background(), *ev)
	}

	// Under FUSE: always continue, let FUSE handle enforcement
	if result.Action != ActionContinue {
		t.Errorf("expected ActionContinue under FUSE, got %s", result.Action)
	}
	if result.Errno != 0 {
		t.Errorf("expected Errno 0 under FUSE, got %d", result.Errno)
	}
	if len(emitter.events) != 1 {
		t.Fatalf("expected 1 event, got %d", len(emitter.events))
	}
	ev0 := emitter.events[0]
	// Should have shadow_deny=true in Fields
	if ev0.Fields == nil {
		t.Fatal("expected non-nil Fields")
	}
	shadowDeny, ok := ev0.Fields["shadow_deny"]
	if !ok {
		t.Fatal("expected shadow_deny in Fields")
	}
	if shadowDeny != true {
		t.Errorf("expected shadow_deny=true, got %v", shadowDeny)
	}
}

func TestFileHandler_EnforceDisabled(t *testing.T) {
	policy := &mockFilePolicy{
		decisions: map[string]FilePolicyDecision{
			"/etc/passwd": {
				Decision:          "deny",
				EffectiveDecision: "deny",
				Rule:              "deny_etc",
				Message:           "access denied",
			},
		},
	}
	emitter := &mockFileEmitter{}
	registry := NewMountRegistry()
	handler := NewFileHandler(policy, registry, emitter, false) // enforce=false

	req := FileRequest{
		PID:       1234,
		Syscall:   int32(unix.SYS_OPENAT),
		Path:      "/etc/passwd",
		Operation: "open",
		SessionID: "sess-1",
	}

	result, ev := handler.Handle(req)
	if ev != nil {
		_ = emitter.AppendEvent(context.Background(), *ev)
	}

	// Audit-only: allow even though policy says deny
	if result.Action != ActionContinue {
		t.Errorf("expected ActionContinue (audit-only), got %s", result.Action)
	}
	if result.Errno != 0 {
		t.Errorf("expected Errno 0 (audit-only), got %d", result.Errno)
	}
	if len(emitter.events) != 1 {
		t.Fatalf("expected 1 event, got %d", len(emitter.events))
	}
	ev0 := emitter.events[0]
	// Event should still reflect the deny decision
	if ev0.Policy == nil || ev0.Policy.Decision != "deny" {
		t.Errorf("expected policy decision 'deny' in audit-only event, got %v", ev0.Policy)
	}
}

func TestFileHandler_Rename(t *testing.T) {
	policy := &mockFilePolicy{
		decisions: map[string]FilePolicyDecision{
			"/home/user/old.txt": {
				Decision:          "allow",
				EffectiveDecision: "allow",
				Rule:              "allow_home",
			},
			"/home/user/new.txt": {
				Decision:          "allow",
				EffectiveDecision: "allow",
				Rule:              "allow_home",
			},
		},
	}
	emitter := &mockFileEmitter{}
	registry := NewMountRegistry()
	handler := NewFileHandler(policy, registry, emitter, true)

	req := FileRequest{
		PID:       1234,
		Syscall:   int32(unix.SYS_RENAMEAT2),
		Path:      "/home/user/old.txt",
		Path2:     "/home/user/new.txt",
		Operation: "rename",
		SessionID: "sess-1",
	}

	result, ev := handler.Handle(req)
	if ev != nil {
		_ = emitter.AppendEvent(context.Background(), *ev)
	}

	if result.Action != ActionContinue {
		t.Errorf("expected ActionContinue, got %s", result.Action)
	}
	if len(emitter.events) != 1 {
		t.Fatalf("expected 1 event, got %d", len(emitter.events))
	}
	ev0 := emitter.events[0]
	if ev0.Type != "file_rename" {
		t.Errorf("expected Type 'file_rename', got %q", ev0.Type)
	}
	// Check path2 is in Fields
	if ev0.Fields == nil {
		t.Fatal("expected non-nil Fields for rename")
	}
	if p2, ok := ev0.Fields["path2"]; !ok || p2 != "/home/user/new.txt" {
		t.Errorf("expected Fields[path2]='/home/user/new.txt', got %v", ev0.Fields["path2"])
	}
}

func TestFileHandler_RenameDenyOnSecondPath(t *testing.T) {
	policy := &mockFilePolicy{
		decisions: map[string]FilePolicyDecision{
			"/home/user/old.txt": {
				Decision:          "allow",
				EffectiveDecision: "allow",
				Rule:              "allow_home",
			},
			"/etc/important": {
				Decision:          "deny",
				EffectiveDecision: "deny",
				Rule:              "deny_etc",
				Message:           "cannot write to /etc",
			},
		},
	}
	emitter := &mockFileEmitter{}
	registry := NewMountRegistry()
	handler := NewFileHandler(policy, registry, emitter, true) // enforce=true

	req := FileRequest{
		PID:       1234,
		Syscall:   int32(unix.SYS_RENAMEAT2),
		Path:      "/home/user/old.txt",
		Path2:     "/etc/important",
		Operation: "rename",
		SessionID: "sess-1",
	}

	result, _ := handler.Handle(req)

	if result.Action != ActionDeny {
		t.Errorf("expected ActionDeny (second path denied), got %s", result.Action)
	}
	if result.Errno != int32(unix.EACCES) {
		t.Errorf("expected Errno EACCES, got %d", result.Errno)
	}
}

func TestFileHandler_NilPolicy(t *testing.T) {
	emitter := &mockFileEmitter{}
	registry := NewMountRegistry()
	handler := NewFileHandler(nil, registry, emitter, true) // nil policy

	req := FileRequest{
		PID:       1234,
		Syscall:   int32(unix.SYS_OPENAT),
		Path:      "/any/path",
		Operation: "open",
		SessionID: "sess-1",
	}

	result, ev := handler.Handle(req)
	if ev != nil {
		_ = emitter.AppendEvent(context.Background(), *ev)
	}

	if result.Action != ActionContinue {
		t.Errorf("expected ActionContinue (nil policy), got %s", result.Action)
	}
	if len(emitter.events) != 1 {
		t.Fatalf("expected 1 event, got %d", len(emitter.events))
	}
	ev0 := emitter.events[0]
	if ev0.Policy == nil {
		t.Fatal("expected non-nil Policy in event")
	}
	if ev0.Policy.Rule != "no_policy" {
		t.Errorf("expected rule 'no_policy', got %q", ev0.Policy.Rule)
	}
}

func TestFileHandler_NilEmitter(t *testing.T) {
	policy := &mockFilePolicy{
		decisions: map[string]FilePolicyDecision{
			"/some/path": {
				Decision:          "allow",
				EffectiveDecision: "allow",
				Rule:              "allow_all",
			},
		},
	}
	registry := NewMountRegistry()
	// nil emitter - should not panic
	handler := NewFileHandler(policy, registry, nil, true)

	req := FileRequest{
		PID:       1234,
		Syscall:   int32(unix.SYS_OPENAT),
		Path:      "/some/path",
		Operation: "open",
		SessionID: "sess-1",
	}

	// Should not panic
	result, _ := handler.Handle(req)
	assert.Equal(t, ActionContinue, result.Action)
}

func TestFileHandler_NilEmitterDeny(t *testing.T) {
	policy := &mockFilePolicy{
		decisions: map[string]FilePolicyDecision{
			"/secret/path": {
				Decision:          "deny",
				EffectiveDecision: "deny",
				Rule:              "deny_secret",
				Message:           "no matching rule",
			},
		},
	}
	registry := NewMountRegistry()
	handler := NewFileHandler(policy, registry, nil, true) // enforce=true, nil emitter

	req := FileRequest{
		PID:       1234,
		Syscall:   int32(unix.SYS_OPENAT),
		Path:      "/secret/path",
		Operation: "open",
		SessionID: "sess-1",
	}

	result, _ := handler.Handle(req)
	assert.Equal(t, ActionDeny, result.Action)
	assert.Equal(t, int32(unix.EACCES), result.Errno)
}

func TestFileHandler_NilRegistry(t *testing.T) {
	policy := &mockFilePolicy{
		decisions: map[string]FilePolicyDecision{
			"/home/user/file.txt": {
				Decision:          "deny",
				EffectiveDecision: "deny",
				Rule:              "deny_all",
			},
		},
	}
	emitter := &mockFileEmitter{}
	// nil registry - should not panic, paths won't match FUSE
	handler := NewFileHandler(policy, nil, emitter, true)

	req := FileRequest{
		PID:       1234,
		Syscall:   int32(unix.SYS_OPENAT),
		Path:      "/home/user/file.txt",
		Operation: "open",
		SessionID: "sess-1",
	}

	result, _ := handler.Handle(req)
	// Should deny (not treated as FUSE path)
	assert.Equal(t, ActionDeny, result.Action)
	assert.Equal(t, int32(unix.EACCES), result.Errno)
}

func TestFileHandler_NilPolicyAndEmitter(t *testing.T) {
	handler := NewFileHandler(nil, nil, nil, true)

	req := FileRequest{
		PID:       1234,
		Syscall:   int32(unix.SYS_OPENAT),
		Path:      "/any/path",
		Operation: "open",
		SessionID: "sess-1",
	}

	// Should not panic, should allow
	result, _ := handler.Handle(req)
	assert.Equal(t, ActionContinue, result.Action)
}

func TestFileHandler_ProcSelfFD_ResolvesToTarget(t *testing.T) {
	policy := &mockFilePolicy{
		decisions: map[string]FilePolicyDecision{
			"/root/.ssh/id_rsa": {
				Decision:          "deny",
				EffectiveDecision: "deny",
				Rule:              "deny_ssh_keys",
				Message:           "access denied",
			},
		},
	}
	emitter := &mockFileEmitter{}
	registry := NewMountRegistry()
	handler := NewFileHandler(policy, registry, emitter, true)

	tmpFile, err := os.CreateTemp("", "procfd-test")
	if err != nil {
		t.Skip("cannot create temp file")
	}
	defer os.Remove(tmpFile.Name())
	defer tmpFile.Close()

	pid := os.Getpid()
	procPath := fmt.Sprintf("/proc/%d/fd/%d", pid, tmpFile.Fd())
	req := FileRequest{
		PID:       pid,
		Syscall:   int32(unix.SYS_OPENAT),
		Path:      procPath,
		Operation: "open",
		SessionID: "sess-1",
	}

	result, _ := handler.Handle(req)
	// Resolved to temp file path (not in deny list) → allowed
	assert.Equal(t, ActionContinue, result.Action)
}

func TestFileHandler_EmulateOpen_Field(t *testing.T) {
	handler := NewFileHandler(nil, nil, nil, true)
	assert.False(t, handler.emulateOpen, "emulateOpen should default to false")

	handler.SetEmulateOpen(true)
	assert.True(t, handler.emulateOpen)
}

func TestFileHandler_PseudoPath_AllowedUnconditionally(t *testing.T) {
	// Even if a pseudo-path somehow ended up in the deny map,
	// Handle should short-circuit before reaching policy evaluation.
	policy := &mockFilePolicy{
		decisions: map[string]FilePolicyDecision{
			"pipe:[12345]": {
				Decision:          "deny",
				EffectiveDecision: "deny",
				Rule:              "deny_all",
			},
		},
	}
	emitter := &mockFileEmitter{}
	registry := NewMountRegistry()
	handler := NewFileHandler(policy, registry, emitter, true)

	pseudoPaths := []string{
		"pipe:[12345]",
		"socket:[67890]",
		"anon_inode:[eventpoll]",
	}
	for _, pp := range pseudoPaths {
		req := FileRequest{
			PID:       1234,
			Syscall:   int32(unix.SYS_NEWFSTATAT),
			Path:      pp,
			Operation: "stat",
			SessionID: "sess-1",
		}
		result, _ := handler.Handle(req)
		assert.Equal(t, ActionContinue, result.Action, "pseudo-path %q should be allowed", pp)
	}
}

func TestFileHandler_ReadOnlyOpen_SkipsEmulation(t *testing.T) {
	// Validates that Handle() returns ActionContinue for allowed read-only opens.
	// This tests the policy layer; the emulation guard in handleFileNotificationEmulated
	// is validated by TestEmulationPath_ReadOnlyOpenat_CaughtByGuard (decision chain)
	// and cannot be directly tested without real seccomp notification fds.
	policy := &mockFilePolicy{
		decisions: map[string]FilePolicyDecision{
			"/lib/x86_64-linux-gnu/libtinfo.so.6": {
				Decision:          "allow",
				EffectiveDecision: "allow",
				Rule:              "system-allow",
			},
		},
	}
	emitter := &mockFileEmitter{}
	handler := NewFileHandler(policy, NewMountRegistry(), emitter, true)
	handler.SetEmulateOpen(true)

	// A read-only open — like the dynamic linker loading a shared library.
	req := FileRequest{
		PID:       500,
		Syscall:   int32(unix.SYS_OPENAT),
		Path:      "/lib/x86_64-linux-gnu/libtinfo.so.6",
		Operation: "open",
		Flags:     uint32(unix.O_RDONLY | unix.O_CLOEXEC),
		SessionID: "sess-test",
	}
	result, _ := handler.Handle(req)
	assert.Equal(t, ActionContinue, result.Action,
		"read-only open must get ActionContinue even with emulation enabled")
}

func TestEmulationPath_ReadOnlyOpenat_CaughtByGuard(t *testing.T) {
	// Validate the full decision chain in handleFileNotificationEmulated:
	// A read-only openat is an open syscall (isOpenSyscall=true) that does
	// NOT trigger shouldFallbackToContinue (no O_TMPFILE, no unemulable flags),
	// so it enters the emulation branch (!forceContinue). The isReadOnlyOpen
	// guard must catch it before emulateOpenat runs.
	flags := uint32(unix.O_RDONLY | unix.O_CLOEXEC)

	// Step 1: It IS an open syscall — would be routed to emulation path.
	assert.True(t, isOpenSyscall(unix.SYS_OPENAT), "openat must be an open syscall")

	// Step 2: It does NOT fall back to CONTINUE — enters emulation branch.
	assert.False(t, shouldFallbackToContinue(unix.SYS_OPENAT, flags, 0),
		"read-only openat must not trigger fallback (enters emulation branch)")

	// Step 3: The read-only guard catches it before emulateOpenat.
	assert.True(t, isReadOnlyOpen(flags),
		"read-only flags must be caught by isReadOnlyOpen guard")

	// Combined: a read-only openat enters the emulation branch but is
	// intercepted by isReadOnlyOpen → CONTINUE (never emulated via AddFD).
}

func TestFileResolutionFailureResult(t *testing.T) {
	tests := []struct {
		name    string
		syscall int32
		flags   uint32
		enforce bool
		want    string
	}{
		{name: "read-only open continues", syscall: unix.SYS_OPENAT, flags: unix.O_RDONLY, enforce: true, want: ActionContinue},
		{name: "stat continues", syscall: unix.SYS_STATX, enforce: true, want: ActionContinue},
		{name: "write open denies", syscall: unix.SYS_OPENAT, flags: unix.O_WRONLY, enforce: true, want: ActionDeny},
		{name: "unlink denies", syscall: unix.SYS_UNLINKAT, enforce: true, want: ActionDeny},
		{name: "audit-only write continues", syscall: unix.SYS_OPENAT, flags: unix.O_WRONLY, enforce: false, want: ActionContinue},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := NewFileHandler(nil, nil, nil, tt.enforce)
			got := fileResolutionFailureResult(h, tt.syscall, FileArgs{Flags: tt.flags})
			assert.Equal(t, tt.want, got.Action)
			if tt.want == ActionDeny {
				assert.Equal(t, int32(unix.EACCES), got.Errno)
			}
		})
	}
}

// A symlink snapshot is denied while enforcing, but audit-only mode keeps its
// documented allow behaviour and still emits the event.
func TestHandle_SymlinkSnapshot(t *testing.T) {
	pol := &mockFilePolicy{}
	em := &mockFileEmitter{}
	req := FileRequest{Path: "/tmp/link", Operation: "write", Syscall: int32(unix.SYS_TRUNCATE), SymlinkSnapshot: true}

	enforcing := NewFileHandler(pol, nil, em, true)
	if res, _ := enforcing.Handle(req); res.Action != ActionDeny {
		t.Fatalf("enforcing: action = %q, want deny", res.Action)
	}

	auditOnly := NewFileHandler(pol, nil, em, false)
	res, ev := auditOnly.Handle(req)
	if res.Action != ActionContinue {
		t.Fatalf("audit-only: action = %q, want continue", res.Action)
	}
	if ev == nil {
		t.Fatal("audit-only mode returned no event")
	}
}

func TestFileResolutionFailureResult_Openat2ResolveFlags(t *testing.T) {
	for _, enforce := range []bool{false, true} {
		h := NewFileHandler(nil, nil, nil, enforce)
		result := fileResolutionFailureResult(h, unix.SYS_OPENAT2, FileArgs{ResolveFlags: unix.RESOLVE_IN_ROOT})
		if enforce {
			assert.Equal(t, ActionDeny, result.Action, "rooted lookups must fail closed even for reads")
		} else {
			assert.Equal(t, ActionContinue, result.Action)
		}
	}
}

func TestFileHandler_StrictMutations(t *testing.T) {
	pol := &mockFilePolicy{}
	h := NewFileHandler(pol, nil, nil, true)
	h.SetStrictMutations(true)

	writeOpen := FileRequest{PID: 1, Syscall: int32(unix.SYS_OPENAT), Path: "/tmp/x", Operation: "write", Flags: unix.O_WRONLY}
	if res, _ := h.Handle(writeOpen); res.Action != ActionDeny {
		t.Fatalf("racy write open action = %q, want deny", res.Action)
	}
	unlink := FileRequest{PID: 1, Syscall: int32(unix.SYS_UNLINKAT), Path: "/tmp/x", Operation: "delete"}
	if res, _ := h.Handle(unlink); res.Action != ActionDeny {
		t.Fatalf("racy unlink action = %q, want deny", res.Action)
	}
	readOpen := FileRequest{PID: 1, Syscall: int32(unix.SYS_OPENAT), Path: "/tmp/x", Operation: "open", Flags: unix.O_RDONLY}
	if res, _ := h.Handle(readOpen); res.Action != ActionContinue {
		t.Fatalf("read-only open action = %q, want continue", res.Action)
	}
	// Numeric fds are not pinned by seccomp notify (the kernel looks the fd up
	// after CONTINUE), so fd-bound mutations fail closed too (#498).
	fdOnly := FileRequest{PID: 1, Syscall: int32(unix.SYS_FTRUNCATE), Path: "/tmp/x", Operation: "write"}
	if res, _ := h.Handle(fdOnly); res.Action != ActionDeny {
		t.Fatalf("fd-bound mutation action = %q, want deny", res.Action)
	}
}

func TestFileHandler_StrictMutationsDisabledForAuditMode(t *testing.T) {
	h := NewFileHandler(&mockFilePolicy{}, nil, nil, false)
	h.SetStrictMutations(true)
	req := FileRequest{PID: 1, Syscall: int32(unix.SYS_UNLINKAT), Path: "/tmp/x", Operation: "delete"}
	if res, _ := h.Handle(req); res.Action != ActionContinue {
		t.Fatalf("audit-only action = %q, want continue", res.Action)
	}
}
