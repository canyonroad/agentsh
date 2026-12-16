// internal/platform/fuse/ops.go
//go:build cgo && !nofuse

package fuse

import (
	"context"
	"os"
	"path/filepath"
	"time"

	"github.com/agentsh/agentsh/internal/pathutil"
	"github.com/agentsh/agentsh/internal/platform"
	"github.com/google/uuid"
	"github.com/winfsp/cgofuse/fuse"
)

// virtPath converts a FUSE path to the virtual path seen by the agent.
func (f *fuseFS) virtPath(path string) string {
	if path == "/" {
		return f.cfg.MountPoint
	}
	return filepath.Join(f.cfg.MountPoint, path)
}

// realPath converts a FUSE path to the real filesystem path.
func (f *fuseFS) realPath(path string) string {
	if path == "/" {
		return f.realRoot
	}
	return filepath.Join(f.realRoot, path)
}

func (f *fuseFS) escapesRealRoot(path string, mustExist bool) bool {
	root, err := filepath.EvalSymlinks(f.realRoot)
	if err != nil {
		return true
	}
	if !mustExist {
		// Split preserves .. until EvalSymlinks resolves preceding symlinks.
		parent, leaf := filepath.Split(path)
		resolvedParent, err := filepath.EvalSymlinks(parent)
		if err != nil {
			return true
		}
		path = filepath.Join(resolvedParent, leaf)
		if _, err := os.Lstat(path); os.IsNotExist(err) {
			return !pathutil.IsRealPathUnder(path, root)
		} else if err != nil {
			return true
		}
	}
	resolved, err := filepath.EvalSymlinks(path)
	return err != nil || !pathutil.IsRealPathUnder(resolved, root)
}

// escapesRealRootEntry checks containment for operations that act on a
// directory entry rather than its target. The parent must resolve inside the
// root; the leaf itself may be a symlink.
func (f *fuseFS) escapesRealRootEntry(path string) bool {
	root, err := filepath.EvalSymlinks(f.realRoot)
	if err != nil {
		return true
	}
	parent, leaf := filepath.Split(path)
	resolvedParent, err := filepath.EvalSymlinks(parent)
	if err != nil {
		return true
	}
	return !pathutil.IsRealPathUnder(filepath.Join(resolvedParent, leaf), root)
}

// checkPolicy checks the policy for a file operation.
// Uses the source path (not mount point) for policy evaluation because
// policy rules reference ${PROJECT_ROOT} which resolves to the workspace source path.
// checkPolicy returns the decision plus the approval id when an "approve"
// decision had to be resolved, so the caller can attach it to its event.
func (f *fuseFS) checkPolicy(fusePath string, operation platform.FileOperation) (platform.Decision, string) {
	return f.checkPolicyAtReal(fusePath, f.realPath(fusePath), operation)
}

// checkPolicyAtReal evaluates policy against an explicit real path while
// keeping fusePath for approvals and events (used when a symlink target is
// the policy subject instead of the lexical fuse path).
func (f *fuseFS) checkPolicyAtReal(fusePath, realPath string, operation platform.FileOperation) (platform.Decision, string) {
	if f.cfg.PolicyEngine == nil {
		return platform.DecisionAllow, ""
	}
	return f.applyApproval(fusePath, operation, f.cfg.PolicyEngine.CheckFile(realPath, operation))
}

// resolveTargetPolicyPath returns the backing path policy should judge for an
// operation whose syscall follows symlinks (open/create, chmod, truncate,
// utimens, chown). Parent symlinks and the leaf symlink are
// resolved the way the kernel will resolve them, including a dangling leaf
// symlink's target (where O_CREAT creates the file). In-root targets keep the
// configured source-root prefix so rules compiled with ${PROJECT_ROOT} match;
// an escaped target is returned as the resolved outside path so evaluate mode
// applies normal file_rules to it. When resolution fails (missing parent,
// symlink loop, permission) the lexical path is kept and the kernel reports
// its normal error.
func (f *fuseFS) resolveTargetPolicyPath(path string) string {
	candidate := f.realPath(path)
	root, err := filepath.EvalSymlinks(filepath.Clean(f.realRoot))
	if err != nil {
		return candidate
	}
	resolved, ok := resolveFollowingSymlinks(candidate)
	if !ok {
		return candidate
	}
	if pathutil.IsRealPathUnder(resolved, root) {
		rel, err := filepath.Rel(root, resolved)
		if err == nil {
			if rel == "." {
				return f.realRoot
			}
			return filepath.Join(f.realRoot, rel)
		}
	}
	return resolved
}

// resolveFollowingSymlinks resolves parent symlinks and follows leaf symlinks
// to the final target, allowing a missing final component (a dangling leaf
// symlink's target is where O_CREAT creates the file).
func resolveFollowingSymlinks(candidate string) (string, bool) {
	const maxSymlinkFollows = 40
	parent, leaf := filepath.Split(filepath.Clean(candidate))
	if leaf == "" {
		return "", false
	}
	resolvedParent, err := filepath.EvalSymlinks(filepath.Clean(parent))
	if err != nil {
		return "", false
	}
	cur := filepath.Join(resolvedParent, leaf)
	for i := 0; i < maxSymlinkFollows; i++ {
		fi, err := os.Lstat(cur)
		if err != nil {
			if os.IsNotExist(err) {
				return cur, true
			}
			return "", false
		}
		if fi.Mode()&os.ModeSymlink == 0 {
			return cur, true
		}
		target, err := os.Readlink(cur)
		if err != nil {
			return "", false
		}
		if !filepath.IsAbs(target) {
			target = filepath.Join(filepath.Dir(cur), target)
		}
		target = filepath.Clean(target)
		tparent, tleaf := filepath.Split(target)
		if tleaf == "" {
			return "", false
		}
		resolvedTParent, err := filepath.EvalSymlinks(filepath.Clean(tparent))
		if err != nil {
			return "", false
		}
		cur = filepath.Join(resolvedTParent, tleaf)
	}
	return "", false // symlink loop
}

// applyApproval resolves an "approve" decision (already-made policy decision in),
// so callers that must look at several paths can decide first and prompt once.
func (f *fuseFS) applyApproval(fusePath string, operation platform.FileOperation, decision platform.Decision) (platform.Decision, string) {
	if decision == platform.DecisionApprove {
		return f.resolveApproval(fusePath, operation)
	}
	return decision, ""
}

// resolveApproval asks the configured approver to resolve an "approve" decision
// and turns a missing approver, an error or a rejection into a deny, so every
// operation in this backend (open, create, unlink, rename, chmod, symlink,
// readlink, ...) fails closed instead of proceeding unprompted.
func (f *fuseFS) resolveApproval(fusePath string, operation platform.FileOperation) (platform.Decision, string) {
	if f.cfg.Approver == nil {
		return platform.DecisionDeny, ""
	}
	// The ID is minted here so the pending approval and the emitted file event
	// share it. The platform Decision carries no rule/message, so those stay
	// empty on this backend.
	virt := f.virtPath(fusePath)
	req := platform.ApprovalRequest{
		ID:        "approval-" + uuid.NewString(),
		SessionID: f.cfg.SessionID,
		Kind:      "file",
		Target:    virt,
		Rule:      "approve",
		Op:        string(operation),
	}
	if f.cfg.CommandIDFunc != nil {
		req.CommandID = f.cfg.CommandIDFunc()
	}
	if err := f.cfg.Approver.RequestApproval(context.Background(), req); err != nil {
		return platform.DecisionDeny, ""
	}
	return platform.DecisionAllow, req.ID
}

// emitEvent emits a file event if an event channel is configured.
func (f *fuseFS) emitEvent(eventType, virtPath string, operation platform.FileOperation, decision platform.Decision, blocked bool, approvalID ...string) {
	f.totalOps.Add(1)
	if blocked {
		f.deniedOps.Add(1)
	} else {
		f.allowedOps.Add(1)
	}

	// Skip if no event channel configured
	if f.cfg.EventChannel == nil {
		return
	}

	// Build the event
	event := platform.IOEvent{
		Timestamp: time.Now(),
		SessionID: f.cfg.SessionID,
		Type:      platform.EventType(eventType),
		Path:      virtPath,
		Operation: operation,
		Decision:  decision,
		Platform:  "fuse",
	}
	// Correlate the event with the approval that allowed this operation.
	if len(approvalID) > 0 {
		event.ApprovalID = approvalID[0]
	}

	// Get command ID if function is available
	if f.cfg.CommandIDFunc != nil {
		event.CommandID = f.cfg.CommandIDFunc()
	}

	// Non-blocking send to avoid slowing down FUSE operations
	select {
	case f.cfg.EventChannel <- event:
	default:
		// Channel full or closed, drop the event
	}
}

// toErrno converts an os error to a FUSE errno.
func toErrno(err error) int {
	if err == nil {
		return 0
	}
	if os.IsNotExist(err) {
		return -fuse.ENOENT
	}
	if os.IsPermission(err) {
		return -fuse.EACCES
	}
	if os.IsExist(err) {
		return -fuse.EEXIST
	}
	return -fuse.EIO
}

// --- FUSE Operations ---

func (f *fuseFS) Statfs(path string, stat *fuse.Statfs_t) int {
	stat.Bsize = 4096
	stat.Frsize = 4096
	stat.Blocks = 1000000
	stat.Bfree = 500000
	stat.Bavail = 500000
	stat.Files = 100000
	stat.Ffree = 50000
	stat.Favail = 50000
	stat.Namemax = 255
	return 0
}

func (f *fuseFS) Getattr(path string, stat *fuse.Stat_t, fh uint64) int {
	realPath := f.realPath(path)
	info, err := os.Lstat(realPath)
	if err != nil {
		return toErrno(err)
	}
	fillStat(stat, info)
	return 0
}

func (f *fuseFS) Opendir(path string) (int, uint64) {
	virtPath := f.virtPath(path)
	decision, approvalID := f.checkPolicy(path, platform.FileOpList)
	if decision == platform.DecisionDeny {
		f.emitEvent("dir_open", virtPath, platform.FileOpList, decision, true, approvalID)
		return -fuse.EACCES, 0
	}
	f.emitEvent("dir_open", virtPath, platform.FileOpList, decision, false, approvalID)

	realPath := f.realPath(path)
	if _, err := os.Stat(realPath); err != nil {
		return toErrno(err), 0
	}
	return 0, 0
}

func (f *fuseFS) Readdir(path string, fill func(name string, stat *fuse.Stat_t, ofst int64) bool, ofst int64, fh uint64) int {
	realPath := f.realPath(path)
	entries, err := os.ReadDir(realPath)
	if err != nil {
		return toErrno(err)
	}

	fill(".", nil, 0)
	fill("..", nil, 0)

	for _, entry := range entries {
		info, err := entry.Info()
		if err != nil {
			continue
		}
		var stat fuse.Stat_t
		fillStat(&stat, info)
		if !fill(entry.Name(), &stat, 0) {
			break
		}
	}
	return 0
}

func (f *fuseFS) Open(path string, flags int) (int, uint64) {
	virtPath := f.virtPath(path)

	operation := platform.FileOpRead
	if flags&(os.O_WRONLY|os.O_RDWR|os.O_APPEND|os.O_TRUNC) != 0 {
		operation = platform.FileOpWrite
	}
	if f.cfg.SymlinkEscapeDeny && f.escapesRealRoot(f.realPath(path), true) {
		f.emitEvent("file_open", virtPath, operation, platform.DecisionDeny, true)
		return -fuse.EACCES, 0
	}

	policyPath := f.resolveTargetPolicyPath(path)
	decision, approvalID := f.checkPolicyAtReal(path, policyPath, operation)
	if decision == platform.DecisionDeny {
		f.emitEvent("file_open", virtPath, operation, decision, true, approvalID)
		return -fuse.EACCES, 0
	}
	f.emitEvent("file_open", virtPath, operation, decision, false, approvalID)

	realPath := f.realPath(path)
	file, err := os.OpenFile(realPath, flags, 0)
	if err != nil {
		return toErrno(err), 0
	}

	fh := f.allocHandle()
	f.openFiles.Store(fh, &openFile{
		realPath:   realPath,
		virtPath:   virtPath,
		fusePath:   path,
		policyPath: policyPath,
		flags:      flags,
		file:       file,
	})

	return 0, fh
}

func (f *fuseFS) Create(path string, flags int, mode uint32) (int, uint64) {
	virtPath := f.virtPath(path)
	if f.cfg.SymlinkEscapeDeny && f.escapesRealRoot(f.realPath(path), false) {
		f.emitEvent("file_create", virtPath, platform.FileOpCreate, platform.DecisionDeny, true)
		return -fuse.EACCES, 0
	}

	policyPath := f.resolveTargetPolicyPath(path)
	decision, approvalID := f.checkPolicyAtReal(path, policyPath, platform.FileOpCreate)
	if decision == platform.DecisionDeny {
		f.emitEvent("file_create", virtPath, platform.FileOpCreate, decision, true, approvalID)
		return -fuse.EACCES, 0
	}
	f.emitEvent("file_create", virtPath, platform.FileOpCreate, decision, false, approvalID)

	realPath := f.realPath(path)
	file, err := os.OpenFile(realPath, flags|os.O_CREATE, os.FileMode(mode))
	if err != nil {
		return toErrno(err), 0
	}

	fh := f.allocHandle()
	f.openFiles.Store(fh, &openFile{
		realPath:   realPath,
		virtPath:   virtPath,
		fusePath:   path,
		policyPath: policyPath,
		flags:      flags,
		file:       file,
	})

	return 0, fh
}

func (f *fuseFS) Read(path string, buff []byte, ofst int64, fh uint64) int {
	of, ok := f.openFiles.Load(fh)
	if !ok {
		return -fuse.EBADF
	}
	openFile := of.(*openFile)

	n, err := openFile.file.ReadAt(buff, ofst)
	if err != nil && n == 0 {
		return toErrno(err)
	}
	return n
}

func (f *fuseFS) Write(path string, buff []byte, ofst int64, fh uint64) int {
	of, ok := f.openFiles.Load(fh)
	if !ok {
		return -fuse.EBADF
	}
	openFile := of.(*openFile)

	policyPath := openFile.policyPath
	if policyPath == "" {
		policyPath = f.realPath(openFile.fusePath)
	}
	decision, approvalID := f.checkPolicyAtReal(openFile.fusePath, policyPath, platform.FileOpWrite)
	if decision == platform.DecisionDeny {
		f.emitEvent("file_write", openFile.virtPath, platform.FileOpWrite, decision, true, approvalID)
		return -fuse.EACCES
	}
	f.emitEvent("file_write", openFile.virtPath, platform.FileOpWrite, decision, false, approvalID)

	n, err := openFile.file.WriteAt(buff, ofst)
	if err != nil {
		return toErrno(err)
	}
	return n
}

func (f *fuseFS) Release(path string, fh uint64) int {
	of, ok := f.openFiles.LoadAndDelete(fh)
	if !ok {
		return 0
	}
	openFile := of.(*openFile)
	openFile.file.Close()
	return 0
}

func (f *fuseFS) Unlink(path string) int {
	virtPath := f.virtPath(path)
	realPath := f.realPath(path)
	if f.cfg.SymlinkEscapeDeny && f.escapesRealRootEntry(realPath) {
		f.emitEvent("file_delete", virtPath, platform.FileOpDelete, platform.DecisionDeny, true)
		return -fuse.EACCES
	}

	decision, approvalID := f.checkPolicy(path, platform.FileOpDelete)

	// Handle soft-delete
	if decision == platform.DecisionSoftDelete {
		return f.softDelete(realPath, virtPath)
	}

	if decision == platform.DecisionDeny {
		f.emitEvent("file_delete", virtPath, platform.FileOpDelete, decision, true, approvalID)
		return -fuse.EACCES
	}
	f.emitEvent("file_delete", virtPath, platform.FileOpDelete, decision, false, approvalID)

	if err := os.Remove(realPath); err != nil {
		return toErrno(err)
	}
	return 0
}

func (f *fuseFS) Mkdir(path string, mode uint32) int {
	virtPath := f.virtPath(path)
	realPath := f.realPath(path)
	if f.cfg.SymlinkEscapeDeny && f.escapesRealRootEntry(realPath) {
		f.emitEvent("dir_create", virtPath, platform.FileOpCreate, platform.DecisionDeny, true)
		return -fuse.EACCES
	}

	decision, approvalID := f.checkPolicy(path, platform.FileOpCreate)
	if decision == platform.DecisionDeny {
		f.emitEvent("dir_create", virtPath, platform.FileOpCreate, decision, true, approvalID)
		return -fuse.EACCES
	}
	f.emitEvent("dir_create", virtPath, platform.FileOpCreate, decision, false, approvalID)

	if err := os.Mkdir(realPath, os.FileMode(mode)); err != nil {
		return toErrno(err)
	}
	return 0
}

func (f *fuseFS) Rmdir(path string) int {
	virtPath := f.virtPath(path)
	realPath := f.realPath(path)
	if f.cfg.SymlinkEscapeDeny && f.escapesRealRootEntry(realPath) {
		f.emitEvent("dir_delete", virtPath, platform.FileOpDelete, platform.DecisionDeny, true)
		return -fuse.EACCES
	}

	decision, approvalID := f.checkPolicy(path, platform.FileOpDelete)
	if decision == platform.DecisionDeny {
		f.emitEvent("dir_delete", virtPath, platform.FileOpDelete, decision, true, approvalID)
		return -fuse.EACCES
	}
	f.emitEvent("dir_delete", virtPath, platform.FileOpDelete, decision, false, approvalID)

	if err := os.Remove(realPath); err != nil {
		return toErrno(err)
	}
	return 0
}

func (f *fuseFS) Rename(oldpath string, newpath string) int {
	virtOldPath := f.virtPath(oldpath)
	virtNewPath := f.virtPath(newpath)
	realOldPath := f.realPath(oldpath)
	realNewPath := f.realPath(newpath)

	if f.cfg.SymlinkEscapeDeny {
		if f.escapesRealRootEntry(realOldPath) {
			f.emitEvent("file_rename", virtOldPath, platform.FileOpRename, platform.DecisionDeny, true)
			return -fuse.EACCES
		}
		if f.escapesRealRootEntry(realNewPath) {
			f.emitEvent("file_rename", virtNewPath, platform.FileOpRename, platform.DecisionDeny, true)
			return -fuse.EACCES
		}
	}

	// Both ends are evaluated before any approval is requested, so a rename
	// into a denied destination does not consume a human approval first.
	var decOld, decNew platform.Decision
	var approvalID string
	if f.cfg.PolicyEngine == nil {
		decOld, decNew = platform.DecisionAllow, platform.DecisionAllow
	} else {
		decOld = f.cfg.PolicyEngine.CheckFile(realOldPath, platform.FileOpRename)
		decNew = f.cfg.PolicyEngine.CheckFile(realNewPath, platform.FileOpRename)
	}
	if decOld == platform.DecisionDeny {
		f.emitEvent("file_rename", virtOldPath, platform.FileOpRename, decOld, true)
		return -fuse.EACCES
	}
	if decNew == platform.DecisionDeny {
		f.emitEvent("file_rename", virtNewPath, platform.FileOpRename, decNew, true)
		return -fuse.EACCES
	}
	approvePath := oldpath
	if decOld == platform.DecisionApprove {
		approvePath = oldpath
	} else if decNew == platform.DecisionApprove {
		approvePath = newpath
	}
	decision := platform.DecisionAllow
	if decOld == platform.DecisionApprove || decNew == platform.DecisionApprove {
		decision, approvalID = f.applyApproval(approvePath, platform.FileOpRename, platform.DecisionApprove)
		if decision == platform.DecisionDeny {
			f.emitEvent("file_rename", f.virtPath(approvePath), platform.FileOpRename, decision, true, approvalID)
			return -fuse.EACCES
		}
	}
	f.emitEvent("file_rename", virtOldPath, platform.FileOpRename, decision, false, approvalID)

	if err := os.Rename(realOldPath, realNewPath); err != nil {
		return toErrno(err)
	}
	return 0
}

func (f *fuseFS) Chmod(path string, mode uint32) int {
	virtPath := f.virtPath(path)
	realPath := f.realPath(path)
	if f.cfg.SymlinkEscapeDeny && f.escapesRealRoot(realPath, true) {
		f.emitEvent("file_chmod", virtPath, platform.FileOpWrite, platform.DecisionDeny, true)
		return -fuse.EACCES
	}

	decision, approvalID := f.checkPolicyAtReal(path, f.resolveTargetPolicyPath(path), platform.FileOpWrite)
	if decision == platform.DecisionDeny {
		f.emitEvent("file_chmod", virtPath, platform.FileOpWrite, decision, true, approvalID)
		return -fuse.EACCES
	}
	f.emitEvent("file_chmod", virtPath, platform.FileOpWrite, decision, false, approvalID)

	if err := os.Chmod(realPath, os.FileMode(mode)); err != nil {
		return toErrno(err)
	}
	return 0
}

func (f *fuseFS) Symlink(target string, newpath string) int {
	virtPath := f.virtPath(newpath)
	realPath := f.realPath(newpath)
	if f.cfg.SymlinkEscapeDeny {
		parent := filepath.Dir(realPath)
		realTarget := target
		if !filepath.IsAbs(realTarget) {
			// Join would collapse .. before resolving the target's symlinks.
			realTarget = parent + string(filepath.Separator) + realTarget
		}
		if f.escapesRealRoot(parent, true) || f.escapesRealRoot(realTarget, false) {
			f.emitEvent("symlink_create", virtPath, platform.FileOpCreate, platform.DecisionDeny, true)
			return -fuse.EACCES
		}
	}

	decision, approvalID := f.checkPolicy(newpath, platform.FileOpCreate)
	if decision == platform.DecisionDeny {
		f.emitEvent("symlink_create", virtPath, platform.FileOpCreate, decision, true, approvalID)
		return -fuse.EACCES
	}
	f.emitEvent("symlink_create", virtPath, platform.FileOpCreate, decision, false, approvalID)

	if err := os.Symlink(target, realPath); err != nil {
		return toErrno(err)
	}
	return 0
}

func (f *fuseFS) Readlink(path string) (int, string) {
	virtPath := f.virtPath(path)

	decision, approvalID := f.checkPolicy(path, platform.FileOpRead)
	if decision == platform.DecisionDeny {
		f.emitEvent("symlink_read", virtPath, platform.FileOpRead, decision, true, approvalID)
		return -fuse.EACCES, ""
	}
	f.emitEvent("symlink_read", virtPath, platform.FileOpRead, decision, false, approvalID)

	realPath := f.realPath(path)
	target, err := os.Readlink(realPath)
	if err != nil {
		return toErrno(err), ""
	}
	return 0, target
}

func (f *fuseFS) Link(oldpath string, newpath string) int {
	virtPath := f.virtPath(newpath)
	realOldPath := f.realPath(oldpath)
	realNewPath := f.realPath(newpath)
	if f.cfg.SymlinkEscapeDeny {
		if f.escapesRealRootEntry(realOldPath) {
			f.emitEvent("link_create", f.virtPath(oldpath), platform.FileOpRead, platform.DecisionDeny, true)
			return -fuse.EACCES
		}
		if f.escapesRealRootEntry(realNewPath) {
			f.emitEvent("link_create", virtPath, platform.FileOpCreate, platform.DecisionDeny, true)
			return -fuse.EACCES
		}
	}

	decision, approvalID := f.checkPolicy(newpath, platform.FileOpCreate)
	if decision == platform.DecisionDeny {
		f.emitEvent("link_create", virtPath, platform.FileOpCreate, decision, true, approvalID)
		return -fuse.EACCES
	}
	sourceDecision, sourceApprovalID := f.checkPolicy(oldpath, platform.FileOpRead)
	if sourceDecision == platform.DecisionDeny {
		f.emitEvent("link_create", f.virtPath(oldpath), platform.FileOpRead, sourceDecision, true, sourceApprovalID)
		return -fuse.EACCES
	}
	if approvalID == "" {
		approvalID = sourceApprovalID
	}
	f.emitEvent("link_create", virtPath, platform.FileOpCreate, decision, false, approvalID)

	if err := os.Link(realOldPath, realNewPath); err != nil {
		return toErrno(err)
	}
	return 0
}

func (f *fuseFS) Truncate(path string, size int64, fh uint64) int {
	virtPath := f.virtPath(path)
	realPath := f.realPath(path)
	if f.cfg.SymlinkEscapeDeny && f.escapesRealRoot(realPath, true) {
		f.emitEvent("file_truncate", virtPath, platform.FileOpWrite, platform.DecisionDeny, true)
		return -fuse.EACCES
	}

	decision, approvalID := f.checkPolicyAtReal(path, f.resolveTargetPolicyPath(path), platform.FileOpWrite)
	if decision == platform.DecisionDeny {
		f.emitEvent("file_truncate", virtPath, platform.FileOpWrite, decision, true, approvalID)
		return -fuse.EACCES
	}
	f.emitEvent("file_truncate", virtPath, platform.FileOpWrite, decision, false, approvalID)

	if err := os.Truncate(realPath, size); err != nil {
		return toErrno(err)
	}
	return 0
}

func (f *fuseFS) Utimens(path string, tmsp []fuse.Timespec) int {
	if len(tmsp) < 2 {
		return -fuse.EINVAL
	}
	virtPath := f.virtPath(path)
	realPath := f.realPath(path)
	if f.cfg.SymlinkEscapeDeny && f.escapesRealRoot(realPath, true) {
		f.emitEvent("file_utimens", virtPath, platform.FileOpWrite, platform.DecisionDeny, true)
		return -fuse.EACCES
	}

	decision, approvalID := f.checkPolicyAtReal(path, f.resolveTargetPolicyPath(path), platform.FileOpWrite)
	if decision == platform.DecisionDeny {
		f.emitEvent("file_utimens", virtPath, platform.FileOpWrite, decision, true, approvalID)
		return -fuse.EACCES
	}
	f.emitEvent("file_utimens", virtPath, platform.FileOpWrite, decision, false, approvalID)

	atime := timespecToTime(tmsp[0])
	mtime := timespecToTime(tmsp[1])

	if err := os.Chtimes(realPath, atime, mtime); err != nil {
		return toErrno(err)
	}
	return 0
}

func (f *fuseFS) Access(path string, mask uint32) int {
	realPath := f.realPath(path)
	if _, err := os.Stat(realPath); err != nil {
		return toErrno(err)
	}
	return 0
}

func (f *fuseFS) Flush(path string, fh uint64) int {
	of, ok := f.openFiles.Load(fh)
	if !ok {
		return 0
	}
	openFile := of.(*openFile)
	if err := openFile.file.Sync(); err != nil {
		return toErrno(err)
	}
	return 0
}

func (f *fuseFS) Fsync(path string, datasync bool, fh uint64) int {
	of, ok := f.openFiles.Load(fh)
	if !ok {
		return 0
	}
	openFile := of.(*openFile)
	if err := openFile.file.Sync(); err != nil {
		return toErrno(err)
	}
	return 0
}
