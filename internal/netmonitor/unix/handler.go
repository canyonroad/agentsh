//go:build linux && cgo

package unix

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unsafe"

	"github.com/agentsh/agentsh/internal/policy"
	"github.com/agentsh/agentsh/pkg/types"
	seccomp "github.com/seccomp/libseccomp-golang"
	"golang.org/x/sys/unix"
)

// Emitter matches the minimal event interface we need.
type Emitter interface {
	AppendEvent(ctx context.Context, ev types.Event) error
	Publish(ev types.Event)
}

// ServeNotify runs the seccomp notify loop on the provided notify fd.
// It stops when the fd is closed or ctx is done.
func ServeNotify(ctx context.Context, fd *os.File, sessID string, pol *policy.Engine, emit Emitter) {
	if fd == nil || pol == nil || emit == nil {
		return
	}
	scmpFD := seccomp.ScmpFd(fd.Fd())
	for {
		select {
		case <-ctx.Done():
			return
		default:
		}
		req, err := seccomp.NotifReceive(scmpFD)
		if err != nil {
			if isEAGAIN(err) {
				time.Sleep(10 * time.Millisecond)
				continue
			}
			if isENOENT(err) {
				// Target process was killed. Check context before retrying.
				select {
				case <-ctx.Done():
					return
				default:
					time.Sleep(1 * time.Millisecond)
					continue
				}
			}
			slog.Warn("ServeNotify: NotifReceive error, exiting notify loop",
				"session_id", sessID, "error", err,
				"hint", "if EPERM, seccomp notify ioctl may be blocked by container security policy (e.g., AppArmor)")
			return
		}
		ctxReq := ExtractContext(req)
		if !isUnixSocketSyscall(ctxReq.Syscall) {
			if err := NotifRespondContinue(int(scmpFD), req.ID); err != nil {
				slog.Debug("notify loop: continue response failed", "error", err)
			}
			continue
		}
		allow := true
		errno := int32(unix.EACCES)
		path := ""
		abstract := false
		var ev *types.Event
		if raw, err := ReadSockaddr(ctxReq.PID, ctxReq.AddrPtr, ctxReq.AddrLen); err == nil {
			if p, abs, perr := ParseSockaddr(raw); perr == nil {
				path, abstract = p, abs
				op := syscallName(ctxReq.Syscall)
				dec := pol.CheckUnixSocket(path, op)
				allow = dec.EffectiveDecision == types.DecisionAllow
				if !allow {
					errno = int32(unix.EACCES)
					ev = buildUnixSocketEvent(emit, sessID, dec, path, abstract, op)
				}
			}
		}
		if allow {
			if err := NotifRespondContinue(int(scmpFD), req.ID); err != nil {
				slog.Debug("unix socket: continue response failed", "error", err)
			}
		} else {
			if err := NotifRespondDeny(int(scmpFD), req.ID, errno); err != nil {
				slog.Error("unix socket: deny response failed", "path", path, "error", err)
			}
		}
		// Emit the audit event after the notify response to avoid blocking
		// the traced process on audit I/O.
		if ev != nil {
			_ = emit.AppendEvent(context.Background(), *ev)
			emit.Publish(*ev)
		}
	}
}

func isUnixSocketSyscall(sc seccomp.ScmpSyscall) bool {
	switch sc {
	case seccomp.ScmpSyscall(unix.SYS_SOCKET), seccomp.ScmpSyscall(unix.SYS_CONNECT), seccomp.ScmpSyscall(unix.SYS_BIND), seccomp.ScmpSyscall(unix.SYS_LISTEN), seccomp.ScmpSyscall(unix.SYS_SENDTO):
		return true
	default:
		return false
	}
}

func syscallName(sc seccomp.ScmpSyscall) string {
	switch sc {
	case seccomp.ScmpSyscall(unix.SYS_SOCKET):
		return "socket"
	case seccomp.ScmpSyscall(unix.SYS_CONNECT):
		return "connect"
	case seccomp.ScmpSyscall(unix.SYS_BIND):
		return "bind"
	case seccomp.ScmpSyscall(unix.SYS_LISTEN):
		return "listen"
	case seccomp.ScmpSyscall(unix.SYS_SENDTO):
		return "sendto"
	default:
		return ""
	}
}

func isEAGAIN(err error) bool {
	if errno, ok := err.(unix.Errno); ok {
		return errno == unix.EAGAIN
	}
	return false
}

// isENOENT checks if the error is ENOENT (target process was killed/exited).
// This is non-fatal for seccomp notification handlers — the handler should
// continue processing notifications from other processes.
func isENOENT(err error) bool {
	if errno, ok := err.(unix.Errno); ok {
		return errno == unix.ENOENT
	}
	return false
}

func buildUnixSocketEvent(emit Emitter, session string, dec policy.Decision, path string, abstract bool, op string) *types.Event {
	if emit == nil {
		return nil
	}
	return &types.Event{
		ID:        fmt.Sprintf("evt-%d", time.Now().UnixNano()),
		Timestamp: time.Now().UTC(),
		Type:      "unix_socket_op",
		SessionID: session,
		Policy: &types.PolicyInfo{
			Decision:          dec.PolicyDecision,
			EffectiveDecision: dec.EffectiveDecision,
			Rule:              dec.Rule,
			Message:           dec.Message,
		},
		Path:      path,
		Abstract:  abstract,
		Operation: op,
	}
}

// ServeNotifyWithExecve runs the seccomp notify loop with execve interception support.
// It routes execve/execveat syscalls to the execveHandler and unix socket syscalls to the policy engine.
// When blockList is non-nil and populated, syscalls present in its map are routed
// to handleBlockListNotify (log / log_and_kill modes). Silent modes (errno, kill)
// are handled kernel-side and never reach this loop, so blockList is empty for them.
// It stops when the fd is closed or ctx is done.
//
// emit may be nil: the loop must still respond to every notification so trapped
// syscalls get a deny or continue response. Without an emitter, enforcement
// still runs — block-list can still SIGKILL under log_and_kill, execve/file
// handlers manage their own emitters — but audit events for the paths that
// route through this loop's emit directly (unix sockets, block-list) are
// dropped. All downstream emit consumers must nil-check before use.
func ServeNotifyWithExecve(ctx context.Context, fd *os.File, sessID string, pol *policy.Engine, emit Emitter, execveHandler *ExecveHandler, fileHandler *FileHandler, blockList *BlockListConfig) {
	if fd == nil {
		slog.Debug("ServeNotifyWithExecve: nil fd", "fd_nil", true)
		return
	}
	if emit == nil {
		slog.Warn("ServeNotifyWithExecve: nil emitter — enforcement will run but audit events will be dropped",
			"session_id", sessID)
	}
	scmpFD := seccomp.ScmpFd(fd.Fd())
	slog.Debug("ServeNotifyWithExecve: starting notify loop", "session_id", sessID, "scmp_fd", scmpFD)
	notifCount := 0
	for {
		select {
		case <-ctx.Done():
			slog.Debug("ServeNotifyWithExecve: context done", "session_id", sessID, "total_notifications", notifCount)
			return
		default:
		}
		req, err := seccomp.NotifReceive(scmpFD)
		if err != nil {
			if isEAGAIN(err) {
				time.Sleep(10 * time.Millisecond)
				continue
			}
			if isENOENT(err) {
				// Target process was killed or notification cancelled.
				// Check if context is done; if so, exit immediately.
				// Otherwise sleep briefly and retry (another process may still be alive).
				select {
				case <-ctx.Done():
					slog.Debug("ServeNotifyWithExecve: ENOENT + context done, exiting", "session_id", sessID, "total_notifications", notifCount)
					return
				default:
					time.Sleep(1 * time.Millisecond)
					continue
				}
			}
			slog.Warn("ServeNotifyWithExecve: NotifReceive error, exiting notify loop",
				"session_id", sessID, "error", err, "total_notifications", notifCount,
				"hint", "if EPERM, seccomp notify ioctl may be blocked by container security policy (e.g., AppArmor)")
			return
		}
		notifCount++

		syscallNr := int32(req.Data.Syscall)
		slog.Debug("ServeNotifyWithExecve: received notification", "session_id", sessID, "syscall_nr", syscallNr, "pid", req.Pid, "count", notifCount)

		// Socket dispatch order for socket(2)/socketpair(2): tuple rules first,
		// family rules second, generic syscall block-list third. This preserves
		// the most-specific configured decision and avoids duplicate events for a
		// tuple hit when broad AF_NETLINK or generic socket rules are also present.
		// nil-safe: both lookup methods return (_, false) on nil receivers.
		if uint32(syscallNr) == uint32(unix.SYS_SOCKET) || uint32(syscallNr) == uint32(unix.SYS_SOCKETPAIR) {
			if rule, ok := blockList.SocketRuleBlockListed(
				uint32(req.Data.Syscall),
				req.Data.Args[0],
				req.Data.Args[1],
				req.Data.Args[2],
			); ok {
				slog.Debug("ServeNotifyWithExecve: routing to socket-rule handler (pre-family)",
					"session_id", sessID, "pid", req.Pid, "syscall_nr", syscallNr, "rule", rule.Name)
				handleSocketRuleBlockNotify(ctx, int(scmpFD), req, rule, sessID, emit)
				continue
			}
			if bf, ok := blockList.FamilyBlockListed(uint32(req.Data.Syscall), req.Data.Args[0]); ok {
				slog.Debug("ServeNotifyWithExecve: routing to family-block handler (pre-blocklist)",
					"session_id", sessID, "pid", req.Pid, "syscall_nr", syscallNr, "family", bf.Family)
				handleFamilyBlockNotify(ctx, int(scmpFD), req, bf, sessID, emit)
				continue
			}
		}

		// Block-list dispatch (log / log_and_kill modes). Silent modes (errno, kill)
		// never reach here — the kernel executes them without a notify trap.
		// nil-safe: IsBlockListed returns (_, false) on a nil receiver.
		// Placed before execve / file-monitor routing so that configuring
		// on_block=log_and_kill on a syscall that would otherwise be intercepted
		// (e.g. execve) still enforces the block-list decision rather than
		// silently falling through to the interceptor.
		if action, ok := blockList.IsBlockListed(uint32(syscallNr)); ok {
			slog.Debug("ServeNotifyWithExecve: routing to blocklist handler",
				"session_id", sessID, "pid", req.Pid, "syscall_nr", syscallNr, "action", action)
			handleBlockListNotify(ctx, int(scmpFD), req, action, sessID, emit)
			continue
		}

		// Route to appropriate handler
		if IsExecveSyscall(syscallNr) && execveHandler != nil {
			slog.Debug("ServeNotifyWithExecve: routing to execve handler", "session_id", sessID, "pid", req.Pid)
			handleExecveNotification(ctx, scmpFD, req, execveHandler)
			continue
		}

		// Route file syscalls to file handler
		if isFileSyscall(syscallNr) && fileHandler != nil {
			slog.Debug("ServeNotifyWithExecve: routing to file handler", "session_id", sessID, "pid", req.Pid, "syscall", syscallNr)
			if fileHandler.EmulateOpen() {
				handleFileNotificationEmulated(ctx, scmpFD, req, fileHandler, sessID)
			} else {
				handleFileNotification(ctx, scmpFD, req, fileHandler, sessID)
			}
			continue
		}

		// Existing unix socket handling
		ctxReq := ExtractContext(req)

		if !isUnixSocketSyscall(ctxReq.Syscall) {
			slog.Debug("ServeNotifyWithExecve: non-unix syscall, allowing", "session_id", sessID, "syscall", ctxReq.Syscall)
			if err := NotifRespondContinue(int(scmpFD), req.ID); err != nil {
				slog.Debug("notify loop: continue response failed", "error", err)
			}
			continue
		}

		// Skip policy check if pol is nil - just allow
		if pol == nil {
			if err := NotifRespondContinue(int(scmpFD), req.ID); err != nil {
				slog.Debug("notify loop: continue response failed", "error", err)
			}
			continue
		}

		allow := true
		errno := int32(unix.EACCES)
		path := ""
		abstract := false
		var ev *types.Event
		if raw, err := ReadSockaddr(ctxReq.PID, ctxReq.AddrPtr, ctxReq.AddrLen); err == nil {
			if p, abs, perr := ParseSockaddr(raw); perr == nil {
				path, abstract = p, abs
				op := syscallName(ctxReq.Syscall)
				dec := pol.CheckUnixSocket(path, op)
				allow = dec.EffectiveDecision == types.DecisionAllow
				if !allow {
					errno = int32(unix.EACCES)
					ev = buildUnixSocketEvent(emit, sessID, dec, path, abstract, op)
				}
			}
		}
		if allow {
			if err := NotifRespondContinue(int(scmpFD), req.ID); err != nil {
				slog.Debug("unix socket: continue response failed", "error", err)
			}
		} else {
			if err := NotifRespondDeny(int(scmpFD), req.ID, errno); err != nil {
				slog.Error("unix socket: deny response failed", "path", path, "error", err)
			}
		}
		// Emit the audit event after the notify response to avoid blocking
		// the traced process on audit I/O.
		if ev != nil {
			_ = emit.AppendEvent(context.Background(), *ev)
			emit.Publish(*ev)
		}
	}
}

// handleExecveNotification processes an execve/execveat notification.
// It reads the filename and argv from the tracee process, builds an ExecveContext,
// and calls the handler to make a decision.
func handleExecveNotification(goCtx context.Context, fd seccomp.ScmpFd, req *seccomp.ScmpNotifReq, h *ExecveHandler) {
	// Extract syscall args
	args := SyscallArgs{
		Nr:   int32(req.Data.Syscall),
		Arg0: req.Data.Args[0],
		Arg1: req.Data.Args[1],
		Arg2: req.Data.Args[2],
		Arg3: req.Data.Args[3],
		Arg4: req.Data.Args[4],
		Arg5: req.Data.Args[5],
	}

	execveArgs := ExtractExecveArgs(args)
	pid := int(req.Pid)

	// Read filename from tracee
	cfg := ExecveReaderConfig{
		MaxArgc:      h.cfg.MaxArgc,
		MaxArgvBytes: h.cfg.MaxArgvBytes,
	}

	filename, err := readStringWithFallback(pid, execveArgs.FilenamePtr, 4096)
	if err != nil {
		const AT_EMPTY_PATH = 0x1000
		// For execve, always fail-secure if we can't read the filename
		// For execveat with AT_EMPTY_PATH, we can resolve from fd
		if !execveArgs.IsExecveat || (execveArgs.Flags&AT_EMPTY_PATH == 0) {
			// Can't read filename - deny (fail-secure)
			if err := NotifRespondDeny(int(fd), req.ID, int32(unix.EACCES)); err != nil {
				slog.Error("execve handler: deny response failed", "pid", pid, "error", err)
			}
			return
		}
		// AT_EMPTY_PATH case: filename is ignored, will resolve from fd
		filename = ""
	}

	// Save original filename length before potential resolution by execveat.
	// The memory at filenamePtr only has space for the original string.
	originalFilenameLen := len(filename)

	// Handle execveat special cases: AT_EMPTY_PATH and relative paths
	if execveArgs.IsExecveat {
		filename, err = resolveExecveatPath(pid, execveArgs, filename)
		if err != nil {
			// Can't resolve path - deny (fail-secure)
			if err := NotifRespondDeny(int(fd), req.ID, int32(unix.EACCES)); err != nil {
				slog.Error("execve handler: deny response failed", "pid", pid, "error", err)
			}
			return
		}
	}

	// Canonicalize filename: resolve symlinks, /proc/self/root, etc.
	// This defeats path manipulation attacks (e.g., /proc/self/root/usr/bin/npx).
	rawFilename := filename
	if resolved, err := filepath.EvalSymlinks(filename); err == nil {
		filename = resolved
	}
	// rawFilename preserved for audit; filename is now canonical

	argv, truncated, err := ReadArgvWithFallback(pid, execveArgs.ArgvPtr, cfg)
	if err != nil {
		// Can't read argv - deny (fail-secure)
		if err := NotifRespondDeny(int(fd), req.ID, int32(unix.EACCES)); err != nil {
			slog.Error("execve handler: deny response failed", "pid", pid, "error", err)
		}
		return
	}

	// Get parent PID
	parentPID := getParentPID(pid)

	ectx := ExecveContext{
		PID:         pid,
		ParentPID:   parentPID,
		Filename:    filename,
		RawFilename: rawFilename,
		Argv:        argv,
		Truncated:   truncated,
	}

	result, ev := h.Handle(goCtx, ectx)

	// Defer event emission so it runs after the seccomp notify response.
	// This ensures the tracee is unblocked before any fsync I/O from the
	// audit store. Use context.Background() because the event should be
	// emitted even if the request context was cancelled.
	defer func() {
		if ev != nil && h.emitter != nil {
			_ = h.emitter.AppendEvent(context.Background(), *ev)
			h.emitter.Publish(*ev)
		}
	}()

	switch result.Action {
	case ActionRedirect:
		if h.stubSymlinkPath == "" {
			slog.Error("redirect requested but no stub symlink configured, denying",
				"pid", pid, "cmd", ectx.Filename)
			if err := NotifRespondDeny(int(fd), req.ID, int32(unix.EPERM)); err != nil {
				slog.Error("execve handler: deny response failed", "pid", pid, "error", err)
			}
			return
		}
		if err := handleRedirect(int(fd), req.ID, ectx, execveArgs.FilenamePtr, h.stubSymlinkPath, originalFilenameLen, result.Redirect); err != nil {
			slog.Error("redirect failed, denying", "pid", pid, "error", err)
			if err := NotifRespondDeny(int(fd), req.ID, int32(unix.EPERM)); err != nil {
				slog.Error("execve handler: deny response failed", "pid", pid, "error", err)
			}
			return
		}
		// handleRedirect succeeded — respond with CONTINUE to re-execute
		// the modified execve (filename now points to agentsh-stub symlink).
		if err := NotifRespondContinue(int(fd), req.ID); err != nil {
			slog.Debug("execve handler: continue response failed", "pid", pid, "error", err)
		}
		return

	case ActionDeny:
		if err := NotifRespondDeny(int(fd), req.ID, result.Errno); err != nil {
			slog.Error("execve handler: deny response failed", "pid", pid, "cmd", ectx.Filename, "error", err)
		}
		return

	default: // ActionContinue
		if err := NotifRespondContinue(int(fd), req.ID); err != nil {
			slog.Debug("execve handler: continue response failed", "pid", pid, "error", err)
		}
		return
	}
}

// handleFileNotification processes a file syscall notification.
// It reads the path from the tracee process, builds a FileRequest,
// and calls the file handler to make a decision.
func handleFileNotification(goCtx context.Context, fd seccomp.ScmpFd, req *seccomp.ScmpNotifReq, h *FileHandler, sessID string) {
	args := SyscallArgs{
		Nr:   int32(req.Data.Syscall),
		Arg0: req.Data.Args[0],
		Arg1: req.Data.Args[1],
		Arg2: req.Data.Args[2],
		Arg3: req.Data.Args[3],
		Arg4: req.Data.Args[4],
		Arg5: req.Data.Args[5],
	}

	pid := int(req.Pid)
	fileArgs := extractFileArgs(args)

	// Invalid openat2 args (null open_how pointer or short struct): let the
	// kernel return its own EINVAL without policy evaluation, matching the
	// emulated path.
	if args.Nr == unix.SYS_OPENAT2 && (fileArgs.HowPtr == 0 || args.Arg3 < 24) {
		if err := NotifRespondContinue(int(fd), req.ID); err != nil {
			slog.Debug("file handler: continue response failed", "pid", pid, "error", err)
		}
		return
	}

	// For openat2, resolve actual flags from the open_how struct in tracee memory.
	if args.Nr == unix.SYS_OPENAT2 {
		howFlags, howMode, howResolve, err := readOpenHowWithFallback(pid, fileArgs.HowPtr)
		if err != nil {
			slog.Debug("file handler: failed to read open_how", "pid", pid, "error", err)
			if h.enforce {
				if err := NotifRespondDeny(int(fd), req.ID, int32(unix.EACCES)); err != nil {
					slog.Error("file handler: deny response failed", "pid", pid, "error", err)
				}
			} else if err := NotifRespondContinue(int(fd), req.ID); err != nil {
				slog.Debug("file handler: continue response failed", "pid", pid, "error", err)
			}
			return
		}
		fileArgs.Flags = uint32(howFlags)
		fileArgs.Mode = uint32(howMode)
		fileArgs.ResolveFlags = howResolve
	}

	// Resolve primary path. For mutating operations, retry with /proc/<pid>/mem
	// fallback when ProcessVMReadv fails (Yama ptrace_scope).
	path, err := resolveFileArgsPath(pid, fileArgs)
	if err != nil {
		if !isReadOnlyFileOp(args.Nr, fileArgs.Flags) {
			path, err = resolvePathAtWithFallback(pid, fileArgs.Dirfd, fileArgs.PathPtr)
		}
		if err != nil {
			result := fileResolutionFailureResult(h, args.Nr, fileArgs)
			if result.Action == ActionDeny {
				slog.Warn("file handler: path resolution failed for mutating operation, denying", "pid", pid, "error", err, "session_id", sessID)
				if err := NotifRespondDeny(int(fd), req.ID, result.Errno); err != nil {
					slog.Error("file handler: deny response failed", "pid", pid, "error", err)
				}
			} else {
				slog.Debug("file handler: path resolution failed for read-only operation, continuing", "pid", pid, "error", err)
				if err := NotifRespondContinue(int(fd), req.ID); err != nil {
					slog.Debug("file handler: continue response failed", "pid", pid, "error", err)
				}
			}
			return
		}
	}

	// Resolve second path for rename/link
	var path2 string
	if fileArgs.HasSecondPath {
		p2, err := resolvePathAt(pid, fileArgs.Dirfd2, fileArgs.PathPtr2)
		if err != nil {
			p2, err = resolvePathAtWithFallback(pid, fileArgs.Dirfd2, fileArgs.PathPtr2)
		}
		if err != nil {
			result := fileResolutionFailureResult(h, args.Nr, fileArgs)
			if result.Action == ActionDeny {
				slog.Warn("file handler: second path resolution failed for mutating operation, denying", "pid", pid, "error", err, "session_id", sessID)
				if err := NotifRespondDeny(int(fd), req.ID, result.Errno); err != nil {
					slog.Error("file handler: deny response failed", "pid", pid, "error", err)
				}
			} else if err := NotifRespondContinue(int(fd), req.ID); err != nil {
				slog.Debug("file handler: continue response failed", "pid", pid, "error", err)
			}
			return
		}
		path2 = p2
	}

	// Resolve the paths according to each syscall's leaf semantics. truncate is
	// still a pre-CONTINUE snapshot, denied while enforcing to avoid retarget races.
	path, path2, symlinkSnapshot, err := resolveFileSymlinks(pid, args.Nr, fileArgs, path, path2)
	if err != nil {
		slog.Warn("file handler: symlink resolution failed", "pid", pid, "error", err, "session_id", sessID)
		if h.enforce {
			if err := NotifRespondDeny(int(fd), req.ID, int32(unix.EACCES)); err != nil {
				slog.Error("file handler: deny response failed", "pid", pid, "error", err)
			}
		} else if err := NotifRespondContinue(int(fd), req.ID); err != nil {
			slog.Debug("file handler: continue response failed", "pid", pid, "error", err)
		}
		return
	}

	operation := syscallToOperation(args.Nr, fileArgs.Flags)

	frequest := FileRequest{
		PID:             pid,
		Syscall:         args.Nr,
		SymlinkSnapshot: symlinkSnapshot,
		Path:            path,
		Path2:           path2,
		Operation:       operation,
		Flags:           fileArgs.Flags,
		Mode:            fileArgs.Mode,
		SessionID:       sessID,
	}

	result, ev := h.HandleContext(goCtx, frequest)

	if result.Action == ActionDeny {
		if err := NotifRespondDeny(int(fd), req.ID, result.Errno); err != nil {
			slog.Error("file handler: deny response failed", "pid", pid, "path", path, "error", err)
		}
	} else {
		if err := NotifRespondContinue(int(fd), req.ID); err != nil {
			slog.Debug("file handler: continue response failed", "pid", pid, "error", err)
		}
	}

	// Emit the audit event after the notify response to avoid blocking the
	// traced process on audit I/O. Uses context.Background() because the
	// event should be emitted even if the request context was cancelled.
	if ev != nil && h.emitter != nil {
		_ = h.emitter.AppendEvent(context.Background(), *ev)
		h.emitter.Publish(*ev)
	}
}

// handleFileNotificationEmulated processes a file syscall notification using
// AddFD emulation for open-family syscalls. For openat/openat2 (not O_TMPFILE,
// not RESOLVE_*), the supervisor opens the file via /proc/<pid>/root/<path>
// and injects the fd via SECCOMP_ADDFD_FLAG_SEND. For non-open syscalls and
// fallback cases, it uses CONTINUE with two-check NotifIDValid bracketing
// (spec section 4, steps 2 and 4).
func handleFileNotificationEmulated(goCtx context.Context, fd seccomp.ScmpFd, req *seccomp.ScmpNotifReq, h *FileHandler, sessID string) {
	args := SyscallArgs{
		Nr:   int32(req.Data.Syscall),
		Arg0: req.Data.Args[0], Arg1: req.Data.Args[1], Arg2: req.Data.Args[2],
		Arg3: req.Data.Args[3], Arg4: req.Data.Args[4], Arg5: req.Data.Args[5],
	}

	pid := int(req.Pid)
	notifFD := int(fd)
	fileArgs := extractFileArgs(args)

	// For openat2, read flags from open_how for policy evaluation.
	// openat2 is never emulated (shouldFallbackToContinue always returns true
	// for SYS_OPENAT2), so we don't validate emulation-specific constraints.
	// Invalid arguments (how_ptr=0, how_size<24) → let kernel handle via CONTINUE.
	if args.Nr == unix.SYS_OPENAT2 {
		if fileArgs.HowPtr == 0 || args.Arg3 < 24 {
			// Invalid openat2 args — let kernel return the appropriate error.
			if err := NotifRespondContinue(int(fd), req.ID); err != nil {
				slog.Debug("emulated file handler: continue response failed", "pid", pid, "error", err)
			}
			return
		}
		howFlags, howMode, howResolve, err := readOpenHowWithFallback(pid, fileArgs.HowPtr)
		if err != nil {
			slog.Debug("emulated file handler: failed to read open_how", "pid", pid, "error", err)
			if h.enforce {
				if err := NotifRespondDeny(int(fd), req.ID, int32(unix.EACCES)); err != nil {
					slog.Error("emulated file handler: deny response failed", "pid", pid, "error", err)
				}
			} else if err := NotifRespondContinue(int(fd), req.ID); err != nil {
				slog.Debug("emulated file handler: continue response failed", "pid", pid, "error", err)
			}
			return
		}
		fileArgs.Flags = uint32(howFlags)
		fileArgs.Mode = uint32(howMode)
		fileArgs.ResolveFlags = howResolve
	}

	// Determine early if this will be a CONTINUE-path syscall (non-open,
	// fallback, or unsupported flags). Used to decide error handling below.
	forceContinue := !isOpenSyscall(args.Nr) || shouldFallbackToContinue(args.Nr, fileArgs.Flags, fileArgs.ResolveFlags)

	// Resolve primary path.
	// Path resolution uses ProcessVMReadv which may fail under Yama
	// ptrace_scope=1 for child processes in the `agentsh wrap` path
	// (PR_SET_PTRACER does not inherit across fork()).
	//
	// For mutating operations (writes, deletes, mkdir, etc.), we retry
	// with /proc/<pid>/mem which uses PTRACE_MODE_ATTACH_FSCREDS and may
	// succeed where ProcessVMReadv (PTRACE_MODE_ATTACH_REALCREDS) fails.
	// This ensures deny rules are evaluated for writes even under Yama.
	//
	// For read-only operations (open O_RDONLY, stat, access, readlink),
	// resolution failure falls back to CONTINUE — the kernel handles the
	// syscall without policy evaluation. This is safe because reads cannot
	// mutate the filesystem.
	path, err := resolveFileArgsPath(pid, fileArgs)
	if err != nil {
		// For writes, retry with /proc/<pid>/mem fallback — deny rules
		// must be evaluated even when ProcessVMReadv is blocked by Yama.
		if !isReadOnlyFileOp(args.Nr, fileArgs.Flags) {
			path, err = resolvePathAtWithFallback(pid, fileArgs.Dirfd, fileArgs.PathPtr)
		}
		if err != nil {
			result := fileResolutionFailureResult(h, args.Nr, fileArgs)
			if result.Action == ActionDeny {
				slog.Warn("emulated file handler: path resolution failed for mutating operation, denying",
					"pid", pid, "error", err, "session_id", sessID)
				if err := NotifRespondDeny(int(fd), req.ID, result.Errno); err != nil {
					slog.Error("emulated file handler: deny response failed", "pid", pid, "error", err)
				}
			} else {
				slog.Debug("emulated file handler: path resolution failed for read-only operation, continuing",
					"pid", pid, "error", err)
				if err := NotifRespondContinue(int(fd), req.ID); err != nil {
					slog.Debug("emulated file handler: continue response failed", "pid", pid, "error", err)
				}
			}
			return
		}
	}

	// Resolve second path for rename/link.
	var path2 string
	if fileArgs.HasSecondPath {
		p2, err := resolvePathAt(pid, fileArgs.Dirfd2, fileArgs.PathPtr2)
		if err != nil {
			// Rename/link are always mutating — retry with fallback.
			p2, err = resolvePathAtWithFallback(pid, fileArgs.Dirfd2, fileArgs.PathPtr2)
		}
		if err != nil {
			result := fileResolutionFailureResult(h, args.Nr, fileArgs)
			slog.Warn("emulated file handler: second path resolution failed for mutating operation, denying",
				"pid", pid, "error", err, "syscall", args.Nr, "session_id", sessID)
			if result.Action == ActionDeny {
				if err := NotifRespondDeny(int(fd), req.ID, result.Errno); err != nil {
					slog.Error("emulated file handler: deny response failed", "pid", pid, "error", err)
				}
			} else if err := NotifRespondContinue(int(fd), req.ID); err != nil {
				slog.Debug("emulated file handler: continue response failed", "pid", pid, "error", err)
			}
			return
		}
		path2 = p2
	}

	path, path2, symlinkSnapshot, err := resolveFileSymlinks(pid, args.Nr, fileArgs, path, path2)
	if err != nil {
		slog.Warn("emulated file handler: symlink resolution failed", "pid", pid, "error", err, "session_id", sessID)
		if h.enforce {
			if err := NotifRespondDeny(int(fd), req.ID, int32(unix.EACCES)); err != nil {
				slog.Error("emulated file handler: deny response failed", "pid", pid, "error", err)
			}
		} else if err := NotifRespondContinue(int(fd), req.ID); err != nil {
			slog.Debug("emulated file handler: continue response failed", "pid", pid, "error", err)
		}
		return
	}

	operation := syscallToOperation(args.Nr, fileArgs.Flags)

	frequest := FileRequest{
		PID: pid, Syscall: args.Nr, Path: path, Path2: path2,
		Operation: operation, Flags: fileArgs.Flags, Mode: fileArgs.Mode, SessionID: sessID,
		SymlinkSnapshot: symlinkSnapshot,
	}

	// For non-emulated syscalls (CONTINUE path), do first ID validation
	// before policy evaluation (spec section 4, step 2).
	// NOTE: ID validation is defense-in-depth (TOCTOU mitigation), NOT a gate
	// for policy evaluation. If it fails with anything other than ENOENT (stale),
	// log and proceed — never skip policy evaluation due to an ID check error.
	if forceContinue {
		if err := NotifIDValid(notifFD, req.ID); err != nil {
			if err == unix.ENOENT {
				slog.Debug("emulated file handler: notification stale before policy check", "pid", pid)
				return // notification cancelled, no response needed
			}
			// Non-ENOENT error (e.g., EINVAL on custom kernels) — log but proceed
			// with policy evaluation. ID validation is optional hardening.
			slog.Debug("emulated file handler: NotifIDValid pre-check failed, proceeding with policy", "pid", pid, "error", err)
		}
	}

	result, ev := h.HandleContext(goCtx, frequest)

	// Defer event emission so it runs after the notify response, avoiding
	// blocking the traced process on audit I/O.
	defer func() {
		if ev != nil && h.emitter != nil {
			_ = h.emitter.AppendEvent(context.Background(), *ev)
			h.emitter.Publish(*ev)
		}
	}()

	// Branch: is this an open syscall that we should emulate via AddFD?
	if !forceContinue {
		if result.Action == ActionDeny {
			if err := NotifRespondDeny(int(fd), req.ID, result.Errno); err != nil {
				slog.Error("emulated file handler: deny response failed", "pid", pid, "path", path, "error", err)
			}
			return
		}
		// Defense-in-depth: never emulate read-only opens.
		// With BPF flag filtering, reads should not reach here.
		// But if they do (openat2 fallback, future filter changes),
		// CONTINUE is always safe for reads — no TOCTOU risk.
		if isReadOnlyOpen(fileArgs.Flags) {
			if err := NotifRespondContinue(int(fd), req.ID); err != nil {
				slog.Debug("emulated file handler: read-only continue failed", "pid", pid, "error", err)
			}
			return
		}
		// Verify notification is still live before side-effecting supervisor open.
		// A stale notification means the tracee exited — don't create/truncate files.
		// Non-ENOENT errors (e.g., EINVAL) → proceed with emulation. The AddFD
		// ioctl will fail-safe if the notification is truly gone.
		if err := NotifIDValid(notifFD, req.ID); err != nil {
			if err == unix.ENOENT {
				slog.Debug("emulated file handler: notification stale before emulation", "pid", pid)
				return
			}
			slog.Debug("emulated file handler: NotifIDValid pre-emulation check failed, proceeding", "pid", pid, "error", err)
		}
		emulateOpenat(fd, req, pid, path, fileArgs.Flags, fileArgs.Mode)
		return
	}

	// CONTINUE path with ID validation bracketing.
	if result.Action == ActionDeny {
		if err := NotifRespondDeny(int(fd), req.ID, result.Errno); err != nil {
			slog.Error("emulated file handler: deny response failed", "pid", pid, "path", path, "error", err)
		}
		return
	}

	// Second ID validation check after policy evaluation (spec section 4, step 4).
	// Same principle: ENOENT = stale (skip response), other errors = proceed.
	if err := NotifIDValid(notifFD, req.ID); err != nil {
		if err == unix.ENOENT {
			slog.Debug("emulated file handler: notification stale after policy check", "pid", pid)
			return // notification cancelled, no response needed
		}
		slog.Debug("emulated file handler: NotifIDValid post-check failed, proceeding", "pid", pid, "error", err)
	}
	if err := NotifRespondContinue(int(fd), req.ID); err != nil {
		slog.Debug("emulated file handler: continue response failed", "pid", pid, "error", err)
	}
}

// emulateOpenat opens a file on behalf of the tracee via /proc/<pid>/root/<path>,
// then injects the resulting fd into the tracee using SECCOMP_ADDFD_FLAG_SEND.
// This atomically installs the fd and completes the notification, eliminating
// TOCTOU races between the policy check and the actual open.
func emulateOpenat(fd seccomp.ScmpFd, req *seccomp.ScmpNotifReq, pid int, path string, flags uint32, mode uint32) {
	procPath := fmt.Sprintf("/proc/%d/root%s", pid, path)

	openFlags := int(flags) & int(emulableFlagMask)

	// When O_CREAT is set, apply the tracee's umask to the mode so that
	// supervisor-created files have the same permissions the kernel would
	// produce. The umask is read from /proc/<pid>/status (Umask field).
	effectiveMode := mode
	if openFlags&unix.O_CREAT != 0 {
		umask, err := readTraceeUmask(pid)
		if err != nil {
			// Can't read umask — fall back to CONTINUE to avoid creating
			// files with potentially over-permissive modes.
			slog.Debug("emulateOpenat: cannot read umask, falling back to CONTINUE", "pid", pid, "error", err)
			if err := NotifRespondContinue(int(fd), req.ID); err != nil {
				slog.Debug("emulateOpenat: continue response failed", "pid", pid, "error", err)
			}
			return
		}
		effectiveMode = mode &^ umask
	}

	supervisorFD, err := unix.Open(procPath, openFlags, effectiveMode)
	if err != nil {
		errno, ok := err.(unix.Errno)
		if !ok {
			errno = unix.EIO
		}
		slog.Debug("emulateOpenat: supervisor open failed", "pid", pid, "path", path, "error", err)
		if err := NotifRespondDeny(int(fd), req.ID, int32(errno)); err != nil {
			slog.Debug("emulateOpenat: deny response failed", "pid", pid, "error", err)
		}
		return
	}

	// Propagate O_CLOEXEC to the injected fd in the tracee — without this,
	// the fd could leak across exec boundaries.
	var addfdFlags uint32 = SECCOMP_ADDFD_FLAG_SEND
	var newfdFlags uint32
	if flags&unix.O_CLOEXEC != 0 {
		newfdFlags = unix.O_CLOEXEC
	}

	addReq := seccompNotifAddFD{
		id:         req.ID,
		flags:      addfdFlags,
		srcfd:      uint32(supervisorFD),
		newfd:      0,
		newfdFlags: newfdFlags,
	}
	_, _, addErrno := unix.Syscall(
		unix.SYS_IOCTL,
		uintptr(fd),
		uintptr(ioctlNotifAddFD),
		uintptr(unsafe.Pointer(&addReq)),
	)
	_ = unix.Close(supervisorFD)
	if addErrno != 0 {
		slog.Error("emulateOpenat: AddFD failed", "pid", pid, "path", path, "error", addErrno)
		// ENOENT = notification stale (process exited) — no response needed.
		if addErrno == unix.ENOENT {
			return
		}
		// Propagate actual errno (e.g., EMFILE) to the tracee.
		if err := NotifRespondDeny(int(fd), req.ID, int32(addErrno)); err != nil {
			slog.Debug("emulateOpenat: deny response failed", "pid", pid, "error", err)
		}
		return
	}
}

// readTraceeUmask reads the umask of a tracee process from /proc/<pid>/status.
// Returns the umask as a uint32 bitmask, or an error if it cannot be read.
func readTraceeUmask(pid int) (uint32, error) {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	if err != nil {
		return 0, err
	}
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "Umask:") {
			fields := strings.Fields(line)
			if len(fields) < 2 {
				return 0, fmt.Errorf("malformed Umask line")
			}
			val, err := strconv.ParseUint(strings.TrimSpace(fields[1]), 8, 32)
			if err != nil {
				return 0, err
			}
			return uint32(val), nil
		}
	}
	return 0, fmt.Errorf("Umask not found in /proc/%d/status", pid)
}

// getParentPID reads the parent PID from /proc/<pid>/stat.
// Returns 0 if the PID doesn't exist or the stat file can't be parsed.
func getParentPID(pid int) int {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return 0
	}
	// Format: pid (comm) state ppid ...
	// Find the closing paren to handle comm with spaces/special chars
	str := string(data)
	closeParenIdx := strings.LastIndex(str, ")")
	if closeParenIdx == -1 || closeParenIdx+2 >= len(str) {
		return 0
	}
	fields := strings.Fields(str[closeParenIdx+2:])
	if len(fields) < 2 {
		return 0
	}
	// fields[0] is state, fields[1] is ppid
	ppid, _ := strconv.Atoi(fields[1])
	return ppid
}

// resolveExecveatPath resolves the actual executable path for execveat syscalls.
// It handles AT_EMPTY_PATH (execute fd directly) and relative paths (relative to dirfd).
func resolveExecveatPath(pid int, args ExecveArgs, filename string) (string, error) {
	const AT_EMPTY_PATH = 0x1000

	// AT_EMPTY_PATH: pathname is empty and dirfd refers to the file to execute
	if args.Flags&AT_EMPTY_PATH != 0 {
		// Read the actual path from /proc/<pid>/fd/<dirfd>
		fdPath := fmt.Sprintf("/proc/%d/fd/%d", pid, args.Dirfd)
		resolved, err := os.Readlink(fdPath)
		if err != nil {
			return "", fmt.Errorf("failed to resolve AT_EMPTY_PATH: %w", err)
		}
		return resolved, nil
	}

	// If pathname is absolute, use it directly
	if len(filename) > 0 && filename[0] == '/' {
		return filename, nil
	}

	// Relative path: resolve relative to dirfd
	// AT_FDCWD (-100) means current working directory
	const AT_FDCWD = -100
	if args.Dirfd == AT_FDCWD {
		// Resolve relative to process's cwd
		cwdPath := fmt.Sprintf("/proc/%d/cwd", pid)
		cwd, err := os.Readlink(cwdPath)
		if err != nil {
			return "", fmt.Errorf("failed to resolve cwd: %w", err)
		}
		return cwd + "/" + filename, nil
	}

	// Resolve relative to dirfd
	fdPath := fmt.Sprintf("/proc/%d/fd/%d", pid, args.Dirfd)
	dirPath, err := os.Readlink(fdPath)
	if err != nil {
		return "", fmt.Errorf("failed to resolve dirfd: %w", err)
	}
	return dirPath + "/" + filename, nil
}
