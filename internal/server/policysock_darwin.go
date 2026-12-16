//go:build darwin

package server

import (
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"sync/atomic"
	"time"

	"github.com/agentsh/agentsh/internal/config"
	"github.com/agentsh/agentsh/internal/platform/darwin/policysock"
	"github.com/agentsh/agentsh/internal/policy"
)

// startPolicySocket creates and starts the policy socket server for macOS
// system extension IPC. It sets the policySockCancel and policySockDone
// fields on the Server so the socket is shut down when the server stops.
func (s *Server) startPolicySocket(cfg *config.Config, engine *policy.Engine) {
	sockPath := cfg.PolicySocket.Path
	if sockPath == "" {
		return
	}

	// Ensure the socket's parent directory exists.
	if dir := filepath.Dir(sockPath); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			slog.Warn("policy socket disabled: cannot create directory",
				"dir", dir, "error", err)
			return
		}
	}

	// Build the policy adapter that bridges policy.Engine to the policysock
	// handler interface. Pass nil for session resolver for now; the session
	// tracker within the policysock server handles PID-to-session mapping
	// via register_session messages from the system extension.
	tracker := policysock.NewSessionTracker()
	adapter := policysock.NewPolicyAdapter(engine, tracker)

	// Create command resolver and event handler.
	cmdResolver := policysock.NewCommandResolver()
	eventHandler := policysock.NewESFEventHandler(s.store, cmdResolver, tracker)

	psrv := policysock.NewServer(sockPath, adapter)
	psrv.SetTeamID(cfg.PolicySocket.TeamID)
	psrv.SetExecHandler(adapter)
	psrv.SetSnapshotBuilder(adapter)
	psrv.SetSessionRegistrar(tracker)
	psrv.SetEventHandler(eventHandler)

	// Store resolver and tracker so exec handler can register PIDs and sessions.
	s.cmdResolver = cmdResolver
	s.sessionTracker = tracker

	ctx, cancel := context.WithCancel(context.Background())
	s.policySockCancel = cancel
	s.policySockDone = make(chan struct{})

	go func() {
		defer close(s.policySockDone)
		if err := psrv.Run(ctx); err != nil {
			slog.Error("policy socket server exited with error", "error", err)
		}
	}()

	// Wait for the server to become ready (or fail).
	<-psrv.Ready()
	if err := psrv.StartErr(); err != nil {
		slog.Warn("policy socket server failed to start", "error", err)
		cancel()
		<-s.policySockDone
		s.policySockCancel = nil
		s.policySockDone = nil
		return
	}

	slog.Info("policy socket server started", "path", sockPath)

	// Track whether the system extension ever connects so the server can warn
	// when "esf mode" is configured but enforcement is not wired end to end
	// (e.g. a crash-looping extension that never completes the handshake).
	var connectWarned atomic.Bool
	if s.app != nil {
		s.app.SetPolicySocketStats(func() map[string]any {
			accepted := psrv.AcceptedConnections()
			return map[string]any{
				"configured":           true,
				"path":                 sockPath,
				"accepted_connections": accepted,
				"active_connections":   psrv.ActiveConnections(),
				"extension_connected":  accepted > 0,
				"connect_warning":      connectWarned.Load(),
			}
		})
	}
	go esfConnectWatchdog(ctx, sockPath, psrv.AcceptedConnections, &connectWarned, esfConnectGrace)
}

// esfConnectGrace is the startup window before warning that the system
// extension never connected to the policy socket.
var esfConnectGrace = 30 * time.Second

// esfConnectWatchdog logs a prominent warning when no validated system
// extension connection has arrived within grace. warned is set so the
// /debug/policysock status surface reports the unconnected state.
func esfConnectWatchdog(ctx context.Context, sockPath string, accepted func() int64, warned *atomic.Bool, grace time.Duration) {
	timer := time.NewTimer(grace)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return
	case <-timer.C:
	}
	if accepted() > 0 {
		return
	}
	warned.Store(true)
	slog.Warn("esf mode active but the system extension has not connected to the policy socket",
		"path", sockPath, "grace", grace)
}
