//go:build !linux

package api

import "github.com/agentsh/agentsh/internal/session"

// sessionProcessDescends is Linux-only: without kernel peer credentials the
// shell-shim bypass verifier fails closed.
func sessionProcessDescends(*session.Session, int) bool { return false }
