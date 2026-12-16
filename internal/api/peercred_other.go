//go:build !linux

package api

import (
	"context"
	"net"
)

// WithPeerCreds is a no-op outside Linux; shim bypass verification requires
// kernel peer credentials and therefore fails closed.
func WithPeerCreds(ctx context.Context, _ net.Conn) context.Context { return ctx }

// PeerCredFromContext returns no credentials outside Linux.
func PeerCredFromContext(context.Context) (PeerCred, bool) { return PeerCred{}, false }
