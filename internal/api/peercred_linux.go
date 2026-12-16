//go:build linux

package api

import (
	"context"
	"net"

	"golang.org/x/sys/unix"
)

// WithPeerCreds captures the kernel-reported peer credentials of a Unix-socket
// connection into ctx. No-op for other connection types or on errors.
func WithPeerCreds(ctx context.Context, c net.Conn) context.Context {
	uc, ok := c.(*net.UnixConn)
	if !ok || uc == nil {
		return ctx
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return ctx
	}
	var cred *unix.Ucred
	var credErr error
	if ctlErr := raw.Control(func(fd uintptr) {
		cred, credErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	}); ctlErr != nil || credErr != nil || cred == nil {
		return ctx
	}
	return context.WithValue(ctx, peerCredKey{}, PeerCred{PID: int(cred.Pid), UID: cred.Uid})
}

// PeerCredFromContext returns the kernel peer credentials captured on a Unix
// socket connection, if any.
func PeerCredFromContext(ctx context.Context) (PeerCred, bool) {
	cred, ok := ctx.Value(peerCredKey{}).(PeerCred)
	return cred, ok && cred.PID > 0
}
