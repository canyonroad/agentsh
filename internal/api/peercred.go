package api

// PeerCred is the kernel-reported identity of a client connected over a Unix
// domain socket (from SO_PEERCRED on Linux).
type PeerCred struct {
	PID int
	UID uint32
}

type peerCredKey struct{}
