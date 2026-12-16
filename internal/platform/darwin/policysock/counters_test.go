//go:build darwin

package policysock

import (
	"context"
	"encoding/json"
	"testing"
	"time"
)

func TestServer_TracksAcceptedAndActiveConnections(t *testing.T) {
	sockPath := testSockPath(t)
	srv := NewServer(sockPath, &mockPolicyEngine{})
	if got := srv.AcceptedConnections(); got != 0 {
		t.Fatalf("AcceptedConnections before start = %d, want 0", got)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go srv.Run(ctx)

	conn := waitForServer(t, srv, sockPath, 5*time.Second)
	req := PolicyRequest{Type: RequestTypeFile, Path: "/test", Operation: "read", PID: 1234}
	if err := json.NewEncoder(conn).Encode(req); err != nil {
		t.Fatalf("encode: %v", err)
	}
	var resp PolicyResponse
	if err := json.NewDecoder(conn).Decode(&resp); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if got := srv.AcceptedConnections(); got != 1 {
		t.Fatalf("AcceptedConnections = %d, want 1", got)
	}
	if got := srv.ActiveConnections(); got != 1 {
		t.Fatalf("ActiveConnections = %d, want 1", got)
	}
	conn.Close()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if srv.ActiveConnections() == 0 {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("ActiveConnections = %d after close, want 0", srv.ActiveConnections())
}
