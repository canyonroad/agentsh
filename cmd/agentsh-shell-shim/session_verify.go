package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

func inSessionCredentialValid(marker, token, sessionID string, verify func(sessionID, token string) bool) bool {
	if marker != "1" || strings.TrimSpace(token) == "" || strings.TrimSpace(sessionID) == "" {
		return false
	}
	return verify(sessionID, token)
}

// verifyInSessionSession asks the agentsh server whether the session credential
// is valid for a caller inside the session's process tree. The verifier is
// anchored in operator configuration (verify_socket in /etc/agentsh/shim.conf);
// caller-controlled AGENTSH_SERVER / proxy settings are never used for this
// trust decision. Without a configured socket the shortcut is denied and the
// shim falls back to routing through agentsh exec.
func verifyInSessionSession(socketPath, sessionID, token string) bool {
	socketPath = strings.TrimSpace(socketPath)
	if socketPath == "" || !verifySocketOwnership(socketPath) {
		return false
	}
	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", socketPath)
		},
		DisableKeepAlives: true,
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 2 * time.Second}

	endpoint := "http://agentsh/api/v1/sessions/" + url.PathEscape(sessionID) + "/shim-verify"
	body, err := json.Marshal(map[string]string{"token": token})
	if err != nil {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return false
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	return resp.StatusCode == http.StatusNoContent
}
