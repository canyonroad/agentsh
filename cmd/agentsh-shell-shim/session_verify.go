package main

import (
	"bytes"
	"context"
	"encoding/json"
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

func verifyInSessionSession(sessionID, token string) bool {
	endpoint := strings.TrimRight(serverHTTPBaseURL(), "/") +
		"/api/v1/sessions/" + url.PathEscape(sessionID) + "/shim-verify"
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
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	return resp.StatusCode == http.StatusNoContent
}
