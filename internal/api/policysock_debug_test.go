package api

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestDebugPolicySockEndpoint(t *testing.T) {
	app, _, _ := newShimVerifyTestApp(t)

	do := func() *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "/debug/policysock", nil)
		req.Header.Set("X-API-Key", "sk-agent")
		rr := httptest.NewRecorder()
		app.Router().ServeHTTP(rr, req)
		return rr
	}

	rr := do()
	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body=%s", rr.Code, rr.Body.String())
	}
	if body := rr.Body.String(); body != "{\"configured\":false}\n" {
		t.Fatalf("unconfigured body = %q", body)
	}

	app.SetPolicySocketStats(func() map[string]any {
		return map[string]any{"configured": true, "extension_connected": true}
	})
	rr = do()
	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rr.Code)
	}
	if body := rr.Body.String(); body != "{\"configured\":true,\"extension_connected\":true}\n" {
		t.Fatalf("configured body = %q", body)
	}
}
