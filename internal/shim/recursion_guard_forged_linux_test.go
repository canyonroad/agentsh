//go:build linux
// +build linux

package shim_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestShellShim_RecursionGuardRejectsForgedCredential covers the forged-marker
// case: AGENTSH_IN_SESSION plus a token that the session's server does not
// recognize must not short-circuit to the real shell.
func TestShellShim_RecursionGuardRejectsForgedCredential(t *testing.T) {
	repoRoot := repoRootOrSkip(t)
	tmp := t.TempDir()

	shimBin := filepath.Join(tmp, "agentsh-shell-shim")
	buildOrSkip(t, repoRoot, "./cmd/agentsh-shell-shim", shimBin)

	binDir := filepath.Join(tmp, "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	shimPath := filepath.Join(binDir, "sh")
	copyFile(t, shimBin, shimPath, 0o755)

	confRoot := shimCredentialServer(t, "sess-recursion", "secret")
	cmd := exec.Command(shimPath, "-c", "echo FORGED_MARKER_RAN")
	cmd.Env = append(os.Environ(),
		"AGENTSH_SHIM_CONF_ROOT="+confRoot,
		"AGENTSH_IN_SESSION=1",
		"AGENTSH_SESSION_ID=sess-recursion",
		"AGENTSH_IN_SESSION_TOKEN=forged",
		"AGENTSH_BIN=/nonexistent/agentsh",
		"AGENTSH_SHIM_FORCE=1",
		"AGENTSH_SHIM_DEBUG=1",
	)
	out, _ := cmd.CombinedOutput()
	got := string(out)

	if strings.Contains(got, "session credential verified") {
		t.Fatalf("forged credential was honored: %q", got)
	}
	if !strings.Contains(got, "session credential not verified") {
		t.Fatalf("expected the forged credential to be rejected, got %q", got)
	}
	if strings.Contains(got, "\nFORGED_MARKER_RAN\n") {
		t.Fatalf("forged marker reached the real shell despite forced enforcement: %q", got)
	}
}
