//go:build linux
// +build linux

package shim_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/agentsh/agentsh/internal/shim/kernelinstall"
)

// TestShellShim_RecursionGuardRejectsForgedMarkerWithoutFilter covers the
// forged-marker case: AGENTSH_IN_SESSION=1 alone must not be treated as proof of
// enforcement. With no inherited seccomp filter the shim must route through the
// normal enforcement path instead of short-circuiting to the real shell.
//
// Seccomp filters are inherited and persist for the life of the process, so this
// must run before any test that installs one; it skips if one is already present.
func TestShellShim_RecursionGuardRejectsForgedMarkerWithoutFilter(t *testing.T) {
	if n := kernelinstall.SeccompFilterCount(); n > 0 {
		t.Skipf("process already inherits %d seccomp filter(s); cannot test the filter-free case", n)
	}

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

	cmd := exec.Command(shimPath, "-c", "echo FORGED_MARKER_RAN")
	cmd.Env = append(os.Environ(),
		"AGENTSH_IN_SESSION=1",
		"AGENTSH_BIN=/nonexistent/agentsh",
		"AGENTSH_SHIM_DEBUG=1",
	)
	out, _ := cmd.CombinedOutput()
	got := string(out)

	if strings.Contains(got, "inherited filter confirmed") {
		t.Fatalf("forged marker with no inherited filter was honoured: %q", got)
	}
	if !strings.Contains(got, "marker ignored without an inherited filter") {
		t.Fatalf("expected the forged marker to be ignored, got %q", got)
	}
}
