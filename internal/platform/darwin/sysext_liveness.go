//go:build darwin

package darwin

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"time"
)

const (
	sysExtBundleID     = "ai.canyonroad.agentsh.SysExt"
	livenessCmdTimeout = 5 * time.Second
)

// SysExtLiveness reports two separate facts about the system extension:
// whether it is activated (systemextensionsctl) and whether its process is
// actually running (launchd service state). Running is set only on positive
// proof (state = running); every probe failure fails closed (issue #441 —
// an activated-but-AMFI-blocked extension must not report as healthy).
type SysExtLiveness struct {
	Activated        bool   // systemextensionsctl row for our bundle ID says "activated enabled"
	AwaitingApproval bool   // systemextensionsctl row says "activated waiting for user"
	Running          bool   // launchctl service state is "running"
	ProbeFailed      bool   // a probe command failed or its output was unparseable (Running stays false)
	State            string // raw launchd state ("running", "spawn scheduled", ...); "" if unknown
	LastExit         string // "exit code 1", "OS_REASON_EXEC ...", ...; "" if none
	Detail           string // human-readable one-liner; tips.go matches substrings of this
}

// runLivenessCommand executes a probe command with a timeout. Package-level
// var so tests can inject fixture output (tests swapping it must not use
// t.Parallel()). Captured stderr is collapsed to a single line before being
// folded into the returned error, so probe failures carry the tool's actual
// message while Detail stays a one-liner.
var runLivenessCommand = func(name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), livenessCmdTimeout)
	defer cancel()
	out, err := exec.CommandContext(ctx, name, args...).Output()
	if err != nil {
		if ctx.Err() != nil {
			err = fmt.Errorf("timed out after %v", livenessCmdTimeout)
		} else {
			var exitErr *exec.ExitError
			if errors.As(err, &exitErr) {
				if msg := strings.Join(strings.Fields(string(exitErr.Stderr)), " "); msg != "" {
					err = fmt.Errorf("%w: %s", err, msg)
				}
			}
		}
	}
	return string(out), err
}

// parseSysExtList scans systemextensionsctl list output line by line for an
// "activated enabled" row whose fields contain the exact bundle-ID token
// (the row repeats the bundle ID as its display name, so the team ID is the
// field immediately preceding the FIRST occurrence; matching the last would
// return the version column). Exact-token matching prevents both a different
// extension's "activated enabled" row and a prefix-sibling bundle ID (e.g. a
// future ...SysExtBeta) from satisfying the check, and scanning continues
// past rows that yield no team ID so a transient extra row cannot mask a
// healthy one. A "*" in the preceding field is the `active` column marker of
// a blank team-ID row, not a team ID.
// parseSysExtAwaiting reports whether the agentsh extension has an
// "activated waiting for user" row (installed, awaiting approval in System
// Settings). That state is not activated yet, so Activated stays false.
func parseSysExtAwaiting(output string) bool {
	for _, line := range strings.Split(output, "\n") {
		if !strings.Contains(line, "waiting for user") {
			continue
		}
		for _, f := range strings.Fields(line) {
			if f == sysExtBundleID {
				return true
			}
		}
	}
	return false
}

func parseSysExtList(output string) (activated bool, teamID string) {
	for _, line := range strings.Split(output, "\n") {
		if !strings.Contains(line, "activated enabled") {
			continue
		}
		fields := strings.Fields(line)
		for i, f := range fields {
			if f != sysExtBundleID {
				continue
			}
			activated = true
			if i > 0 && fields[i-1] != "*" {
				teamID = fields[i-1]
			}
			break
		}
		if activated && teamID != "" {
			return true, teamID
		}
	}
	return activated, teamID
}

// parseLaunchdState extracts the service-level state and last-exit info from
// `launchctl print system/<label>` output. Only the FIRST "state =" line is
// the service state: nested sub-sections (event triggers, XPC endpoints)
// contain their own "state = active" lines. "last exit reason" (present on
// exec-level failures like AMFI rejection, per #436) is preferred over
// "last exit code"; a code of "(never exited)" or "0" is not an exit signal.
// The reported last exit is the most recent exit launchd ever recorded for
// the service and may predate the current state.
func parseLaunchdState(output string) (state, lastExit string) {
	var exitCode, exitReason string
	for _, line := range strings.Split(output, "\n") {
		trimmed := strings.TrimSpace(line)
		if state == "" {
			if v, ok := strings.CutPrefix(trimmed, "state = "); ok {
				state = strings.TrimSpace(v)
				continue
			}
		}
		if v, ok := strings.CutPrefix(trimmed, "last exit reason = "); ok && exitReason == "" {
			exitReason = strings.TrimSpace(v)
		}
		if v, ok := strings.CutPrefix(trimmed, "last exit code = "); ok && exitCode == "" {
			exitCode = strings.TrimSpace(v)
		}
	}
	switch {
	case exitReason != "":
		lastExit = exitReason
	case exitCode != "" && exitCode != "0" && exitCode != "(never exited)":
		lastExit = "exit code " + exitCode
	}
	return state, lastExit
}

// CheckSysExtLiveness probes whether the agentsh system extension is
// activated AND its process is actually running. Decision table (fail
// closed — Running requires positive proof of state = running):
//
//	systemextensionsctl        launchctl                      -> result
//	not activated / cmd fails  (skipped)                      Activated=false, Running=false
//	activated                  state = running                Running=true
//	activated                  any other state                Running=false, Detail has state + last exit
//	activated                  cmd fails / no state / no team  Running=false, Detail "could not be verified"
func CheckSysExtLiveness() SysExtLiveness {
	out, err := runLivenessCommand("systemextensionsctl", "list")
	if err != nil {
		return SysExtLiveness{ProbeFailed: true, Detail: "not activated (liveness could not be verified: systemextensionsctl failed: " + err.Error() + ")"}
	}
	activated, teamID := parseSysExtList(out)
	if !activated {
		if parseSysExtAwaiting(out) {
			return SysExtLiveness{
				AwaitingApproval: true,
				Detail:           "waiting for user approval in System Settings",
			}
		}
		return SysExtLiveness{Detail: "not activated"}
	}

	liveness := SysExtLiveness{Activated: true}
	if teamID == "" {
		liveness.ProbeFailed = true
		liveness.Detail = "activated but liveness could not be verified (no team ID in systemextensionsctl output)"
		return liveness
	}

	label := "system/" + teamID + "." + sysExtBundleID
	lout, err := runLivenessCommand("launchctl", "print", label)
	if err != nil {
		liveness.ProbeFailed = true
		liveness.Detail = "activated but liveness could not be verified (launchctl print " + label + " failed: " + err.Error() + ")"
		return liveness
	}

	state, lastExit := parseLaunchdState(lout)
	liveness.State = state
	liveness.LastExit = lastExit
	switch state {
	case "running":
		liveness.Running = true
		liveness.Detail = "running"
	case "":
		liveness.ProbeFailed = true
		liveness.Detail = "activated but liveness could not be verified (no state in launchctl output)"
		if lastExit != "" {
			liveness.Detail += " (last exit: " + lastExit + ")"
		}
	default:
		detail := "activated but not running (state: " + state
		if lastExit != "" {
			detail += ", last exit: " + lastExit
		}
		liveness.Detail = detail + ")"
	}
	return liveness
}
