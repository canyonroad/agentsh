//go:build !windows

package main

import (
	"os"
	"syscall"
)

// verifySocketOwnership requires the operator-configured verify socket to be a
// socket owned by the current user, not group/world writable, so another user
// cannot substitute a fake verifier.
func verifySocketOwnership(path string) bool {
	info, err := os.Stat(path)
	if err != nil {
		return false
	}
	if info.Mode()&os.ModeSocket == 0 {
		return false
	}
	if info.Mode().Perm()&0o022 != 0 {
		return false
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return false
	}
	return int(st.Uid) == os.Getuid()
}
