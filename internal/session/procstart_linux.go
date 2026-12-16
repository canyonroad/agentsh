//go:build linux

package session

import (
	"os"
	"strconv"
	"strings"
)

// procStartTime returns the kernel start time (in clock ticks since boot) of
// pid from /proc/<pid>/stat, used to tell a live process apart from a reused
// PID.
func procStartTime(pid int) (uint64, bool) {
	if pid <= 0 {
		return 0, false
	}
	data, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return 0, false
	}
	// Field 2 (comm) is parenthesized and may contain spaces; parse after the
	// last ')'.
	s := string(data)
	idx := strings.LastIndexByte(s, ')')
	if idx < 0 || idx+2 > len(s) {
		return 0, false
	}
	fields := strings.Fields(s[idx+2:])
	// fields[0] is field 3 (state); starttime is field 22 => index 19.
	const startTimeIdx = 22 - 3
	if len(fields) <= startTimeIdx {
		return 0, false
	}
	v, err := strconv.ParseUint(fields[startTimeIdx], 10, 64)
	if err != nil {
		return 0, false
	}
	return v, true
}
