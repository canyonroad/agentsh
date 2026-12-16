//go:build linux

package api

import (
	"os"
	"strconv"
	"strings"

	"github.com/agentsh/agentsh/internal/session"
)

// sessionProcessDescends reports whether pid is one of the session's recorded
// process roots or a descendant of one. Start times are compared so a reused
// PID cannot satisfy the check.
func sessionProcessDescends(sess *session.Session, pid int) bool {
	if sess == nil || pid <= 1 {
		return false
	}
	roots := sess.ShimRoots()
	if len(roots) == 0 {
		return false
	}
	for depth := 0; depth < 128 && pid > 1; depth++ {
		ppid, start, ok := readProcStat(pid)
		if !ok {
			return false
		}
		if rootStart, isRoot := roots[pid]; isRoot && rootStart == start {
			return true
		}
		pid = ppid
	}
	return false
}

// readProcStat returns a process's parent PID and kernel start time.
func readProcStat(pid int) (ppid int, start uint64, ok bool) {
	data, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return 0, 0, false
	}
	s := string(data)
	idx := strings.LastIndexByte(s, ')')
	if idx < 0 || idx+2 > len(s) {
		return 0, 0, false
	}
	fields := strings.Fields(s[idx+2:])
	// fields[0] is field 3 (state); ppid is field 4 (index 1); starttime is
	// field 22 (index 19).
	if len(fields) <= 19 {
		return 0, 0, false
	}
	ppid64, err := strconv.ParseInt(fields[1], 10, 64)
	if err != nil {
		return 0, 0, false
	}
	start, err = strconv.ParseUint(fields[19], 10, 64)
	if err != nil {
		return 0, 0, false
	}
	return int(ppid64), start, true
}
