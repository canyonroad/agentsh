//go:build !linux

package session

func procStartTime(int) (uint64, bool) { return 0, false }
