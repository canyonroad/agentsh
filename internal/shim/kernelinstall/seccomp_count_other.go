//go:build !linux

package kernelinstall

// SeccompFilterCount is always zero on platforms without seccomp.
func SeccompFilterCount() int {
	return 0
}
