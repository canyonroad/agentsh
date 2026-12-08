//go:build linux

package kernelinstall

// SeccompFilterCount reports the kernel's live Seccomp_filters count.
func SeccompFilterCount() int {
	return seccompFilterCount()
}
