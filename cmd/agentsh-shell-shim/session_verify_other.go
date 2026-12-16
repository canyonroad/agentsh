//go:build windows

package main

// verifySocketOwnership is a no-op on Windows; the Unix-socket verifier is not
// supported there and verification fails closed at dial time.
func verifySocketOwnership(string) bool { return true }
