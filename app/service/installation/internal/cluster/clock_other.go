//go:build !linux

package cluster

// Only Linux is admitted for the installed node profile.
func kernelSynchronized() bool { return false }
