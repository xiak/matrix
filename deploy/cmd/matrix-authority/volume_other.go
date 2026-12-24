//go:build !linux

package main

// Only a Linux container can prove the device and UID contract.
func start(volumeIdentity) {}
