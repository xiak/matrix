package cluster

import "golang.org/x/sys/unix"

// With Modes zero, adjtimex reads the kernel status without setting the clock.
func kernelSynchronized() bool {
	var tx unix.Timex
	state, err := unix.Adjtimex(&tx)
	return err == nil && state != unix.TIME_ERROR && tx.Status&(unix.STA_UNSYNC|unix.STA_CLOCKERR) == 0
}
