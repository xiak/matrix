//go:build !windows

package main

import (
	"context"
	"net"
)

func engineSocket(ctx context.Context, _, _ string) (net.Conn, error) {
	return (&net.Dialer{}).DialContext(ctx, "unix", "/var/run/docker.sock")
}
