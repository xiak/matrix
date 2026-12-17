package main

import (
	"context"
	"net"

	"github.com/Microsoft/go-winio"
)

func engineSocket(ctx context.Context, _, _ string) (net.Conn, error) {
	return winio.DialPipeContext(ctx, `\\.\pipe\docker_engine`)
}
