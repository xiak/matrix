package web

import (
	"context"
	"embed"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"syscall"
)

const listenAddressEnvironment = "MATRIX_PAAS_UI_LISTEN_ADDRESS"

// Main serves only the static export compiled into this release profile.
func Main(content embed.FS) {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, content); err != nil {
		_, _ = fmt.Fprintln(os.Stderr, "Matrix UI process failed")
		os.Exit(1)
	}
}

func run(ctx context.Context, content embed.FS) error {
	address := os.Getenv(listenAddressEnvironment)
	if address == "" {
		return errors.New("Matrix UI process configuration is incomplete")
	}
	return Serve(ctx, address, NewHandler(content))
}
