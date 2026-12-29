// Command ara-backbone is the small, optional Linux pair manager. It is
// shipped with the engine so that an exit needs no control database.
package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"aravpn/internal/backbone/manager"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := manager.Main(ctx, os.Args[1:])
	stop()
	os.Exit(code)
}
