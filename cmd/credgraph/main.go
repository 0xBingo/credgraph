package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"github.com/0xBingo/credgraph/internal/credgraph"
)

func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	os.Exit(credgraph.Run(ctx, os.Args[1:], os.Stdout, os.Stderr))
}
