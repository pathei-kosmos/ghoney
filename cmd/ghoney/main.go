package main

import (
	"context"
	"log"
	"os"
	"os/signal"
	"syscall"
	"time"
)

// buildVersion is replaced by release builds
var buildVersion = "dev"

// Keep standard log output free of duplicate timestamps
func init() {
	log.SetFlags(0)
}

// Tie server shutdown to process signals
func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx); err != nil {
		log.Fatalf("level=fatal ts=%s msg=%q error=%q", time.Now().UTC().Format(time.RFC3339), "server stopped", err.Error())
	}
}
