package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"
)

func main() {
	cfg := LoadConfig()
	startedAt := time.Now()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	ch := NewClickHouseClient(cfg)
	initCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	if err := ch.Init(initCtx); err != nil {
		log.Printf("[Warning] ClickHouse not connected (%v), logs will only be stored in memory", err)
	}
	cancel()
	defer ch.Close()

	cache := NewRingBuffer(cfg.MaxStoredLogs)
	hub := NewSSEHub()

	if _, err := StartSyslogServer(ctx, cfg.SyslogHost, cfg.SyslogPort, cache, hub, ch); err != nil {
		log.Fatalf("[Syslog] Failed to start UDP server: %v", err)
	}

	apiAddr := fmt.Sprintf("%s:%d", cfg.APIHost, cfg.APIPort)
	srv := &http.Server{
		Addr:    apiAddr,
		Handler: NewAPIHandler(cfg, cache, hub, ch, startedAt, 30*time.Second),
	}

	go func() {
		log.Printf("[API] Server running on http://%s", apiAddr)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("[API] Server error: %v", err)
		}
	}()

	<-ctx.Done()
	log.Println("[Logixy] Shutting down...")

	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer shutdownCancel()
	_ = srv.Shutdown(shutdownCtx)
}
