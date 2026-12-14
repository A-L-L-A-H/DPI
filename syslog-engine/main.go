package main

import (
	"context"
	"embed"
	"fmt"
	"io/fs"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"syslog-engine/api"
	"syslog-engine/config"
	"syslog-engine/engine"
)

//go:embed all:web/dist
var webDist embed.FS

func main() {
	cfg := config.Load()

	subFS, err := fs.Sub(webDist, "web/dist")
	if err != nil {
		log.Fatalf("[embed] failed to mount Vite bundle: %v", err)
	}

	bl := engine.NewBlocklistStore()
	if err := bl.LoadFromDir(cfg.BlocklistDir); err != nil {
		log.Printf("[blocklist] initial load warning: %v", err)
	}
	state := engine.NewState(cfg.DataDir, bl)
	defer func() { _ = state.Close() }()

	// Start UDP syslog receiver
	udpAddr := fmt.Sprintf(":%d", cfg.UDPPort)
	udpConn, err := net.ListenPacket("udp", udpAddr)
	if err != nil {
		log.Printf("[udp] warning: could not bind %s (%v) — continuing HTTP-only", udpAddr, err)
	} else {
		log.Printf("[udp] listening on %s", udpAddr)
		go serveUDP(udpConn, state)
	}

	srv := api.NewServer(cfg, state, subFS)
	defer func() { _ = srv.Close() }()
	httpAddr := fmt.Sprintf("%s:%d", cfg.APIHost, cfg.APIPort)
	httpSrv := &http.Server{
		Addr:              httpAddr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	go func() {
		log.Printf("[http] syslog-engine UI & API listening on http://%s", httpAddr)
		if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("[http] listen failed: %v", err)
		}
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	<-sigCh
	log.Println("[shutdown] stopping syslog-engine...")

	if udpConn != nil {
		_ = udpConn.Close()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = httpSrv.Shutdown(ctx)
}

func serveUDP(conn net.PacketConn, state *engine.State) {
	buf := make([]byte, 64*1024)
	for {
		n, addr, err := conn.ReadFrom(buf)
		if err != nil {
			return
		}
		line := strings.TrimSpace(string(buf[:n]))
		if line == "" {
			continue
		}
		senderIP := addr.String()
		if host, _, err := net.SplitHostPort(senderIP); err == nil {
			senderIP = host
		}
		state.IngestLine(line, senderIP)
	}
}
