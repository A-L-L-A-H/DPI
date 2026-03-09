package main

import (
	"embed"
	"io/fs"
	"log"
	"os"
	"os/signal"
	"syscall"

	"bgp-rtbh/api"
	"bgp-rtbh/bgp"
	"bgp-rtbh/config"
)

//go:embed web
var content embed.FS

func main() {
	cfg := config.LoadConfig()

	log.Printf("Initializing GoBGP RTBH Service...")
	log.Printf("Fetching blacklist from: %s", cfg.SyslogEndpoint)

	manager := bgp.NewBGPManager(cfg)

	// Validate effective config
	if manager.Config.LocalAS == 0 || manager.Config.RouterID == "" {
		log.Fatal("BGP_LOCAL_AS and BGP_ROUTER_ID are required (via ENV or Config Store)")
	}

	log.Printf("Effective Config: AS%d, RouterID: %s", manager.Config.LocalAS, manager.Config.RouterID)

	if err := manager.Start(); err != nil {
		log.Fatalf("Failed to start BGP Manager: %v", err)
	}

	// Start HTTP Server
	webFS, err := fs.Sub(content, "web")
	if err != nil {
		log.Fatalf("Failed to load web assets: %v", err)
	}
	apiServer := api.NewServer(manager, webFS)
	go apiServer.Start()

	// Wait for shutdown signal
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	<-sigCh

	log.Println("Shutting down...")
	manager.Stop()
	log.Println("Shutdown complete")
}
