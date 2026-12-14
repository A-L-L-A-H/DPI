package api

import (
	"fmt"
	"io/fs"
	"log"
	"net/http"

	"bgp-rtbh/bgp"
)

// Server holds the HTTP server dependencies
type Server struct {
	manager *bgp.BGPManager
	webFS   fs.FS
}

// NewServer creates a new API server
func NewServer(manager *bgp.BGPManager, webFS fs.FS) *Server {
	return &Server{
		manager: manager,
		webFS:   webFS,
	}
}

// Handler constructs the HTTP router preserving all auth and webhook routes.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	cfg := s.manager.Config

	// Protected Routes (UI & Config)
	auth := func(h http.Handler) http.Handler {
		return BasicAuthMiddleware(cfg, h)
	}

	mux.Handle("/", auth(http.FileServer(http.FS(s.webFS))))
	mux.Handle("/api/status", auth(http.HandlerFunc(s.handleStatus)))
	mux.Handle("/api/logs", auth(http.HandlerFunc(s.handleLogs)))
	mux.Handle("/api/config", auth(http.HandlerFunc(s.handleConfig)))
	mux.Handle("/api/routes", auth(http.HandlerFunc(s.handleRoutes)))
	mux.Handle("/api/peers", auth(http.HandlerFunc(s.handlePeers)))
	mux.Handle("/api/feeds", auth(http.HandlerFunc(s.handleFeeds)))

	// Internal Webhook protected by X-API-Key when ALERT_API_KEY is configured
	mux.Handle("/api/alert", APIKeyMiddleware(cfg, http.HandlerFunc(s.handleAlert)))

	return mux
}

// Start launches the HTTP server
func (s *Server) Start() {
	cfg := s.manager.Config
	addr := fmt.Sprintf(":%d", cfg.HTTPPort)
	log.Printf("[HTTP] Starting UI server on %s", addr)
	if err := http.ListenAndServe(addr, s.Handler()); err != nil {
		log.Printf("[HTTP] Server failed: %v", err)
	}
}
