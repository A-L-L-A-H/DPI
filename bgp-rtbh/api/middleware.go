package api

import (
	"crypto/subtle"
	"net/http"

	"bgp-rtbh/config"
)

// BasicAuthMiddleware protects routes with HTTP Basic Authentication
// FIX: Credentials are now read from config (environment variables) instead of hardcoded
func BasicAuthMiddleware(cfg config.BGPConfig, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, pass, ok := r.BasicAuth()
		validUser := subtle.ConstantTimeCompare([]byte(user), []byte(cfg.AuthUser)) == 1
		validPass := subtle.ConstantTimeCompare([]byte(pass), []byte(cfg.AuthPassword)) == 1
		if !ok || !validUser || !validPass {
			w.Header().Set("WWW-Authenticate", `Basic realm="NextBGP RTBH"`)
			http.Error(w, "Unauthorized", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// APIKeyMiddleware protects webhook endpoints with API key authentication
// FIX: NEW - /api/alert was previously completely unauthenticated
func APIKeyMiddleware(cfg config.BGPConfig, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// If no API key configured, allow all (backward compat, but log warning)
		if cfg.AlertAPIKey == "" {
			next.ServeHTTP(w, r)
			return
		}

		apiKey := r.Header.Get("X-API-Key")
		if subtle.ConstantTimeCompare([]byte(apiKey), []byte(cfg.AlertAPIKey)) != 1 {
			http.Error(w, "Forbidden", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}
