package api

import (
	"io"
	"net/http"
	"strings"
	"time"
)

// BuildProxyTarget strips prefix (e.g. "/api/bgp") and appends targetPrefix ("/api")
// onto baseURL, rejecting any path traversal tokens.
func BuildProxyTarget(baseURL, stripPrefix, targetPrefix, requestURI string) (string, bool) {
	if !strings.HasPrefix(requestURI, stripPrefix) {
		return "", false
	}
	rest := strings.TrimPrefix(requestURI, stripPrefix)
	if rest == "" {
		rest = "/"
	}
	if !strings.HasPrefix(rest, "/") || strings.Contains(rest, "..") || strings.Contains(rest, "\\") {
		return "", false
	}
	return strings.TrimRight(baseURL, "/") + targetPrefix + rest, true
}

func newPrefixProxyHandler(baseURL, stripPrefix, targetPrefix, label string, client *http.Client) http.HandlerFunc {
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	streamClient := &http.Client{Timeout: 0}
	return func(w http.ResponseWriter, r *http.Request) {
		target, ok := BuildProxyTarget(baseURL, stripPrefix, targetPrefix, r.URL.RequestURI())
		if !ok {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "invalid " + label + " proxy path"})
			return
		}
		req, err := http.NewRequestWithContext(r.Context(), r.Method, target, r.Body)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		if auth := r.Header.Get("Authorization"); auth != "" {
			req.Header.Set("Authorization", auth)
		}
		if ct := r.Header.Get("Content-Type"); ct != "" {
			req.Header.Set("Content-Type", ct)
		}
		isSSE := strings.Contains(r.URL.Path, "/logs/stream") || strings.Contains(r.Header.Get("Accept"), "text/event-stream")
		activeClient := client
		if isSSE {
			req.Header.Set("Accept", "text/event-stream")
			activeClient = streamClient
		}
		resp, err := activeClient.Do(req)
		if err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": label + " upstream unreachable: " + err.Error()})
			return
		}
		defer resp.Body.Close()
		if challenge := resp.Header.Get("WWW-Authenticate"); challenge != "" {
			w.Header().Set("WWW-Authenticate", challenge)
		}
		if ct := resp.Header.Get("Content-Type"); ct != "" {
			w.Header().Set("Content-Type", ct)
		} else {
			w.Header().Set("Content-Type", "application/json")
		}
		w.WriteHeader(resp.StatusCode)
		if isSSE || strings.Contains(resp.Header.Get("Content-Type"), "text/event-stream") {
			streamCopy(w, resp.Body)
			return
		}
		_, _ = io.Copy(w, resp.Body)
	}
}

func streamCopy(w http.ResponseWriter, body io.Reader) {
	rc := http.NewResponseController(w)
	_ = rc.Flush()
	buf := make([]byte, 4096)
	for {
		n, err := body.Read(buf)
		if n > 0 {
			if _, wErr := w.Write(buf[:n]); wErr != nil {
				return
			}
			_ = rc.Flush()
		}
		if err != nil {
			return
		}
	}
}
