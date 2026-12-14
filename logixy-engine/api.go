package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"time"
)

func NewAPIHandler(cfg Config, cache *RingBuffer, hub *SSEHub, store StorageClient, startedAt time.Time, heartbeatInterval time.Duration) http.Handler {
	if heartbeatInterval <= 0 {
		heartbeatInterval = 30 * time.Second
	}

	mux := http.NewServeMux()

	mux.HandleFunc("GET /health", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{
			"status":    "ok",
			"timestamp": time.Now().UTC().Format(isoMilliLayout),
			"uptime":    time.Since(startedAt).Seconds(),
		})
	})

	mux.HandleFunc("GET /api/logs/stream", func(w http.ResponseWriter, r *http.Request) {
		flusher, ok := w.(http.Flusher)
		if !ok {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"success": false, "error": "Streaming unsupported"})
			return
		}

		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache")
		w.Header().Set("Connection", "keep-alive")
		w.Header().Set("Access-Control-Allow-Origin", "*")

		clientID, ch, unregister := hub.Register()
		defer unregister()

		initMsg, _ := json.Marshal(map[string]string{
			"type":     "connected",
			"clientId": clientID,
		})
		_, _ = fmt.Fprintf(w, "data: %s\n\n", initMsg)
		flusher.Flush()

		ticker := time.NewTicker(heartbeatInterval)
		defer ticker.Stop()

		for {
			select {
			case <-r.Context().Done():
				return
			case entry, open := <-ch:
				if !open {
					return
				}
				payload, err := json.Marshal(entry)
				if err != nil {
					continue
				}
				_, _ = fmt.Fprintf(w, "data: %s\n\n", payload)
				flusher.Flush()
			case <-ticker.C:
				_, _ = fmt.Fprint(w, ": heartbeat\n\n")
				flusher.Flush()
			}
		}
	})

	mux.HandleFunc("GET /api/logs/live", func(w http.ResponseWriter, r *http.Request) {
		filter, err := parseLogFilter(r, 500)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"success": false, "error": err.Error()})
			return
		}
		logs := cache.Query(filter)
		writeJSON(w, http.StatusOK, map[string]any{
			"success": true,
			"count":   len(logs),
			"data":    logs,
		})
	})

	mux.HandleFunc("GET /api/logs", func(w http.ResponseWriter, r *http.Request) {
		filter, err := parseLogFilter(r, 1000)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"success": false, "error": err.Error()})
			return
		}
		source := r.URL.Query().Get("source")
		if source == "" {
			source = "all"
		}
		if source != "cache" && source != "clickhouse" && source != "all" {
			writeJSON(w, http.StatusBadRequest, map[string]any{"success": false, "error": "invalid source"})
			return
		}

		var results []LogEntry
		switch source {
		case "cache":
			results = cache.Query(filter)
		case "clickhouse":
			if store != nil {
				var err error
				results, err = store.QueryLogs(filter)
				if err != nil {
					writeJSON(w, http.StatusBadGateway, map[string]any{"success": false, "error": err.Error()})
					return
				}
			}
			if results == nil {
				results = []LogEntry{}
			}
		default: // "all"
			var chLogs []LogEntry
			if store != nil {
				chLogs, _ = store.QueryLogs(filter)
			}
			if filter.StartTime == "" && filter.EndTime == "" {
				cached := cache.Query(LogFilter{
					Search:   filter.Search,
					Severity: filter.Severity,
					Facility: filter.Facility,
					Hostname: filter.Hostname,
				})
				results = mergeUniqueLogs(cached, chLogs, filter.Limit)
			} else {
				results = chLogs
				if results == nil {
					results = []LogEntry{}
				}
			}
		}

		writeJSON(w, http.StatusOK, map[string]any{
			"success": true,
			"count":   len(results),
			"data":    results,
		})
	})

	mux.HandleFunc("GET /api/logs/{id}", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		entry, ok := cache.GetByID(id)
		if !ok {
			writeJSON(w, http.StatusNotFound, map[string]any{
				"success": false,
				"error":   "Log not found",
			})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"success": true,
			"data":    entry,
		})
	})

	mux.HandleFunc("GET /api/stats", func(w http.ResponseWriter, r *http.Request) {
		since := r.URL.Query().Get("since")
		chStats := ClickHouseStats{
			BySeverity: map[string]int{},
			ByHostname: map[string]int{},
		}
		if store != nil {
			if s, err := store.GetStats(since); err == nil {
				chStats = s
			}
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"success": true,
			"data": map[string]any{
				"cache":      cache.Stats(),
				"clickhouse": chStats,
			},
		})
	})

	mux.HandleFunc("GET /api/hosts", func(w http.ResponseWriter, r *http.Request) {
		seen := make(map[string]struct{})
		if store != nil {
			if h, err := store.GetHostnames(); err == nil {
				for _, name := range h {
					if name != "" {
						seen[name] = struct{}{}
					}
				}
			}
		}
		for name := range cache.Stats().ByHostname {
			if name != "" {
				seen[name] = struct{}{}
			}
		}
		hosts := make([]string, 0, len(seen))
		for name := range seen {
			hosts = append(hosts, name)
		}
		sort.Strings(hosts)
		writeJSON(w, http.StatusOK, map[string]any{
			"success": true,
			"data":    hosts,
		})
	})

	mux.HandleFunc("DELETE /api/cache", func(w http.ResponseWriter, r *http.Request) {
		cache.Clear()
		writeJSON(w, http.StatusOK, map[string]any{
			"success": true,
			"message": "In-memory cache cleared",
		})
	})

	mux.HandleFunc("DELETE /api/logs", func(w http.ResponseWriter, r *http.Request) {
		cache.Clear()
		writeJSON(w, http.StatusOK, map[string]any{
			"success": true,
			"message": "In-memory cache cleared. Use /api/cleanup to remove ClickHouse data.",
		})
	})

	mux.HandleFunc("DELETE /api/cleanup", func(w http.ResponseWriter, r *http.Request) {
		days := 30
		if raw := r.URL.Query().Get("days"); raw != "" {
			d, err := strconv.Atoi(raw)
			if err != nil || d < 1 || d > 365 {
				writeJSON(w, http.StatusBadRequest, map[string]any{
					"success": false,
					"error":   "days must be an integer between 1 and 365",
				})
				return
			}
			days = d
		}
		if store != nil {
			if err := store.CleanupOldLogs(days); err != nil {
				writeJSON(w, http.StatusBadGateway, map[string]any{"success": false, "error": err.Error()})
				return
			}
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"success": true,
			"message": fmt.Sprintf("Cleanup request noted for %d days", days),
		})
	})

	mux.HandleFunc("GET /api/info", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{
			"success": true,
			"data": map[string]any{
				"version":    "1.0.0",
				"name":       "Logixy Syslog Server",
				"syslogPort": cfg.SyslogPort,
				"apiPort":    cfg.APIPort,
				"clickhouse": map[string]any{
					"enabled": true,
					"url":     cfg.ClickHouseURL,
				},
				"capabilities": []string{
					"UDP Syslog reception",
					"RFC 3164 parsing",
					"ClickHouse storage",
					"Log filtering",
					"Real-time + historical queries",
					"REST API",
				},
			},
		})
	})

	return corsMiddleware(mux)
}

func corsMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization")
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func parseLogFilter(r *http.Request, maxLimit int) (LogFilter, error) {
	q := r.URL.Query()
	var filter LogFilter

	if raw := q.Get("limit"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 || n > maxLimit {
			return filter, fmt.Errorf("limit must be between 1 and %d", maxLimit)
		}
		filter.Limit = n
	} else {
		filter.Limit = maxLimit
	}
	if raw := q.Get("severity"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 0 || n > 7 {
			return filter, fmt.Errorf("severity must be between 0 and 7")
		}
		filter.Severity = &n
	}
	if raw := q.Get("facility"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 0 || n > 23 {
			return filter, fmt.Errorf("facility must be between 0 and 23")
		}
		filter.Facility = &n
	}

	filter.Search = q.Get("search")
	filter.Hostname = q.Get("hostname")
	filter.StartTime = q.Get("startTime")
	filter.EndTime = q.Get("endTime")

	if raw := q.Get("startTime"); raw != "" {
		if _, ok := parseFilterTime(raw); !ok {
			return filter, fmt.Errorf("invalid startTime format")
		}
	}
	if raw := q.Get("endTime"); raw != "" {
		if _, ok := parseFilterTime(raw); !ok {
			return filter, fmt.Errorf("invalid endTime format")
		}
	}
	return filter, nil
}

func mergeUniqueLogs(primary, secondary []LogEntry, limit int) []LogEntry {
	out := make([]LogEntry, 0, len(primary)+len(secondary))
	seen := make(map[string]struct{}, len(primary)+len(secondary))
	for _, list := range [][]LogEntry{primary, secondary} {
		for _, item := range list {
			if _, ok := seen[item.ID]; ok {
				continue
			}
			seen[item.ID] = struct{}{}
			out = append(out, item)
			if limit > 0 && len(out) >= limit {
				return out
			}
		}
	}
	return out
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}
