package api

import (
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
)

type rateCounter struct {
	count   int
	resetAt time.Time
}

type endpointRateLimiter struct {
	limit   int
	window  time.Duration
	mu      sync.Mutex
	clients map[string]rateCounter
}

func newEndpointRateLimiter(limit int, window time.Duration) *endpointRateLimiter {
	return &endpointRateLimiter{
		limit:   limit,
		window:  window,
		clients: make(map[string]rateCounter),
	}
}

func (r *endpointRateLimiter) cleanup() {
	now := time.Now()
	r.mu.Lock()
	defer r.mu.Unlock()
	for key, entry := range r.clients {
		if now.After(entry.resetAt) {
			delete(r.clients, key)
		}
	}
}

func (r *endpointRateLimiter) StartCleanup(interval time.Duration) {
	ticker := time.NewTicker(interval)
	go func() {
		for range ticker.C {
			r.cleanup()
		}
	}()
}

func (r *endpointRateLimiter) middleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		now := time.Now()
		key := c.ClientIP() + "|" + c.FullPath()

		r.mu.Lock()
		entry, exists := r.clients[key]
		if !exists || now.After(entry.resetAt) {
			entry = rateCounter{count: 0, resetAt: now.Add(r.window)}
		}
		entry.count++
		r.clients[key] = entry
		remaining := r.limit - entry.count
		resetIn := int(entry.resetAt.Sub(now).Seconds())
		r.mu.Unlock()

		c.Header("X-RateLimit-Limit", strconv.Itoa(r.limit))
		if remaining < 0 {
			remaining = 0
		}
		c.Header("X-RateLimit-Remaining", strconv.Itoa(remaining))
		c.Header("X-RateLimit-Reset", strconv.Itoa(resetIn))

		if entry.count > r.limit {
			c.JSON(http.StatusTooManyRequests, gin.H{
				"success": false,
				"error": gin.H{
					"code":    "rate_limit_exceeded",
					"message": "Rate limit exceeded",
				},
			})
			c.Abort()
			return
		}

		c.Next()
	}
}
