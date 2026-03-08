package analyzer

import (
	"log"
	"netflow-engine/internal/types"
	"sort"
	"sync"
	"time"
)

// Analyzer maintains traffic statistics
type Analyzer struct {
	stats map[uint32]*types.TrafficStats
	mu    sync.RWMutex
}

// NewAnalyzer creates a new analyzer
func NewAnalyzer() *Analyzer {
	return &Analyzer{
		stats: make(map[uint32]*types.TrafficStats),
	}
}

// ProcessFlow updates statistics with a flow record
func (a *Analyzer) ProcessFlow(flow types.FlowRecord) {
	a.mu.Lock()
	defer a.mu.Unlock()

	stats, exists := a.stats[flow.SrcIP]
	if !exists {
		stats = &types.TrafficStats{
			SrcIP: flow.SrcIP,
		}
		a.stats[flow.SrcIP] = stats
	}

	stats.PPS += uint64(flow.Packets)
	stats.BPS += uint64(flow.Bytes)
	stats.Flows++
	
	// Update LastSeen with the flow's timestamp or current time.
	// Flow timestamp is usually when flow ended.
	// Let's use current time to ensure we cleanup based on wall clock if flow times are weird.
	// But using flow.Timestamp is more accurate to the data stream.
	// Let's use flow.Timestamp if > 0, else time.Now().Unix()
	if flow.Timestamp > 0 {
		stats.LastSeen = flow.Timestamp
	} else {
		stats.LastSeen = time.Now().Unix()
	}
}

// GetStats returns a copy of the current statistics
func (a *Analyzer) GetStats() []types.TrafficStats {
	a.mu.RLock()
	defer a.mu.RUnlock()

	result := make([]types.TrafficStats, 0, len(a.stats))
	for _, s := range a.stats {
		result = append(result, *s) // Return value, not pointer, to be safe
	}
	return result
}

// GetTopSources returns the top N source IPs by BPS
func (a *Analyzer) GetTopSources(limit int) []types.TrafficStats {
	allStats := a.GetStats()

	sort.Slice(allStats, func(i, j int) bool {
		return allStats[i].BPS > allStats[j].BPS
	})

	if limit > len(allStats) {
		limit = len(allStats)
	}

	return allStats[:limit]
}

// StartCleanup starts a background routine to remove stale entries
func (a *Analyzer) StartCleanup(interval time.Duration, ttl time.Duration) {
	ticker := time.NewTicker(interval)
	go func() {
		for range ticker.C {
			a.cleanup(ttl)
		}
	}()
}

func (a *Analyzer) cleanup(ttl time.Duration) {
	a.mu.Lock()
	defer a.mu.Unlock()

	now := time.Now().Unix()
	threshold := now - int64(ttl.Seconds())
	
	count := 0
	for ip, stats := range a.stats {
		if stats.LastSeen < threshold {
			delete(a.stats, ip)
			count++
		}
	}
	if count > 0 {
		log.Printf("[Analyzer] Cleaned up %d stale IPs", count)
	}
}
