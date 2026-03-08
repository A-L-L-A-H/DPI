package analyzer

import (
	"log"
	"netflow-engine/internal/types"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

const shardCount = 256

// Analyzer maintains traffic statistics using sharded maps and atomic counters
type Analyzer struct {
	shards    [shardCount]*shard
	dstShards [shardCount]*dstShard
	portStats [65536]uint64 
}

type shard struct {
	stats map[uint32]*types.TrafficStats
	mu    sync.RWMutex
}

type dstShard struct {
	stats map[uint32]*types.TrafficStats
	mu    sync.RWMutex
}

func NewAnalyzer() *Analyzer {
	a := &Analyzer{}
	for i := 0; i < shardCount; i++ {
		a.shards[i] = &shard{stats: make(map[uint32]*types.TrafficStats)}
		a.dstShards[i] = &dstShard{stats: make(map[uint32]*types.TrafficStats)}
	}
	return a
}

func getShardIndex(ip uint32) uint32 {
	return ip % shardCount
}

func (a *Analyzer) ProcessFlow(flow types.FlowRecord) {
	// 1. Source Stats
	idx := getShardIndex(flow.SrcIP)
	s := a.shards[idx]

	s.mu.Lock()
	stats, exists := s.stats[flow.SrcIP]
	if !exists {
		stats = &types.TrafficStats{SrcIP: flow.SrcIP}
		s.stats[flow.SrcIP] = stats
	}

	stats.PPS += uint64(flow.Packets)
	stats.BPS += uint64(flow.Bytes)
	stats.Flows++
	stats.FlowVersion = flow.FlowVersion
	stats.ExporterDomainID = flow.ExporterDomainID
	stats.ExporterVendor = flow.ExporterVendor

	switch flow.Protocol {
	case 1: // ICMP
		stats.ICMPPackets += uint64(flow.Packets)
	case 6: // TCP
		stats.TCPPackets += uint64(flow.Packets)
		if flow.TCPFlags&0x02 != 0 {
			stats.SYNPackets += uint64(flow.Packets)
		}
	case 17: // UDP
		stats.UDPPackets += uint64(flow.Packets)
		if flow.SrcPort == 53 {
			stats.DNSPackets += uint64(flow.Packets)
		}
		if flow.SrcPort == 123 {
			stats.NTPPackets += uint64(flow.Packets)
		}
	}

	now := time.Now().Unix()
	if flow.Timestamp > 0 {
		stats.LastSeen = flow.Timestamp
	} else {
		stats.LastSeen = now
	}
	s.mu.Unlock()

	// 2. Destination Stats
	dIdx := getShardIndex(flow.DstIP)
	ds := a.dstShards[dIdx]
	
	ds.mu.Lock()
	dStats, dExists := ds.stats[flow.DstIP]
	if !dExists {
		dStats = &types.TrafficStats{SrcIP: flow.DstIP} // SrcIP field used as Key
		ds.stats[flow.DstIP] = dStats
	}
	dStats.BPS += uint64(flow.Bytes)
	dStats.PPS += uint64(flow.Packets)
	dStats.LastSeen = stats.LastSeen
	ds.mu.Unlock()

	// 3. Port Stats
	atomic.AddUint64(&a.portStats[flow.DstPort], uint64(flow.Packets))
}

// WalkStats iterates over all source statistics securely without allocating a giant slice.
// The callback function is executed under a Read Lock, so it must be FAST and NON-BLOCKING.
func (a *Analyzer) WalkStats(callback func(stats *types.TrafficStats)) {
	for i := 0; i < shardCount; i++ {
		s := a.shards[i]
		s.mu.RLock()
		for _, stat := range s.stats {
			callback(stat)
		}
		s.mu.RUnlock()
	}
}

// GetStats returns a copy of the current statistics (Use sparingly, heavy allocation!)
// Kept for API compatibility, but Detection should use WalkStats
func (a *Analyzer) GetStats() []types.TrafficStats {
	// Pre-calculate size estimate to reduce re-allocations
	// This is a rough estimate, actual size might vary slightly due to concurrency
	// but avoids slice growing in the loop.
	size := 0
	for i := 0; i < shardCount; i++ {
		s := a.shards[i]
		s.mu.RLock()
		size += len(s.stats)
		s.mu.RUnlock()
	}

	result := make([]types.TrafficStats, 0, size)

	for i := 0; i < shardCount; i++ {
		s := a.shards[i]
		s.mu.RLock()
		for _, stat := range s.stats {
			result = append(result, *stat)
		}
		s.mu.RUnlock()
	}
	return result
}

// GetTopSources returns top N sources (optimized)
func (a *Analyzer) GetTopSources(limit int) []types.TrafficStats {
	// We still need to copy for sorting, but this is API call, not hot loop
	allStats := a.GetStats()
	sort.Slice(allStats, func(i, j int) bool {
		return allStats[i].BPS > allStats[j].BPS
	})
	if limit > len(allStats) {
		limit = len(allStats)
	}
	return allStats[:limit]
}

// GetTopDestinations returns top N destinations
func (a *Analyzer) GetTopDestinations(limit int) []types.TrafficStats {
	var allStats []types.TrafficStats
	for i := 0; i < shardCount; i++ {
		ds := a.dstShards[i]
		ds.mu.RLock()
		for _, stat := range ds.stats {
			allStats = append(allStats, *stat)
		}
		ds.mu.RUnlock()
	}
	sort.Slice(allStats, func(i, j int) bool {
		return allStats[i].BPS > allStats[j].BPS
	})
	if limit > len(allStats) {
		limit = len(allStats)
	}
	return allStats[:limit]
}

// GetTopPorts returns top N ports
func (a *Analyzer) GetTopPorts(limit int) []map[string]interface{} {
	type kv struct {
		Port  uint16
		Count uint64
	}
	var ss []kv
	for port := range a.portStats {
		val := atomic.LoadUint64(&a.portStats[port])
		if val > 0 {
			ss = append(ss, kv{uint16(port), val})
		}
	}
	sort.Slice(ss, func(i, j int) bool {
		return ss[i].Count > ss[j].Count
	})
	if limit > len(ss) {
		limit = len(ss)
	}
	result := make([]map[string]interface{}, 0, limit)
	for _, s := range ss[:limit] {
		result = append(result, map[string]interface{}{
			"port":  s.Port,
			"count": s.Count,
		})
	}
	return result
}

func (a *Analyzer) StartCleanup(interval time.Duration, ttl time.Duration) {
	ticker := time.NewTicker(interval)
	go func() {
		for range ticker.C {
			a.cleanup(ttl)
		}
	}()
}

func (a *Analyzer) cleanup(ttl time.Duration) {
	now := time.Now().Unix()
	threshold := now - int64(ttl.Seconds())
	var count uint64
	var wg sync.WaitGroup

	// Cleanup Source Shards
	for i := 0; i < shardCount; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			s := a.shards[idx]
			s.mu.Lock()
			for ip, stats := range s.stats {
				if stats.LastSeen < threshold {
					delete(s.stats, ip)
					atomic.AddUint64(&count, 1)
				}
			}
			s.mu.Unlock()
		}(i)
	}
	
	// Cleanup Dest Shards
	for i := 0; i < shardCount; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			ds := a.dstShards[idx]
			ds.mu.Lock()
			for ip, stats := range ds.stats {
				if stats.LastSeen < threshold {
					delete(ds.stats, ip)
				}
			}
			ds.mu.Unlock()
		}(i)
	}
	wg.Wait()
	
	if count > 0 {
		log.Printf("[Analyzer] Cleaned up ~%d stale IPs", count)
	}
}
