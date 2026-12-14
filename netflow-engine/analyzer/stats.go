package analyzer

import (
	"container/heap"
	"log"
	"netflow-engine/internal/types"
	"sync"
	"sync/atomic"
	"time"
)

const shardCount = 256
const recentFlowBufferSize = 5000

// Analyzer maintains traffic statistics using sharded maps and atomic counters
type Analyzer struct {
	shards          [shardCount]*shard
	dstShards       [shardCount]*dstShard
	portStats       [65536]uint64
	totalFlows      uint64
	totalPackets    uint64
	totalBytes      uint64
	recentFlows     []types.FlowRecord
	recentFlowPos   int
	recentFlowCount int
	recentFlowMu    sync.RWMutex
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
	a := &Analyzer{
		recentFlows: make([]types.FlowRecord, recentFlowBufferSize),
	}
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
	atomic.AddUint64(&a.totalFlows, 1)
	atomic.AddUint64(&a.totalPackets, uint64(flow.Packets))
	atomic.AddUint64(&a.totalBytes, uint64(flow.Bytes))
	a.addRecentFlow(flow)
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
		if flow.TCPFlags&0x04 != 0 {
			stats.RSTPackets += uint64(flow.Packets)
		}
		if flow.TCPFlags&0x10 != 0 && flow.TCPFlags&0x02 == 0 {
			stats.ACKPackets += uint64(flow.Packets) // pure ACK
		}
		if flow.TCPFlags&0x01 != 0 {
			stats.FINPackets += uint64(flow.Packets)
		}
		if flow.DstPort == 80 || flow.DstPort == 443 || flow.SrcPort == 80 || flow.SrcPort == 443 {
			stats.HTTPPackets += uint64(flow.Packets)
		}
		if flow.DstPort == 11211 || flow.SrcPort == 11211 {
			stats.MemcachedPkts += uint64(flow.Packets)
		}
	case 17: // UDP
		stats.UDPPackets += uint64(flow.Packets)
		if flow.SrcPort == 53 {
			stats.DNSPackets += uint64(flow.Packets)
		}
		if flow.SrcPort == 123 {
			stats.NTPPackets += uint64(flow.Packets)
		}
		if flow.SrcPort == 1900 {
			stats.SSDPPackets += uint64(flow.Packets)
		}
		if flow.SrcPort == 161 || flow.SrcPort == 162 {
			stats.SNMPPackets += uint64(flow.Packets)
		}
		if flow.SrcPort == 11211 {
			stats.MemcachedPkts += uint64(flow.Packets)
		}
		if flow.SrcPort == 19 {
			stats.ChargenPkts += uint64(flow.Packets)
		}
	}

	// Small packet tracking (typical in flood attacks, avg < 64 bytes per packet)
	if flow.Packets > 0 && uint64(flow.Bytes)/uint64(flow.Packets) < 64 {
		stats.SmallPackets += uint64(flow.Packets)
	}

	lastSeen := time.Now().Unix()
	if flow.Timestamp > 0 {
		lastSeen = flow.Timestamp
	}
	stats.LastSeen = lastSeen
	s.mu.Unlock()

	// 2. Destination Stats
	dIdx := getShardIndex(flow.DstIP)
	ds := a.dstShards[dIdx]

	ds.mu.Lock()
	dStats, dExists := ds.stats[flow.DstIP]
	if !dExists {
		dStats = &types.TrafficStats{SrcIP: flow.DstIP} // SrcIP field used as Key for simpler abstraction
		ds.stats[flow.DstIP] = dStats
	}
	dStats.PPS += uint64(flow.Packets)
	dStats.BPS += uint64(flow.Bytes)
	dStats.Flows++
	dStats.FlowVersion = flow.FlowVersion
	dStats.ExporterDomainID = flow.ExporterDomainID
	dStats.ExporterVendor = flow.ExporterVendor

	switch flow.Protocol {
	case 1: // ICMP
		dStats.ICMPPackets += uint64(flow.Packets)
	case 6: // TCP
		dStats.TCPPackets += uint64(flow.Packets)
		if flow.TCPFlags&0x02 != 0 {
			dStats.SYNPackets += uint64(flow.Packets)
		}
		if flow.TCPFlags&0x04 != 0 {
			dStats.RSTPackets += uint64(flow.Packets)
		}
		if flow.TCPFlags&0x10 != 0 && flow.TCPFlags&0x02 == 0 {
			dStats.ACKPackets += uint64(flow.Packets) // pure ACK
		}
		if flow.TCPFlags&0x01 != 0 {
			dStats.FINPackets += uint64(flow.Packets)
		}
		if flow.DstPort == 80 || flow.DstPort == 443 || flow.SrcPort == 80 || flow.SrcPort == 443 {
			dStats.HTTPPackets += uint64(flow.Packets)
		}
		if flow.DstPort == 11211 || flow.SrcPort == 11211 {
			dStats.MemcachedPkts += uint64(flow.Packets)
		}
	case 17: // UDP
		dStats.UDPPackets += uint64(flow.Packets)
		// For a victim receiving amplification traffic, the packets originate from the reflector's source port
		if flow.SrcPort == 53 {
			dStats.DNSPackets += uint64(flow.Packets)
		}
		if flow.SrcPort == 123 {
			dStats.NTPPackets += uint64(flow.Packets)
		}
		if flow.SrcPort == 1900 {
			dStats.SSDPPackets += uint64(flow.Packets)
		}
		if flow.SrcPort == 161 || flow.SrcPort == 162 {
			dStats.SNMPPackets += uint64(flow.Packets)
		}
		if flow.SrcPort == 11211 {
			dStats.MemcachedPkts += uint64(flow.Packets)
		}
		if flow.SrcPort == 19 {
			dStats.ChargenPkts += uint64(flow.Packets)
		}
	}

	// Small packet tracking
	if flow.Packets > 0 && uint64(flow.Bytes)/uint64(flow.Packets) < 64 {
		dStats.SmallPackets += uint64(flow.Packets)
	}

	dStats.LastSeen = lastSeen
	ds.mu.Unlock()

	// 3. Port Stats
	atomic.AddUint64(&a.portStats[flow.DstPort], uint64(flow.Packets))
}

func (a *Analyzer) addRecentFlow(flow types.FlowRecord) {
	a.recentFlowMu.Lock()
	a.recentFlows[a.recentFlowPos] = flow
	a.recentFlowPos = (a.recentFlowPos + 1) % len(a.recentFlows)
	if a.recentFlowCount < len(a.recentFlows) {
		a.recentFlowCount++
	}
	a.recentFlowMu.Unlock()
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

// WalkDstStats iterates over all destination statistics securely.
func (a *Analyzer) WalkDstStats(callback func(stats *types.TrafficStats)) {
	for i := 0; i < shardCount; i++ {
		s := a.dstShards[i]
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

func (a *Analyzer) GetStatsLimited(limit int) []types.TrafficStats {
	if limit <= 0 {
		return []types.TrafficStats{}
	}
	result := make([]types.TrafficStats, 0, limit)
	for i := 0; i < shardCount && len(result) < limit; i++ {
		s := a.shards[i]
		s.mu.RLock()
		for _, stat := range s.stats {
			result = append(result, *stat)
			if len(result) >= limit {
				break
			}
		}
		s.mu.RUnlock()
	}
	return result
}

func (a *Analyzer) CountSourceStats() int {
	count := 0
	for i := 0; i < shardCount; i++ {
		s := a.shards[i]
		s.mu.RLock()
		count += len(s.stats)
		s.mu.RUnlock()
	}
	return count
}

func (a *Analyzer) GetSourceStat(ip uint32) (types.TrafficStats, bool) {
	s := a.shards[getShardIndex(ip)]
	s.mu.RLock()
	stat, ok := s.stats[ip]
	if !ok {
		s.mu.RUnlock()
		return types.TrafficStats{}, false
	}
	result := *stat
	s.mu.RUnlock()
	return result, true
}

// GetTopSources returns top N sources (optimized)
func (a *Analyzer) GetTopSources(limit int) []types.TrafficStats {
	if limit <= 0 {
		return []types.TrafficStats{}
	}
	h := &trafficMinHeap{}
	heap.Init(h)
	for i := 0; i < shardCount; i++ {
		s := a.shards[i]
		s.mu.RLock()
		for _, stat := range s.stats {
			st := *stat
			if h.Len() < limit {
				heap.Push(h, st)
				continue
			}
			if (*h)[0].BPS < st.BPS {
				heap.Pop(h)
				heap.Push(h, st)
			}
		}
		s.mu.RUnlock()
	}
	result := make([]types.TrafficStats, h.Len())
	for i := len(result) - 1; i >= 0; i-- {
		result[i] = heap.Pop(h).(types.TrafficStats)
	}
	return result
}

// GetTopDestinations returns top N destinations
func (a *Analyzer) GetTopDestinations(limit int) []types.TrafficStats {
	if limit <= 0 {
		return []types.TrafficStats{}
	}
	h := &trafficMinHeap{}
	heap.Init(h)
	for i := 0; i < shardCount; i++ {
		ds := a.dstShards[i]
		ds.mu.RLock()
		for _, stat := range ds.stats {
			st := *stat
			if h.Len() < limit {
				heap.Push(h, st)
				continue
			}
			if (*h)[0].BPS < st.BPS {
				heap.Pop(h)
				heap.Push(h, st)
			}
		}
		ds.mu.RUnlock()
	}
	result := make([]types.TrafficStats, h.Len())
	for i := len(result) - 1; i >= 0; i-- {
		result[i] = heap.Pop(h).(types.TrafficStats)
	}
	return result
}

// GetTopPorts returns top N ports
func (a *Analyzer) GetTopPorts(limit int) []map[string]interface{} {
	if limit <= 0 {
		return []map[string]interface{}{}
	}
	h := &portMinHeap{}
	heap.Init(h)
	for port := range a.portStats {
		val := atomic.LoadUint64(&a.portStats[port])
		if val > 0 {
			entry := portKV{uint16(port), val}
			if h.Len() < limit {
				heap.Push(h, entry)
				continue
			}
			if (*h)[0].Count < entry.Count {
				heap.Pop(h)
				heap.Push(h, entry)
			}
		}
	}
	entries := make([]portKV, h.Len())
	for i := len(entries) - 1; i >= 0; i-- {
		entries[i] = heap.Pop(h).(portKV)
	}
	result := make([]map[string]interface{}, 0, len(entries))
	for _, s := range entries {
		result = append(result, map[string]interface{}{
			"port":  s.Port,
			"count": s.Count,
		})
	}
	return result
}

func (a *Analyzer) GetRecentFlows(limit int) []types.FlowRecord {
	if limit <= 0 {
		return []types.FlowRecord{}
	}
	a.recentFlowMu.RLock()
	count := a.recentFlowCount
	if limit > count {
		limit = count
	}
	result := make([]types.FlowRecord, 0, limit)
	for i := 0; i < limit; i++ {
		idx := (a.recentFlowPos - 1 - i + len(a.recentFlows)) % len(a.recentFlows)
		result = append(result, a.recentFlows[idx])
	}
	a.recentFlowMu.RUnlock()
	return result
}

func (a *Analyzer) GetDiagnostics() map[string]interface{} {
	destinationCount := 0
	for i := 0; i < shardCount; i++ {
		ds := a.dstShards[i]
		ds.mu.RLock()
		destinationCount += len(ds.stats)
		ds.mu.RUnlock()
	}
	var udp, tcp, icmp, syn, ack, rst, fin, dns, ntp, ssdp, snmp, memc, httpPkts, small uint64
	for i := 0; i < shardCount; i++ {
		s := a.shards[i]
		s.mu.RLock()
		for _, st := range s.stats {
			udp += st.UDPPackets
			tcp += st.TCPPackets
			icmp += st.ICMPPackets
			syn += st.SYNPackets
			ack += st.ACKPackets
			rst += st.RSTPackets
			fin += st.FINPackets
			dns += st.DNSPackets
			ntp += st.NTPPackets
			ssdp += st.SSDPPackets
			snmp += st.SNMPPackets
			memc += st.MemcachedPkts
			httpPkts += st.HTTPPackets
			small += st.SmallPackets
		}
		s.mu.RUnlock()
	}
	a.recentFlowMu.RLock()
	recentStored := a.recentFlowCount
	recentCapacity := len(a.recentFlows)
	a.recentFlowMu.RUnlock()
	return map[string]interface{}{
		"active_sources":        a.CountSourceStats(),
		"active_destinations":   destinationCount,
		"total_flows":           atomic.LoadUint64(&a.totalFlows),
		"total_packets":         atomic.LoadUint64(&a.totalPackets),
		"total_bytes":           atomic.LoadUint64(&a.totalBytes),
		"recent_flows_stored":   recentStored,
		"recent_flows_capacity": recentCapacity,
		"protocol_breakdown": map[string]uint64{
			"udp":       udp,
			"tcp":       tcp,
			"icmp":      icmp,
			"syn":       syn,
			"ack":       ack,
			"rst":       rst,
			"fin":       fin,
			"dns":       dns,
			"ntp":       ntp,
			"ssdp":      ssdp,
			"snmp":      snmp,
			"memcached": memc,
			"http":      httpPkts,
			"small_pkt": small,
		},
	}
}

type trafficMinHeap []types.TrafficStats

func (h trafficMinHeap) Len() int           { return len(h) }
func (h trafficMinHeap) Less(i, j int) bool { return h[i].BPS < h[j].BPS }
func (h trafficMinHeap) Swap(i, j int)      { h[i], h[j] = h[j], h[i] }
func (h *trafficMinHeap) Push(x interface{}) {
	*h = append(*h, x.(types.TrafficStats))
}
func (h *trafficMinHeap) Pop() interface{} {
	old := *h
	n := len(old)
	item := old[n-1]
	*h = old[:n-1]
	return item
}

type portKV struct {
	Port  uint16
	Count uint64
}

type portMinHeap []portKV

func (h portMinHeap) Len() int           { return len(h) }
func (h portMinHeap) Less(i, j int) bool { return h[i].Count < h[j].Count }
func (h portMinHeap) Swap(i, j int)      { h[i], h[j] = h[j], h[i] }
func (h *portMinHeap) Push(x interface{}) {
	*h = append(*h, x.(portKV))
}
func (h *portMinHeap) Pop() interface{} {
	old := *h
	n := len(old)
	item := old[n-1]
	*h = old[:n-1]
	return item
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
