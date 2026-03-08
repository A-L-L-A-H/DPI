package detector

import (
	"log"
	"netflow-engine/analyzer"
	"netflow-engine/internal/types"
	"netflow-engine/mitigation"
	"netflow-engine/notification"
	"netflow-engine/storage"
	"sync"
	"sync/atomic"
	"time"
)

// AttackThresholds defines configurable thresholds for detection
type AttackThresholds struct {
	UDPFloodPPS         uint64
	SYNFloodPPS         uint64
	DNSAmplificationPPS uint64
	NTPAmplificationPPS uint64
	ICMPFloodPPS        uint64
}

// DefaultThresholds returns default values
func DefaultThresholds() AttackThresholds {
	return AttackThresholds{
		UDPFloodPPS:         500000,
		SYNFloodPPS:         200000,
		DNSAmplificationPPS: 100000,
		NTPAmplificationPPS: 50000,
		ICMPFloodPPS:        100000,
	}
}

// DetectionEngine handles attack detection
type DetectionEngine struct {
	analyzer          *analyzer.Analyzer
	attacks           []types.AttackEvent
	mu                sync.RWMutex
	lastStats         map[uint32]types.TrafficStats
	stopChan          chan struct{}
	thresholds        AttackThresholds
	redisStore        *storage.RedisStore
	mitigationManager *mitigation.Manager
	notifier          notification.Notifier
	isDetecting       atomic.Bool // Flag to prevent concurrent detection runs
}

// NewDetectionEngine creates a new detection engine
func NewDetectionEngine(a *analyzer.Analyzer, redisStore *storage.RedisStore, mitigationManager *mitigation.Manager, notifier notification.Notifier) *DetectionEngine {
	return &DetectionEngine{
		analyzer:          a,
		attacks:           make([]types.AttackEvent, 0),
		lastStats:         make(map[uint32]types.TrafficStats),
		stopChan:          make(chan struct{}),
		thresholds:        DefaultThresholds(),
		redisStore:        redisStore,
		mitigationManager: mitigationManager,
		notifier:          notifier,
	}
}

// Start begins the periodic detection loop
func (d *DetectionEngine) Start() {
	ticker := time.NewTicker(1 * time.Second)
	go func() {
		for {
			select {
			case <-ticker.C:
				d.detect()
			case <-d.stopChan:
				ticker.Stop()
				return
			}
		}
	}()
}

// Stop stops the detection loop
func (d *DetectionEngine) Stop() {
	close(d.stopChan)
}

// detect runs the detection logic using Zero-Allocation Iterator
func (d *DetectionEngine) detect() {
	// Prevent concurrent runs if previous run is still processing
	if !d.isDetecting.CompareAndSwap(false, true) {
		log.Println("[DETECTOR] Warning: Previous detection cycle still running, skipping this tick.")
		return
	}
	defer d.isDetecting.Store(false)

	// Optimization: Do NOT call GetStats() which allocates a huge slice.
	// Instead, use WalkStats with a callback.
	
	now := time.Now().Unix()
	newLastStats := make(map[uint32]types.TrafficStats)
	
	// Local buffer for detected attacks to process outside the lock
	var detectedAttacks []types.AttackEvent
	var muAttacks sync.Mutex // Mutex for detectedAttacks slice

	d.analyzer.WalkStats(func(stat *types.TrafficStats) {
		// This callback runs under a Read Lock. Keep it fast.
		firstOctet := byte(stat.SrcIP >> 24)
		if stat.SrcIP == 0 || firstOctet == 0 || firstOctet == 127 || firstOctet >= 224 {
			return
		}
		
		d.mu.RLock() // Need lock for lastStats map access
		last, ok := d.lastStats[stat.SrcIP]
		d.mu.RUnlock()

		var pps, bps, udpPPS, synPPS, dnsPPS, ntpPPS, icmpPPS uint64

		if ok {
			pps = calculateDelta(stat.PPS, last.PPS)
			bps = calculateDelta(stat.BPS, last.BPS)
			udpPPS = calculateDelta(stat.UDPPackets, last.UDPPackets)
			synPPS = calculateDelta(stat.SYNPackets, last.SYNPackets)
			dnsPPS = calculateDelta(stat.DNSPackets, last.DNSPackets)
			ntpPPS = calculateDelta(stat.NTPPackets, last.NTPPackets)
			icmpPPS = calculateDelta(stat.ICMPPackets, last.ICMPPackets)
		} else {
			pps = 0
		}

		var attackType string
		var isAttack bool

		// Check Thresholds
		if udpPPS > d.thresholds.UDPFloodPPS {
			attackType = "UDP Flood"
			isAttack = true
		} else if synPPS > d.thresholds.SYNFloodPPS {
			attackType = "TCP SYN Flood"
			isAttack = true
		} else if dnsPPS > d.thresholds.DNSAmplificationPPS {
			attackType = "DNS Amplification"
			isAttack = true
		} else if ntpPPS > d.thresholds.NTPAmplificationPPS {
			attackType = "NTP Amplification"
			isAttack = true
		} else if icmpPPS > d.thresholds.ICMPFloodPPS {
			attackType = "ICMP Flood"
			isAttack = true
		}

		if isAttack {
			event := types.AttackEvent{
				IP:         stat.SrcIP,
				AttackType: attackType,
				PPS:        pps,
				BPS:        bps,
				Timestamp:  now,
				Details: map[string]interface{}{
					"udp_pps":      udpPPS,
					"syn_pps":      synPPS,
					"dns_pps":      dnsPPS,
					"ntp_pps":      ntpPPS,
					"icmp_pps":     icmpPPS,
					"flow_version": stat.FlowVersion,
				},
			}
			muAttacks.Lock()
			detectedAttacks = append(detectedAttacks, event)
			muAttacks.Unlock()
		}

		// Store for next iteration
		// Note: This is still allocating a map entry. 
		// For further optimization, we could store 'LastSeen' logic in Analyzer struct itself.
		newLastStats[stat.SrcIP] = *stat
	})

	// Process detected attacks (IO operations outside the lock)
	if len(detectedAttacks) > 0 {
		d.mu.Lock()
		d.attacks = append(d.attacks, detectedAttacks...)
		// Prune old attacks
		if len(d.attacks) > 1000 {
			d.attacks = d.attacks[len(d.attacks)-1000:]
		}
		d.mu.Unlock()

		for _, event := range detectedAttacks {
			// Log
			log.Printf("[DETECTOR] Detected %s from IP %d (PPS: %d)", event.AttackType, event.IP, event.PPS)
			
			// Persist to Redis (Async)
			if d.redisStore != nil {
				d.redisStore.SaveAttackEventAsync(event)
			}

			// Trigger Mitigation (Async)
			if d.mitigationManager != nil {
				d.mitigationManager.BlockIP(event.IP)
			}

			// Send Alert (Async)
			if d.notifier != nil {
				d.notifier.SendAttackAlert(event)
			}
		}
	}

	// Update lastStats map
	d.mu.Lock()
	d.lastStats = newLastStats
	d.mu.Unlock()
}

// calculateDelta handles potential counter wrapping or resets safely
func calculateDelta(current, last uint64) uint64 {
	if current >= last {
		return current - last
	}
	return current // Counter reset or overflow
}

// GetAttacks returns detected attacks
// Priority: Redis > Memory
func (d *DetectionEngine) GetAttacks() []types.AttackEvent {
	// Try to get from Redis first if available
	if d.redisStore != nil {
		attacks, err := d.redisStore.GetRecentAttacks(100) // Default limit
		if err == nil {
			return attacks
		}
		log.Printf("Failed to get attacks from Redis, falling back to memory: %v", err)
	}

	d.mu.RLock()
	defer d.mu.RUnlock()

	result := make([]types.AttackEvent, len(d.attacks))
	copy(result, d.attacks)
	return result
}
