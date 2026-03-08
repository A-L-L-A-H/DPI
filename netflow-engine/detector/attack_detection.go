package detector

import (
	"netflow-engine/analyzer"
	"netflow-engine/internal/types"
	"sync"
	"time"
)

// DetectionEngine handles attack detection
type DetectionEngine struct {
	analyzer      *analyzer.Analyzer
	attacks       []types.AttackEvent
	mu            sync.RWMutex
	lastStats     map[uint32]types.TrafficStats
	stopChan      chan struct{}
	ppsThreshold  uint64
}

// NewDetectionEngine creates a new detection engine
func NewDetectionEngine(a *analyzer.Analyzer) *DetectionEngine {
	return &DetectionEngine{
		analyzer:     a,
		attacks:      make([]types.AttackEvent, 0),
		lastStats:    make(map[uint32]types.TrafficStats),
		stopChan:     make(chan struct{}),
		ppsThreshold: 1000000, // Example threshold from blueprint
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

// detect runs the detection logic
func (d *DetectionEngine) detect() {
	currentStats := d.analyzer.GetStats()
	
	d.mu.Lock()
	defer d.mu.Unlock()

	now := time.Now().Unix()
	newLastStats := make(map[uint32]types.TrafficStats)

	for _, stat := range currentStats {
		// Calculate deltas
		last, ok := d.lastStats[stat.SrcIP]
		
		var currentPPS uint64
		if ok {
			if stat.PPS >= last.PPS {
				currentPPS = stat.PPS - last.PPS
			} else {
				// Handle potential overflow/reset if necessary, though uint64 is large
				currentPPS = stat.PPS
			}
		} else {
			// First time seeing this IP, assume all packets arrived recently or start from 0?
			// For safety, let's treat it as 0 rate or just current total if reasonable.
			// If we treat total as rate, we might spike on startup.
			// Let's assume rate is 0 for the very first interval to avoid false positives on restart.
			currentPPS = 0
		}

		// Check Threshold
		if currentPPS > d.ppsThreshold {
			// Check if we already have an active attack for this IP to avoid flooding events?
			// Blueprint says "Then trigger attack event."
			// We'll just append detection for now.
			
			event := types.AttackEvent{
				IP:         stat.SrcIP,
				AttackType: "High PPS / Possible Flood",
				PPS:        currentPPS,
				Timestamp:  now,
			}
			d.attacks = append(d.attacks, event)
		}

		// Update last stats for next run
		newLastStats[stat.SrcIP] = stat
	}

	d.lastStats = newLastStats
	
	// Optional: Prune old attacks to save memory
	if len(d.attacks) > 1000 {
		d.attacks = d.attacks[len(d.attacks)-1000:]
	}
}

// GetAttacks returns detected attacks
func (d *DetectionEngine) GetAttacks() []types.AttackEvent {
	d.mu.RLock()
	defer d.mu.RUnlock()
	
	// Return a copy
	result := make([]types.AttackEvent, len(d.attacks))
	copy(result, d.attacks)
	return result
}
