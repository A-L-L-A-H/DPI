package detector

import (
	"log"
	"netflow-engine/analyzer"
	"netflow-engine/internal/types"
	"netflow-engine/storage"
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
	redisStore    *storage.RedisStore // Add Redis Store
}

// NewDetectionEngine creates a new detection engine
func NewDetectionEngine(a *analyzer.Analyzer, redisStore *storage.RedisStore) *DetectionEngine {
	return &DetectionEngine{
		analyzer:     a,
		attacks:      make([]types.AttackEvent, 0),
		lastStats:    make(map[uint32]types.TrafficStats),
		stopChan:     make(chan struct{}),
		ppsThreshold: 1000000,
		redisStore:   redisStore,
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
				currentPPS = stat.PPS
			}
		} else {
			currentPPS = 0
		}

		// Check Threshold
		if currentPPS > d.ppsThreshold {
			event := types.AttackEvent{
				IP:         stat.SrcIP,
				AttackType: "High PPS / Possible Flood",
				PPS:        currentPPS,
				Timestamp:  now,
			}
			
			// Store in memory
			d.attacks = append(d.attacks, event)
			
			// Persist to Redis if available
			if d.redisStore != nil {
				go func(evt types.AttackEvent) {
					if err := d.redisStore.SaveAttackEvent(evt); err != nil {
						log.Printf("Failed to save attack to Redis: %v", err)
					}
				}(event)
			}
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
