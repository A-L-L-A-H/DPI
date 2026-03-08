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

type DetectionTuning struct {
	MinPPSForDecision  uint64
	BaselineAlpha      float64
	BaselineMultiplier float64
	ScoreToTrigger     uint8
	CleanCyclesToRecover int
	AlertCooldown      time.Duration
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

func DefaultTuning() DetectionTuning {
	return DetectionTuning{
		MinPPSForDecision:   10000,
		BaselineAlpha:       0.2,
		BaselineMultiplier:  2.5,
		ScoreToTrigger:      2,
		CleanCyclesToRecover: 3,
		AlertCooldown:       30 * time.Second,
	}
}

type attackState struct {
	Active     bool
	LastType   string
	LastAlert  int64
	CleanStreak int
}

// DetectionEngine handles attack detection
type DetectionEngine struct {
	analyzer          *analyzer.Analyzer
	attacks           []types.AttackEvent
	mu                sync.RWMutex
	lastStats         map[uint32]types.TrafficStats
	baselinePPS       map[uint32]float64
	baselineBPS       map[uint32]float64
	attackStates      map[uint32]*attackState
	stopChan          chan struct{}
	thresholds        AttackThresholds
	tuning            DetectionTuning
	redisStore        *storage.RedisStore
	mitigationManager *mitigation.Manager
	notifier          notification.Notifier
	isDetecting       atomic.Bool // Flag to prevent concurrent detection runs
	detectCycles      uint64
	skippedCycles     uint64
	lastDetectUnix    int64
	lastDetectDurNs   int64
}

// NewDetectionEngine creates a new detection engine
func NewDetectionEngine(a *analyzer.Analyzer, redisStore *storage.RedisStore, mitigationManager *mitigation.Manager, notifier notification.Notifier) *DetectionEngine {
	return &DetectionEngine{
		analyzer:          a,
		attacks:           make([]types.AttackEvent, 0),
		lastStats:         make(map[uint32]types.TrafficStats),
		baselinePPS:       make(map[uint32]float64),
		baselineBPS:       make(map[uint32]float64),
		attackStates:      make(map[uint32]*attackState),
		stopChan:          make(chan struct{}),
		thresholds:        DefaultThresholds(),
		tuning:            DefaultTuning(),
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
	start := time.Now()
	if !d.isDetecting.CompareAndSwap(false, true) {
		atomic.AddUint64(&d.skippedCycles, 1)
		log.Println("[DETECTOR] Warning: Previous detection cycle still running, skipping this tick.")
		return
	}
	defer d.isDetecting.Store(false)
	atomic.AddUint64(&d.detectCycles, 1)
	atomic.StoreInt64(&d.lastDetectUnix, start.Unix())
	defer atomic.StoreInt64(&d.lastDetectDurNs, time.Since(start).Nanoseconds())
	now := time.Now().Unix()
	newLastStats := make(map[uint32]types.TrafficStats)
	newBaselinePPS := make(map[uint32]float64)
	newBaselineBPS := make(map[uint32]float64)
	detectedAttacks := make([]types.AttackEvent, 0)
	detectedIPs := make(map[uint32]struct{})
	d.mu.RLock()
	lastStatsSnapshot := d.lastStats
	baselinePPSSnapshot := d.baselinePPS
	baselineBPSSnapshot := d.baselineBPS
	d.mu.RUnlock()

	d.analyzer.WalkStats(func(stat *types.TrafficStats) {
		firstOctet := byte(stat.SrcIP >> 24)
		if stat.SrcIP == 0 || firstOctet == 0 || firstOctet == 127 || firstOctet >= 224 {
			return
		}

		last, ok := lastStatsSnapshot[stat.SrcIP]
		basePPS := baselinePPSSnapshot[stat.SrcIP]
		baseBPS := baselineBPSSnapshot[stat.SrcIP]

		var pps, bps, udpPPS, synPPS, dnsPPS, ntpPPS, icmpPPS uint64
		if ok {
			pps = calculateDelta(stat.PPS, last.PPS)
			bps = calculateDelta(stat.BPS, last.BPS)
			udpPPS = calculateDelta(stat.UDPPackets, last.UDPPackets)
			synPPS = calculateDelta(stat.SYNPackets, last.SYNPackets)
			dnsPPS = calculateDelta(stat.DNSPackets, last.DNSPackets)
			ntpPPS = calculateDelta(stat.NTPPackets, last.NTPPackets)
			icmpPPS = calculateDelta(stat.ICMPPackets, last.ICMPPackets)
		}

		if basePPS == 0 {
			basePPS = float64(pps)
		}
		if baseBPS == 0 {
			baseBPS = float64(bps)
		}

		score := 0
		attackType := ""
		if udpPPS > d.thresholds.UDPFloodPPS {
			attackType = "UDP Flood"
			score += 2
		} else if synPPS > d.thresholds.SYNFloodPPS {
			attackType = "TCP SYN Flood"
			score += 2
		} else if dnsPPS > d.thresholds.DNSAmplificationPPS {
			attackType = "DNS Amplification"
			score += 2
		} else if ntpPPS > d.thresholds.NTPAmplificationPPS {
			attackType = "NTP Amplification"
			score += 2
		} else if icmpPPS > d.thresholds.ICMPFloodPPS {
			attackType = "ICMP Flood"
			score += 2
		}

		if basePPS > 0 && float64(pps) > basePPS*d.tuning.BaselineMultiplier {
			score++
		}
		if baseBPS > 0 && float64(bps) > baseBPS*d.tuning.BaselineMultiplier {
			score++
		}

		isAttack := pps >= d.tuning.MinPPSForDecision && uint8(score) >= d.tuning.ScoreToTrigger
		if isAttack {
			severity := severityFromTraffic(pps, bps)
			confidence := score * 20
			if confidence > 100 {
				confidence = 100
			}
			detectedAttacks = append(detectedAttacks, types.AttackEvent{
				IP:         stat.SrcIP,
				AttackType: attackType,
				PPS:        pps,
				BPS:        bps,
				Timestamp:  now,
				Details: map[string]interface{}{
					"udp_pps":        udpPPS,
					"syn_pps":        synPPS,
					"dns_pps":        dnsPPS,
					"ntp_pps":        ntpPPS,
					"icmp_pps":       icmpPPS,
					"flow_version":   stat.FlowVersion,
					"exporter_vendor": stat.ExporterVendor,
					"exporter_domain_id": stat.ExporterDomainID,
					"severity":       severity,
					"confidence":     confidence,
					"baseline_pps":   uint64(basePPS),
					"baseline_bps":   uint64(baseBPS),
					"baseline_ratio": float64(pps) / (basePPS + 1),
				},
			})
			detectedIPs[stat.SrcIP] = struct{}{}
		}

		alpha := d.tuning.BaselineAlpha
		newBasePPS := (1-alpha)*basePPS + alpha*float64(pps)
		newBaseBPS := (1-alpha)*baseBPS + alpha*float64(bps)
		newBaselinePPS[stat.SrcIP] = newBasePPS
		newBaselineBPS[stat.SrcIP] = newBaseBPS
		newLastStats[stat.SrcIP] = *stat
	})

	publishEvents := make([]types.AttackEvent, 0, len(detectedAttacks))
	for _, event := range detectedAttacks {
		shouldPublish := false
		d.mu.Lock()
		state, exists := d.attackStates[event.IP]
		if !exists {
			state = &attackState{}
			d.attackStates[event.IP] = state
		}
		if !state.Active {
			state.Active = true
			state.CleanStreak = 0
			shouldPublish = true
		}
		if now-state.LastAlert >= int64(d.tuning.AlertCooldown.Seconds()) {
			shouldPublish = true
		}
		if shouldPublish {
			state.LastAlert = now
		}
		state.LastType = event.AttackType
		d.mu.Unlock()
		if shouldPublish {
			publishEvents = append(publishEvents, event)
		}
	}

	d.mu.Lock()
	for ip, st := range d.attackStates {
		if _, detected := detectedIPs[ip]; detected {
			st.CleanStreak = 0
			continue
		}
		if st.Active {
			st.CleanStreak++
			if st.CleanStreak >= d.tuning.CleanCyclesToRecover {
				st.Active = false
				st.CleanStreak = 0
			}
		}
	}
	if len(publishEvents) > 0 {
		d.attacks = append(d.attacks, publishEvents...)
		if len(d.attacks) > 1000 {
			d.attacks = d.attacks[len(d.attacks)-1000:]
		}
	}
	d.baselinePPS = newBaselinePPS
	d.baselineBPS = newBaselineBPS
	d.lastStats = newLastStats
	d.mu.Unlock()

	for _, event := range publishEvents {
		log.Printf("[DETECTOR] Detected %s from IP %d (PPS: %d)", event.AttackType, event.IP, event.PPS)
		if d.redisStore != nil {
			d.redisStore.SaveAttackEventAsync(event)
		}
		if d.mitigationManager != nil {
			d.mitigationManager.BlockIP(event.IP)
		}
		if d.notifier != nil {
			d.notifier.SendAttackAlert(event)
		}
	}
}

func severityFromTraffic(pps uint64, bps uint64) string {
	mbps := bps * 8 / 1024 / 1024
	switch {
	case pps >= 2000000 || mbps >= 10000:
		return "critical"
	case pps >= 500000 || mbps >= 3000:
		return "high"
	case pps >= 150000 || mbps >= 1000:
		return "medium"
	default:
		return "low"
	}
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

func (d *DetectionEngine) GetDiagnostics() map[string]interface{} {
	d.mu.RLock()
	attackStates := len(d.attackStates)
	bufferedAttacks := len(d.attacks)
	d.mu.RUnlock()
	return map[string]interface{}{
		"detect_cycles":            atomic.LoadUint64(&d.detectCycles),
		"skipped_cycles":           atomic.LoadUint64(&d.skippedCycles),
		"last_detect_unix":         atomic.LoadInt64(&d.lastDetectUnix),
		"last_detect_duration_ms":  atomic.LoadInt64(&d.lastDetectDurNs) / int64(time.Millisecond),
		"active_attack_states":     attackStates,
		"buffered_attacks_in_mem":  bufferedAttacks,
	}
}
