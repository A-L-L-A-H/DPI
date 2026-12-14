package detector

import (
	"fmt"
	"log"
	"math"
	"netflow-engine/analyzer"
	"netflow-engine/internal/types"
	"netflow-engine/internal/utils"
	"netflow-engine/mitigation"
	"netflow-engine/notification"
	"netflow-engine/storage"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// AttackThresholds defines configurable thresholds for detection
type AttackThresholds struct {
	UDPFloodPPS               uint64
	TCPFloodPPS               uint64
	SYNFloodPPS               uint64
	RSTFloodPPS               uint64
	ACKFloodPPS               uint64
	FINFloodPPS               uint64
	DNSAmplificationPPS       uint64
	NTPAmplificationPPS       uint64
	SSDPAmplificationPPS      uint64
	SNMPAmplificationPPS      uint64
	MemcachedAmplificationPPS uint64
	ChargenAmplificationPPS   uint64
	ICMPFloodPPS              uint64
	HTTPFloodPPS              uint64
	SmallPacketFloodPPS       uint64
}

type DetectionTuning struct {
	MinPPSForDecision     uint64
	BaselineAlpha         float64
	BaselineMultiplier    float64
	BurstPPSMultiplier    float64
	BurstBPSMultiplier    float64
	ReflectionRatioMin    float64
	TCPSynRatioMax        float64
	MultiVectorSignals    uint8
	MinSamplesBeforeEval  int
	MinAttackStreak       int
	HighVolumeBaselinePPS uint64
	ScoreToTrigger        uint8
	CleanCyclesToRecover  int
	AlertCooldown         time.Duration
}

// DefaultThresholds returns default values
func DefaultThresholds() AttackThresholds {
	return AttackThresholds{
		UDPFloodPPS:               500000,
		TCPFloodPPS:               300000,
		SYNFloodPPS:               200000,
		RSTFloodPPS:               100000,
		ACKFloodPPS:               200000,
		FINFloodPPS:               100000,
		DNSAmplificationPPS:       100000,
		NTPAmplificationPPS:       50000,
		SSDPAmplificationPPS:      50000,
		SNMPAmplificationPPS:      50000,
		MemcachedAmplificationPPS: 50000,
		ChargenAmplificationPPS:   50000,
		ICMPFloodPPS:              100000,
		HTTPFloodPPS:              50000,
		SmallPacketFloodPPS:       300000,
	}
}

func DefaultTuning() DetectionTuning {
	return DetectionTuning{
		MinPPSForDecision:     10000,
		BaselineAlpha:         0.2,
		BaselineMultiplier:    2.5,
		BurstPPSMultiplier:    4.0,
		BurstBPSMultiplier:    4.0,
		ReflectionRatioMin:    0.6,
		TCPSynRatioMax:        0.35,
		MultiVectorSignals:    2,
		MinSamplesBeforeEval:  3,
		MinAttackStreak:       2,
		HighVolumeBaselinePPS: 250000,
		ScoreToTrigger:        2,
		CleanCyclesToRecover:  3,
		AlertCooldown:         30 * time.Second,
	}
}

type attackState struct {
	Active       bool
	LastType     string
	LastAlert    int64
	CleanStreak  int
	AttackStreak int
}

// DetectionEngine handles attack detection
type DetectionEngine struct {
	analyzer     *analyzer.Analyzer
	attacks      []types.AttackEvent
	mu           sync.RWMutex
	lastStats    map[uint32]types.TrafficStats
	baselinePPS  map[uint32]float64
	baselineBPS  map[uint32]float64
	sampleCounts map[uint32]int

	dstLastStats    map[uint32]types.TrafficStats
	dstBaselinePPS  map[uint32]float64
	dstBaselineBPS  map[uint32]float64
	dstSampleCounts map[uint32]int

	profileHits       map[string]uint64
	attackStates      map[uint32]*attackState
	dstAttackStates   map[uint32]*attackState // Separate states for destination-based detection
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
		sampleCounts:      make(map[uint32]int),
		dstLastStats:      make(map[uint32]types.TrafficStats),
		dstBaselinePPS:    make(map[uint32]float64),
		dstBaselineBPS:    make(map[uint32]float64),
		dstSampleCounts:   make(map[uint32]int),
		profileHits:       make(map[string]uint64),
		attackStates:      make(map[uint32]*attackState),
		dstAttackStates:   make(map[uint32]*attackState),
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

// detect runs the detection logic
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
	defer func() {
		atomic.StoreInt64(&d.lastDetectDurNs, time.Since(start).Nanoseconds())
	}()
	now := time.Now().Unix()

	// Optimization: We work on the maps in-place.
	// To avoid memory growth, we will periodically clear entries that haven't been seen in WalkStats.
	// We don't clear them every tick because we need the history (baseline/last stats).

	// Health check: Alert if we've skipped too many cycles
	skipped := atomic.LoadUint64(&d.skippedCycles)
	if skipped > 0 && skipped%10 == 0 {
		if d.notifier != nil {
			d.notifier.SendSystemAlert("Detector Degraded", fmt.Sprintf("Detector has skipped %d cycles due to backpressure.", skipped))
		}
	}

	detectedAttacks := make([]types.AttackEvent, 0)
	detectedIPs := make(map[uint32]struct{})

	d.analyzer.WalkStats(func(stat *types.TrafficStats) {
		firstOctet := byte(stat.SrcIP >> 24)
		if stat.SrcIP == 0 || firstOctet == 0 || firstOctet == 127 || firstOctet >= 224 {
			return
		}

		d.mu.RLock()
		last, ok := d.lastStats[stat.SrcIP]
		basePPS := d.baselinePPS[stat.SrcIP]
		baseBPS := d.baselineBPS[stat.SrcIP]
		samples := d.sampleCounts[stat.SrcIP]
		d.mu.RUnlock()

		if !ok {
			samples = 0
		}

		event, isAttack, newBasePPS, newBaseBPS := d.evaluateAttack(stat, last, ok, basePPS, baseBPS, samples, now)

		if isAttack {
			detectedAttacks = append(detectedAttacks, event)
			detectedIPs[stat.SrcIP] = struct{}{}
		}

		d.mu.Lock()
		d.baselinePPS[stat.SrcIP] = newBasePPS
		d.baselineBPS[stat.SrcIP] = newBaseBPS
		d.lastStats[stat.SrcIP] = *stat
		d.sampleCounts[stat.SrcIP] = samples + 1
		d.mu.Unlock()
	})

	detectedDstAttacks := make([]types.AttackEvent, 0)
	detectedDstIPs := make(map[uint32]struct{})

	d.analyzer.WalkDstStats(func(stat *types.TrafficStats) {
		firstOctet := byte(stat.SrcIP >> 24) // DstIP is stored in SrcIP field for uniformity in dStats
		if stat.SrcIP == 0 || firstOctet == 0 || firstOctet == 127 || firstOctet >= 224 {
			return
		}

		d.mu.RLock()
		last, ok := d.dstLastStats[stat.SrcIP]
		basePPS := d.dstBaselinePPS[stat.SrcIP]
		baseBPS := d.dstBaselineBPS[stat.SrcIP]
		samples := d.dstSampleCounts[stat.SrcIP]
		d.mu.RUnlock()

		if !ok {
			samples = 0
		}

		event, isAttack, newBasePPS, newBaseBPS := d.evaluateAttack(stat, last, ok, basePPS, baseBPS, samples, now)

		if isAttack {
			// For destination detection, IP is the target
			event.TargetIP = utils.IntToIP(stat.SrcIP)
			event.SourceIP = "" // Clear source IP as this is volumetric toward the destination
			detectedDstAttacks = append(detectedDstAttacks, event)
			detectedDstIPs[stat.SrcIP] = struct{}{}
		}

		d.mu.Lock()
		d.dstBaselinePPS[stat.SrcIP] = newBasePPS
		d.dstBaselineBPS[stat.SrcIP] = newBaseBPS
		d.dstLastStats[stat.SrcIP] = *stat
		d.dstSampleCounts[stat.SrcIP] = samples + 1
		d.mu.Unlock()
	})

	publishEvents := d.processAttackStates(detectedAttacks, detectedIPs, d.attackStates, now)
	publishEvents = append(publishEvents, d.processAttackStates(detectedDstAttacks, detectedDstIPs, d.dstAttackStates, now)...)

	// Periodically cleanup detector maps (e.g., every 60 cycles)
	if atomic.LoadUint64(&d.detectCycles)%60 == 0 {
		d.cleanupDetectorMaps()
	}

	for _, event := range publishEvents {
		log.Printf("[DETECTOR] Detected %s from IP %s (PPS: %d)", event.AttackType, event.SourceIP, event.PPS)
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

func (d *DetectionEngine) evaluateAttack(stat *types.TrafficStats, last types.TrafficStats, hasLast bool, basePPS, baseBPS float64, samples int, now int64) (types.AttackEvent, bool, float64, float64) {
	var pps, bps, udpPPS, tcpPPS, synPPS, dnsPPS, ntpPPS, icmpPPS uint64
	var rstPPS, ackPPS, finPPS, httpPPS, ssdpPPS, snmpPPS, memcachedPPS, chargenPPS, smallPPS uint64

	if hasLast {
		pps = calculateDelta(stat.PPS, last.PPS)
		bps = calculateDelta(stat.BPS, last.BPS)
		udpPPS = calculateDelta(stat.UDPPackets, last.UDPPackets)
		tcpPPS = calculateDelta(stat.TCPPackets, last.TCPPackets)
		synPPS = calculateDelta(stat.SYNPackets, last.SYNPackets)
		rstPPS = calculateDelta(stat.RSTPackets, last.RSTPackets)
		ackPPS = calculateDelta(stat.ACKPackets, last.ACKPackets)
		finPPS = calculateDelta(stat.FINPackets, last.FINPackets)
		dnsPPS = calculateDelta(stat.DNSPackets, last.DNSPackets)
		ntpPPS = calculateDelta(stat.NTPPackets, last.NTPPackets)
		ssdpPPS = calculateDelta(stat.SSDPPackets, last.SSDPPackets)
		snmpPPS = calculateDelta(stat.SNMPPackets, last.SNMPPackets)
		memcachedPPS = calculateDelta(stat.MemcachedPkts, last.MemcachedPkts)
		chargenPPS = calculateDelta(stat.ChargenPkts, last.ChargenPkts)
		httpPPS = calculateDelta(stat.HTTPPackets, last.HTTPPackets)
		smallPPS = calculateDelta(stat.SmallPackets, last.SmallPackets)
		icmpPPS = calculateDelta(stat.ICMPPackets, last.ICMPPackets)
	}

	if basePPS == 0 {
		basePPS = float64(pps)
	}
	if baseBPS == 0 {
		baseBPS = float64(bps)
	}

	effThresholds, effScoreToTrigger, profileName := d.selectProfile(stat, basePPS)
	d.mu.Lock()
	d.profileHits[profileName]++
	d.mu.Unlock()

	score := 0
	attackType := ""
	matchedPatterns := make([]string, 0, 6)
	protocolSignals := 0
	synRatio := 0.0
	if tcpPPS > 0 {
		synRatio = float64(synPPS) / float64(tcpPPS)
	}
	reflectionRatio := 0.0
	if udpPPS > 0 {
		reflectionRatio = float64(dnsPPS+ntpPPS) / float64(udpPPS)
	}

	// 1. Threshold checks
	if udpPPS > effThresholds.UDPFloodPPS {
		score += 2
		protocolSignals++
		matchedPatterns = append(matchedPatterns, "udp_flood")
		attackType = "UDP Flood"
	}
	if synPPS > effThresholds.SYNFloodPPS {
		score += 2
		protocolSignals++
		matchedPatterns = append(matchedPatterns, "tcp_syn_flood")
		if attackType == "" {
			attackType = "TCP SYN Flood"
		}
	}
	if rstPPS > effThresholds.RSTFloodPPS {
		score += 2
		protocolSignals++
		matchedPatterns = append(matchedPatterns, "tcp_rst_flood")
		if attackType == "" {
			attackType = "TCP RST Flood"
		}
	}
	if ackPPS > effThresholds.ACKFloodPPS {
		score += 2
		protocolSignals++
		matchedPatterns = append(matchedPatterns, "tcp_ack_flood")
		if attackType == "" {
			attackType = "TCP ACK Flood"
		}
	}
	if finPPS > effThresholds.FINFloodPPS {
		score += 2
		protocolSignals++
		matchedPatterns = append(matchedPatterns, "tcp_fin_flood")
		if attackType == "" {
			attackType = "TCP FIN Flood"
		}
	}
	if httpPPS > effThresholds.HTTPFloodPPS {
		score += 2
		protocolSignals++
		matchedPatterns = append(matchedPatterns, "http_flood")
		if attackType == "" {
			attackType = "HTTP/HTTPS Flood"
		}
	}
	if tcpPPS > effThresholds.TCPFloodPPS && synRatio <= d.tuning.TCPSynRatioMax {
		score += 2
		protocolSignals++
		matchedPatterns = append(matchedPatterns, "tcp_flood_low_syn_ratio")
		if attackType == "" && ackPPS <= effThresholds.ACKFloodPPS && rstPPS <= effThresholds.RSTFloodPPS {
			attackType = "TCP Flood"
		}
	}
	if dnsPPS > effThresholds.DNSAmplificationPPS {
		score += 2
		protocolSignals++
		matchedPatterns = append(matchedPatterns, "dns_amplification")
		if attackType == "" {
			attackType = "DNS Amplification"
		}
	}
	if ntpPPS > effThresholds.NTPAmplificationPPS {
		score += 2
		protocolSignals++
		matchedPatterns = append(matchedPatterns, "ntp_amplification")
		if attackType == "" {
			attackType = "NTP Amplification"
		}
	}
	if ssdpPPS > effThresholds.SSDPAmplificationPPS {
		score += 2
		protocolSignals++
		matchedPatterns = append(matchedPatterns, "ssdp_amplification")
		if attackType == "" {
			attackType = "SSDP Amplification"
		}
	}
	if snmpPPS > effThresholds.SNMPAmplificationPPS {
		score += 2
		protocolSignals++
		matchedPatterns = append(matchedPatterns, "snmp_amplification")
		if attackType == "" {
			attackType = "SNMP Amplification"
		}
	}
	if memcachedPPS > effThresholds.MemcachedAmplificationPPS {
		score += 2
		protocolSignals++
		matchedPatterns = append(matchedPatterns, "memcached_amplification")
		if attackType == "" {
			attackType = "Memcached Amplification"
		}
	}
	if chargenPPS > effThresholds.ChargenAmplificationPPS {
		score += 2
		protocolSignals++
		matchedPatterns = append(matchedPatterns, "chargen_amplification")
		if attackType == "" {
			attackType = "Chargen Amplification"
		}
	}
	if icmpPPS > effThresholds.ICMPFloodPPS {
		score += 2
		protocolSignals++
		matchedPatterns = append(matchedPatterns, "icmp_flood")
		if attackType == "" {
			attackType = "ICMP Flood"
		}
	}
	if smallPPS > effThresholds.SmallPacketFloodPPS {
		score += 1
		matchedPatterns = append(matchedPatterns, "small_packet_flood")
	}
	if udpPPS >= effThresholds.UDPFloodPPS/2 && reflectionRatio >= d.tuning.ReflectionRatioMin {
		score += 2
		matchedPatterns = append(matchedPatterns, "udp_reflection_ratio")
		if attackType == "" || attackType == "UDP Flood" {
			attackType = "UDP Reflection/Amplification"
		}
	}
	if uint8(protocolSignals) >= d.tuning.MultiVectorSignals {
		score += 2
		matchedPatterns = append(matchedPatterns, "multi_vector")
		attackType = "Multi-Vector DDoS"
	}

	// 2. Anomaly checks
	if basePPS > 0 && float64(pps) > basePPS*d.tuning.BaselineMultiplier {
		score++
		matchedPatterns = append(matchedPatterns, "baseline_pps_anomaly")
	}
	if baseBPS > 0 && float64(bps) > baseBPS*d.tuning.BaselineMultiplier {
		score++
		matchedPatterns = append(matchedPatterns, "baseline_bps_anomaly")
	}
	if basePPS > 0 && baseBPS > 0 &&
		float64(pps) > basePPS*d.tuning.BurstPPSMultiplier &&
		float64(bps) > baseBPS*d.tuning.BurstBPSMultiplier {
		score += 2
		matchedPatterns = append(matchedPatterns, "volumetric_burst")
		if attackType == "" {
			attackType = "Volumetric Burst"
		}
	}

	if attackType == "" && len(matchedPatterns) > 0 {
		attackType = "Traffic Anomaly"
	}

	warmupReady := (samples + 1) >= d.tuning.MinSamplesBeforeEval
	isAttack := warmupReady && pps >= d.tuning.MinPPSForDecision && uint8(score) >= effScoreToTrigger

	var event types.AttackEvent
	if isAttack {
		severity := severityFromTraffic(pps, bps)
		ppsRatio := ratioAgainstBaseline(pps, basePPS)
		bpsRatio := ratioAgainstBaseline(bps, baseBPS)
		confidence := computeConfidence(score, len(matchedPatterns), protocolSignals, ppsRatio, bpsRatio)
		event = types.AttackEvent{
			IP:         stat.SrcIP,
			SourceIP:   utils.IntToIP(stat.SrcIP),
			AttackType: attackType,
			PPS:        pps,
			BPS:        bps,
			Timestamp:  now,
			Details: map[string]interface{}{
				"udp_pps":            udpPPS,
				"tcp_pps":            tcpPPS,
				"syn_pps":            synPPS,
				"rst_pps":            rstPPS,
				"ack_pps":            ackPPS,
				"fin_pps":            finPPS,
				"http_pps":           httpPPS,
				"dns_pps":            dnsPPS,
				"ntp_pps":            ntpPPS,
				"ssdp_pps":           ssdpPPS,
				"snmp_pps":           snmpPPS,
				"memcached_pps":      memcachedPPS,
				"chargen_pps":        chargenPPS,
				"icmp_pps":           icmpPPS,
				"small_pps":          smallPPS,
				"syn_ratio":          synRatio,
				"reflection_ratio":   reflectionRatio,
				"flow_version":       stat.FlowVersion,
				"exporter_vendor":    stat.ExporterVendor,
				"exporter_domain_id": stat.ExporterDomainID,
				"severity":           severity,
				"confidence":         confidence,
				"score":              score,
				"protocol_signals":   protocolSignals,
				"matched_patterns":   matchedPatterns,
				"profile_name":       profileName,
				"samples_seen":       samples + 1,
				"warmup_ready":       warmupReady,
				"score_required":     effScoreToTrigger,
				"baseline_pps":       uint64(basePPS),
				"baseline_bps":       uint64(baseBPS),
				"baseline_ratio":     float64(pps) / (basePPS + 1),
			},
		}
	}

	alpha := d.tuning.BaselineAlpha
	newBasePPS := (1-alpha)*basePPS + alpha*float64(pps)
	newBaseBPS := (1-alpha)*baseBPS + alpha*float64(bps)

	return event, isAttack, newBasePPS, newBaseBPS
}

func (d *DetectionEngine) processAttackStates(detectedAttacks []types.AttackEvent, detectedIPs map[uint32]struct{}, stateMap map[uint32]*attackState, now int64) []types.AttackEvent {
	d.mu.Lock()
	defer d.mu.Unlock()

	publishEvents := make([]types.AttackEvent, 0, len(detectedAttacks))
	for _, event := range detectedAttacks {
		shouldPublish := false
		state, exists := stateMap[event.IP]
		if !exists {
			state = &attackState{}
			stateMap[event.IP] = state
		}
		state.AttackStreak++
		if state.AttackStreak >= d.tuning.MinAttackStreak {
			if !state.Active {
				state.Active = true
				state.CleanStreak = 0
				shouldPublish = true
			}
			if now-state.LastAlert >= int64(d.tuning.AlertCooldown.Seconds()) {
				shouldPublish = true
			}
		}
		if shouldPublish {
			state.LastAlert = now
			publishEvents = append(publishEvents, event)
		}
		state.LastType = event.AttackType
	}

	for ip, st := range stateMap {
		if _, detected := detectedIPs[ip]; detected {
			st.CleanStreak = 0
			continue
		}
		st.AttackStreak = 0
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

	return publishEvents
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

func ratioAgainstBaseline(value uint64, baseline float64) float64 {
	if baseline <= 0 {
		return 1
	}
	return float64(value) / baseline
}

func computeConfidence(score int, matchedCount int, protocolSignals int, ppsRatio float64, bpsRatio float64) int {
	confidence := score*10 + matchedCount*6 + minInt(protocolSignals*8, 20)
	confidence += minInt(int(math.Max(0, (ppsRatio-1)*12)), 25)
	confidence += minInt(int(math.Max(0, (bpsRatio-1)*10)), 20)
	if confidence < 5 {
		confidence = 5
	}
	if confidence > 100 {
		confidence = 100
	}
	return confidence
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func (d *DetectionEngine) selectProfile(stat *types.TrafficStats, basePPS float64) (AttackThresholds, uint8, string) {
	profileName := "default"
	thresholds := d.thresholds
	scoreToTrigger := d.tuning.ScoreToTrigger

	if basePPS >= float64(d.tuning.HighVolumeBaselinePPS) {
		thresholds = scaleThresholds(thresholds, 1.35)
		scoreToTrigger++
		profileName = "high_volume"
	}

	vendor := strings.ToLower(strings.TrimSpace(stat.ExporterVendor))
	if strings.Contains(vendor, "mikrotik") {
		thresholds = scaleThresholds(thresholds, 1.15)
		scoreToTrigger++
		if profileName == "default" {
			profileName = "vendor_mikrotik"
		} else {
			profileName = profileName + "_vendor_mikrotik"
		}
	}

	if scoreToTrigger < d.tuning.ScoreToTrigger {
		scoreToTrigger = d.tuning.ScoreToTrigger
	}
	return thresholds, scoreToTrigger, profileName
}

func scaleThresholds(t AttackThresholds, factor float64) AttackThresholds {
	scale := func(v uint64) uint64 { return uint64(float64(v) * factor) }
	return AttackThresholds{
		UDPFloodPPS:               scale(t.UDPFloodPPS),
		TCPFloodPPS:               scale(t.TCPFloodPPS),
		SYNFloodPPS:               scale(t.SYNFloodPPS),
		RSTFloodPPS:               scale(t.RSTFloodPPS),
		ACKFloodPPS:               scale(t.ACKFloodPPS),
		FINFloodPPS:               scale(t.FINFloodPPS),
		DNSAmplificationPPS:       scale(t.DNSAmplificationPPS),
		NTPAmplificationPPS:       scale(t.NTPAmplificationPPS),
		SSDPAmplificationPPS:      scale(t.SSDPAmplificationPPS),
		SNMPAmplificationPPS:      scale(t.SNMPAmplificationPPS),
		MemcachedAmplificationPPS: scale(t.MemcachedAmplificationPPS),
		ChargenAmplificationPPS:   scale(t.ChargenAmplificationPPS),
		ICMPFloodPPS:              scale(t.ICMPFloodPPS),
		HTTPFloodPPS:              scale(t.HTTPFloodPPS),
		SmallPacketFloodPPS:       scale(t.SmallPacketFloodPPS),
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
	profileHits := make(map[string]uint64, len(d.profileHits))
	for profileName, count := range d.profileHits {
		profileHits[profileName] = count
	}
	d.mu.RUnlock()
	return map[string]interface{}{
		"detect_cycles":           atomic.LoadUint64(&d.detectCycles),
		"skipped_cycles":          atomic.LoadUint64(&d.skippedCycles),
		"last_detect_unix":        atomic.LoadInt64(&d.lastDetectUnix),
		"last_detect_duration_ms": atomic.LoadInt64(&d.lastDetectDurNs) / int64(time.Millisecond),
		"active_attack_states":    attackStates,
		"buffered_attacks_in_mem": bufferedAttacks,
		"thresholds": map[string]interface{}{
			"udp_flood_pps":         d.thresholds.UDPFloodPPS,
			"tcp_flood_pps":         d.thresholds.TCPFloodPPS,
			"syn_flood_pps":         d.thresholds.SYNFloodPPS,
			"dns_amplification_pps": d.thresholds.DNSAmplificationPPS,
			"ntp_amplification_pps": d.thresholds.NTPAmplificationPPS,
			"icmp_flood_pps":        d.thresholds.ICMPFloodPPS,
		},
		"tuning": map[string]interface{}{
			"min_pps_for_decision":     d.tuning.MinPPSForDecision,
			"baseline_alpha":           d.tuning.BaselineAlpha,
			"baseline_multiplier":      d.tuning.BaselineMultiplier,
			"burst_pps_multiplier":     d.tuning.BurstPPSMultiplier,
			"burst_bps_multiplier":     d.tuning.BurstBPSMultiplier,
			"reflection_ratio_min":     d.tuning.ReflectionRatioMin,
			"tcp_syn_ratio_max":        d.tuning.TCPSynRatioMax,
			"multi_vector_signals":     d.tuning.MultiVectorSignals,
			"min_samples_before_eval":  d.tuning.MinSamplesBeforeEval,
			"min_attack_streak":        d.tuning.MinAttackStreak,
			"high_volume_baseline_pps": d.tuning.HighVolumeBaselinePPS,
			"score_to_trigger":         d.tuning.ScoreToTrigger,
			"clean_cycles_recover":     d.tuning.CleanCyclesToRecover,
			"alert_cooldown_seconds":   d.tuning.AlertCooldown.Seconds(),
		},
		"profile_hits": profileHits,
	}
}

func (d *DetectionEngine) cleanupDetectorMaps() {
	d.mu.Lock()
	defer d.mu.Unlock()

	now := time.Now().Unix()
	threshold := now - 300 // 5 minutes inactivity

	for ip, stat := range d.lastStats {
		if stat.LastSeen < threshold {
			delete(d.lastStats, ip)
			delete(d.baselinePPS, ip)
			delete(d.baselineBPS, ip)
			delete(d.sampleCounts, ip)
		}
	}
	for ip, stat := range d.dstLastStats {
		if stat.LastSeen < threshold {
			delete(d.dstLastStats, ip)
			delete(d.dstBaselinePPS, ip)
			delete(d.dstBaselineBPS, ip)
			delete(d.dstSampleCounts, ip)
		}
	}
	for ip, st := range d.attackStates {
		if !st.Active && st.AttackStreak == 0 && st.LastAlert < threshold {
			if _, ok := d.lastStats[ip]; !ok {
				delete(d.attackStates, ip)
			}
		}
	}
	for ip, st := range d.dstAttackStates {
		if !st.Active && st.AttackStreak == 0 && st.LastAlert < threshold {
			if _, ok := d.dstLastStats[ip]; !ok {
				delete(d.dstAttackStates, ip)
			}
		}
	}
}
