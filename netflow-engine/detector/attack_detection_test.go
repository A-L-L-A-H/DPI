package detector

import (
	"netflow-engine/analyzer"
	"netflow-engine/internal/types"
	"testing"
	"time"
)

func TestDetectMultiVectorPattern(t *testing.T) {
	a := analyzer.NewAnalyzer()
	d := NewDetectionEngine(a, nil, nil, nil)
	d.thresholds = DefaultThresholds()
	d.thresholds.UDPFloodPPS = 100
	d.thresholds.TCPFloodPPS = 100
	d.thresholds.SYNFloodPPS = 80
	d.thresholds.DNSAmplificationPPS = 60
	d.thresholds.NTPAmplificationPPS = 40
	d.thresholds.ICMPFloodPPS = 60
	d.tuning = DetectionTuning{
		MinPPSForDecision:   50,
		BaselineAlpha:       0.2,
		BaselineMultiplier:  100,
		BurstPPSMultiplier:  100,
		BurstBPSMultiplier:  100,
		ReflectionRatioMin:  0.5,
		TCPSynRatioMax:      0.35,
		MultiVectorSignals:  2,
		MinSamplesBeforeEval: 1,
		MinAttackStreak:      1,
		HighVolumeBaselinePPS: 1000000,
		ScoreToTrigger:      2,
		CleanCyclesToRecover: 3,
		AlertCooldown:       0,
	}

	srcIP := uint32(0x0a000001)
	a.ProcessFlow(types.FlowRecord{SrcIP: srcIP, DstIP: 0x08080808, SrcPort: 10000, DstPort: 80, Protocol: 6, TCPFlags: 0x10, Packets: 10, Bytes: 1000, Timestamp: time.Now().Unix()})
	d.detect()

	a.ProcessFlow(types.FlowRecord{SrcIP: srcIP, DstIP: 0x08080808, SrcPort: 53, DstPort: 45000, Protocol: 17, Packets: 200, Bytes: 30000, Timestamp: time.Now().Unix()})
	a.ProcessFlow(types.FlowRecord{SrcIP: srcIP, DstIP: 0x01010101, SrcPort: 12345, DstPort: 443, Protocol: 6, TCPFlags: 0x02, Packets: 250, Bytes: 40000, Timestamp: time.Now().Unix()})
	d.detect()

	attacks := d.GetAttacks()
	if len(attacks) == 0 {
		t.Fatal("expected at least one attack event")
	}

	// Find the Multi-Vector DDoS from the source IP (dst loop may add extra events)
	var mvEvent *types.AttackEvent
	for i := range attacks {
		if attacks[i].AttackType == "Multi-Vector DDoS" && attacks[i].SourceIP != "" {
			mvEvent = &attacks[i]
			break
		}
	}
	if mvEvent == nil {
		types := make([]string, len(attacks))
		for i, a := range attacks {
			types[i] = a.AttackType
		}
		t.Fatalf("expected Multi-Vector DDoS (from source), got events: %v", types)
	}

	patterns, ok := mvEvent.Details["matched_patterns"].([]string)
	if !ok {
		t.Fatalf("expected matched_patterns []string, got %T", mvEvent.Details["matched_patterns"])
	}
	if !containsPattern(patterns, "multi_vector") {
		t.Fatalf("expected multi_vector pattern, got %v", patterns)
	}
}

func TestDetectTCPFloodLowSynRatio(t *testing.T) {
	a := analyzer.NewAnalyzer()
	d := NewDetectionEngine(a, nil, nil, nil)
	d.thresholds = DefaultThresholds()
	d.thresholds.UDPFloodPPS = 1000
	d.thresholds.TCPFloodPPS = 100
	d.thresholds.SYNFloodPPS = 1000
	d.thresholds.DNSAmplificationPPS = 1000
	d.thresholds.NTPAmplificationPPS = 1000
	d.thresholds.ICMPFloodPPS = 1000
	d.tuning = DetectionTuning{
		MinPPSForDecision:   50,
		BaselineAlpha:       0.2,
		BaselineMultiplier:  100,
		BurstPPSMultiplier:  100,
		BurstBPSMultiplier:  100,
		ReflectionRatioMin:  0.8,
		TCPSynRatioMax:      0.2,
		MultiVectorSignals:  2,
		MinSamplesBeforeEval: 1,
		MinAttackStreak:      1,
		HighVolumeBaselinePPS: 1000000,
		ScoreToTrigger:      2,
		CleanCyclesToRecover: 3,
		AlertCooldown:       0,
	}

	srcIP := uint32(0x0a000002)
	a.ProcessFlow(types.FlowRecord{SrcIP: srcIP, DstIP: 0x08080404, SrcPort: 10001, DstPort: 80, Protocol: 6, TCPFlags: 0x10, Packets: 5, Bytes: 500, Timestamp: time.Now().Unix()})
	d.detect()

	a.ProcessFlow(types.FlowRecord{SrcIP: srcIP, DstIP: 0x08080404, SrcPort: 5555, DstPort: 80, Protocol: 6, TCPFlags: 0x10, Packets: 300, Bytes: 60000, Timestamp: time.Now().Unix()})
	d.detect()

	attacks := d.GetAttacks()
	if len(attacks) == 0 {
		t.Fatal("expected attack event for tcp flood")
	}
	event := attacks[len(attacks)-1]
	if event.AttackType != "TCP Flood" {
		t.Fatalf("expected TCP Flood, got %s", event.AttackType)
	}
	patterns, ok := event.Details["matched_patterns"].([]string)
	if !ok {
		t.Fatalf("expected matched_patterns []string, got %T", event.Details["matched_patterns"])
	}
	if !containsPattern(patterns, "tcp_flood_low_syn_ratio") {
		t.Fatalf("expected tcp_flood_low_syn_ratio pattern, got %v", patterns)
	}
}

func containsPattern(patterns []string, wanted string) bool {
	for _, pattern := range patterns {
		if pattern == wanted {
			return true
		}
	}
	return false
}

func TestDetectRequiresWarmupSamples(t *testing.T) {
	a := analyzer.NewAnalyzer()
	d := NewDetectionEngine(a, nil, nil, nil)
	d.thresholds = DefaultThresholds()
	d.thresholds.UDPFloodPPS = 50
	d.thresholds.TCPFloodPPS = 1000
	d.thresholds.SYNFloodPPS = 1000
	d.thresholds.DNSAmplificationPPS = 1000
	d.thresholds.NTPAmplificationPPS = 1000
	d.thresholds.ICMPFloodPPS = 1000
	d.tuning = DetectionTuning{
		MinPPSForDecision:    10,
		BaselineAlpha:        0.2,
		BaselineMultiplier:   100,
		BurstPPSMultiplier:   100,
		BurstBPSMultiplier:   100,
		ReflectionRatioMin:   0.9,
		TCPSynRatioMax:       0.2,
		MultiVectorSignals:   2,
		MinSamplesBeforeEval: 3,
		MinAttackStreak:      1,
		HighVolumeBaselinePPS: 1000000,
		ScoreToTrigger:       2,
		CleanCyclesToRecover: 3,
		AlertCooldown:        0,
	}

	srcIP := uint32(0x0a000003)
	for i := 0; i < 3; i++ {
		a.ProcessFlow(types.FlowRecord{SrcIP: srcIP, DstIP: 0x08080808, SrcPort: 53, DstPort: 33333, Protocol: 17, Packets: 100, Bytes: 5000, Timestamp: time.Now().Unix()})
		d.detect()
	}

	attacks := d.GetAttacks()
	if len(attacks) == 0 {
		t.Fatal("expected attack event after warmup samples")
	}
}

func TestDetectRequiresAttackStreak(t *testing.T) {
	a := analyzer.NewAnalyzer()
	d := NewDetectionEngine(a, nil, nil, nil)
	d.thresholds = DefaultThresholds()
	d.thresholds.UDPFloodPPS = 100
	d.thresholds.TCPFloodPPS = 1000
	d.thresholds.SYNFloodPPS = 1000
	d.thresholds.DNSAmplificationPPS = 1000
	d.thresholds.NTPAmplificationPPS = 1000
	d.thresholds.ICMPFloodPPS = 1000
	d.tuning = DetectionTuning{
		MinPPSForDecision:    10,
		BaselineAlpha:        0.2,
		BaselineMultiplier:   100,
		BurstPPSMultiplier:   100,
		BurstBPSMultiplier:   100,
		ReflectionRatioMin:   0.9,
		TCPSynRatioMax:       0.2,
		MultiVectorSignals:   2,
		MinSamplesBeforeEval: 1,
		MinAttackStreak:      2,
		HighVolumeBaselinePPS: 1000000,
		ScoreToTrigger:       2,
		CleanCyclesToRecover: 3,
		AlertCooldown:        0,
	}

	srcIP := uint32(0x0a000004)
	a.ProcessFlow(types.FlowRecord{SrcIP: srcIP, DstIP: 0x09090909, SrcPort: 10000, DstPort: 80, Protocol: 6, Packets: 1, Bytes: 100, Timestamp: time.Now().Unix()})
	d.detect()

	a.ProcessFlow(types.FlowRecord{SrcIP: srcIP, DstIP: 0x09090909, SrcPort: 53, DstPort: 44444, Protocol: 17, Packets: 150, Bytes: 6000, Timestamp: time.Now().Unix()})
	d.detect()
	if len(d.GetAttacks()) != 0 {
		t.Fatal("did not expect alert on first candidate cycle")
	}

	a.ProcessFlow(types.FlowRecord{SrcIP: srcIP, DstIP: 0x09090909, SrcPort: 53, DstPort: 44444, Protocol: 17, Packets: 150, Bytes: 6000, Timestamp: time.Now().Unix()})
	d.detect()
	if len(d.GetAttacks()) == 0 {
		t.Fatal("expected alert after consecutive attack streak")
	}
}
