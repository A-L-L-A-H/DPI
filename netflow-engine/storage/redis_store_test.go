package storage

import (
	"encoding/json"
	"testing"
)

func TestDecodeAttackEventsReturnsNonNilSliceWhenEmpty(t *testing.T) {
	attacks := decodeAttackEvents(nil)
	if attacks == nil {
		t.Fatal("expected non-nil empty slice, got nil")
	}
	raw, err := json.Marshal(attacks)
	if err != nil {
		t.Fatalf("marshal error: %v", err)
	}
	if string(raw) != "[]" {
		t.Fatalf("expected [], got %s", string(raw))
	}
}

func TestDecodeAttackEventsHydratesIPFromSourceOrTarget(t *testing.T) {
	val := []string{
		`{"source_ip":"203.0.113.77","attack_type":"SYN Flood","pps":5000}`,
		`{"source_ip":"Aggregate","target_ip":"198.51.100.55","attack_type":"Target Flood","pps":9000}`,
	}
	attacks := decodeAttackEvents(val)
	if len(attacks) != 2 {
		t.Fatalf("expected 2 decoded attacks, got %d", len(attacks))
	}
	if attacks[0].IP != 0xcb00714d {
		t.Fatalf("expected source_ip 203.0.113.77 -> 0x%x, got 0x%x", uint32(0xcb00714d), attacks[0].IP)
	}
	if attacks[1].IP != 0xc6336437 {
		t.Fatalf("expected target_ip 198.51.100.55 -> 0x%x, got 0x%x", uint32(0xc6336437), attacks[1].IP)
	}
}
