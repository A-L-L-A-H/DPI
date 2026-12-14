package main

import (
	"testing"
	"time"
)

func TestParseSyslogMessage_RFC3164(t *testing.T) {
	now := time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)

	tests := []struct {
		name         string
		raw          string
		wantPriority int
		wantFacility int
		wantSeverity int
		wantHost     string
		wantMessage  string
		wantMonth    time.Month
		wantDay      int
	}{
		{
			name:         "full RFC 3164 with double space day",
			raw:          "<34>Apr  1 04:30:00 router1 sshd[1234]: Failed password for root",
			wantPriority: 34,
			wantFacility: 4,
			wantSeverity: 2,
			wantHost:     "router1",
			wantMessage:  "sshd[1234]: Failed password for root",
			wantMonth:    time.April,
			wantDay:      1,
		},
		{
			name:         "full RFC 3164 with two-digit day",
			raw:          "<134>Dec 14 10:15:30 fw-edge kernel: DROP IN=eth0",
			wantPriority: 134,
			wantFacility: 16,
			wantSeverity: 6,
			wantHost:     "fw-edge",
			wantMessage:  "kernel: DROP IN=eth0",
			wantMonth:    time.December,
			wantDay:      14,
		},
		{
			name:         "priority without timestamp",
			raw:          "<13>myhost app[99]: hello world",
			wantPriority: 13,
			wantFacility: 1,
			wantSeverity: 5,
			wantHost:     "myhost",
			wantMessage:  "app[99]: hello world",
		},
		{
			name:         "plain text fallback",
			raw:          "plain message without priority",
			wantPriority: 0,
			wantFacility: 0,
			wantSeverity: 0,
			wantHost:     "plain",
			wantMessage:  "message without priority",
		},
		{
			name:         "single word fallback",
			raw:          "heartbeat",
			wantPriority: 0,
			wantFacility: 0,
			wantSeverity: 0,
			wantHost:     "unknown",
			wantMessage:  "heartbeat",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			entry := ParseSyslogMessage([]byte(tc.raw), "10.0.0.5", 51400, now)
			if entry.ID == "" {
				t.Fatal("expected non-empty ID")
			}
			if entry.Priority != tc.wantPriority {
				t.Fatalf("priority = %d, want %d", entry.Priority, tc.wantPriority)
			}
			if entry.Facility != tc.wantFacility {
				t.Fatalf("facility = %d, want %d", entry.Facility, tc.wantFacility)
			}
			if entry.Severity != tc.wantSeverity {
				t.Fatalf("severity = %d, want %d", entry.Severity, tc.wantSeverity)
			}
			if entry.Hostname != tc.wantHost {
				t.Fatalf("hostname = %q, want %q", entry.Hostname, tc.wantHost)
			}
			if entry.Message != tc.wantMessage {
				t.Fatalf("message = %q, want %q", entry.Message, tc.wantMessage)
			}
			if entry.SourceIP != "10.0.0.5" || entry.SourcePort != 51400 {
				t.Fatalf("source = %s:%d, want 10.0.0.5:51400", entry.SourceIP, entry.SourcePort)
			}
			if entry.Raw != tc.raw {
				t.Fatalf("raw = %q, want %q", entry.Raw, tc.raw)
			}
			if entry.SeverityName == "" {
				t.Fatal("expected non-empty SeverityName")
			}
			if tc.name == "full RFC 3164 with double space day" && (entry.Tag != "sshd" || entry.SeverityName != "crit") {
				t.Fatalf("expected tag=sshd severityName=crit, got tag=%q severityName=%q", entry.Tag, entry.SeverityName)
			}
			if tc.wantMonth != 0 {
				ts, err := time.Parse(time.RFC3339Nano, entry.Timestamp)
				if err != nil {
					t.Fatalf("invalid timestamp %q: %v", entry.Timestamp, err)
				}
				if ts.Month() != tc.wantMonth || ts.Day() != tc.wantDay || ts.Year() != now.Year() {
					t.Fatalf("timestamp = %v, want year %d month %v day %d", ts, now.Year(), tc.wantMonth, tc.wantDay)
				}
			}
		})
	}
}

func TestRingBuffer_CapacityAndEviction(t *testing.T) {
	rb := NewRingBuffer(3)
	rb.Add(LogEntry{ID: "1", Hostname: "h1", Message: "m1"})
	rb.Add(LogEntry{ID: "2", Hostname: "h2", Message: "m2"})
	rb.Add(LogEntry{ID: "3", Hostname: "h3", Message: "m3"})
	rb.Add(LogEntry{ID: "4", Hostname: "h4", Message: "m4"})

	all := rb.GetAll()
	if len(all) != 3 {
		t.Fatalf("len = %d, want 3", len(all))
	}
	// Newest first
	if all[0].ID != "4" || all[1].ID != "3" || all[2].ID != "2" {
		t.Fatalf("unexpected order/eviction: %+v", all)
	}
	if _, ok := rb.GetByID("1"); ok {
		t.Fatal("expected ID 1 to be evicted")
	}
	if got, ok := rb.GetByID("3"); !ok || got.Hostname != "h3" {
		t.Fatalf("expected ID 3, got %+v, ok=%v", got, ok)
	}
}

func TestRingBuffer_FilteringAndClear(t *testing.T) {
	rb := NewRingBuffer(10)
	t1 := "2026-12-14T10:00:00.000Z"
	t2 := "2026-12-14T11:00:00.000Z"
	t3 := "2026-12-14T12:00:00.000Z"
	rb.Add(LogEntry{ID: "a", Timestamp: t1, Hostname: "web-01", Facility: 1, Severity: 3, Message: "disk full"})
	rb.Add(LogEntry{ID: "b", Timestamp: t2, Hostname: "db-01", Facility: 4, Severity: 6, Message: "query ok"})
	rb.Add(LogEntry{ID: "c", Timestamp: t3, Hostname: "web-02", Facility: 1, Severity: 3, Message: "auth error"})

	sev3 := 3
	fac1 := 1
	got := rb.Query(LogFilter{Severity: &sev3, Facility: &fac1, Hostname: "web", Search: "AUTH"})
	if len(got) != 1 || got[0].ID != "c" {
		t.Fatalf("expected [c], got %+v", got)
	}

	gotLimit := rb.Query(LogFilter{Limit: 2})
	if len(gotLimit) != 2 || gotLimit[0].ID != "c" || gotLimit[1].ID != "b" {
		t.Fatalf("expected [c, b], got %+v", gotLimit)
	}

	stats := rb.Stats()
	if stats.Count != 3 || stats.MaxSize != 10 {
		t.Fatalf("unexpected stats: %+v", stats)
	}
	if stats.BySeverity["3"] != 2 || stats.BySeverity["6"] != 1 {
		t.Fatalf("unexpected severity stats: %+v", stats.BySeverity)
	}

	rb.Clear()
	if len(rb.GetAll()) != 0 {
		t.Fatal("expected empty cache after Clear")
	}
}

func TestConfig_NoHardcodedPassword(t *testing.T) {
	t.Setenv("CLICKHOUSE_PASSWORD", "")
	cfg := LoadConfig()
	if cfg.ClickHousePassword != "" {
		t.Fatalf("expected empty password when unset, got %q", cfg.ClickHousePassword)
	}
	if cfg.MaxStoredLogs != 10000 || cfg.APIPort != 3001 || cfg.SyslogPort != 5150 {
		t.Fatalf("unexpected defaults: %+v", cfg)
	}
}

