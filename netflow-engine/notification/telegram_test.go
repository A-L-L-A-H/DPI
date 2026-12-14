package notification

import (
	"io"
	"net/http"
	"netflow-engine/internal/types"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func TestSendAttackAlertHandlesScoreTypesAndEmptyScore(t *testing.T) {
	var mu sync.Mutex
	var bodies []string
	done := make(chan struct{}, 5)
	n := NewTelegramNotifier("test-token", "12345", "DPI", "edge-1")
	n.client = &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			raw, _ := io.ReadAll(r.Body)
			vals, _ := url.ParseQuery(string(raw))
			mu.Lock()
			bodies = append(bodies, vals.Get("text"))
			mu.Unlock()
			done <- struct{}{}
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader(`{"ok":true}`)),
				Header:     make(http.Header),
			}, nil
		}),
	}

	// Empty string score must not panic
	n.SendAttackAlert(types.AttackEvent{
		SourceIP:   "203.0.113.5",
		AttackType: "UDP Flood",
		PPS:        5000,
		BPS:        1000000,
		Details:    map[string]interface{}{"score": ""},
	})

	// Numeric / float64 / string multi-digit scores must not collapse to 0
	for _, sc := range []interface{}{14, float64(23), int64(35), "42"} {
		n.SendAttackAlert(types.AttackEvent{
			SourceIP:   "203.0.113.5",
			AttackType: "SYN Flood",
			PPS:        9000,
			BPS:        2000000,
			Details:    map[string]interface{}{"score": sc},
		})
	}

	for i := 0; i < 5; i++ {
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatalf("timed out waiting for async telegram message %d", i)
		}
	}

	mu.Lock()
	defer mu.Unlock()
	joined := strings.Join(bodies, "\n---\n")
	for _, want := range []string{"*Score:* 0", "*Score:* 14", "*Score:* 23", "*Score:* 35", "*Score:* 42"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("expected %q in sent messages:\n%s", want, joined)
		}
	}
}
