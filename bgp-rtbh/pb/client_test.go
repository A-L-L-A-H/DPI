package pb

import (
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"

	"bgp-rtbh/config"
)

type trackingBody struct {
	io.Reader
	closed bool
	mu     *sync.Mutex
}

func (b *trackingBody) Close() error {
	b.mu.Lock()
	b.closed = true
	b.mu.Unlock()
	return nil
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func TestPBClientInvalidURLReturnsErrorNoPanic(t *testing.T) {
	c := NewPBClient(config.BGPConfig{
		PBUrl:  "://invalid-pb-url",
		PBUser: "admin@example.com",
		PBPass: "secret",
	})

	if err := c.Authenticate(); err == nil {
		t.Fatal("expected Authenticate error on invalid URL")
	}
	c.Token = "tok"
	if err := c.CreateRecord("ip_blacklist", IPBlacklistRecord{Prefix: "1.2.3.4/32"}); err == nil {
		t.Fatal("expected CreateRecord error on invalid URL")
	}
	if _, err := c.FindRecordByPrefix("ip_blacklist", "1.2.3.4/32"); err == nil {
		t.Fatal("expected FindRecordByPrefix error on invalid URL")
	}
	if _, err := c.ListRecords("ip_blacklist"); err == nil {
		t.Fatal("expected ListRecords error on invalid URL")
	}
	if _, err := c.ListRecordsWithFilter("ip_blacklist", "active=true"); err == nil {
		t.Fatal("expected ListRecordsWithFilter error on invalid URL")
	}
}

func TestPBClientSendSubscriptionClosesResponseBody(t *testing.T) {
	var mu sync.Mutex
	body := &trackingBody{Reader: strings.NewReader("{}"), mu: &mu}
	c := NewPBClient(config.BGPConfig{
		PBUrl: "http://pb.local",
	})
	c.Client = &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusNoContent,
				Body:       body,
			}, nil
		}),
	}

	c.sendSubscription("client-1", "ip_blacklist")

	mu.Lock()
	closed := body.closed
	mu.Unlock()
	if !closed {
		t.Fatal("expected sendSubscription to close response body")
	}
}
