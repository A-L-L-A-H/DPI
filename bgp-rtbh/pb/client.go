package pb

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"time"

	"bgp-rtbh/config"
)

// IPBlacklistRecord matches the PocketBase collection schema
type IPBlacklistRecord struct {
	ID          string    `json:"id,omitempty"`
	Prefix      string    `json:"prefix"`
	Type        string    `json:"type"` // static, dynamic
	Score       int       `json:"score"`
	ThreatTypes string    `json:"threat_types"`
	ExpiresAt   time.Time `json:"expires_at,omitempty"`
	Active      bool      `json:"active"`
}

type PBClient struct {
	Config config.BGPConfig
	Token  string
	Client *http.Client
}

func NewPBClient(cfg config.BGPConfig) *PBClient {
	return &PBClient{
		Config: cfg,
		Client: &http.Client{Timeout: 30 * time.Second},
	}
}

// Authenticate performs superuser/admin authentication
func (c *PBClient) Authenticate() error {
	if c.Config.PBUrl == "" || c.Config.PBUser == "" || c.Config.PBPass == "" {
		return fmt.Errorf("pocketbase credentials not configured")
	}

	authData := map[string]string{
		"identity": c.Config.PBUser,
		"password": c.Config.PBPass,
	}
	body, _ := json.Marshal(authData)

	// Try new superuser endpoint (PB v0.22+)
	url := fmt.Sprintf("%s/api/collections/_superusers/auth-with-password", c.Config.PBUrl)
	log.Printf("[PocketBase] Attempting Superuser auth: %s", url)
	resp, err := c.Client.Post(url, "application/json", bytes.NewBuffer(body))
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	// If 404, try old admin endpoint (PB < v0.22)
	if resp.StatusCode == http.StatusNotFound {
		log.Printf("[PocketBase] Superuser endpoint 404, trying legacy Admin endpoint...")
		url = fmt.Sprintf("%s/api/admins/auth-with-password", c.Config.PBUrl)
		resp, err = c.Client.Post(url, "application/json", bytes.NewBuffer(body))
		if err != nil {
			return err
		}
		defer resp.Body.Close()
	}

	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("auth failed: %s", string(b))
	}

	var res struct {
		Token string `json:"token"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&res); err != nil {
		return err
	}

	c.Token = res.Token
	return nil
}

// CreateRecord adds a new entry to the collection
func (c *PBClient) CreateRecord(collection string, record interface{}) error {
	if c.Token == "" {
		if err := c.Authenticate(); err != nil {
			return err
		}
	}

	body, _ := json.Marshal(record)
	req, _ := http.NewRequest("POST", fmt.Sprintf("%s/api/collections/%s/records", c.Config.PBUrl, collection), bytes.NewBuffer(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", c.Token)

	resp, err := c.Client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		b, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("failed to create record: %s", string(b))
	}

	return nil
}

// FindRecordByPrefix searches for a record with the given prefix
func (c *PBClient) FindRecordByPrefix(collection string, prefix string) (*IPBlacklistRecord, error) {
	if c.Token == "" {
		if err := c.Authenticate(); err != nil {
			return nil, err
		}
	}

	url := fmt.Sprintf("%s/api/collections/%s/records?filter=(prefix='%s')", c.Config.PBUrl, collection, prefix)
	req, _ := http.NewRequest("GET", url, nil)
	req.Header.Set("Authorization", c.Token)

	resp, err := c.Client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("search failed: %s", resp.Status)
	}

	var res struct {
		Items []IPBlacklistRecord `json:"items"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&res); err != nil {
		return nil, err
	}

	if len(res.Items) == 0 {
		return nil, nil // Not found
	}

	return &res.Items[0], nil
}

// UpsertIPBlacklistRecord updates an existing record or creates a new one
func (c *PBClient) UpsertIPBlacklistRecord(collection string, record IPBlacklistRecord) error {
	existing, err := c.FindRecordByPrefix(collection, record.Prefix)
	if err != nil {
		return err
	}

	if existing != nil {
		// Update existing record
		record.ID = "" // Ensure we don't send the ID in the body if it's there
		body, _ := json.Marshal(record)
		req, _ := http.NewRequest("PATCH", fmt.Sprintf("%s/api/collections/%s/records/%s", c.Config.PBUrl, collection, existing.ID), bytes.NewBuffer(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", c.Token)

		resp, err := c.Client.Do(req)
		if err != nil {
			return err
		}
		defer resp.Body.Close()

		if resp.StatusCode != http.StatusOK {
			b, _ := io.ReadAll(resp.Body)
			return fmt.Errorf("failed to update record: %s", string(b))
		}
		return nil
	}

	// Create new record
	return c.CreateRecord(collection, record)
}

// ListRecords fetches all active records from the collection
func (c *PBClient) ListRecords(collection string) ([]IPBlacklistRecord, error) {
	if c.Token == "" {
		if err := c.Authenticate(); err != nil {
			return nil, err
		}
	}

	url := fmt.Sprintf("%s/api/collections/%s/records?perPage=500&filter=(active=true)", c.Config.PBUrl, collection)
	req, _ := http.NewRequest("GET", url, nil)
	req.Header.Set("Authorization", c.Token)

	resp, err := c.Client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("failed to list records: %s", resp.Status)
	}

	var res struct {
		Items []IPBlacklistRecord `json:"items"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&res); err != nil {
		return nil, err
	}

	return res.Items, nil
}

// WatchRecords connects to the SSE endpoint for real-time updates
func (c *PBClient) WatchRecords(ctx context.Context, collection string, callback func(action string, record IPBlacklistRecord)) error {
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
			err := c.subscribe(ctx, collection, callback)
			if err != nil {
				log.Printf("[PocketBase] SSE Connection lost: %v. Retrying in 5s...", err)

				select {
				case <-time.After(5 * time.Second):
					c.Token = ""
				case <-ctx.Done():
					return ctx.Err()
				}
			}
		}
	}
}

func (c *PBClient) subscribe(ctx context.Context, collection string, callback func(action string, record IPBlacklistRecord)) error {
	if c.Token == "" {
		if err := c.Authenticate(); err != nil {
			return err
		}
	}

	// PocketBase Realtime API: GET /api/realtime
	req, _ := http.NewRequestWithContext(ctx, "GET", fmt.Sprintf("%s/api/realtime", c.Config.PBUrl), nil)
	req.Header.Set("Authorization", c.Token)
	req.Header.Set("Accept", "text/event-stream")

	resp, err := c.Client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("SSE status error: %s", resp.Status)
	}

	// First we need to send a subscribe command via POST once we have a clientId
	// But PocketBase SSE sends a 'PB_CONNECT' event first with the clientId

	reader := io.Reader(resp.Body)
	buf := make([]byte, 4096)
	var clientId string

	for {
		n, err := reader.Read(buf)
		if err != nil {
			return err
		}

		lines := bytes.Split(buf[:n], []byte("\n"))
		for _, line := range lines {
			if bytes.HasPrefix(line, []byte("data: ")) {
				data := bytes.TrimPrefix(line, []byte("data: "))
				var msg struct {
					ClientId string            `json:"clientId"`
					Action   string            `json:"action"`
					Record   IPBlacklistRecord `json:"record"`
				}
				if err := json.Unmarshal(data, &msg); err == nil {
					if msg.ClientId != "" {
						clientId = msg.ClientId
						// Send subscription command
						c.sendSubscription(clientId, collection)
					} else if msg.Action != "" {
						callback(msg.Action, msg.Record)
					}
				}
			}
		}
	}
}

func (c *PBClient) sendSubscription(clientId, collection string) {
	subData := map[string]interface{}{
		"clientId":      clientId,
		"subscriptions": []string{collection},
	}
	body, _ := json.Marshal(subData)
	c.Client.Post(fmt.Sprintf("%s/api/realtime", c.Config.PBUrl), "application/json", bytes.NewBuffer(body))
}
