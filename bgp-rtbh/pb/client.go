package pb

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"strings"
	"time"

	"bgp-rtbh/config"
)

// PBTime is a custom wrapper for time.Time to handle PocketBase's specific format
type PBTime time.Time

func (t *PBTime) UnmarshalJSON(b []byte) error {
	s := strings.Trim(string(b), "\"")
	if s == "" || s == "null" {
		return nil
	}

	// PocketBase format: "2024-03-10 18:33:32.400Z"
	// RFC3339 format:    "2024-03-10T18:33:32.400Z"
	// Try RFC3339 first
	if tt, err := time.Parse(time.RFC3339, s); err == nil {
		*t = PBTime(tt)
		return nil
	}

	// Try PocketBase format (with space)
	if tt, err := time.Parse("2006-01-02 15:04:05.000Z", s); err == nil {
		*t = PBTime(tt)
		return nil
	}
	// Try PocketBase format without milliseconds
	if tt, err := time.Parse("2006-01-02 15:04:05Z", s); err == nil {
		*t = PBTime(tt)
		return nil
	}

	return fmt.Errorf("could not parse time: %s", s)
}

func (t PBTime) MarshalJSON() ([]byte, error) {
	return json.Marshal(time.Time(t))
}

func (t PBTime) Time() time.Time {
	return time.Time(t)
}

func (t PBTime) IsZero() bool {
	return time.Time(t).IsZero()
}

// IPBlacklistRecord matches the PocketBase collection schema
type IPBlacklistRecord struct {
	ID          string `json:"id,omitempty"`
	Prefix      string `json:"prefix"`
	Type        string `json:"type"` // static, dynamic
	Score       int    `json:"score"`
	ThreatTypes string `json:"threat_types"`
	ExpiresAt   PBTime `json:"expires_at,omitempty"`
	Active      bool   `json:"active"`
	Created     PBTime `json:"created,omitempty"`
	Updated     PBTime `json:"updated,omitempty"`
}

type PBClient struct {
	Config config.BGPConfig
	Token  string
	Client *http.Client
}

func NewPBClient(cfg config.BGPConfig) *PBClient {
	return &PBClient{
		Config: cfg,
		Client: &http.Client{}, // No global timeout for SSE support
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

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	req, _ := http.NewRequestWithContext(ctx, "POST", url, bytes.NewBuffer(body))
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.Client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	// If 404, try old admin endpoint (PB < v0.22)
	if resp.StatusCode == http.StatusNotFound {
		log.Printf("[PocketBase] Superuser endpoint 404, trying legacy Admin endpoint...")
		url = fmt.Sprintf("%s/api/admins/auth-with-password", c.Config.PBUrl)

		req2, _ := http.NewRequestWithContext(ctx, "POST", url, bytes.NewBuffer(body))
		req2.Header.Set("Content-Type", "application/json")
		resp, err = c.Client.Do(req2)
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
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	req, _ := http.NewRequestWithContext(ctx, "POST", fmt.Sprintf("%s/api/collections/%s/records", c.Config.PBUrl, collection), bytes.NewBuffer(body))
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
		url := fmt.Sprintf("%s/api/collections/%s/records/%s", c.Config.PBUrl, collection, existing.ID)
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()

		req, _ := http.NewRequestWithContext(ctx, "PATCH", url, bytes.NewBuffer(body))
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
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	req, _ := http.NewRequestWithContext(ctx, "GET", url, nil)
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

// ListRecordsWithFilter fetches records with a custom filter
func (c *PBClient) ListRecordsWithFilter(collection, filter string) ([]IPBlacklistRecord, error) {
	if c.Token == "" {
		if err := c.Authenticate(); err != nil {
			return nil, err
		}
	}

	url := fmt.Sprintf("%s/api/collections/%s/records?perPage=500&filter=%s", c.Config.PBUrl, collection, strings.ReplaceAll(filter, " ", "%20"))
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	req, _ := http.NewRequestWithContext(ctx, "GET", url, nil)
	req.Header.Set("Authorization", c.Token)

	resp, err := c.Client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("failed to list records: %s (%s)", resp.Status, string(b))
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
func (c *PBClient) WatchRecords(ctx context.Context, collection string, callback func(action string, record IPBlacklistRecord), onConnect func()) error {
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
			err := c.subscribe(ctx, collection, callback, onConnect)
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

func (c *PBClient) subscribe(ctx context.Context, collection string, callback func(action string, record IPBlacklistRecord), onConnect func()) error {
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

	scanner := bufio.NewScanner(resp.Body)
	var clientId string

	for scanner.Scan() {
		line := scanner.Text()
		if strings.HasPrefix(line, "data: ") {
			data := strings.TrimPrefix(line, "data: ")
			var msg struct {
				ClientId string            `json:"clientId"`
				Action   string            `json:"action"`
				Record   IPBlacklistRecord `json:"record"`
			}
			if err := json.Unmarshal([]byte(data), &msg); err == nil {
				if msg.ClientId != "" {
					clientId = msg.ClientId
					// Send subscription command
					c.sendSubscription(clientId, collection)
					if onConnect != nil {
						onConnect()
					}
				} else if msg.Action != "" {
					callback(msg.Action, msg.Record)
				}
			}
		}
	}

	if err := scanner.Err(); err != nil {
		return err
	}
	return io.EOF
}

func (c *PBClient) sendSubscription(clientId, collection string) {
	subData := map[string]interface{}{
		"clientId":      clientId,
		"subscriptions": []string{collection},
	}
	body, _ := json.Marshal(subData)
	c.Client.Post(fmt.Sprintf("%s/api/realtime", c.Config.PBUrl), "application/json", bytes.NewBuffer(body))
}
