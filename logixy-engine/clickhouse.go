package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type ClickHouseStats struct {
	Total      int            `json:"total"`
	BySeverity map[string]int `json:"bySeverity"`
	ByHostname map[string]int `json:"byHostname"`
}

type StorageClient interface {
	QueryLogs(filter LogFilter) ([]LogEntry, error)
	GetStats(since string) (ClickHouseStats, error)
	GetHostnames() ([]string, error)
	CleanupOldLogs(days int) error
	InsertAsync(entry LogEntry)
}

type ClickHouseClient struct {
	cfg       Config
	http      *http.Client
	connected atomic.Bool
	insertCh  chan LogEntry
	wg        sync.WaitGroup
	closeMu   sync.RWMutex
	closed    bool
}

func NewClickHouseClient(cfg Config) *ClickHouseClient {
	c := &ClickHouseClient{
		cfg: cfg,
		http: &http.Client{
			Timeout: 10 * time.Second,
		},
		insertCh: make(chan LogEntry, 4096),
	}
	c.wg.Add(1)
	go c.insertWorker()
	return c
}

func (c *ClickHouseClient) Init(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(c.cfg.ClickHouseURL, "/")+"/ping", nil)
	if err != nil {
		return err
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	_ = resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("clickhouse ping status %d", resp.StatusCode)
	}

	retention := c.cfg.RetentionDays
	if retention <= 0 {
		retention = 30
	}
	createSQL := fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %s (
		id String,
		timestamp DateTime64(3),
		hostname String,
		facility UInt8,
		severity UInt8,
		priority UInt8,
		message String,
		sourceIP String,
		sourcePort UInt16,
		receivedAt DateTime64(3)
	) ENGINE = MergeTree()
	ORDER BY (timestamp, hostname)
	PARTITION BY toYYYYMM(timestamp)
	TTL timestamp + INTERVAL %d DAY`, c.cfg.ClickHouseTable, retention)

	if _, err := c.execSQL(ctx, "", createSQL, nil); err != nil {
		return err
	}

	c.connected.Store(true)
	log.Printf("[ClickHouse] Connected to %s (table %s)", c.cfg.ClickHouseURL, c.cfg.ClickHouseTable)
	return nil
}

func (c *ClickHouseClient) InsertAsync(entry LogEntry) {
	if !c.connected.Load() {
		return
	}
	c.closeMu.RLock()
	defer c.closeMu.RUnlock()
	if c.closed {
		return
	}
	select {
	case c.insertCh <- entry:
	default:
		// Drop rather than blocking UDP syslog ingestion if ClickHouse falls behind.
	}
}

func (c *ClickHouseClient) insertWorker() {
	defer c.wg.Done()
	for entry := range c.insertCh {
		if err := c.insertRow(entry); err != nil {
			log.Printf("[ClickHouse] Insert error: %v", err)
		}
	}
}

func (c *ClickHouseClient) insertRow(entry LogEntry) error {
	row := map[string]any{
		"id":         entry.ID,
		"timestamp":  toCHDateTime(entry.Timestamp),
		"hostname":   entry.Hostname,
		"facility":   entry.Facility,
		"severity":   entry.Severity,
		"priority":   entry.Priority,
		"message":    entry.Message,
		"sourceIP":   entry.SourceIP,
		"sourcePort": entry.SourcePort,
		"receivedAt": toCHDateTime(entry.ReceivedAt),
	}
	payload, err := json.Marshal(row)
	if err != nil {
		return err
	}
	payload = append(payload, '\n')
	query := fmt.Sprintf("INSERT INTO %s FORMAT JSONEachRow", c.cfg.ClickHouseTable)
	_, err = c.execSQL(context.Background(), query, "", payload)
	return err
}

func (c *ClickHouseClient) QueryLogs(filter LogFilter) ([]LogEntry, error) {
	if !c.connected.Load() {
		return []LogEntry{}, nil
	}

	var conds []string
	if filter.Hostname != "" {
		conds = append(conds, fmt.Sprintf("hostname = '%s'", escapeCHString(filter.Hostname)))
	}
	if filter.Severity != nil {
		conds = append(conds, fmt.Sprintf("severity = %d", *filter.Severity))
	}
	if filter.Facility != nil {
		conds = append(conds, fmt.Sprintf("facility = %d", *filter.Facility))
	}
	if filter.Search != "" {
		conds = append(conds, fmt.Sprintf("positionCaseInsensitive(message, '%s') > 0", escapeCHString(filter.Search)))
	}
	if filter.StartTime != "" {
		if t, ok := parseFilterTime(filter.StartTime); ok {
			conds = append(conds, fmt.Sprintf("timestamp >= toDateTime64('%s', 3)", t.Format("2006-01-02 15:04:05.000")))
		}
	}
	if filter.EndTime != "" {
		if t, ok := parseFilterTime(filter.EndTime); ok {
			conds = append(conds, fmt.Sprintf("timestamp <= toDateTime64('%s', 3)", t.Format("2006-01-02 15:04:05.000")))
		}
	}

	sql := fmt.Sprintf("SELECT * FROM %s", c.cfg.ClickHouseTable)
	if len(conds) > 0 {
		sql += " WHERE " + strings.Join(conds, " AND ")
	}
	sql += " ORDER BY timestamp DESC"
	if filter.Limit > 0 {
		sql += fmt.Sprintf(" LIMIT %d", filter.Limit)
	}
	sql += " FORMAT JSONEachRow"

	body, err := c.execSQL(context.Background(), "", sql, nil)
	if err != nil {
		return []LogEntry{}, err
	}

	out := make([]LogEntry, 0)
	scanner := bufio.NewScanner(bytes.NewReader(body))
	scanner.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var entry LogEntry
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			continue
		}
		out = append(out, entry)
	}
	return out, scanner.Err()
}

type flexInt int

func (fi *flexInt) UnmarshalJSON(data []byte) error {
	s := strings.TrimSpace(string(data))
	if strings.HasPrefix(s, `"`) && strings.HasSuffix(s, `"`) {
		s = strings.Trim(s, `"`)
	}
	if s == "" || s == "null" {
		*fi = 0
		return nil
	}
	n, err := strconv.Atoi(s)
	if err != nil {
		return err
	}
	*fi = flexInt(n)
	return nil
}

func (c *ClickHouseClient) GetStats(since string) (ClickHouseStats, error) {
	stats := ClickHouseStats{
		BySeverity: map[string]int{},
		ByHostname: map[string]int{},
	}
	if !c.connected.Load() {
		return stats, nil
	}

	timeFilter := ""
	if since != "" {
		if t, ok := parseFilterTime(since); ok {
			timeFilter = fmt.Sprintf(" WHERE timestamp >= toDateTime64('%s', 3)", t.Format("2006-01-02 15:04:05.000"))
		}
	}

	// Total
	totalBody, err := c.execSQL(context.Background(), "", fmt.Sprintf("SELECT count() as total FROM %s%s FORMAT JSON", c.cfg.ClickHouseTable, timeFilter), nil)
	if err != nil {
		return stats, err
	}
	var totalResp struct {
		Data []struct {
			Total flexInt `json:"total"`
		} `json:"data"`
	}
	if err := json.Unmarshal(totalBody, &totalResp); err == nil && len(totalResp.Data) > 0 {
		stats.Total = int(totalResp.Data[0].Total)
	}

	// By severity
	sevBody, err := c.execSQL(context.Background(), "", fmt.Sprintf("SELECT severity, count() as count FROM %s%s GROUP BY severity ORDER BY severity FORMAT JSON", c.cfg.ClickHouseTable, timeFilter), nil)
	if err == nil {
		var sevResp struct {
			Data []struct {
				Severity flexInt `json:"severity"`
				Count    flexInt `json:"count"`
			} `json:"data"`
		}
		if json.Unmarshal(sevBody, &sevResp) == nil {
			for _, row := range sevResp.Data {
				stats.BySeverity[strconv.Itoa(int(row.Severity))] = int(row.Count)
			}
		}
	}

	// By hostname
	hostBody, err := c.execSQL(context.Background(), "", fmt.Sprintf("SELECT hostname, count() as count FROM %s%s GROUP BY hostname ORDER BY count DESC LIMIT 20 FORMAT JSON", c.cfg.ClickHouseTable, timeFilter), nil)
	if err == nil {
		var hostResp struct {
			Data []struct {
				Hostname string  `json:"hostname"`
				Count    flexInt `json:"count"`
			} `json:"data"`
		}
		if json.Unmarshal(hostBody, &hostResp) == nil {
			for _, row := range hostResp.Data {
				stats.ByHostname[row.Hostname] = int(row.Count)
			}
		}
	}

	return stats, nil
}

func (c *ClickHouseClient) GetHostnames() ([]string, error) {
	if !c.connected.Load() {
		return []string{}, nil
	}
	body, err := c.execSQL(context.Background(), "", fmt.Sprintf("SELECT DISTINCT hostname FROM %s ORDER BY hostname FORMAT JSON", c.cfg.ClickHouseTable), nil)
	if err != nil {
		return []string{}, err
	}
	var resp struct {
		Data []struct {
			Hostname string `json:"hostname"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		return []string{}, err
	}
	hosts := make([]string, 0, len(resp.Data))
	for _, r := range resp.Data {
		hosts = append(hosts, r.Hostname)
	}
	return hosts, nil
}

func (c *ClickHouseClient) CleanupOldLogs(days int) error {
	if !c.connected.Load() {
		return nil
	}
	sql := fmt.Sprintf("ALTER TABLE %s DELETE WHERE timestamp < now() - INTERVAL %d DAY", c.cfg.ClickHouseTable, days)
	_, err := c.execSQL(context.Background(), "", sql, nil)
	return err
}

func (c *ClickHouseClient) Close() {
	c.closeMu.Lock()
	if c.closed {
		c.closeMu.Unlock()
		return
	}
	c.closed = true
	close(c.insertCh)
	c.closeMu.Unlock()
	c.wg.Wait()
}

func (c *ClickHouseClient) execSQL(ctx context.Context, queryParam string, bodySQL string, rawBody []byte) ([]byte, error) {
	u, err := url.Parse(strings.TrimRight(c.cfg.ClickHouseURL, "/") + "/")
	if err != nil {
		return nil, err
	}
	q := u.Query()
	if c.cfg.ClickHouseDatabase != "" {
		q.Set("database", c.cfg.ClickHouseDatabase)
	}
	q.Set("date_time_input_format", "best_effort")
	if queryParam != "" {
		q.Set("query", queryParam)
	}
	u.RawQuery = q.Encode()

	var bodyReader io.Reader
	if rawBody != nil {
		bodyReader = bytes.NewReader(rawBody)
	} else {
		bodyReader = strings.NewReader(bodySQL)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), bodyReader)
	if err != nil {
		return nil, err
	}
	if c.cfg.ClickHouseUser != "" {
		req.Header.Set("X-ClickHouse-User", c.cfg.ClickHouseUser)
	}
	if c.cfg.ClickHousePassword != "" {
		req.Header.Set("X-ClickHouse-Key", c.cfg.ClickHousePassword)
	}

	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	respBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode >= 300 {
		return nil, fmt.Errorf("clickhouse HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(respBytes)))
	}
	return respBytes, nil
}

func toCHDateTime(iso string) string {
	if t, ok := parseFilterTime(iso); ok {
		return t.UTC().Format("2006-01-02 15:04:05.000")
	}
	return time.Now().UTC().Format("2006-01-02 15:04:05.000")
}

func escapeCHString(s string) string {
	s = strings.ReplaceAll(s, "\x00", "")
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `'`, `\'`)
	return s
}
