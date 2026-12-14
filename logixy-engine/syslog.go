package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"log"
	"net"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const isoMilliLayout = "2006-01-02T15:04:05.000Z"

type LogEntry struct {
	ID           string `json:"id"`
	Timestamp    string `json:"timestamp"`
	Hostname     string `json:"hostname"`
	Facility     int    `json:"facility"`
	Severity     int    `json:"severity"`
	SeverityName string `json:"severityName"`
	Tag          string `json:"tag,omitempty"`
	Priority     int    `json:"priority"`
	Message      string `json:"message"`
	Raw          string `json:"raw,omitempty"`
	SourceIP     string `json:"sourceIP"`
	SourcePort   int    `json:"sourcePort"`
	ReceivedAt   string `json:"receivedAt"`
}

var severityNames = [8]string{"emerg", "alert", "crit", "err", "warning", "notice", "info", "debug"}

type LogFilter struct {
	Limit     int
	Search    string
	Severity  *int
	Facility  *int
	Hostname  string
	StartTime string
	EndTime   string
}

type CacheStats struct {
	Count      int            `json:"count"`
	MaxSize    int            `json:"maxSize"`
	BySeverity map[string]int `json:"bySeverity"`
	ByHostname map[string]int `json:"byHostname"`
}

var (
	priorityRe  = regexp.MustCompile(`^<(\d+)>`)
	timestampRe = regexp.MustCompile(`^([A-Za-z]{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})`)
	hostnameRe  = regexp.MustCompile(`^(\S+)\s+`)
	tagRe       = regexp.MustCompile(`^([A-Za-z0-9._-]+)(?:\[\d+\])?:`)
	idCounter   atomic.Uint64
)

func generateID(now time.Time) string {
	seq := idCounter.Add(1)
	var b [4]byte
	_, _ = rand.Read(b[:])
	return strconv.FormatInt(now.UnixMilli(), 36) + strconv.FormatUint(seq, 36) + hex.EncodeToString(b[:])
}

func ParseSyslogMessage(raw []byte, sourceIP string, sourcePort int, now time.Time) LogEntry {
	nowUTC := now.UTC()
	text := strings.TrimSpace(string(raw))

	priority := 0
	facility := 0
	severity := 0
	timestamp := nowUTC.Format(isoMilliLayout)
	hostname := "unknown"
	content := text

	if m := priorityRe.FindStringSubmatchIndex(content); m != nil {
		if p, err := strconv.Atoi(content[m[2]:m[3]]); err == nil {
			priority = p
			facility = p / 8
			severity = p % 8
		}
		content = content[m[1]:]
	}

	if m := timestampRe.FindStringSubmatchIndex(content); m != nil {
		rawTS := strings.Join(strings.Fields(content[m[2]:m[3]]), " ")
		if parsed, err := time.ParseInLocation("Jan 2 15:04:05 2006", fmt.Sprintf("%s %d", rawTS, nowUTC.Year()), time.UTC); err == nil {
			timestamp = parsed.UTC().Format(isoMilliLayout)
			content = strings.TrimSpace(content[m[1]:])
		}
	}

	if m := hostnameRe.FindStringSubmatchIndex(content); m != nil {
		hostname = content[m[2]:m[3]]
		content = strings.TrimSpace(content[m[1]:])
	}

	tag := ""
	if m := tagRe.FindStringSubmatch(content); len(m) == 2 {
		tag = m[1]
	}
	sevName := "info"
	if severity >= 0 && severity < len(severityNames) {
		sevName = severityNames[severity]
	}

	return LogEntry{
		ID:           generateID(nowUTC),
		Timestamp:    timestamp,
		Hostname:     hostname,
		Facility:     facility,
		Severity:     severity,
		SeverityName: sevName,
		Tag:          tag,
		Priority:     priority,
		Message:      content,
		Raw:          text,
		SourceIP:     sourceIP,
		SourcePort:   sourcePort,
		ReceivedAt:   nowUTC.Format(isoMilliLayout),
	}
}

type RingBuffer struct {
	mu      sync.RWMutex
	maxSize int
	entries []LogEntry
}

func NewRingBuffer(maxSize int) *RingBuffer {
	if maxSize <= 0 {
		maxSize = 10000
	}
	return &RingBuffer{
		maxSize: maxSize,
		entries: make([]LogEntry, 0, min(maxSize, 256)),
	}
}

func (rb *RingBuffer) Add(entry LogEntry) {
	rb.mu.Lock()
	defer rb.mu.Unlock()
	if len(rb.entries) >= rb.maxSize {
		copy(rb.entries, rb.entries[1:])
		rb.entries[len(rb.entries)-1] = entry
		return
	}
	rb.entries = append(rb.entries, entry)
}

func (rb *RingBuffer) GetAll() []LogEntry {
	rb.mu.RLock()
	defer rb.mu.RUnlock()
	out := make([]LogEntry, len(rb.entries))
	for i := range rb.entries {
		out[i] = rb.entries[len(rb.entries)-1-i]
	}
	return out
}

func (rb *RingBuffer) GetByID(id string) (LogEntry, bool) {
	rb.mu.RLock()
	defer rb.mu.RUnlock()
	for i := len(rb.entries) - 1; i >= 0; i-- {
		if rb.entries[i].ID == id {
			return rb.entries[i], true
		}
	}
	return LogEntry{}, false
}

func (rb *RingBuffer) Clear() {
	rb.mu.Lock()
	defer rb.mu.Unlock()
	rb.entries = rb.entries[:0]
}

func (rb *RingBuffer) Query(filter LogFilter) []LogEntry {
	rb.mu.RLock()
	defer rb.mu.RUnlock()

	out := make([]LogEntry, 0)
	for i := len(rb.entries) - 1; i >= 0; i-- {
		entry := rb.entries[i]
		if !matchesFilter(entry, filter) {
			continue
		}
		out = append(out, entry)
		if filter.Limit > 0 && len(out) >= filter.Limit {
			break
		}
	}
	return out
}

func (rb *RingBuffer) Stats() CacheStats {
	rb.mu.RLock()
	defer rb.mu.RUnlock()

	bySev := make(map[string]int)
	byHost := make(map[string]int)
	for _, entry := range rb.entries {
		bySev[strconv.Itoa(entry.Severity)]++
		byHost[entry.Hostname]++
	}
	return CacheStats{
		Count:      len(rb.entries),
		MaxSize:    rb.maxSize,
		BySeverity: bySev,
		ByHostname: byHost,
	}
}

func matchesFilter(entry LogEntry, filter LogFilter) bool {
	if filter.Severity != nil && entry.Severity != *filter.Severity {
		return false
	}
	if filter.Facility != nil && entry.Facility != *filter.Facility {
		return false
	}
	if filter.Hostname != "" && !strings.Contains(entry.Hostname, filter.Hostname) {
		return false
	}
	if filter.Search != "" {
		q := strings.ToLower(filter.Search)
		if !strings.Contains(strings.ToLower(entry.Message), q) &&
			!strings.Contains(strings.ToLower(entry.Hostname), q) {
			return false
		}
	}
	if filter.StartTime != "" {
		if tStart, ok := parseFilterTime(filter.StartTime); ok {
			if tEntry, ok2 := parseFilterTime(entry.Timestamp); ok2 && tEntry.Before(tStart) {
				return false
			}
		}
	}
	if filter.EndTime != "" {
		if tEnd, ok := parseFilterTime(filter.EndTime); ok {
			if tEntry, ok2 := parseFilterTime(entry.Timestamp); ok2 && tEntry.After(tEnd) {
				return false
			}
		}
	}
	return true
}

func parseFilterTime(s string) (time.Time, bool) {
	layouts := []string{
		time.RFC3339Nano,
		time.RFC3339,
		"2006-01-02 15:04:05.000",
		"2006-01-02 15:04:05",
	}
	for _, layout := range layouts {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC(), true
		}
	}
	return time.Time{}, false
}

type SSEHub struct {
	mu      sync.RWMutex
	clients map[string]chan LogEntry
}

func NewSSEHub() *SSEHub {
	return &SSEHub{
		clients: make(map[string]chan LogEntry),
	}
}

func (h *SSEHub) Register() (string, <-chan LogEntry, func()) {
	clientID := generateID(time.Now().UTC())
	ch := make(chan LogEntry, 128)
	h.mu.Lock()
	h.clients[clientID] = ch
	total := len(h.clients)
	h.mu.Unlock()
	log.Printf("[Syslog] SSE client registered (%s). Total: %d", clientID, total)

	unregister := func() {
		h.mu.Lock()
		if _, ok := h.clients[clientID]; ok {
			delete(h.clients, clientID)
			close(ch)
		}
		rem := len(h.clients)
		h.mu.Unlock()
		log.Printf("[Syslog] SSE client removed (%s). Total: %d", clientID, rem)
	}
	return clientID, ch, unregister
}

func (h *SSEHub) Broadcast(entry LogEntry) {
	h.mu.RLock()
	defer h.mu.RUnlock()
	for _, ch := range h.clients {
		select {
		case ch <- entry:
		default:
		}
	}
}

func StartSyslogServer(ctx context.Context, host string, port int, rb *RingBuffer, hub *SSEHub, store StorageClient) (*net.UDPConn, error) {
	addr := &net.UDPAddr{
		IP:   net.ParseIP(host),
		Port: port,
	}
	conn, err := net.ListenUDP("udp4", addr)
	if err != nil {
		return nil, err
	}
	log.Printf("[Syslog] Server listening on udp://%s", conn.LocalAddr().String())

	go func() {
		<-ctx.Done()
		_ = conn.Close()
	}()

	go func() {
		buf := make([]byte, 64*1024)
		for {
			n, remoteAddr, err := conn.ReadFromUDP(buf)
			if err != nil {
				if ctx.Err() != nil {
					return
				}
				log.Printf("[Syslog] Read error: %v", err)
				return
			}
			entry := ParseSyslogMessage(buf[:n], remoteAddr.IP.String(), remoteAddr.Port, time.Now().UTC())
			rb.Add(entry)
			hub.Broadcast(entry)
			if store != nil {
				store.InsertAsync(entry)
			}
		}
	}()

	return conn, nil
}
