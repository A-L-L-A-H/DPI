package engine

import (
	"bufio"
	"encoding/json"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

type BlocklistEntry struct {
	IP       string `json:"ip"`
	Category string `json:"category"`
	Source   string `json:"source"`
}

type BlocklistStore struct {
	mu       sync.RWMutex
	exactIPs map[netip.Addr]string
	prefixes []prefixCat
	counts   map[string]int
	entries  []BlocklistEntry
}

type prefixCat struct {
	prefix   netip.Prefix
	category string
}

func NewBlocklistStore() *BlocklistStore {
	return &BlocklistStore{
		exactIPs: make(map[netip.Addr]string),
		counts:   make(map[string]int),
	}
}

func (b *BlocklistStore) AddIP(category, raw string) bool {
	addr, err := netip.ParseAddr(strings.TrimSpace(raw))
	if err != nil {
		return false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if _, exists := b.exactIPs[addr]; !exists {
		b.exactIPs[addr] = category
		b.counts[category]++
		b.entries = append(b.entries, BlocklistEntry{IP: addr.String(), Category: category, Source: "blocklist"})
	}
	return true
}

func (b *BlocklistStore) AddCIDR(category, raw string) bool {
	pfx, err := netip.ParsePrefix(strings.TrimSpace(raw))
	if err != nil {
		return b.AddIP(category, raw)
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.prefixes = append(b.prefixes, prefixCat{prefix: pfx, category: category})
	b.counts[category]++
	b.entries = append(b.entries, BlocklistEntry{IP: pfx.String(), Category: category, Source: "blocklist"})
	return true
}

func (b *BlocklistStore) MatchIP(raw string) (string, bool) {
	addr, err := netip.ParseAddr(strings.TrimSpace(raw))
	if err != nil {
		return "", false
	}
	b.mu.RLock()
	defer b.mu.RUnlock()
	if cat, ok := b.exactIPs[addr]; ok {
		return cat, true
	}
	for _, p := range b.prefixes {
		if p.prefix.Contains(addr) {
			return p.category, true
		}
	}
	return "", false
}

func (b *BlocklistStore) Summary() map[string]int {
	b.mu.RLock()
	defer b.mu.RUnlock()
	out := make(map[string]int, len(b.counts))
	for k, v := range b.counts {
		out[k] = v
	}
	return out
}

func (b *BlocklistStore) Entries() []BlocklistEntry {
	b.mu.RLock()
	defer b.mu.RUnlock()
	out := make([]BlocklistEntry, len(b.entries))
	copy(out, b.entries)
	return out
}

func (b *BlocklistStore) Slice(start, limit int) ([]BlocklistEntry, int) {
	b.mu.RLock()
	defer b.mu.RUnlock()
	total := len(b.entries)
	if start < 0 {
		start = 0
	}
	if start > total {
		start = total
	}
	end := total
	if limit > 0 && start+limit < end {
		end = start + limit
	}
	out := make([]BlocklistEntry, end-start)
	copy(out, b.entries[start:end])
	return out, total
}

func (b *BlocklistStore) Search(query, category string, limit int) []BlocklistEntry {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	q := strings.ToLower(strings.TrimSpace(query))
	cat := strings.ToLower(strings.TrimSpace(category))

	b.mu.RLock()
	defer b.mu.RUnlock()
	out := make([]BlocklistEntry, 0, min(limit, len(b.entries)))
	for _, e := range b.entries {
		if cat != "" && strings.ToLower(e.Category) != cat {
			continue
		}
		if q != "" && !strings.Contains(strings.ToLower(e.IP), q) && !strings.Contains(strings.ToLower(e.Category), q) {
			continue
		}
		out = append(out, e)
		if len(out) >= limit {
			break
		}
	}
	return out
}

// LoadFromDir reads sources.json and any cached list files under blocklists/cache.
// Missing files are ignored so the service starts cleanly without external network.
func (b *BlocklistStore) LoadFromDir(dir string) error {
	cacheDir := filepath.Join(dir, "cache")
	entries, err := os.ReadDir(cacheDir)
	if err != nil {
		return nil
	}
	next := NewBlocklistStore()
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		cat := strings.TrimSuffix(entry.Name(), filepath.Ext(entry.Name()))
		if idx := strings.Index(cat, "_"); idx > 0 {
			cat = cat[:idx]
		}
		if cat == "" {
			cat = "Malware"
		}
		if strings.EqualFold(filepath.Ext(entry.Name()), ".json") {
			if raw, err := os.ReadFile(filepath.Join(cacheDir, entry.Name())); err == nil {
				loadJSONBlocklist(next, cat, raw)
			}
			continue
		}
		f, err := os.Open(filepath.Join(cacheDir, entry.Name()))
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
				continue
			}
			if idx := strings.IndexAny(line, " \t;#"); idx > 0 {
				line = line[:idx]
			}
			if strings.Contains(line, "/") {
				next.AddCIDR(cat, line)
			} else {
				next.AddIP(cat, line)
			}
		}
		f.Close()
	}
	b.mu.Lock()
	b.exactIPs = next.exactIPs
	b.prefixes = next.prefixes
	b.counts = next.counts
	b.entries = next.entries
	b.mu.Unlock()
	return nil
}

func loadJSONBlocklist(dst *BlocklistStore, cat string, raw []byte) {
	var obj struct {
		IPs   []string `json:"ips"`
		CIDRs []string `json:"cidrs"`
	}
	if err := json.Unmarshal(raw, &obj); err == nil && (len(obj.IPs) > 0 || len(obj.CIDRs) > 0) {
		for _, ip := range obj.IPs {
			dst.AddIP(cat, ip)
		}
		for _, cidr := range obj.CIDRs {
			dst.AddCIDR(cat, cidr)
		}
		return
	}
	var list []string
	if err := json.Unmarshal(raw, &list); err == nil {
		for _, item := range list {
			if strings.Contains(item, "/") {
				dst.AddCIDR(cat, item)
			} else {
				dst.AddIP(cat, item)
			}
		}
	}
}

// RefreshFromSources fetches URLs in sources.json into blocklists/cache best-effort.
func (b *BlocklistStore) RefreshFromSources(dir string) int {
	srcFile := filepath.Join(dir, "sources.json")
	raw, err := os.ReadFile(srcFile)
	if err != nil {
		return 0
	}
	var sources map[string][]string
	if err := json.Unmarshal(raw, &sources); err != nil {
		return 0
	}
	cacheDir := filepath.Join(dir, "cache")
	_ = os.MkdirAll(cacheDir, 0o755)
	client := &http.Client{Timeout: 10 * time.Second}
	loaded := 0
	for cat, urls := range sources {
		var buf strings.Builder
		for _, u := range urls {
			resp, err := client.Get(u)
			if err != nil || resp.StatusCode != http.StatusOK {
				if resp != nil {
					resp.Body.Close()
				}
				continue
			}
			body, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
			resp.Body.Close()
			buf.Write(body)
			buf.WriteByte('\n')
			loaded++
		}
		if buf.Len() > 0 {
			_ = os.WriteFile(filepath.Join(cacheDir, cat+".txt"), []byte(buf.String()), 0o644)
		}
	}
	_ = b.LoadFromDir(dir)
	return loaded
}
