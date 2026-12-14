package bgp

import (
	"encoding/json"
	"fmt"
	"io"
	"log"
	"math/rand"
	"net"
	"net/http"
	"strings"
	"time"

	"bgp-rtbh/models"
)

// startPeriodicFetcher runs the syslog sync loop
func (m *BGPManager) startPeriodicFetcher() {
	ticker := time.NewTicker(models.SyncInterval)
	defer ticker.Stop()

	syncFunc := m.syncBlacklist
	if strings.HasSuffix(m.Config.SyslogEndpoint, "/attacks") {
		syncFunc = m.syncNetflowAttacks
	}

	syncFunc()

	for {
		select {
		case <-ticker.C:
			syncFunc()
		case <-m.stopChan:
			return
		}
	}
}

// syncBlacklist fetches blacklists from syslog and reconciles with local state
func (m *BGPManager) syncBlacklist() {
	fetched := make(map[string]bool)
	var gotIP, gotCIDR bool

	// Fetch IPs
	ips, err := m.fetchSyslogBlacklist("ip")
	if err != nil {
		log.Printf("[GoBGP] Failed to fetch IP blacklist: %v", err)
		m.AddLog(fmt.Sprintf("Failed to sync IP blacklist: %v", err), "error")
	} else {
		gotIP = true
		for _, ip := range ips {
			if ip != "" && !strings.Contains(ip, "/") {
				cidr := ip + "/32"
				if _, _, err := net.ParseCIDR(cidr); err != nil {
					log.Printf("[Fetcher-Warning] Invalid IP format skipped: %s", ip)
					continue
				}
				if m.IsWhitelisted(cidr) {
					continue
				}
				fetched[cidr] = true
				if err := m.AnnounceBlackhole(cidr, "static"); err != nil {
					log.Printf("[GoBGP-Error] Failed to announce %s: %v", cidr, err)
				}
			}
		}
	}

	// Fetch CIDRs
	cidrs, err := m.fetchSyslogBlacklist("cidr")
	if err != nil {
		log.Printf("[GoBGP] Failed to fetch CIDR blacklist: %v", err)
		m.AddLog(fmt.Sprintf("Failed to sync CIDR blacklist: %v", err), "error")
	} else {
		gotCIDR = true
		for _, cidr := range cidrs {
			if cidr != "" {
				if _, _, err := net.ParseCIDR(cidr); err != nil {
					log.Printf("[Fetcher-Warning] Invalid CIDR format skipped: %s", cidr)
					continue
				}
				if m.IsWhitelisted(cidr) {
					continue
				}
				fetched[cidr] = true
				if err := m.AnnounceBlackhole(cidr, "static"); err != nil {
					log.Printf("[GoBGP-Error] Failed to announce %s: %v", cidr, err)
				}
			}
		}
	}

	// If both fetches failed, skip cleanup to preserve existing routes
	if !gotIP || !gotCIDR {
		log.Printf("[GoBGP] Partial/Full fetch failure (IP: %v, CIDR: %v). Skipping cleanup.", !gotIP, !gotCIDR)
		m.syslogMu.Lock()
		m.syslogStats.LastStatus = "warning"
		m.syslogStats.ErrorMsg = "Partial fetch failure - Cleanup skipped"
		m.syslogStats.LastSync = time.Now()
		m.syslogMu.Unlock()
		return
	}

	// FIX: Safety Valve - read blacklisted count under proper lock (was a data race)
	m.mu.RLock()
	currentCount := len(m.blacklisted)
	m.mu.RUnlock()

	newCount := len(fetched)

	if currentCount > models.SafetyValveMinRoutes && newCount < models.SafetyValveMaxDrop {
		log.Printf("[GoBGP] CRITICAL SAFETY VALVE: Suspicious drop (%d -> %d). Aborting cleanup.", currentCount, newCount)
		m.syslogMu.Lock()
		m.syslogStats.LastStatus = "warning"
		m.syslogStats.ErrorMsg = fmt.Sprintf("Safety Valve Triggered: %d -> %d routes", currentCount, newCount)
		m.syslogStats.LastSync = time.Now()
		m.syslogMu.Unlock()
		return
	}

	// FIX: Lock ordering - collect dynamic routes first (separate lock), then iterate blacklisted
	// Previously locked mu first then dynamicMu inside, risking deadlock with opposite ordering elsewhere
	m.dynamicMu.RLock()
	dynamicSet := make(map[string]bool, len(m.dynamicRoutes))
	for k := range m.dynamicRoutes {
		dynamicSet[k] = true
	}
	m.dynamicMu.RUnlock()

	m.mu.Lock()
	var toWithdraw []string
	for cidr := range m.blacklisted {
		if dynamicSet[cidr] {
			continue
		}
		if !fetched[cidr] {
			toWithdraw = append(toWithdraw, cidr)
		}
	}
	m.mu.Unlock()

	for _, cidr := range toWithdraw {
		m.WithdrawBlackhole(cidr)
	}

	m.AddLog(fmt.Sprintf("Synced blacklist: %d IPs/CIDRs active", len(fetched)), "info")

	m.syslogMu.Lock()
	m.syslogStats = models.SyslogStats{
		Count:      len(fetched),
		LastSync:   time.Now(),
		LastStatus: "success",
	}
	m.syslogMu.Unlock()
}

// fetchSyslogBlacklist fetches data from the syslog API with retry
func (m *BGPManager) fetchSyslogBlacklist(listType string) ([]string, error) {
	baseURL := m.Config.SyslogEndpoint
	separator := "?"
	if strings.Contains(baseURL, "?") {
		separator = "&"
	}
	url := fmt.Sprintf("%s%stype=%s&all=1&format=txt", baseURL, separator, listType)
	log.Printf("[Fetcher] Requesting: %s", url)

	client := http.Client{Timeout: 10 * time.Second}
	var lastErr error

	for attempt := 1; attempt <= models.MaxRetryAttempts; attempt++ {
		// FIX: Extract fetch to separate function to avoid defer-in-loop resource leak
		result, err := m.doFetch(&client, url, listType)
		if err == nil {
			return result, nil
		}
		lastErr = err

		if attempt < models.MaxRetryAttempts {
			jitter := time.Duration(rand.Intn(250)) * time.Millisecond
			sleep := models.RetryBaseDelay*time.Duration(1<<uint(attempt-1)) + jitter
			time.Sleep(sleep)
		}
	}

	return nil, fmt.Errorf("fetch failed after %d attempts for %s: %w", models.MaxRetryAttempts, url, lastErr)
}

// doFetch performs a single HTTP fetch attempt
// FIX: Extracted from the retry loop so defer resp.Body.Close() works correctly per-attempt
func (m *BGPManager) doFetch(client *http.Client, url string, listType string) ([]string, error) {
	resp, err := client.Get(url)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("bad status: %s", resp.Status)
	}

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}

	log.Printf("[Fetcher] Success %s: %d bytes", listType, len(body))
	lines := strings.Split(string(body), "\n")
	var result []string
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed != "" && !strings.HasPrefix(trimmed, "#") {
			result = append(result, trimmed)
		}
	}
	log.Printf("[Fetcher] Parsed %d items from %s", len(result), listType)
	return result, nil
}

// syncNetflowAttacks fetches the JSON attacks array from Netflow Engine
func (m *BGPManager) syncNetflowAttacks() {
	url := m.Config.SyslogEndpoint
	log.Printf("[NetflowSync] Requesting: %s", url)

	client := http.Client{Timeout: 10 * time.Second}
	var body []byte
	var err error

	for attempt := 1; attempt <= models.MaxRetryAttempts; attempt++ {
		body, err = m.fetchJSONRaw(&client, url)
		if err == nil {
			break
		}
		if attempt < models.MaxRetryAttempts {
			jitter := time.Duration(rand.Intn(250)) * time.Millisecond
			sleep := models.RetryBaseDelay*time.Duration(1<<uint(attempt-1)) + jitter
			time.Sleep(sleep)
		}
	}

	if err != nil {
		log.Printf("[NetflowSync] Failed to fetch attacks: %v", err)
		m.syslogMu.Lock()
		m.syslogStats.LastStatus = "error"
		m.syslogStats.ErrorMsg = err.Error()
		m.syslogStats.LastSync = time.Now()
		m.syslogMu.Unlock()
		return
	}

	var attacks []models.NetflowAttackEvent
	if err := json.Unmarshal(body, &attacks); err != nil {
		log.Printf("[NetflowSync] Failed to parse JSON: %v", err)
		return
	}

	log.Printf("[NetflowSync] Parsed %d attacks", len(attacks))
	processed := 0
	minScore := m.ConfigStore.GetGlobal().MinThreatScore

	for _, attack := range attacks {
		score := attack.Details.Score

		// --- Source IP blackhole (attacker-based RTBH) ---
		if attack.SourceIP != "" {
			cidr, err := models.NormalizeCIDR(attack.SourceIP)
			if err == nil && !m.IsWhitelisted(cidr) && score >= minScore {
				durationMins := score * 5
				if durationMins <= 0 {
					durationMins = 5
				}
				duration := time.Duration(durationMins) * time.Minute
				m.RegisterDynamicRoute(cidr, duration)
				if err := m.AnnounceBlackhole(cidr, "dynamic"); err != nil {
					log.Printf("[NetflowSync] Failed to announce src %s: %v", cidr, err)
				} else {
					processed++
					log.Printf("[NetflowSync] Source RTBH: %s (score=%d, dur=%dmin)", cidr, score, durationMins)
				}
			}
		}

		// --- Destination IP blackhole (victim eviction - last resort) ---
		// Only applied when score is high (>= 20) to avoid false positives
		if attack.TargetIP != "" && score >= 20 {
			cidr, err := models.NormalizeCIDR(attack.TargetIP)
			if err == nil && !m.IsWhitelisted(cidr) {
				// For destination-based RTBH, duration is also score-proportional
				durationMins := score * 5
				if durationMins <= 0 {
					durationMins = 5
				}
				duration := time.Duration(durationMins) * time.Minute
				m.RegisterDynamicRoute(cidr, duration)
				if err := m.AnnounceBlackhole(cidr, "dynamic"); err != nil {
					log.Printf("[NetflowSync] Failed to announce dst %s: %v", cidr, err)
				} else {
					processed++
					log.Printf("[NetflowSync] Destination RTBH (eviction): %s (score=%d, dur=%dmin)", cidr, score, durationMins)
				}
			}
		}
	}

	m.syslogMu.Lock()
	m.syslogStats = models.SyslogStats{
		Count:      processed,
		LastSync:   time.Now(),
		LastStatus: "success",
	}
	m.syslogMu.Unlock()
}

func (m *BGPManager) fetchJSONRaw(client *http.Client, url string) ([]byte, error) {
	resp, err := client.Get(url)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("bad status: %s", resp.Status)
	}
	return io.ReadAll(resp.Body)
}
