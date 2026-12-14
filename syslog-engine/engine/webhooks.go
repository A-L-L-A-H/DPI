package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"
)

type WebhookDispatcher struct {
	state           *State
	client          *http.Client
	telegramAPIBase string
	mu              sync.Mutex
	lastSent        map[string]time.Time
}

func NewWebhookDispatcher(state *State, client *http.Client) *WebhookDispatcher {
	if client == nil {
		client = &http.Client{Timeout: 8 * time.Second}
	}
	return &WebhookDispatcher{
		state:           state,
		client:          client,
		telegramAPIBase: "https://api.telegram.org",
		lastSent:        make(map[string]time.Time),
	}
}

func (d *WebhookDispatcher) SetTelegramAPIBase(base string) {
	if strings.TrimSpace(base) != "" {
		d.telegramAPIBase = strings.TrimRight(strings.TrimSpace(base), "/")
	}
}

func (d *WebhookDispatcher) HandleThreat(det ThreatDetection) {
	if d == nil || d.state == nil {
		return
	}
	now := time.Now()
	rules := d.state.ListWebhooks()
	for _, rule := range rules {
		if !rule.Enabled || !rule.Triggers.OnThreat {
			continue
		}
		if len(rule.Triggers.SenderFilter) > 0 && !slices.Contains(rule.Triggers.SenderFilter, det.SenderIP) {
			continue
		}
		if len(rule.Triggers.ThreatCategories) > 0 && !matchesCategory(rule.Triggers.ThreatCategories, det.Category) {
			continue
		}
		if !d.claimCooldown(rule.ID, rule.CooldownMs, now) {
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_, _ = d.SendRule(ctx, rule, map[string]any{
			"event":     "threat_detected",
			"source":    "syslog-engine",
			"detection": det,
		})
		cancel()
	}
}

func matchesCategory(allowed []string, got string) bool {
	for _, item := range allowed {
		if strings.EqualFold(strings.TrimSpace(item), strings.TrimSpace(got)) {
			return true
		}
	}
	return false
}

func (d *WebhookDispatcher) claimCooldown(id string, cooldownMs int, now time.Time) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	if cooldownMs > 0 {
		if prev, ok := d.lastSent[id]; ok && now.Sub(prev) < time.Duration(cooldownMs)*time.Millisecond {
			return false
		}
	}
	d.lastSent[id] = now
	return true
}

func (d *WebhookDispatcher) SendRule(ctx context.Context, rule WebhookRule, payload map[string]any) (int, error) {
	switch rule.Type {
	case "url":
		if rule.URL == nil || strings.TrimSpace(rule.URL.Endpoint) == "" {
			return http.StatusBadRequest, fmt.Errorf("webhook URL endpoint is required")
		}
		method := strings.ToUpper(strings.TrimSpace(rule.URL.Method))
		if method == "" {
			method = http.MethodPost
		}
		raw, err := json.Marshal(payload)
		if err != nil {
			return http.StatusInternalServerError, err
		}
		req, err := http.NewRequestWithContext(ctx, method, rule.URL.Endpoint, bytes.NewReader(raw))
		if err != nil {
			return http.StatusBadRequest, err
		}
		req.Header.Set("Content-Type", "application/json")
		for k, v := range rule.URL.Headers {
			if strings.TrimSpace(k) != "" {
				req.Header.Set(k, v)
			}
		}
		resp, err := d.client.Do(req)
		if err != nil {
			return http.StatusBadGateway, err
		}
		defer resp.Body.Close()
		if resp.StatusCode >= 400 {
			return resp.StatusCode, fmt.Errorf("webhook returned HTTP %d", resp.StatusCode)
		}
		return resp.StatusCode, nil

	case "telegram":
		if rule.Telegram == nil || strings.TrimSpace(rule.Telegram.BotToken) == "" || strings.TrimSpace(rule.Telegram.ChatID) == "" {
			return http.StatusBadRequest, fmt.Errorf("telegram botToken and chatId are required")
		}
		raw, _ := json.Marshal(payload)
		text := fmt.Sprintf("[%s] %s", rule.Name, string(raw))
		if det, ok := payload["detection"].(ThreatDetection); ok {
			text = fmt.Sprintf("DPI Alert (%s): category=%s client=%s domain=%s sender=%s",
				rule.Name, det.Category, det.ClientIP, det.Domain, det.SenderIP)
		} else if ev, _ := payload["event"].(string); ev == "test" {
			text = fmt.Sprintf("DPI Webhook Test (%s): syslog-engine online", rule.Name)
		}
		body, _ := json.Marshal(map[string]any{
			"chat_id": rule.Telegram.ChatID,
			"text":    text,
		})
		endpoint := fmt.Sprintf("%s/bot%s/sendMessage", d.telegramAPIBase, rule.Telegram.BotToken)
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
		if err != nil {
			return http.StatusBadRequest, err
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := d.client.Do(req)
		if err != nil {
			return http.StatusBadGateway, err
		}
		defer resp.Body.Close()
		if resp.StatusCode >= 400 {
			return resp.StatusCode, fmt.Errorf("telegram API returned HTTP %d", resp.StatusCode)
		}
		return resp.StatusCode, nil

	default:
		return http.StatusBadRequest, fmt.Errorf("unsupported webhook type %q", rule.Type)
	}
}
