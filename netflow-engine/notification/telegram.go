package notification

import (
	"fmt"
	"log"
	"net/http"
	"net/url"
	"netflow-engine/internal/types"
	"netflow-engine/internal/utils"
	"strconv"
	"strings"
	"time"
)

// Notifier defines the interface for sending alerts
type Notifier interface {
	SendAttackAlert(event types.AttackEvent)
	SendSystemAlert(subject, body string)
}

// TelegramNotifier sends alerts to Telegram
type TelegramNotifier struct {
	BotToken     string
	ChatID       string
	AppName      string
	SourceServer string
	client       *http.Client
}

// NewTelegramNotifier creates a new Telegram notifier
func NewTelegramNotifier(token, chatID, appName, sourceServer string) *TelegramNotifier {
	return &TelegramNotifier{
		BotToken:     token,
		ChatID:       chatID,
		AppName:      appName,
		SourceServer: sourceServer,
		client:       &http.Client{Timeout: 10 * time.Second},
	}
}

// SendAttackAlert sends an attack alert to Telegram
func (t *TelegramNotifier) SendAttackAlert(event types.AttackEvent) {
	if t.BotToken == "" || t.ChatID == "" {
		return
	}

	// Extract details
	flowVersion := "unknown"
	severity := "unknown"
	confidence := "unknown"
	exporterVendor := "unknown"
	score := 0
	profileName := "default"
	var matchedPatterns []string

	if event.Details != nil {
		if v, ok := event.Details["flow_version"]; ok {
			flowVersion = fmt.Sprintf("%v", v)
		}
		if v, ok := event.Details["severity"]; ok {
			severity = fmt.Sprintf("%v", v)
		}
		if v, ok := event.Details["confidence"]; ok {
			confidence = fmt.Sprintf("%v", v)
		}
		if v, ok := event.Details["exporter_vendor"]; ok {
			exporterVendor = fmt.Sprintf("%v", v)
		}
		if v, ok := event.Details["score"]; ok {
			score = parseAlertScore(v)
		}
		if v, ok := event.Details["profile_name"]; ok {
			profileName = fmt.Sprintf("%v", v)
		}
		if v, ok := event.Details["matched_patterns"]; ok {
			if patterns, ok2 := v.([]string); ok2 {
				matchedPatterns = patterns
			}
		}
	}

	// Format BPS nicely
	bpsMbps := event.BPS * 8 / 1024 / 1024
	bpsStr := fmt.Sprintf("%d Mbps", bpsMbps)
	if bpsMbps >= 1000 {
		bpsStr = fmt.Sprintf("%.2f Gbps", float64(bpsMbps)/1024)
	}

	// Format patterns
	patternsStr := "-"
	if len(matchedPatterns) > 0 {
		patternsStr = ""
		for _, p := range matchedPatterns {
			patternsStr += "`" + p + "` "
		}
	}

	var msg string
	if event.TargetIP != "" && event.SourceIP == "" {
		// --- Destination-based detection (volumetric flood toward victim) ---
		msg = fmt.Sprintf(
			"🔵 *VOLUMETRIC FLOOD DETECTED* 🔵\n\n"+
				"🎯 *Victim IP:* `%s`\n"+
				"🔥 *Attack Type:* %s\n"+
				"📊 *Severity:* %s  |  *Conf:* %s%%\n"+
				"⚡️ *Score:* %d\n"+
				"🚀 *Traffic:* %d PPS / %s\n"+
				"📡 *Profile:* %s  |  *Flow:* v%s\n"+
				"🏷 *Vendor:* %s\n"+
				"🧩 *Patterns:* %s\n"+
				"⏱ *Time:* %s\n"+
				"🖥 *Server:* `%s` | 📦 `%s`\n\n"+
				"🚨 *Action:* Destination RTBH — Victim IP Evicted!",
			event.TargetIP,
			event.AttackType,
			severity, confidence,
			score,
			event.PPS, bpsStr,
			profileName, flowVersion,
			exporterVendor,
			patternsStr,
			time.Unix(event.Timestamp, 0).Format("15:04:05"),
			t.SourceServer, t.AppName,
		)
	} else {
		// --- Source-based detection (attacker IP) ---
		sourceIP := event.SourceIP
		if sourceIP == "" {
			sourceIP = utils.IntToIP(event.IP)
		}
		msg = fmt.Sprintf(
			"⚠️ *DDoS ATTACK DETECTED* ⚠️\n\n"+
				"🔴 *Attacker IP:* `%s`\n"+
				"🔥 *Attack Type:* %s\n"+
				"📊 *Severity:* %s  |  *Conf:* %s%%\n"+
				"⚡️ *Score:* %d\n"+
				"🚀 *Traffic:* %d PPS / %s\n"+
				"📡 *Profile:* %s  |  *Flow:* v%s\n"+
				"🏷 *Vendor:* %s\n"+
				"🧩 *Patterns:* %s\n"+
				"⏱ *Time:* %s\n"+
				"🖥 *Server:* `%s` | 📦 `%s`\n\n"+
				"🛡 *Action:* Source RTBH Triggered ✅",
			sourceIP,
			event.AttackType,
			severity, confidence,
			score,
			event.PPS, bpsStr,
			profileName, flowVersion,
			exporterVendor,
			patternsStr,
			time.Unix(event.Timestamp, 0).Format("15:04:05"),
			t.SourceServer, t.AppName,
		)
	}

	// Send to Telegram API
	go func() {
		apiURL := fmt.Sprintf("https://api.telegram.org/bot%s/sendMessage", t.BotToken)
		data := url.Values{}
		data.Set("chat_id", t.ChatID)
		data.Set("text", msg)
		data.Set("parse_mode", "Markdown")

		resp, err := t.client.PostForm(apiURL, data)
		if err != nil {
			log.Printf("[Notification] Failed to send Telegram alert: %v", err)
			return
		}
		defer resp.Body.Close()

		if resp.StatusCode != http.StatusOK {
			log.Printf("[Notification] Telegram API returned status: %s", resp.Status)
		} else {
			log.Printf("[Notification] Alert sent for IP %s/%s", event.SourceIP, event.TargetIP)
		}
	}()
}

func (t *TelegramNotifier) SendSystemAlert(subject, body string) {
	if t.BotToken == "" || t.ChatID == "" {
		return
	}

	msg := fmt.Sprintf("🚨 *SYSTEM ALERT: %s* 🚨\n\n%s\n\n🖥 *Server:* `%s`\n📦 *App:* `%s`",
		subject, body, t.SourceServer, t.AppName)

	go func() {
		apiURL := fmt.Sprintf("https://api.telegram.org/bot%s/sendMessage", t.BotToken)
		data := url.Values{}
		data.Set("chat_id", t.ChatID)
		data.Set("text", msg)
		data.Set("parse_mode", "Markdown")

		resp, err := t.client.PostForm(apiURL, data)
		if err != nil {
			log.Printf("[Notification] Failed to send System alert: %v", err)
			return
		}
		defer resp.Body.Close()
	}()
}

func parseAlertScore(v interface{}) int {
	switch val := v.(type) {
	case int:
		return val
	case int64:
		return int(val)
	case uint8:
		return int(val)
	case uint64:
		return int(val)
	case float64:
		return int(val)
	case string:
		n, err := strconv.Atoi(strings.TrimSpace(val))
		if err == nil {
			return n
		}
	}
	return 0
}
