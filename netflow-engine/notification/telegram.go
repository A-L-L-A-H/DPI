package notification

import (
	"fmt"
	"log"
	"net/http"
	"netflow-engine/internal/types"
	"netflow-engine/internal/utils"
	"net/url"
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

	ipStr := utils.IntToIP(event.IP)
	flowVersion := "unknown"
	severity := "unknown"
	confidence := "unknown"
	exporterVendor := "unknown"
	exporterDomainID := "unknown"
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
		if v, ok := event.Details["exporter_domain_id"]; ok {
			exporterDomainID = fmt.Sprintf("%v", v)
		}
	}
	
	// Format the message
	msg := fmt.Sprintf(
		"⚠️ *DDoS DETECTED!* ⚠️\n\n"+
			"🛑 *Target IP:* `%s`\n"+
			"🔢 *Flow Version:* v%s\n"+
			"🏷 *Exporter Vendor:* %s\n"+
			"🆔 *Exporter Domain:* %s\n"+
			"🔥 *Attack Type:* %s\n"+
			"📊 *Severity:* %s\n"+
			"🎯 *Confidence:* %s%%\n"+
			"🚀 *Speed:* %d PPS / %d Mbps\n"+
			"⏱ *Time:* %s\n"+
			"🖥 *Source Server:* `%s`\n"+
			"📦 *App:* `%s`\n\n"+
			"🛡 *Action:* Mitigation Triggered ✅",
		ipStr,
		flowVersion,
		exporterVendor,
		exporterDomainID,
		event.AttackType,
		severity,
		confidence,
		event.PPS,
		event.BPS/1024/1024*8, // Convert Bytes/s to Mbps roughly
		time.Unix(event.Timestamp, 0).Format("15:04:05"),
		t.SourceServer,
		t.AppName,
	)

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
			log.Printf("[Notification] Alert sent for IP %s", ipStr)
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
