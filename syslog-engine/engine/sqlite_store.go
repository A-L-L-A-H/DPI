package engine

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

type DomainRule struct {
	Domain    string `json:"domain"`
	Category  string `json:"category"`
	Type      string `json:"type"`
	UpdatedAt string `json:"updatedAt,omitempty"`
}

type SavedFilter struct {
	ID        string         `json:"id"`
	Name      string         `json:"name"`
	Engine    string         `json:"engine"`
	Query     AnalyticsQuery `json:"query"`
	CreatedAt string         `json:"createdAt"`
}

type sqliteConfigStore struct {
	db *sql.DB
}

func openSQLiteConfigStore(dataDir string) (*sqliteConfigStore, error) {
	if dataDir == "" {
		return nil, nil
	}
	if err := os.MkdirAll(dataDir, 0o755); err != nil {
		return nil, err
	}
	dbPath := filepath.Join(dataDir, "dpi.db")
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)

	for _, pragma := range []string{
		`PRAGMA journal_mode=WAL;`,
		`PRAGMA busy_timeout=5000;`,
	} {
		if _, err := db.Exec(pragma); err != nil {
			_ = db.Close()
			return nil, err
		}
	}

	schema := `
CREATE TABLE IF NOT EXISTS senders (
	sender_ip TEXT PRIMARY KEY,
	hostname TEXT NOT NULL,
	description TEXT NOT NULL DEFAULT '',
	location TEXT NOT NULL DEFAULT '',
	permit INTEGER NOT NULL DEFAULT 1,
	is_auto_created INTEGER NOT NULL DEFAULT 0,
	created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS ignored_domains (
	domain TEXT PRIMARY KEY,
	created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS domain_rules (
	domain TEXT PRIMARY KEY,
	category TEXT NOT NULL,
	rule_type TEXT NOT NULL DEFAULT 'Threats',
	updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS webhooks (
	id TEXT PRIMARY KEY,
	name TEXT NOT NULL,
	enabled INTEGER NOT NULL DEFAULT 1,
	type TEXT NOT NULL,
	config_json TEXT NOT NULL,
	cooldown_ms INTEGER NOT NULL DEFAULT 60000,
	created_at TEXT NOT NULL,
	updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS saved_filters (
	id TEXT PRIMARY KEY,
	name TEXT NOT NULL,
	engine TEXT NOT NULL,
	query_json TEXT NOT NULL,
	created_at TEXT NOT NULL
);`
	if _, err := db.Exec(schema); err != nil {
		_ = db.Close()
		return nil, err
	}

	store := &sqliteConfigStore{db: db}
	store.migrateLegacyJSON(dataDir)
	return store, nil
}

func (c *sqliteConfigStore) close() error {
	if c == nil || c.db == nil {
		return nil
	}
	return c.db.Close()
}

func (c *sqliteConfigStore) tableCount(table string) int {
	var cnt int
	_ = c.db.QueryRow("SELECT COUNT(*) FROM " + table).Scan(&cnt)
	return cnt
}

func (c *sqliteConfigStore) migrateLegacyJSON(dataDir string) {
	now := time.Now().UTC().Format(time.RFC3339)

	if c.tableCount("senders") == 0 {
		if raw, err := os.ReadFile(filepath.Join(dataDir, "senderHosts.json")); err == nil {
			var m map[string]SenderHost
			if json.Unmarshal(raw, &m) == nil {
				for k, v := range m {
					if v.SenderIP == "" {
						v.SenderIP = k
					}
					if v.Hostname == "" {
						v.Hostname = v.SenderIP
					}
					if v.CreatedAt == "" {
						v.CreatedAt = now
					}
					_ = c.upsertSender(v)
				}
			}
		}
	}

	if c.tableCount("ignored_domains") == 0 {
		if raw, err := os.ReadFile(filepath.Join(dataDir, "ignoredDomains.json")); err == nil {
			var list []string
			if json.Unmarshal(raw, &list) == nil {
				for _, d := range list {
					d = strings.ToLower(strings.TrimSpace(d))
					if d != "" {
						_ = c.addIgnoredDomain(d)
					}
				}
			}
		}
	}

	if c.tableCount("webhooks") == 0 {
		if raw, err := os.ReadFile(filepath.Join(dataDir, "webhooks.json")); err == nil {
			var rules []WebhookRule
			if json.Unmarshal(raw, &rules) == nil {
				for _, r := range rules {
					_ = c.upsertWebhook(r)
				}
			}
		}
	}

	if c.tableCount("domain_rules") == 0 {
		if raw, err := os.ReadFile(filepath.Join(dataDir, "extra.json")); err == nil {
			var rules []DomainRule
			if json.Unmarshal(raw, &rules) == nil {
				for _, r := range rules {
					if r.Domain != "" && r.Category != "" {
						_ = c.upsertDomainRule(r)
					}
				}
			}
		}
	}
}

func (c *sqliteConfigStore) loadAll() (map[string]*SenderHost, map[string]bool, map[string]DomainRule, []WebhookRule, []SavedFilter) {
	senders := make(map[string]*SenderHost)
	ignored := make(map[string]bool)
	domainRules := make(map[string]DomainRule)
	var webhooks []WebhookRule
	var filters []SavedFilter

	if rows, err := c.db.Query(`SELECT sender_ip, hostname, description, location, permit, is_auto_created, created_at FROM senders`); err == nil {
		defer rows.Close()
		for rows.Next() {
			var sh SenderHost
			var permit, auto int
			if rows.Scan(&sh.SenderIP, &sh.Hostname, &sh.Description, &sh.Location, &permit, &auto, &sh.CreatedAt) == nil {
				sh.Permit = permit != 0
				sh.IsAutoCreated = auto != 0
				senders[sh.SenderIP] = &sh
			}
		}
	}

	if rows, err := c.db.Query(`SELECT domain FROM ignored_domains`); err == nil {
		defer rows.Close()
		for rows.Next() {
			var d string
			if rows.Scan(&d) == nil && d != "" {
				ignored[d] = true
			}
		}
	}

	if rows, err := c.db.Query(`SELECT domain, category, rule_type, updated_at FROM domain_rules`); err == nil {
		defer rows.Close()
		for rows.Next() {
			var r DomainRule
			if rows.Scan(&r.Domain, &r.Category, &r.Type, &r.UpdatedAt) == nil && r.Domain != "" {
				domainRules[r.Domain] = r
			}
		}
	}

	if rows, err := c.db.Query(`SELECT id, name, enabled, type, config_json, cooldown_ms, created_at, updated_at FROM webhooks ORDER BY created_at`); err == nil {
		defer rows.Close()
		for rows.Next() {
			var id, name, typ, cfgJSON, created, updated string
			var enabled, cooldown int
			if rows.Scan(&id, &name, &enabled, &typ, &cfgJSON, &cooldown, &created, &updated) == nil {
				var rule WebhookRule
				_ = json.Unmarshal([]byte(cfgJSON), &rule)
				rule.ID = id
				rule.Name = name
				rule.Enabled = enabled != 0
				rule.Type = typ
				rule.CooldownMs = cooldown
				rule.CreatedAt = created
				rule.UpdatedAt = updated
				webhooks = append(webhooks, rule)
			}
		}
	}

	if rows, err := c.db.Query(`SELECT id, name, engine, query_json, created_at FROM saved_filters ORDER BY created_at DESC`); err == nil {
		defer rows.Close()
		for rows.Next() {
			var f SavedFilter
			var qJSON string
			if rows.Scan(&f.ID, &f.Name, &f.Engine, &qJSON, &f.CreatedAt) == nil {
				_ = json.Unmarshal([]byte(qJSON), &f.Query)
				filters = append(filters, f)
			}
		}
	}

	return senders, ignored, domainRules, webhooks, filters
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func (c *sqliteConfigStore) upsertSender(sh SenderHost) error {
	if c == nil {
		return nil
	}
	_, err := c.db.Exec(
		`INSERT INTO senders(sender_ip, hostname, description, location, permit, is_auto_created, created_at)
		 VALUES(?, ?, ?, ?, ?, ?, ?)
		 ON CONFLICT(sender_ip) DO UPDATE SET
		   hostname=excluded.hostname,
		   description=excluded.description,
		   location=excluded.location,
		   permit=excluded.permit`,
		sh.SenderIP, sh.Hostname, sh.Description, sh.Location, boolInt(sh.Permit), boolInt(sh.IsAutoCreated), sh.CreatedAt,
	)
	return err
}

func (c *sqliteConfigStore) deleteSender(ip string) error {
	if c == nil {
		return nil
	}
	_, err := c.db.Exec(`DELETE FROM senders WHERE sender_ip = ?`, ip)
	return err
}

func (c *sqliteConfigStore) addIgnoredDomain(domain string) error {
	if c == nil {
		return nil
	}
	_, err := c.db.Exec(
		`INSERT OR IGNORE INTO ignored_domains(domain, created_at) VALUES(?, ?)`,
		strings.ToLower(strings.TrimSpace(domain)), time.Now().UTC().Format(time.RFC3339),
	)
	return err
}

func (c *sqliteConfigStore) removeIgnoredDomain(domain string) error {
	if c == nil {
		return nil
	}
	_, err := c.db.Exec(`DELETE FROM ignored_domains WHERE domain = ?`, strings.ToLower(strings.TrimSpace(domain)))
	return err
}

func (c *sqliteConfigStore) upsertDomainRule(r DomainRule) error {
	if c == nil {
		return nil
	}
	if r.Type == "" {
		r.Type = "Threats"
	}
	if r.UpdatedAt == "" {
		r.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	}
	_, err := c.db.Exec(
		`INSERT INTO domain_rules(domain, category, rule_type, updated_at)
		 VALUES(?, ?, ?, ?)
		 ON CONFLICT(domain) DO UPDATE SET
		   category=excluded.category,
		   rule_type=excluded.rule_type,
		   updated_at=excluded.updated_at`,
		strings.ToLower(strings.TrimSpace(r.Domain)), r.Category, r.Type, r.UpdatedAt,
	)
	return err
}

func (c *sqliteConfigStore) deleteDomainRule(domain string) error {
	if c == nil {
		return nil
	}
	_, err := c.db.Exec(`DELETE FROM domain_rules WHERE domain = ?`, strings.ToLower(strings.TrimSpace(domain)))
	return err
}

func (c *sqliteConfigStore) upsertWebhook(rule WebhookRule) error {
	if c == nil {
		return nil
	}
	cfgJSON, err := json.Marshal(rule)
	if err != nil {
		return err
	}
	_, err = c.db.Exec(
		`INSERT INTO webhooks(id, name, enabled, type, config_json, cooldown_ms, created_at, updated_at)
		 VALUES(?, ?, ?, ?, ?, ?, ?, ?)
		 ON CONFLICT(id) DO UPDATE SET
		   name=excluded.name,
		   enabled=excluded.enabled,
		   type=excluded.type,
		   config_json=excluded.config_json,
		   cooldown_ms=excluded.cooldown_ms,
		   updated_at=excluded.updated_at`,
		rule.ID, rule.Name, boolInt(rule.Enabled), rule.Type, string(cfgJSON), rule.CooldownMs, rule.CreatedAt, rule.UpdatedAt,
	)
	return err
}

func (c *sqliteConfigStore) deleteWebhook(id string) error {
	if c == nil {
		return nil
	}
	_, err := c.db.Exec(`DELETE FROM webhooks WHERE id = ?`, id)
	return err
}

func (c *sqliteConfigStore) saveFilterPreset(f SavedFilter) error {
	if c == nil {
		return nil
	}
	qJSON, err := json.Marshal(f.Query)
	if err != nil {
		return err
	}
	if f.Engine == "" {
		f.Engine = "syslog"
	}
	_, err = c.db.Exec(
		`INSERT INTO saved_filters(id, name, engine, query_json, created_at)
		 VALUES(?, ?, ?, ?, ?)
		 ON CONFLICT(id) DO UPDATE SET
		   name=excluded.name,
		   engine=excluded.engine,
		   query_json=excluded.query_json`,
		f.ID, f.Name, f.Engine, string(qJSON), f.CreatedAt,
	)
	return err
}

func (c *sqliteConfigStore) deleteFilterPreset(id string) error {
	if c == nil {
		return nil
	}
	_, err := c.db.Exec(`DELETE FROM saved_filters WHERE id = ?`, id)
	return err
}

func (c *sqliteConfigStore) statsSummary() map[string]any {
	if c == nil {
		return map[string]any{"backend": "memory"}
	}
	return map[string]any{
		"backend": "sqlite",
		"tables": map[string]int{
			"senders":         c.tableCount("senders"),
			"ignored_domains": c.tableCount("ignored_domains"),
			"domain_rules":    c.tableCount("domain_rules"),
			"webhooks":        c.tableCount("webhooks"),
			"saved_filters":   c.tableCount("saved_filters"),
		},
	}
}

func newPresetID() string {
	return fmt.Sprintf("flt_%d", time.Now().UnixNano())
}
