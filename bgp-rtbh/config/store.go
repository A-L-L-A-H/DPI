package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sync"

	"bgp-rtbh/sqlitestore"
)

// GlobalConfig holds global runtime settings
type GlobalConfig struct {
	LocalAS         uint32   `json:"local_as"`
	RouterID        string   `json:"router_id"`
	DynamicDuration int      `json:"dynamic_duration"` // Duration in minutes
	MinThreatScore  int      `json:"min_threat_score"` // Minimum score to trigger block
	AppName         string   `json:"app_name"`         // Application name
	Whitelist       []string `json:"whitelist"`        // List of whitelisted IP/CIDR to ignore blocks
}

// ConfigStore manages persistent global configuration in SQLite
type ConfigStore struct {
	mu     sync.RWMutex
	Global GlobalConfig
	path   string
	db     *sqlitestore.DB
}

// NewConfigStore creates a new ConfigStore (deriving bgp.db beside legacy JSON path)
func NewConfigStore(path string) *ConfigStore {
	return &ConfigStore{
		path: path,
	}
}

func (cs *ConfigStore) ensureDB() (*sqlitestore.DB, error) {
	if cs.db != nil {
		return cs.db, nil
	}
	dbPath := filepath.Join(filepath.Dir(cs.path), "bgp.db")
	db, err := sqlitestore.Open(dbPath)
	if err != nil {
		return nil, err
	}
	cs.db = db
	return db, nil
}

// Close closes the underlying SQLite handle.
func (cs *ConfigStore) Close() error {
	cs.mu.Lock()
	defer cs.mu.Unlock()
	if cs.db == nil {
		return nil
	}
	err := cs.db.Close()
	cs.db = nil
	return err
}

// Load reads configuration from SQLite (migrating legacy config.json once if empty)
func (cs *ConfigStore) Load() error {
	cs.mu.Lock()
	defer cs.mu.Unlock()

	db, err := cs.ensureDB()
	if err != nil {
		return err
	}
	if raw, ok, err := db.LoadJSON("global_config"); err != nil {
		return err
	} else if ok {
		return json.Unmarshal([]byte(raw), &cs.Global)
	}

	data, err := os.ReadFile(cs.path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if err := json.Unmarshal(data, &cs.Global); err != nil {
		return err
	}
	return db.SaveJSON("global_config", string(data))
}

// Save persists configuration to SQLite
func (cs *ConfigStore) Save(cfg GlobalConfig) error {
	cs.mu.Lock()
	defer cs.mu.Unlock()

	cs.Global = cfg
	db, err := cs.ensureDB()
	if err != nil {
		return err
	}
	data, err := json.Marshal(cfg)
	if err != nil {
		return err
	}
	return db.SaveJSON("global_config", string(data))
}

// GetGlobal returns a thread-safe copy of the global config
func (cs *ConfigStore) GetGlobal() GlobalConfig {
	cs.mu.RLock()
	defer cs.mu.RUnlock()
	return cs.Global
}
