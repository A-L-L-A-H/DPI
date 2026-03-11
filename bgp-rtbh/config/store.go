package config

import (
	"encoding/json"
	"os"
	"sync"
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

// ConfigStore manages persistent global configuration
type ConfigStore struct {
	mu     sync.RWMutex
	Global GlobalConfig
	path   string
}

// NewConfigStore creates a new ConfigStore
func NewConfigStore(path string) *ConfigStore {
	return &ConfigStore{
		path: path,
	}
}

// Load reads configuration from disk
func (cs *ConfigStore) Load() error {
	cs.mu.Lock()
	defer cs.mu.Unlock()

	data, err := os.ReadFile(cs.path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}

	return json.Unmarshal(data, &cs.Global)
}

// Save persists configuration to disk
func (cs *ConfigStore) Save(cfg GlobalConfig) error {
	cs.mu.Lock()
	defer cs.mu.Unlock()

	cs.Global = cfg
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(cs.path, data, 0644)
}

// GetGlobal returns a thread-safe copy of the global config
func (cs *ConfigStore) GetGlobal() GlobalConfig {
	cs.mu.RLock()
	defer cs.mu.RUnlock()
	return cs.Global
}
