package main

import (
	"encoding/json"
	"os"
	"sync"
)

type GlobalConfig struct {
	LocalAS         uint32 `json:"local_as"`
	RouterID        string `json:"router_id"`
	DynamicDuration int    `json:"dynamic_duration"` // Duration in minutes (default 5)
	MinThreatScore  int    `json:"min_threat_score"` // Minimum score to trigger block (default 40)
}

type ConfigStore struct {
	Global GlobalConfig `json:"global"`
	path   string
	mu     sync.RWMutex
}

func NewConfigStore(path string) *ConfigStore {
	return &ConfigStore{
		path: path,
	}
}

func (cs *ConfigStore) Load() error {
	cs.mu.Lock()
	defer cs.mu.Unlock()

	data, err := os.ReadFile(cs.path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil // No config file yet
		}
		return err
	}

	return json.Unmarshal(data, &cs.Global)
}

func (cs *ConfigStore) Save(cfg GlobalConfig) error {
	cs.mu.Lock()
	defer cs.mu.Unlock()

	cs.Global = cfg
	
	// Create wrapper struct to match Load structure if needed, 
	// but here we just save the GlobalConfig object or wrap it.
	// Let's wrap it to match Load: json.Unmarshal(data, &cs.Global) 
	// Wait, if I unmarshal into &cs.Global, the JSON should look like {"local_as":..., "router_id":...}
	// So I should marshal cfg directly.
	
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(cs.path, data, 0644)
}
