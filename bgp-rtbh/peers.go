package main

import (
	"encoding/json"
	"os"
	"sync"
)

type PeerConfig struct {
	ASN        uint32   `json:"asn"`
	Address    string   `json:"address"`
	TenantName string   `json:"tenant_name"` // New field
	RouteTypes []string `json:"route_types"` // "static", "dynamic"
}

type PeerStore struct {
	Peers []PeerConfig `json:"peers"`
	mu    sync.RWMutex
	path  string
}

func NewPeerStore(path string) *PeerStore {
	return &PeerStore{
		Peers: []PeerConfig{},
		path:  path,
	}
}

func (ps *PeerStore) Load() error {
	ps.mu.Lock()
	defer ps.mu.Unlock()

	data, err := os.ReadFile(ps.path)
	if err != nil {
		if os.IsNotExist(err) {
			// Create default if not exists
			return ps.Save()
		}
		return err
	}

	return json.Unmarshal(data, ps)
}

func (ps *PeerStore) Save() error {
	data, err := json.MarshalIndent(ps, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(ps.path, data, 0644)
}

func (ps *PeerStore) AddPeer(p PeerConfig) error {
	ps.mu.Lock()
	defer ps.mu.Unlock()
	
	// Check duplicate
	for _, existing := range ps.Peers {
		if existing.Address == p.Address {
			return os.ErrExist
		}
	}
	
	ps.Peers = append(ps.Peers, p)
	return ps.Save()
}

func (ps *PeerStore) RemovePeer(address string) error {
	ps.mu.Lock()
	defer ps.mu.Unlock()
	
	newPeers := []PeerConfig{}
	found := false
	for _, p := range ps.Peers {
		if p.Address != address {
			newPeers = append(newPeers, p)
		} else {
			found = true
		}
	}
	if !found {
		return os.ErrNotExist
	}
	
	ps.Peers = newPeers
	return ps.Save()
}

func (ps *PeerStore) UpdatePeer(oldAddress string, updated PeerConfig) error {
	ps.mu.Lock()
	defer ps.mu.Unlock()

	index := -1
	for i, p := range ps.Peers {
		if p.Address == oldAddress {
			index = i
			break
		}
	}
	if index == -1 {
		return os.ErrNotExist
	}

	for i, p := range ps.Peers {
		if i != index && p.Address == updated.Address {
			return os.ErrExist
		}
	}

	ps.Peers[index] = updated
	return ps.Save()
}
