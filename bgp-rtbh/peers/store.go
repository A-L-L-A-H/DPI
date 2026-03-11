package peers

import (
	"encoding/json"
	"os"
	"sync"
)

// PeerConfig defines a BGP peer
type PeerConfig struct {
	ASN           uint32   `json:"asn"`
	Address       string   `json:"address"`
	TenantName    string   `json:"tenant_name"`
	RouteTypes    []string `json:"route_types"`
	Subscriptions []string `json:"subscriptions"` // Feed IDs
}

// PeerStore manages peer configurations with file persistence
type PeerStore struct {
	Peers []PeerConfig `json:"peers"`
	mu    sync.RWMutex
	path  string
}

// NewPeerStore creates a new PeerStore
func NewPeerStore(path string) *PeerStore {
	return &PeerStore{
		Peers: []PeerConfig{},
		path:  path,
	}
}

// Load reads peers from disk
func (ps *PeerStore) Load() error {
	ps.mu.Lock()
	defer ps.mu.Unlock()

	data, err := os.ReadFile(ps.path)
	if err != nil {
		if os.IsNotExist(err) {
			return ps.save()
		}
		return err
	}

	return json.Unmarshal(data, ps)
}

// save writes peers to disk (must be called with lock held)
func (ps *PeerStore) save() error {
	data, err := json.MarshalIndent(ps, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(ps.path, data, 0644)
}

// AddPeer adds a new peer, returns os.ErrExist if address already exists
func (ps *PeerStore) AddPeer(p PeerConfig) error {
	ps.mu.Lock()
	defer ps.mu.Unlock()

	for _, existing := range ps.Peers {
		if existing.Address == p.Address {
			return os.ErrExist
		}
	}

	ps.Peers = append(ps.Peers, p)
	return ps.save()
}

// RemovePeer removes a peer by address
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
	return ps.save()
}

// UpdatePeer updates an existing peer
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
	return ps.save()
}

// GetPeers returns a thread-safe copy of all peers
func (ps *PeerStore) GetPeers() []PeerConfig {
	ps.mu.RLock()
	defer ps.mu.RUnlock()
	result := make([]PeerConfig, len(ps.Peers))
	copy(result, ps.Peers)
	return result
}

// PeerCount returns the number of peers
func (ps *PeerStore) PeerCount() int {
	ps.mu.RLock()
	defer ps.mu.RUnlock()
	return len(ps.Peers)
}

// GetPeer finds a peer by address
func (ps *PeerStore) GetPeer(address string) (PeerConfig, bool) {
	ps.mu.RLock()
	defer ps.mu.RUnlock()
	for _, p := range ps.Peers {
		if p.Address == address {
			return p, true
		}
	}
	return PeerConfig{}, false
}
