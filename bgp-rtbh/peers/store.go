package peers

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sync"

	"bgp-rtbh/sqlitestore"
)

// PeerConfig defines a BGP peer
type PeerConfig struct {
	ASN           uint32   `json:"asn"`
	Address       string   `json:"address"`
	TenantName    string   `json:"tenant_name"`
	RouteTypes    []string `json:"route_types"`
	Subscriptions []string `json:"subscriptions"` // Feed IDs
}

// PeerStore manages peer configurations with SQLite persistence
type PeerStore struct {
	Peers []PeerConfig `json:"peers"`
	mu    sync.RWMutex
	path  string
	db    *sqlitestore.DB
}

// NewPeerStore creates a new PeerStore
func NewPeerStore(path string) *PeerStore {
	return &PeerStore{
		Peers: []PeerConfig{},
		path:  path,
	}
}

func (ps *PeerStore) ensureDB() (*sqlitestore.DB, error) {
	if ps.db != nil {
		return ps.db, nil
	}
	db, err := sqlitestore.Open(filepath.Join(filepath.Dir(ps.path), "bgp.db"))
	if err != nil {
		return nil, err
	}
	ps.db = db
	return db, nil
}

// Close closes the underlying SQLite handle.
func (ps *PeerStore) Close() error {
	ps.mu.Lock()
	defer ps.mu.Unlock()
	if ps.db == nil {
		return nil
	}
	err := ps.db.Close()
	ps.db = nil
	return err
}

// Load reads peers from SQLite (migrating legacy peers.json once if empty)
func (ps *PeerStore) Load() error {
	ps.mu.Lock()
	defer ps.mu.Unlock()

	db, err := ps.ensureDB()
	if err != nil {
		return err
	}
	if raw, ok, err := db.LoadJSON("peers"); err != nil {
		return err
	} else if ok {
		return json.Unmarshal([]byte(raw), &ps.Peers)
	}

	if data, err := os.ReadFile(ps.path); err == nil {
		if err := json.Unmarshal(data, ps); err != nil {
			return err
		}
		return ps.save()
	} else if !os.IsNotExist(err) {
		return err
	}
	return ps.save()
}

// save writes peers to SQLite (must be called with lock held)
func (ps *PeerStore) save() error {
	db, err := ps.ensureDB()
	if err != nil {
		return err
	}
	data, err := json.Marshal(ps.Peers)
	if err != nil {
		return err
	}
	return db.SaveJSON("peers", string(data))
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
