package feeds

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"bgp-rtbh/sqlitestore"
)

// Feed represents a prefix feed (e.g. CDN routes, peering routes, blackhole)
type Feed struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	Description string    `json:"description"`
	Prefixes    []string  `json:"prefixes"`
	NextHop     string    `json:"next_hop"`
	Community   string    `json:"community"`
	Active      bool      `json:"active"`
	CreatedAt   time.Time `json:"created_at"`
}

// FeedStore manages feed configurations with SQLite persistence
type FeedStore struct {
	Feeds []Feed `json:"feeds"`
	mu    sync.RWMutex
	path  string
	db    *sqlitestore.DB
}

// NewFeedStore creates a new FeedStore
func NewFeedStore(path string) *FeedStore {
	return &FeedStore{
		Feeds: []Feed{},
		path:  path,
	}
}

func (fs *FeedStore) ensureDB() (*sqlitestore.DB, error) {
	if fs.db != nil {
		return fs.db, nil
	}
	db, err := sqlitestore.Open(filepath.Join(filepath.Dir(fs.path), "bgp.db"))
	if err != nil {
		return nil, err
	}
	fs.db = db
	return db, nil
}

// Close closes the underlying SQLite handle.
func (fs *FeedStore) Close() error {
	fs.mu.Lock()
	defer fs.mu.Unlock()
	if fs.db == nil {
		return nil
	}
	err := fs.db.Close()
	fs.db = nil
	return err
}

// Load reads feeds from SQLite (migrating legacy feeds.json once if empty)
func (fs *FeedStore) Load() error {
	fs.mu.Lock()
	defer fs.mu.Unlock()

	db, err := fs.ensureDB()
	if err != nil {
		return err
	}
	if raw, ok, err := db.LoadJSON("feeds"); err != nil {
		return err
	} else if ok {
		return json.Unmarshal([]byte(raw), &fs.Feeds)
	}

	if data, err := os.ReadFile(fs.path); err == nil {
		if err := json.Unmarshal(data, fs); err != nil {
			return err
		}
		return fs.save()
	} else if !os.IsNotExist(err) {
		return err
	}
	return fs.save()
}

// save writes feeds to SQLite (must be called with lock held)
func (fs *FeedStore) save() error {
	db, err := fs.ensureDB()
	if err != nil {
		return err
	}
	data, err := json.Marshal(fs.Feeds)
	if err != nil {
		return err
	}
	return db.SaveJSON("feeds", string(data))
}

// generateID creates a short random hex ID
func generateID() string {
	b := make([]byte, 4)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// AddFeed adds a new feed
func (fs *FeedStore) AddFeed(f Feed) (Feed, error) {
	fs.mu.Lock()
	defer fs.mu.Unlock()

	for _, existing := range fs.Feeds {
		if existing.Name == f.Name {
			return Feed{}, fmt.Errorf("feed with name %q already exists", f.Name)
		}
	}

	f.ID = generateID()
	f.CreatedAt = time.Now()
	fs.Feeds = append(fs.Feeds, f)
	return f, fs.save()
}

// UpdateFeed updates an existing feed by ID
func (fs *FeedStore) UpdateFeed(id string, updated Feed) (Feed, error) {
	fs.mu.Lock()
	defer fs.mu.Unlock()

	for i, f := range fs.Feeds {
		if f.ID == id {
			updated.ID = id
			updated.CreatedAt = f.CreatedAt
			fs.Feeds[i] = updated
			return updated, fs.save()
		}
	}
	return Feed{}, os.ErrNotExist
}

// RemoveFeed removes a feed by ID
func (fs *FeedStore) RemoveFeed(id string) error {
	fs.mu.Lock()
	defer fs.mu.Unlock()

	newFeeds := make([]Feed, 0, len(fs.Feeds))
	found := false
	for _, f := range fs.Feeds {
		if f.ID != id {
			newFeeds = append(newFeeds, f)
		} else {
			found = true
		}
	}
	if !found {
		return os.ErrNotExist
	}

	fs.Feeds = newFeeds
	return fs.save()
}

// GetFeeds returns a thread-safe copy of all feeds
func (fs *FeedStore) GetFeeds() []Feed {
	fs.mu.RLock()
	defer fs.mu.RUnlock()
	result := make([]Feed, len(fs.Feeds))
	copy(result, fs.Feeds)
	return result
}

// GetFeed finds a feed by ID
func (fs *FeedStore) GetFeed(id string) (Feed, bool) {
	fs.mu.RLock()
	defer fs.mu.RUnlock()
	for _, f := range fs.Feeds {
		if f.ID == id {
			return f, true
		}
	}
	return Feed{}, false
}

// GetActiveFeeds returns only active feeds
func (fs *FeedStore) GetActiveFeeds() []Feed {
	fs.mu.RLock()
	defer fs.mu.RUnlock()
	result := []Feed{}
	for _, f := range fs.Feeds {
		if f.Active {
			result = append(result, f)
		}
	}
	return result
}

// FeedCount returns the number of feeds
func (fs *FeedStore) FeedCount() int {
	fs.mu.RLock()
	defer fs.mu.RUnlock()
	return len(fs.Feeds)
}
