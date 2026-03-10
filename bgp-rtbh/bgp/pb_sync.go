package bgp

import (
	"context"
	"fmt"
	"log"
	"time"

	"bgp-rtbh/pb"
)

// startPocketBaseSync initializes the sync from PocketBase
func (m *BGPManager) startPocketBaseSync() {
	// Create context that cancels when stopChan is closed
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		<-m.stopChan
		cancel()
	}()

	log.Printf("[PocketBase] Starting real-time watcher on collection: %s", m.Config.PBCollection)

	err := m.PBClient.WatchRecords(ctx, m.Config.PBCollection, func(action string, record pb.IPBlacklistRecord) {
		log.Printf("[PocketBase] Event: %s for %s", action, record.Prefix)

		m.pbMu.Lock()
		if !record.Updated.Time().IsZero() && record.Updated.Time().After(m.pbLastSync) {
			m.pbLastSync = record.Updated.Time()
		}
		m.pbMu.Unlock()

		switch action {
		case "create", "update":
			if record.Active {
				m.handlePocketBaseUpdate(record)
			} else {
				m.WithdrawBlackhole(record.Prefix)
			}
		case "delete":
			m.WithdrawBlackhole(record.Prefix)
		}
	}, func() {
		// onConnect: Catch up missed events
		m.syncFromPocketBase()
	})

	if err != nil {
		log.Printf("[PocketBase] Watcher error: %v", err)
	}
}

// syncFromPocketBase fetches records and announces them (Catch-up mode)
func (m *BGPManager) syncFromPocketBase() {
	m.pbMu.Lock()
	lastSync := m.pbLastSync
	m.pbMu.Unlock()

	var records []pb.IPBlacklistRecord
	var err error

	if lastSync.IsZero() {
		log.Printf("[PocketBase] Performing initial full sync...")
		records, err = m.PBClient.ListRecords(m.Config.PBCollection)
	} else {
		// Catch up sync: fetch records updated after last successful sync
		// Format: 2006-01-02 15:04:05.000Z
		filter := fmt.Sprintf("updated > '%s' && active = true", lastSync.Format("2006-01-02 15:04:05.000Z"))
		log.Printf("[PocketBase] Catch-up sync from: %s", lastSync.Format(time.RFC3339))
		records, err = m.PBClient.ListRecordsWithFilter(m.Config.PBCollection, filter)
	}

	if err != nil {
		log.Printf("[PocketBase] Failed to fetch records: %v", err)
		return
	}

	for _, r := range records {
		m.handlePocketBaseUpdate(r)
		m.pbMu.Lock()
		if r.Updated.Time().After(m.pbLastSync) {
			m.pbLastSync = r.Updated.Time()
		}
		m.pbMu.Unlock()
	}

	if len(records) > 0 {
		log.Printf("[PocketBase] Sync complete. Processed %d records.", len(records))
	} else if lastSync.IsZero() {
		log.Printf("[PocketBase] Initial sync complete (no records found).")
		m.pbMu.Lock()
		m.pbLastSync = time.Now()
		m.pbMu.Unlock()
	}
}

// handlePocketBaseUpdate processes a single record update from PocketBase
func (m *BGPManager) handlePocketBaseUpdate(record pb.IPBlacklistRecord) {
	// If it's dynamic and has an expiry, register it
	if record.Type == "dynamic" && !record.ExpiresAt.IsZero() {
		duration := time.Until(record.ExpiresAt.Time())
		if duration > 0 {
			m.RegisterDynamicRoute(record.Prefix, duration)
		} else if record.Active {
			// Record is already expired but still marked active in PB
			log.Printf("[PocketBase] Record %s is already expired. Deactivating...", record.Prefix)
			record.Active = false
			go m.PBClient.UpsertIPBlacklistRecord(m.Config.PBCollection, record)
			return // Don't announce
		}
	}

	// Announce to GoBGP
	if record.Active {
		if err := m.AnnounceBlackhole(record.Prefix, record.Type); err != nil {
			log.Printf("[PocketBase] Failed to announce %s: %v", record.Prefix, err)
		}
	} else {
		m.WithdrawBlackhole(record.Prefix)
	}
}
