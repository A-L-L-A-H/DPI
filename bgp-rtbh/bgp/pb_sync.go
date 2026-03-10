package bgp

import (
	"context"
	"log"
	"time"

	"bgp-rtbh/pb"
)

// startPocketBaseSync initializes the sync from PocketBase
func (m *BGPManager) startPocketBaseSync() {
	// 1. Initial Sync
	m.syncFromPocketBase()

	// 2. Start Real-time Watcher
	log.Printf("[PocketBase] Starting real-time watcher on collection: %s", m.Config.PBCollection)

	// Create context that cancels when stopChan is closed
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		<-m.stopChan
		cancel()
	}()

	err := m.PBClient.WatchRecords(ctx, m.Config.PBCollection, func(action string, record pb.IPBlacklistRecord) {
		log.Printf("[PocketBase] Event: %s for %s", action, record.Prefix)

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
	})

	if err != nil {
		log.Printf("[PocketBase] Watcher error: %v", err)
	}
}

// syncFromPocketBase fetches all active records and announces them
func (m *BGPManager) syncFromPocketBase() {
	log.Printf("[PocketBase] performing initial sync...")
	records, err := m.PBClient.ListRecords(m.Config.PBCollection)
	if err != nil {
		log.Printf("[PocketBase] Failed to fetch initial records: %v", err)
		return
	}

	for _, r := range records {
		m.handlePocketBaseUpdate(r)
	}
	log.Printf("[PocketBase] Initial sync complete. Processed %d records.", len(records))
}

// handlePocketBaseUpdate processes a single record update from PocketBase
func (m *BGPManager) handlePocketBaseUpdate(record pb.IPBlacklistRecord) {
	// If it's dynamic and has an expiry, register it
	if record.Type == "dynamic" && !record.ExpiresAt.IsZero() {
		duration := time.Until(record.ExpiresAt.Time())
		if duration > 0 {
			m.RegisterDynamicRoute(record.Prefix, duration)
		}
	}

	// Announce to GoBGP
	if err := m.AnnounceBlackhole(record.Prefix, record.Type); err != nil {
		log.Printf("[PocketBase] Failed to announce %s: %v", record.Prefix, err)
	}
}
