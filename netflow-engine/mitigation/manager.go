package mitigation

import (
	"log"
	"netflow-engine/internal/utils"
	"sync"
	"time"
)

// Manager handles automatic mitigation logic
type Manager struct {
	mitigators    []Mitigator
	blockDuration time.Duration
	blockedIPs    map[uint32]time.Time
	mu            sync.RWMutex
	stopChan      chan struct{}
	actionQueue   chan uint32 // Worker Queue for mitigation actions
}

// NewManager creates a new mitigation manager
func NewManager(duration time.Duration) *Manager {
	m := &Manager{
		mitigators:    make([]Mitigator, 0),
		blockDuration: duration,
		blockedIPs:    make(map[uint32]time.Time),
		stopChan:      make(chan struct{}),
		actionQueue:   make(chan uint32, 1000), // Buffer 1000 block requests
	}
	m.startWorkers(5) // Start 5 mitigation workers
	return m
}

// AddMitigator adds a new mitigation backend
func (m *Manager) AddMitigator(mit Mitigator) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.mitigators = append(m.mitigators, mit)
}

// BlockIP triggers all mitigators for a given IP
// This is now NON-BLOCKING (pushes to queue)
func (m *Manager) BlockIP(ip uint32) {
	select {
	case m.actionQueue <- ip:
		// Queued successfully
	default:
		// Queue full, log error or drop to prevent stalling detector
		log.Printf("[MITIGATION] Warning: Mitigation queue full, dropping block request for %s", utils.IntToIP(ip))
	}
}

func (m *Manager) startWorkers(count int) {
	for i := 0; i < count; i++ {
		go func() {
			for {
				select {
				case ip := <-m.actionQueue:
					m.processBlock(ip)
				case <-m.stopChan:
					return
				}
			}
		}()
	}
}

func (m *Manager) processBlock(ip uint32) {
	m.mu.Lock()
	if _, exists := m.blockedIPs[ip]; exists {
		m.mu.Unlock()
		return // Already blocked
	}
	m.blockedIPs[ip] = time.Now().Add(m.blockDuration)
	
	// Create local copy for safe iteration
	currentMitigators := make([]Mitigator, len(m.mitigators))
	copy(currentMitigators, m.mitigators)
	m.mu.Unlock()

	ipStr := utils.IntToIP(ip)
	log.Printf("[MITIGATION] Blocking IP %s for %v", ipStr, m.blockDuration)

	for _, mit := range currentMitigators {
		if err := mit.BlockIP(ip); err != nil {
			log.Printf("[MITIGATION] Error in %s while blocking %s: %v", mit.Name(), ipStr, err)
		}
	}
}

// StartUnblockLoop periodically checks for IPs that should be unblocked
func (m *Manager) StartUnblockLoop() {
	ticker := time.NewTicker(10 * time.Second)
	go func() {
		for {
			select {
			case <-ticker.C:
				m.unblockStaleIPs()
			case <-m.stopChan:
				ticker.Stop()
				return
			}
		}
	}()
}

// Stop stops the unblock loop
func (m *Manager) Stop() {
	close(m.stopChan)
}

func (m *Manager) unblockStaleIPs() {
	m.mu.Lock()
	now := time.Now()
	var toUnblock []uint32

	for ip, expiry := range m.blockedIPs {
		if now.After(expiry) {
			toUnblock = append(toUnblock, ip)
		}
	}
	m.mu.Unlock()

	for _, ip := range toUnblock {
		m.unblockIP(ip)
	}
}

func (m *Manager) unblockIP(ip uint32) {
	ipStr := utils.IntToIP(ip)
	log.Printf("[MITIGATION] Unblocking IP %s", ipStr)

	m.mu.Lock()
	delete(m.blockedIPs, ip)
	
	currentMitigators := make([]Mitigator, len(m.mitigators))
	copy(currentMitigators, m.mitigators)
	m.mu.Unlock()

	for _, mit := range currentMitigators {
		if err := mit.UnblockIP(ip); err != nil {
			log.Printf("[MITIGATION] Error in %s while unblocking %s: %v", mit.Name(), ipStr, err)
		}
	}
}
