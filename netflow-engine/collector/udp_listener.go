package collector

import (
	"fmt"
	"log"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

var (
	startedAtUnix    int64
	packetsReceived  uint64
	bytesReceived    uint64
	packetsEnqueued  uint64
	packetsDropped   uint64
	readErrors       uint64
)

// UDPCollector handles receiving NetFlow packets
type UDPCollector struct {
	Address     string
	PacketQueue chan []byte
	conn        *net.UDPConn
	wg          sync.WaitGroup
	quit        chan struct{}
}

// NewUDPCollector creates a new UDP collector
func NewUDPCollector(address string, packetQueue chan []byte) *UDPCollector {
	return &UDPCollector{
		Address:     address,
		PacketQueue: packetQueue,
		quit:        make(chan struct{}),
	}
}

// Start begins listening for UDP packets
func (c *UDPCollector) Start() error {
	addr, err := net.ResolveUDPAddr("udp", c.Address)
	if err != nil {
		return fmt.Errorf("failed to resolve address: %w", err)
	}

	c.conn, err = net.ListenUDP("udp", addr)
	if err != nil {
		return fmt.Errorf("failed to listen on UDP: %w", err)
	}

	// Set a large read buffer size for high throughput
	if err := c.conn.SetReadBuffer(1024 * 1024 * 10); err != nil {
		log.Printf("Warning: failed to set read buffer: %v", err)
	}

	log.Printf("UDP Collector started on %s", c.Address)
	if atomic.LoadInt64(&startedAtUnix) == 0 {
		atomic.CompareAndSwapInt64(&startedAtUnix, 0, time.Now().Unix())
	}

	c.wg.Add(1)
	go c.listenLoop()

	return nil
}

func (c *UDPCollector) listenLoop() {
	defer c.wg.Done()

	// Buffer for reading UDP packets (max UDP payload size is ~64KB)
	buf := make([]byte, 65535)

	for {
		select {
		case <-c.quit:
			return
		default:
			// ReadFromUDP blocks until a packet arrives or connection is closed
			n, _, err := c.conn.ReadFromUDP(buf)
			if err != nil {
				atomic.AddUint64(&readErrors, 1)
				// Check if the error is due to closed connection
				select {
				case <-c.quit:
					return
				default:
					log.Printf("Error reading from UDP: %v", err)
					continue
				}
			}

			if n > 0 {
				atomic.AddUint64(&packetsReceived, 1)
				atomic.AddUint64(&bytesReceived, uint64(n))
				// Copy the packet data to avoid race conditions when reusing buf
				packetData := make([]byte, n)
				copy(packetData, buf[:n])

				// Non-blocking push to queue if possible, or drop if full
				select {
				case c.PacketQueue <- packetData:
					atomic.AddUint64(&packetsEnqueued, 1)
					// Packet queued
				default:
					atomic.AddUint64(&packetsDropped, 1)
					// Use a metric here in production instead of logging every drop
					// log.Println("Warning: Packet queue full, dropping packet")
				}
			}
		}
	}
}

// Stop signals the collector to stop and closes the connection
func (c *UDPCollector) Stop() {
	close(c.quit)
	if c.conn != nil {
		c.conn.Close()
	}
	c.wg.Wait()
	log.Println("UDP Collector stopped")
}

func GetDiagnostics() map[string]interface{} {
	started := atomic.LoadInt64(&startedAtUnix)
	uptime := int64(0)
	if started > 0 {
		uptime = time.Now().Unix() - started
	}
	return map[string]interface{}{
		"started_at_unix":   started,
		"uptime_seconds":    uptime,
		"packets_received":  atomic.LoadUint64(&packetsReceived),
		"bytes_received":    atomic.LoadUint64(&bytesReceived),
		"packets_enqueued":  atomic.LoadUint64(&packetsEnqueued),
		"packets_dropped":   atomic.LoadUint64(&packetsDropped),
		"read_errors":       atomic.LoadUint64(&readErrors),
	}
}

func (c *UDPCollector) GetQueueMetrics() map[string]interface{} {
	return map[string]interface{}{
		"queue_len":      len(c.PacketQueue),
		"queue_capacity": cap(c.PacketQueue),
		"queue_fill_pct": float64(len(c.PacketQueue)) / float64(cap(c.PacketQueue)) * 100,
	}
}
