package main

import (
	"log"
	"net/http"
	"os"
	"os/signal"
	"runtime"
	"sync"
	"syscall"
	"time"

	"netflow-engine/analyzer"
	"netflow-engine/api"
	"netflow-engine/collector"
	"netflow-engine/detector"
	"netflow-engine/internal"
	"netflow-engine/internal/types"
	"netflow-engine/parser"
	"netflow-engine/storage"
)

func main() {
	// Configuration
	udpAddr := ":2055"
	apiAddr := ":8080"
	
	// Default to a simple host:port, but override with ENV for full URL support
	redisURL := "redis:6379" 
	
	// Override Redis address from ENV if needed
	if envRedis := os.Getenv("REDIS_URL"); envRedis != "" {
		redisURL = envRedis
	} else if envRedis := os.Getenv("REDIS_ADDR"); envRedis != "" {
		// Fallback to old env var if URL not present
		redisURL = envRedis
	}

	numWorkers := runtime.NumCPU()

	log.Printf("Starting NetFlow Engine with %d workers per pool", numWorkers)

	// Initialize Redis Store
	var redisStore *storage.RedisStore
	var err error
	
	// Retry connection loop (simple)
	for i := 0; i < 5; i++ {
		// NewRedisStore now accepts a connection string (URL or host:port)
		redisStore, err = storage.NewRedisStore(redisURL)
		if err == nil {
			// Mask password in logs if present
			logMsg := "Connected to Redis"
			if len(redisURL) > 20 {
				logMsg += " (using connection string)"
			} else {
				logMsg += " at " + redisURL
			}
			log.Println(logMsg)
			break
		}
		log.Printf("Failed to connect to Redis (attempt %d/5): %v. Retrying in 2s...", i+1, err)
		time.Sleep(2 * time.Second)
	}
	
	if redisStore == nil {
		log.Printf("Warning: Could not connect to Redis. Running in memory-only mode.")
	} else {
		defer redisStore.Close()
	}

	// Channels
	// Large buffers to handle burst traffic
	packetQueue := make(chan []byte, 10000)
	flowQueue := make(chan types.FlowRecord, 50000)

	// Components
	udpCollector := collector.NewUDPCollector(udpAddr, packetQueue)
	statsAnalyzer := analyzer.NewAnalyzer()
	
	// Pass Redis store to detector
	detectionEngine := detector.NewDetectionEngine(statsAnalyzer, redisStore)
	
	apiServer := api.NewServer(statsAnalyzer, detectionEngine)

	// Start cleanup for stale stats (e.g., every 1 minute, delete entries older than 5 minutes)
	statsAnalyzer.StartCleanup(1*time.Minute, 5*time.Minute)

	// WaitGroups for graceful shutdown
	var parserWg sync.WaitGroup
	var analyzerWg sync.WaitGroup

	// Start Parser Workers
	// These workers read raw packets and parse them into flow records
	internal.StartWorkerPool(numWorkers, func() {
		for packet := range packetQueue {
			flows, err := parser.ParsePacket(packet)
			if err != nil {
				// Log error but continue processing other packets
				// In high volume, maybe rate limit logging
				// log.Printf("Error parsing packet: %v", err)
				continue
			}
			for _, flow := range flows {
				flowQueue <- flow
			}
		}
	}, &parserWg)

	// Start Analyzer Workers
	// These workers aggregate flow records into statistics
	internal.StartWorkerPool(numWorkers, func() {
		for flow := range flowQueue {
			statsAnalyzer.ProcessFlow(flow)
		}
	}, &analyzerWg)

	// Start Detection Engine
	detectionEngine.Start()

	// Start UDP Collector
	if err := udpCollector.Start(); err != nil {
		log.Fatalf("Failed to start UDP collector: %v", err)
	}

	// Start API Server
	go func() {
		log.Printf("API server listening on %s", apiAddr)
		if err := apiServer.Run(apiAddr); err != nil && err != http.ErrServerClosed {
			log.Fatalf("Failed to start API server: %v", err)
		}
	}()

	// Graceful Shutdown Handling
	quit := make(chan os.Signal, 1)
	signal.Notify(quit, syscall.SIGINT, syscall.SIGTERM)
	<-quit

	log.Println("Shutting down...")

	// 1. Stop receiving new packets
	udpCollector.Stop()
	
	// 2. Stop detection engine
	detectionEngine.Stop()
	
	// 3. Close packet queue to signal parsers to stop
	close(packetQueue)
	
	// 4. Wait for all parsers to finish processing pending packets
	log.Println("Waiting for parsers to finish...")
	parserWg.Wait()
	
	// 5. Close flow queue to signal analyzers to stop
	close(flowQueue)
	
	// 6. Wait for all analyzers to finish processing pending flows
	log.Println("Waiting for analyzers to finish...")
	analyzerWg.Wait()

	log.Println("Shutdown complete")
}
