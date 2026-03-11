package main

import (
	"bufio"
	"context"
	"log"
	"net/http"
	"os"
	"os/signal"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"

	"netflow-engine/analyzer"
	"netflow-engine/api"
	"netflow-engine/collector"
	"netflow-engine/detector"
	"netflow-engine/internal"
	"netflow-engine/internal/types"
	"netflow-engine/mitigation"
	"netflow-engine/notification"
	"netflow-engine/parser"
	"netflow-engine/storage"
)

// loadEnv loads environment variables from a .env file
func loadEnv(filename string) {
	file, err := os.Open(filename)
	if err != nil {
		// It's okay if .env doesn't exist, we rely on system env vars
		return
	}
	defer file.Close()

	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := scanner.Text()
		if strings.TrimSpace(line) == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.SplitN(line, "=", 2)
		if len(parts) == 2 {
			key := strings.TrimSpace(parts[0])
			value := strings.TrimSpace(parts[1])
			// Don't overwrite existing env vars
			if _, exists := os.LookupEnv(key); !exists {
				os.Setenv(key, value)
			}
		}
	}
}

func main() {
	// Load environment variables
	loadEnv(".env")
	parser.ConfigureIPFIXVendorHints(os.Getenv("IPFIX_VENDOR_HINT"), os.Getenv("IPFIX_DOMAIN_VENDOR_MAP"))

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

	// Initialize Notification
	telegramToken := os.Getenv("TELEGRAM_BOT_TOKEN")
	telegramChatID := os.Getenv("TELEGRAM_CHAT_ID")
	appName := os.Getenv("APP_NAME")
	if appName == "" {
		appName = os.Getenv("app_name")
	}
	if appName == "" {
		appName = "netflow-engine"
	}
	sourceServer := os.Getenv("SOURCE_SERVER")
	if sourceServer == "" {
		host, hostErr := os.Hostname()
		if hostErr == nil && host != "" {
			sourceServer = host
		} else {
			sourceServer = "unknown"
		}
	}
	var notifier notification.Notifier

	if telegramToken != "" && telegramChatID != "" {
		notifier = notification.NewTelegramNotifier(telegramToken, telegramChatID, appName, sourceServer)
		log.Printf("Telegram notification enabled for chat ID: %s", telegramChatID)
	} else {
		log.Println("Telegram notification disabled (TELEGRAM_BOT_TOKEN or TELEGRAM_CHAT_ID missing)")
	}

	// Large buffers to handle burst traffic
	packetQueue := make(chan []byte, 100000) // Increased for high throughput
	flowQueue := make(chan []types.FlowRecord, 10000) // Changed to batch slice
	parser.SetFlowQueueForMetrics(flowQueue)

	// Components
	udpCollector := collector.NewUDPCollector(udpAddr, packetQueue)
	
	// Use Sharded Analyzer
	statsAnalyzer := analyzer.NewAnalyzer()
	
	// Initialize Mitigation Manager
	mitigationManager := mitigation.NewManager(30 * time.Minute) // Block for 30 minutes
	
	// Add mitigators
	// Example: Add Firewall Mitigator (local)
	mitigationManager.AddMitigator(&mitigation.FirewallMitigator{})
	
	// Example: Add MikroTik Mitigator if configured via ENV
	if mkAddr := os.Getenv("MIKROTIK_ADDR"); mkAddr != "" {
		mkUser := os.Getenv("MIKROTIK_USER")
		mkPass := os.Getenv("MIKROTIK_PASS")
		mitigationManager.AddMitigator(mitigation.NewMikroTikMitigator(mkAddr, mkUser, mkPass))
		log.Printf("Added MikroTik mitigator at %s", mkAddr)
	}

	// Pass Redis store, Mitigation Manager, and Notifier to detector
	detectionEngine := detector.NewDetectionEngine(statsAnalyzer, redisStore, mitigationManager, notifier)
	
	apiServer := api.NewServer(statsAnalyzer, detectionEngine, mitigationManager)
	apiServer.SetCollector(udpCollector)

	// Start cleanup for stale stats (e.g., every 1 minute, delete entries older than 5 minutes)
	statsAnalyzer.StartCleanup(1*time.Minute, 5*time.Minute)
	
	// Start automatic unblock loop
	mitigationManager.StartUnblockLoop()

	// Start template cleanup loops (Tasks 2 & 3)
	// Cleanup every 5 minutes, templates expire if not seen for 1 hour
	parser.StartV9Cleanup(5*time.Minute, 1*time.Hour)
	parser.StartIPFIXCleanup(5*time.Minute, 1*time.Hour)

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
			if len(flows) == 0 {
				continue
			}
			select {
			case flowQueue <- flows:
				parser.RecordFlowBatchEnqueued(len(flows))
			default:
				parser.RecordFlowBatchDropped(len(flows))
			}
		}
	}, &parserWg)

	// Start Analyzer Workers
	// These workers aggregate flow records into statistics
	internal.StartWorkerPool(numWorkers, func() {
		for flowBatch := range flowQueue {
			for _, flow := range flowBatch {
				statsAnalyzer.ProcessFlow(flow)
			}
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
	mitigationManager.Stop()
	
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

	// 7. Shutdown API Server (Task 4)
	log.Println("Shutting down API server...")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := apiServer.Shutdown(ctx); err != nil {
		log.Printf("API server Shutdown Error: %v", err)
	}

	log.Println("Shutdown complete")
}
