package api

import (
	"context"
	"net/http"
	"netflow-engine/analyzer"
	"netflow-engine/collector"
	"netflow-engine/detector"
	"netflow-engine/internal/types"
	"netflow-engine/internal/utils"
	"netflow-engine/mitigation"
	"netflow-engine/parser"
	"os"
	"strconv"
	"time"

	"github.com/gin-gonic/gin"
)

// Server represents the API server
type Server struct {
	analyzer          *analyzer.Analyzer
	detector          *detector.DetectionEngine
	mitigationManager *mitigation.Manager
	router            *gin.Engine
	rateLimiter       *endpointRateLimiter
	httpServer        *http.Server
	collector         *collector.UDPCollector
}

// NewServer creates a new API server
func NewServer(a *analyzer.Analyzer, d *detector.DetectionEngine, m *mitigation.Manager) *Server {
	return newServerWithRateLimit(a, d, m, 60, time.Minute)
}

func newServerWithRateLimit(a *analyzer.Analyzer, d *detector.DetectionEngine, m *mitigation.Manager, limit int, window time.Duration) *Server {
	r := gin.Default()
	limiter := newEndpointRateLimiter(limit, window)
	limiter.StartCleanup(time.Minute) // Cleanup stale entries every 1 minute
	s := &Server{
		analyzer:          a,
		detector:          d,
		mitigationManager: m,
		router:            r,
		rateLimiter:       limiter,
		httpServer:        &http.Server{Handler: r}, // Initialize early to prevent data race on Shutdown
	}
	s.setupRoutes()
	return s
}

func (s *Server) SetCollector(c *collector.UDPCollector) {
	s.collector = c
}

func (s *Server) setupRoutes() {
	s.router.GET("/stats", s.getStats)
	s.router.GET("/stats/:ipsender", s.rateLimiter.middleware(), s.getStatsBySender)
	s.router.GET("/top", s.getTopSources)

	// New Top Talker endpoints
	s.router.GET("/top/sources", s.getTopSources)           // Alias for /top
	s.router.GET("/top/destinations", s.getTopDestinations) // Top Destinations
	s.router.GET("/top/ports", s.getTopPorts)               // Top Ports

	s.router.GET("/attacks", s.getAttacks)
	s.router.GET("/analyze/:ipclient", s.rateLimiter.middleware(), s.analyzeClient)
	s.router.GET("/flows", s.getRecentFlows)
	s.router.GET("/diagnostics/ipfix", s.getIPFIXDiagnostics)
	s.router.GET("/diagnostics/pipeline", s.getPipelineDiagnostics)
	s.router.POST("/block", s.blockIP)

	// Mitigation endpoints
	mitigationGroup := s.router.Group("/mitigation")
	{
		mitigationGroup.POST("/mikrotik", s.configureMikroTik)
		mitigationGroup.GET("/script", s.getGenericBlockScript)
		mitigationGroup.GET("/script/batch", s.getBatchBlockScript)
		mitigationGroup.GET("/script/:ip", s.getBlockScript)
	}
}

// Run starts the HTTP server
func (s *Server) Run(addr string) error {
	// Initialize httpServer if it hasn't been already
	if s.httpServer == nil {
		s.httpServer = &http.Server{
			Addr:    addr,
			Handler: s.router,
		}
	} else if s.httpServer.Addr == "" {
		s.httpServer.Addr = addr
	}

	return s.httpServer.ListenAndServe()
}

// Shutdown gracefully shuts down the server
func (s *Server) Shutdown(ctx context.Context) error {
	if s.httpServer != nil {
		return s.httpServer.Shutdown(ctx)
	}
	return nil
}

func (s *Server) getStats(c *gin.Context) {
	limit := parseLimit(c, 100, 1, 5000)
	stats := s.analyzer.GetStatsLimited(limit)
	c.JSON(http.StatusOK, gin.H{
		"stats":                stats,
		"returned":             len(stats),
		"total_active_sources": s.analyzer.CountSourceStats(),
	})
}

func (s *Server) getStatsBySender(c *gin.Context) {
	rawIP := c.Param("ipsender")
	parsed, err := parseIPParam(rawIP)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"success": false,
			"error": gin.H{
				"code":    "invalid_ip",
				"message": err.Error(),
			},
		})
		return
	}
	ipv4, isIPv4 := ipv4ToUint32(parsed)
	if !isIPv4 {
		c.JSON(http.StatusNotFound, gin.H{
			"success": false,
			"error": gin.H{
				"code":    "data_not_found",
				"message": "No data found for the provided IP",
			},
		})
		return
	}

	stat, found := s.analyzer.GetSourceStat(ipv4)
	if !found {
		c.JSON(http.StatusNotFound, gin.H{
			"success": false,
			"error": gin.H{
				"code":    "data_not_found",
				"message": "No data found for the provided IP",
			},
		})
		return
	}
	attackCount := countAttacksByIP(s.detector.GetAttacks(), ipv4)
	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"data":    buildStatsPayload(parsed, stat, attackCount),
	})
}

func (s *Server) analyzeClient(c *gin.Context) {
	rawIP := c.Param("ipclient")
	parsed, err := parseIPParam(rawIP)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"success": false,
			"error": gin.H{
				"code":    "invalid_ip",
				"message": err.Error(),
			},
		})
		return
	}
	ipv4, isIPv4 := ipv4ToUint32(parsed)
	if !isIPv4 {
		c.JSON(http.StatusNotFound, gin.H{
			"success": false,
			"error": gin.H{
				"code":    "data_not_found",
				"message": "No data found for the provided IP",
			},
		})
		return
	}
	stat, found := s.analyzer.GetSourceStat(ipv4)
	if !found {
		c.JSON(http.StatusNotFound, gin.H{
			"success": false,
			"error": gin.H{
				"code":    "data_not_found",
				"message": "No data found for the provided IP",
			},
		})
		return
	}

	attacks := s.detector.GetAttacks()
	attackCount := countAttacksByIP(attacks, ipv4)
	riskLevel := "low"
	if attackCount > 0 || stat.SYNPackets > 10000 || stat.DNSPackets > 10000 {
		riskLevel = "medium"
	}
	if attackCount > 5 || stat.SYNPackets > 100000 || stat.DNSPackets > 100000 {
		riskLevel = "high"
	}

	c.JSON(http.StatusOK, gin.H{
		"success": true,
		"data": gin.H{
			"client":   buildStatsPayload(parsed, stat, attackCount),
			"analysis": gin.H{"risk_level": riskLevel, "attack_count": attackCount},
		},
	})
}

func (s *Server) getTopSources(c *gin.Context) {
	limitStr := c.DefaultQuery("limit", "10")
	limit, err := strconv.Atoi(limitStr)
	if err != nil {
		limit = 10
	}
	top := s.analyzer.GetTopSources(limit)
	c.JSON(http.StatusOK, top)
}

func (s *Server) getTopDestinations(c *gin.Context) {
	limitStr := c.DefaultQuery("limit", "10")
	limit, err := strconv.Atoi(limitStr)
	if err != nil {
		limit = 10
	}
	top := s.analyzer.GetTopDestinations(limit)
	c.JSON(http.StatusOK, top)
}

func (s *Server) getTopPorts(c *gin.Context) {
	limitStr := c.DefaultQuery("limit", "10")
	limit, err := strconv.Atoi(limitStr)
	if err != nil {
		limit = 10
	}
	top := s.analyzer.GetTopPorts(limit)
	c.JSON(http.StatusOK, top)
}

func (s *Server) getAttacks(c *gin.Context) {
	attacks := s.detector.GetAttacks()
	if attacks == nil {
		attacks = []types.AttackEvent{}
	}
	c.JSON(http.StatusOK, attacks)
}

func (s *Server) getRecentFlows(c *gin.Context) {
	limit := parseLimit(c, 100, 1, 5000)
	flows := s.analyzer.GetRecentFlows(limit)
	c.JSON(http.StatusOK, gin.H{
		"flows":    flows,
		"returned": len(flows),
	})
}

func (s *Server) getIPFIXDiagnostics(c *gin.Context) {
	c.JSON(http.StatusOK, parser.GetIPFIXDiagnostics())
}

func (s *Server) getPipelineDiagnostics(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{
		"collector":       collector.GetDiagnostics(),
		"collector_queue": s.collector.GetQueueMetrics(),
		"parser":          parser.GetParserDiagnostics(),
		"parser_queue":    parser.GetFlowQueueMetrics(),
		"netflow_v5":      parser.GetNetFlowV5Diagnostics(),
		"netflow_v9":      parser.GetNetFlowV9Diagnostics(),
		"ipfix":           parser.GetIPFIXDiagnostics(),
		"analyzer":        s.analyzer.GetDiagnostics(),
		"detector":        s.detector.GetDiagnostics(),
	})
}

func (s *Server) blockIP(c *gin.Context) {
	var req struct {
		IP string `json:"ip"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	ip, err := utils.IsValidPublicIPv4(req.IP)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	s.mitigationManager.BlockIP(ip)

	c.JSON(http.StatusOK, gin.H{"status": "blocked", "ip": req.IP})
}

func (s *Server) configureMikroTik(c *gin.Context) {
	var req struct {
		Address  string `json:"address" binding:"required"`
		Username string `json:"username" binding:"required"`
		Password string `json:"password" binding:"required"`
	}

	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	os.Setenv("MIKROTIK_ADDR", req.Address)
	os.Setenv("MIKROTIK_USER", req.Username)
	os.Setenv("MIKROTIK_PASS", req.Password)

	mitigator := mitigation.NewMikroTikMitigator(req.Address, req.Username, req.Password)
	s.mitigationManager.AddMitigator(mitigator)

	c.JSON(http.StatusOK, gin.H{"status": "configured", "mitigator": "MikroTik-API", "address": req.Address})
}

func (s *Server) getBlockScript(c *gin.Context) {
	ipStr := c.Param("ip")
	ip, err := utils.IsValidPublicIPv4(ipStr)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	mitigator := mitigation.NewMikroTikMitigator("", "", "")
	script := mitigator.GenerateBlockScript(ip)

	c.JSON(http.StatusOK, gin.H{
		"ip":     ipStr,
		"script": script,
		"type":   "routeros",
	})
}

func (s *Server) getGenericBlockScript(c *gin.Context) {
	mitigator := mitigation.NewMikroTikMitigator("", "", "")
	script := mitigator.GenerateBlockScript(0) // 0 signals generic template

	c.JSON(http.StatusOK, gin.H{
		"script": script,
		"type":   "routeros",
		"note":   "Replace $IP with the target IP address",
	})
}

func (s *Server) getBatchBlockScript(c *gin.Context) {
	// Get currently detected attacks from Detector
	attacks := s.detector.GetAttacks()

	// Deduplicate IPs
	uniqueIPs := make(map[uint32]struct{})
	var ipList []uint32

	for _, attack := range attacks {
		ip := attack.IP
		if ip == 0 {
			if parsed := utils.ParseIP(attack.SourceIP); parsed != 0 {
				ip = parsed
			} else if parsed := utils.ParseIP(attack.TargetIP); parsed != 0 {
				ip = parsed
			}
		}
		if ip == 0 {
			continue
		}
		if _, exists := uniqueIPs[ip]; !exists {
			uniqueIPs[ip] = struct{}{}
			ipList = append(ipList, ip)
		}
	}

	mitigator := mitigation.NewMikroTikMitigator("", "", "")
	script := mitigator.GenerateBatchBlockScript(ipList)

	c.JSON(http.StatusOK, gin.H{
		"script": script,
		"count":  len(ipList),
		"type":   "routeros",
	})
}

func parseLimit(c *gin.Context, defaultValue, minValue, maxValue int) int {
	limitStr := c.DefaultQuery("limit", strconv.Itoa(defaultValue))
	limit, err := strconv.Atoi(limitStr)
	if err != nil {
		return defaultValue
	}
	if limit < minValue {
		return minValue
	}
	if limit > maxValue {
		return maxValue
	}
	return limit
}

func countAttacksByIP(attacks []types.AttackEvent, ip uint32) int {
	count := 0
	for _, attack := range attacks {
		if attack.IP == ip {
			count++
		}
	}
	return count
}
