package api

import (
	"net/http"
	"netflow-engine/analyzer"
	"netflow-engine/detector"
	"netflow-engine/internal/utils"
	"netflow-engine/mitigation"
	"netflow-engine/parser"
	"os"
	"strconv"

	"github.com/gin-gonic/gin"
)

// Server represents the API server
type Server struct {
	analyzer          *analyzer.Analyzer
	detector          *detector.DetectionEngine
	mitigationManager *mitigation.Manager
	router            *gin.Engine
}

// NewServer creates a new API server
func NewServer(a *analyzer.Analyzer, d *detector.DetectionEngine, m *mitigation.Manager) *Server {
	r := gin.Default()
	s := &Server{
		analyzer:          a,
		detector:          d,
		mitigationManager: m,
		router:            r,
	}
	s.setupRoutes()
	return s
}

func (s *Server) setupRoutes() {
	s.router.GET("/stats", s.getStats)
	s.router.GET("/top", s.getTopSources)
	
	// New Top Talker endpoints
	s.router.GET("/top/sources", s.getTopSources)           // Alias for /top
	s.router.GET("/top/destinations", s.getTopDestinations) // Top Destinations
	s.router.GET("/top/ports", s.getTopPorts)               // Top Ports

	s.router.GET("/attacks", s.getAttacks)
	s.router.GET("/flows", s.getRecentFlows) // New endpoint for recent flows
	s.router.GET("/diagnostics/ipfix", s.getIPFIXDiagnostics)
	s.router.POST("/block", s.blockIP)
	
	// Mitigation endpoints
	mitigationGroup := s.router.Group("/mitigation")
	{
		mitigationGroup.POST("/mikrotik", s.configureMikroTik)
		mitigationGroup.GET("/script", s.getGenericBlockScript) 
		mitigationGroup.GET("/script/:ip", s.getBlockScript)
		mitigationGroup.GET("/script/batch", s.getBatchBlockScript)
	}
}

// Run starts the HTTP server
func (s *Server) Run(addr string) error {
	return s.router.Run(addr)
}

func (s *Server) getStats(c *gin.Context) {
	stats := s.analyzer.GetStats()
	c.JSON(http.StatusOK, stats)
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
	c.JSON(http.StatusOK, attacks)
}

func (s *Server) getRecentFlows(c *gin.Context) {
	// Not implemented in analyzer yet, but requested in prompt.
	// For now, return empty or stub.
	// In a real system, we'd need a ring buffer of recent flows in Analyzer.
	c.JSON(http.StatusOK, gin.H{"flows": []string{}, "message": "Recent flows tracking not enabled"})
}

func (s *Server) getIPFIXDiagnostics(c *gin.Context) {
	c.JSON(http.StatusOK, parser.GetIPFIXDiagnostics())
}

func (s *Server) blockIP(c *gin.Context) {
	var req struct {
		IP string `json:"ip"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	
	ip := utils.ParseIP(req.IP)
	if ip == 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid IP"})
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
	ip := utils.ParseIP(ipStr)
	if ip == 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid IP"})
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
		if _, exists := uniqueIPs[attack.IP]; !exists {
			uniqueIPs[attack.IP] = struct{}{}
			ipList = append(ipList, attack.IP)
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
