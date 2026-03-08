package api

import (
	"net/http"
	"netflow-engine/analyzer"
	"netflow-engine/detector"
	"netflow-engine/mitigation"
	"strconv"

	"github.com/gin-gonic/gin"
)

// Server represents the API server
type Server struct {
	analyzer *analyzer.Analyzer
	detector *detector.DetectionEngine
	router   *gin.Engine
}

// NewServer creates a new API server
func NewServer(a *analyzer.Analyzer, d *detector.DetectionEngine) *Server {
	r := gin.Default()
	s := &Server{
		analyzer: a,
		detector: d,
		router:   r,
	}
	s.setupRoutes()
	return s
}

func (s *Server) setupRoutes() {
	s.router.GET("/stats", s.getStats)
	s.router.GET("/top", s.getTopSources)
	s.router.GET("/attacks", s.getAttacks)
	s.router.POST("/block", s.blockIP)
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

func (s *Server) getAttacks(c *gin.Context) {
	attacks := s.detector.GetAttacks()
	c.JSON(http.StatusOK, attacks)
}

func (s *Server) blockIP(c *gin.Context) {
	var req struct {
		IP string `json:"ip"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	
	mitigation.BlockIP(req.IP) 
	
	c.JSON(http.StatusOK, gin.H{"status": "blocked", "ip": req.IP})
}
