package config

import (
	"os"
	"strconv"

	"bgp-rtbh/models"

	"github.com/joho/godotenv"
)

// BGPConfig holds configuration for the BGP server
type BGPConfig struct {
	LocalAS          uint32
	RouterID         string
	ListenPort       int32
	PeerAS           uint32 // Deprecated: Use Peers list
	PeerAddress      string // Deprecated: Use Peers list
	SyslogEndpoint   string
	HTTPPort         int
	DataDir          string
	AuthUser         string
	AuthPassword     string
	AlertAPIKey      string
	PBUrl            string
	PBUser           string
	PBPass           string
	PBCollection     string
	EnableSyslogSync bool
	EnableWatcher    bool
}

// LoadConfig loads configuration from environment variables
func LoadConfig() BGPConfig {
	_ = godotenv.Load()

	localAS, _ := strconv.ParseUint(os.Getenv("BGP_LOCAL_AS"), 10, 32)
	peerAS, _ := strconv.ParseUint(os.Getenv("BGP_PEER_AS"), 10, 32)
	listenPort, _ := strconv.ParseInt(os.Getenv("BGP_PORT"), 10, 32)
	if listenPort == 0 {
		listenPort = int64(models.DefaultBGPPort)
	}
	httpPort, _ := strconv.ParseInt(os.Getenv("HTTP_PORT"), 10, 32)
	if httpPort == 0 {
		httpPort = int64(models.DefaultHTTPPort)
	}

	dataDir := os.Getenv("DATA_DIR")
	if dataDir == "" {
		dataDir = models.DefaultDataDir
	}

	authUser := os.Getenv("AUTH_USER")
	if authUser == "" {
		authUser = "admin"
	}
	authPass := os.Getenv("AUTH_PASSWORD")
	if authPass == "" {
		authPass = "admin"
	}

	alertAPIKey := os.Getenv("ALERT_API_KEY")

	pbCollection := os.Getenv("HUB_AUTH_COLLECTION")
	if pbCollection == "" {
		pbCollection = "ip_blacklist"
	}

	enableSyslogSync, _ := strconv.ParseBool(os.Getenv("BGP_SYSLOG_SYNC"))
	enableWatcher, _ := strconv.ParseBool(os.Getenv("BGP_ENABLE_WATCHER"))

	return BGPConfig{
		LocalAS:          uint32(localAS),
		RouterID:         os.Getenv("BGP_ROUTER_ID"),
		ListenPort:       int32(listenPort),
		PeerAS:           uint32(peerAS),
		PeerAddress:      os.Getenv("BGP_PEER_ADDR"),
		SyslogEndpoint:   os.Getenv("SYSLOG_ENDPOINT"),
		HTTPPort:         int(httpPort),
		DataDir:          dataDir,
		AuthUser:         authUser,
		AuthPassword:     authPass,
		AlertAPIKey:      alertAPIKey,
		PBUrl:            os.Getenv("HUB_AUTH_URL"),
		PBUser:           os.Getenv("HUB_AUTH_SUPERUSER_USERNAME"),
		PBPass:           os.Getenv("HUB_AUTH_SUPERUSER_PASSWORD"),
		PBCollection:     pbCollection,
		EnableSyslogSync: enableSyslogSync,
		EnableWatcher:    enableWatcher,
	}
}
