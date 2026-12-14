package config

import (
	"os"
	"path/filepath"
	"strconv"
)

type Config struct {
	APIHost        string
	APIPort        int
	UDPPort        int
	DataDir        string
	BlocklistDir   string
	BGPAPIURL      string
	LogixyAPIURL   string
	NetflowAPIURL  string
	GeoIPDir       string
	GeoHomeCountry string
	GeoHomeName    string
	GeoHomeCity    string
	GeoHomeLat     float64
	GeoHomeLon     float64
}

func Load() Config {
	dataDir := envOr("DATA_DIR", "./data")
	return Config{
		APIHost:        envOr("API_HOST", "0.0.0.0"),
		APIPort:        envInt("API_PORT", 3000),
		UDPPort:        envInt("UDP_PORT", 514),
		DataDir:        dataDir,
		BlocklistDir:   envOr("BLOCKLIST_DIR", filepath.Join(".", "blocklists")),
		BGPAPIURL:      envOr("BGP_API_URL", "http://localhost:8082"),
		LogixyAPIURL:   envOr("LOGIXY_API_URL", "http://localhost:3001"),
		NetflowAPIURL:  envOr("NETFLOW_API_URL", "http://localhost:8080"),
		GeoIPDir:       envOr("GEOIP_DIR", ""),
		GeoHomeCountry: envOr("GEOIP_HOME_COUNTRY", "ID"),
		GeoHomeName:    envOr("GEOIP_HOME_NAME", "Indonesia"),
		GeoHomeCity:    envOr("GEOIP_HOME_CITY", "Jakarta (Local)"),
		GeoHomeLat:     envFloat("GEOIP_HOME_LAT", -6.2088),
		GeoHomeLon:     envFloat("GEOIP_HOME_LON", 106.8456),
	}
}

func envFloat(key string, fallback float64) float64 {
	if v := os.Getenv(key); v != "" {
		if f, err := strconv.ParseFloat(v, 64); err == nil {
			return f
		}
	}
	return fallback
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func envInt(key string, fallback int) int {
	if v := os.Getenv(key); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			return n
		}
	}
	return fallback
}
