package main

import (
	"os"
	"strconv"
)

type Config struct {
	SyslogHost         string
	SyslogPort         int
	MaxStoredLogs      int
	APIHost            string
	APIPort            int
	ClickHouseURL      string
	ClickHouseUser     string
	ClickHousePassword string
	ClickHouseDatabase string
	ClickHouseTable    string
	RetentionDays      int
}

func LoadConfig() Config {
	return Config{
		SyslogHost:         envOr("SYSLOG_HOST", "0.0.0.0"),
		SyslogPort:         envIntOr("SYSLOG_PORT", 5150),
		MaxStoredLogs:      envIntOr("MAX_STORED_LOGS", 10000),
		APIHost:            envOr("API_HOST", "0.0.0.0"),
		APIPort:            envIntOr("API_PORT", 3001),
		ClickHouseURL:      envOr("CLICKHOUSE_URL", "http://160.22.193.46:8123"),
		ClickHouseUser:     envOr("CLICKHOUSE_USER", "default"),
		ClickHousePassword: os.Getenv("CLICKHOUSE_PASSWORD"),
		ClickHouseDatabase: envOr("CLICKHOUSE_DATABASE", "default"),
		ClickHouseTable:    "syslog_logs",
		RetentionDays:      90,
	}
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func envIntOr(key string, fallback int) int {
	if v := os.Getenv(key); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			return n
		}
	}
	return fallback
}
