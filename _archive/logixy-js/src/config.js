/**
 * Logixy Configuration
 * Central configuration for syslog server and Fastify API
 */

export const config = {
  // Syslog Server Configuration
  syslog: {
    port: 5150, // Using port 5150 instead of 514 to avoid conflicts
    host: '0.0.0.0',
    // Maximum log messages to store in memory
    maxStoredLogs: 10000
  },

  // Fastify API Server Configuration
  api: {
    port: 3001, // Using port 3001 for API (common alternatives: 3000, 3001, 8080)
    host: '0.0.0.0'
  },

  // ClickHouse Configuration
  clickhouse: {
    url: process.env.CLICKHOUSE_URL || 'http://160.22.193.46:8123',
    user: process.env.CLICKHOUSE_USER || 'default',
    password: process.env.CLICKHOUSE_PASSWORD || 'ch_6f8e2Aq9vT1p',
    database: process.env.CLICKHOUSE_DATABASE || 'default',
    // Table name for storing syslog messages
    table: 'syslog_logs',
    // Retention: auto-delete logs older than this many days (0 = disabled)
    retentionDays: 90
  }
};

export default config;