/**
 * ClickHouse Storage Module
 * Handles persisting and querying syslog messages in ClickHouse
 */

import { createClient } from '@clickhouse/client';
import { config } from './config.js';

// ClickHouse client instance
let client = null;

// Initialize ClickHouse client
export async function initClickHouse() {
  try {
    client = createClient({
      url: config.clickhouse.url,
      username: config.clickhouse.user,
      password: config.clickhouse.password,
      database: config.clickhouse.database,
      clickhouse_settings: {
        database: config.clickhouse.database,
        date_time_input_format: 'best_effort'
      }
    });

    // Test connection
    await client.ping();
    console.log(`[ClickHouse] Connected to ${config.clickhouse.url}`);

    // Create table if not exists
    await createTable();

    return true;
  } catch (err) {
    console.error('[ClickHouse] Failed to connect:', err.message);
    return false;
  }
}

// Create syslog table in ClickHouse
async function createTable() {
  const createTableSQL = `
    CREATE TABLE IF NOT EXISTS ${config.clickhouse.table} (
      id String,
      timestamp DateTime64(3),
      hostname String,
      facility UInt8,
      severity UInt8,
      priority UInt8,
      message String,
      sourceIP String,
      sourcePort UInt16,
      receivedAt DateTime64(3)
    ) ENGINE = MergeTree()
    ORDER BY (timestamp, hostname)
    PARTITION BY toYYYYMM(timestamp)
    TTL timestamp + INTERVAL ${config.clickhouse.retentionDays || 30} DAY
  `;

  try {
    await client.exec({ query: createTableSQL });
    console.log(`[ClickHouse] Table ${config.clickhouse.table} ready`);
  } catch (err) {
    // Table might already exist, that's fine
    if (!err.message.includes('already exists')) {
      console.error('[ClickHouse] Error creating table:', err.message);
    }
  }
}

/**
 * Insert a log entry into ClickHouse
 * @param {Object} log - Log entry object
 */
export async function insertLog(log) {
  if (!client) {
    console.warn('[ClickHouse] Client not initialized');
    return false;
  }

  try {
    await client.insert({
      table: config.clickhouse.table,
      values: [{
        id: log.id,
        timestamp: new Date(log.timestamp).toISOString().slice(0, 23).replace('T', ' '),
        hostname: log.hostname,
        facility: log.facility,
        severity: log.severity,
        priority: log.priority,
        message: log.message,
        sourceIP: log.sourceIP || '',
        sourcePort: log.sourcePort || 0,
        receivedAt: new Date(log.receivedAt).toISOString().slice(0, 23).replace('T', ' ')
      }],
      format: 'JSONEachRow'
    });
    return true;
  } catch (err) {
    console.error('[ClickHouse] Insert error:', err.message);
    return false;
  }
}

/**
 * Batch insert multiple logs
 * @param {Array} logs - Array of log entries
 */
export async function insertLogsBatch(logs) {
  if (!client || logs.length === 0) {
    return false;
  }

  try {
    await client.insert({
      table: config.clickhouse.table,
      values: logs.map(log => ({
        id: log.id,
        timestamp: new Date(log.timestamp).toISOString().slice(0, 23).replace('T', ' '),
        hostname: log.hostname,
        facility: log.facility,
        severity: log.severity,
        priority: log.priority,
        message: log.message,
        sourceIP: log.sourceIP || '',
        sourcePort: log.sourcePort || 0,
        receivedAt: new Date(log.receivedAt).toISOString().slice(0, 23).replace('T', ' ')
      })),
      format: 'JSONEachRow'
    });
    return true;
  } catch (err) {
    console.error('[ClickHouse] Batch insert error:', err.message);
    return false;
  }
}

/**
 * Query logs from ClickHouse
 * @param {Object} options - Query options
 * @returns {Array} Array of log entries
 */
export async function queryLogs(options = {}) {
  if (!client) {
    return [];
  }

  let query = `SELECT * FROM ${config.clickhouse.table}`;
  const conditions = [];

  if (options.hostname) {
    conditions.push(`hostname = '${options.hostname}'`);
  }

  if (options.severity !== undefined) {
    conditions.push(`severity = ${options.severity}`);
  }

  if (options.facility !== undefined) {
    conditions.push(`facility = ${options.facility}`);
  }

  if (options.search) {
    conditions.push(`message LIKE '%${options.search}%'`);
  }

  if (options.startTime) {
    conditions.push(`timestamp >= toDateTime('${options.startTime}')`);
  }

  if (options.endTime) {
    conditions.push(`timestamp <= toDateTime('${options.endTime}')`);
  }

  if (conditions.length > 0) {
    query += ' WHERE ' + conditions.join(' AND ');
  }

  query += ' ORDER BY timestamp DESC';

  if (options.limit) {
    query += ` LIMIT ${options.limit}`;
  }

  try {
    const result = await client.query({ query, format: 'JSONEachRow' });
    const rows = await result.json();
    return rows;
  } catch (err) {
    console.error('[ClickHouse] Query error:', err.message);
    return [];
  }
}

/**
 * Get statistics from ClickHouse
 * @param {Object} options - Query options (e.g., time range)
 * @returns {Object} Statistics object
 */
export async function getStats(options = {}) {
  if (!client) {
    return { total: 0 };
  }

  let timeFilter = '';
  if (options.since) {
    timeFilter = ` WHERE timestamp >= toDateTime('${options.since}')`;
  }

  try {
    // Total count
    const totalResult = await client.query({
      query: `SELECT count() as total FROM ${config.clickhouse.table}${timeFilter}`,
      format: 'JSON'
    });
    const totalData = await totalResult.json();
    const total = totalData.data[0]?.total || 0;

    // By severity
    const severityResult = await client.query({
      query: `SELECT severity, count() as count FROM ${config.clickhouse.table}${timeFilter} GROUP BY severity ORDER BY severity`,
      format: 'JSON'
    });
    const severityData = await severityResult.json();
    const bySeverity = {};
    severityData.data.forEach(row => {
      bySeverity[row.severity] = parseInt(row.count);
    });

    // By hostname
    const hostnameResult = await client.query({
      query: `SELECT hostname, count() as count FROM ${config.clickhouse.table}${timeFilter} GROUP BY hostname ORDER BY count DESC LIMIT 20`,
      format: 'JSON'
    });
    const hostnameData = await hostnameResult.json();
    const byHostname = {};
    hostnameData.data.forEach(row => {
      byHostname[row.hostname] = parseInt(row.count);
    });

    return {
      total,
      bySeverity,
      byHostname
    };
  } catch (err) {
    console.error('[ClickHouse] Stats error:', err.message);
    return { total: 0 };
  }
}

/**
 * Get available hostnames
 * @returns {Array} Array of hostnames
 */
export async function getHostnames() {
  if (!client) {
    return [];
  }

  try {
    const result = await client.query({
      query: `SELECT DISTINCT hostname FROM ${config.clickhouse.table} ORDER BY hostname`,
      format: 'JSON'
    });
    const data = await result.json();
    return data.data.map(row => row.hostname);
  } catch (err) {
    console.error('[ClickHouse] Get hostnames error:', err.message);
    return [];
  }
}

/**
 * Delete old logs (manual cleanup)
 * @param {Number} days - Number of days to keep
 */
export async function cleanupOldLogs(days = 30) {
  if (!client) {
    return false;
  }

  try {
    await client.exec({
      query: `ALTER TABLE ${config.clickhouse.table} DELETE WHERE timestamp < now() - INTERVAL ${days} DAY`
    });
    console.log(`[ClickHouse] Cleaned up logs older than ${days} days`);
    return true;
  } catch (err) {
    console.error('[ClickHouse] Cleanup error:', err.message);
    return false;
  }
}

// Close ClickHouse connection
export async function closeClickHouse() {
  if (client) {
    await client.close();
    client = null;
    console.log('[ClickHouse] Connection closed');
  }
}

export default {
  initClickHouse,
  insertLog,
  insertLogsBatch,
  queryLogs,
  getStats,
  getHostnames,
  cleanupOldLogs,
  closeClickHouse
};