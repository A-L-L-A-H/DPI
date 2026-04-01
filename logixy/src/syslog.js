/**
 * Syslog Server Module
 * Handles incoming syslog messages via UDP with ClickHouse storage
 */

import dgram from 'dgram';
import { config } from './config.js';
import storage from './storage.js';

// In-memory cache for recent logs (for fast access)
const logsCache = [];
const CACHE_SIZE = 1000;

// SSE clients registry
const sseClients = new Set();

/**
 * Register SSE callback for real-time log streaming
 * @param {Function} callback - Function to call with new logs
 */
export function registerSSEClient(callback) {
  sseClients.add(callback);
  console.log(`[Syslog] SSE client registered. Total: ${sseClients.size}`);
}

/**
 * Remove SSE callback
 * @param {Function} callback - Function to remove
 */
export function unregisterSSEClient(callback) {
  sseClients.delete(callback);
  console.log(`[Syslog] SSE client removed. Total: ${sseClients.size}`);
}

/**
 * Broadcast log to all SSE clients
 * @param {Object} log - Log entry to broadcast
 */
function broadcastLog(log) {
  sseClients.forEach(callback => {
    try {
      callback(log);
    } catch (err) {
      console.error('[Syslog] SSE broadcast error:', err.message);
    }
  });
}

/**
 * Parse syslog message (RFC 3164 format)
 * @param {Buffer} message - Raw syslog message
 * @returns {Object} Parsed log object
 */
function parseSyslogMessage(message) {
  const text = message.toString('utf8').trim();
  
  // Basic syslog parsing - detect priority/severity
  let priority = 0;
  let facility = 0;
  let severity = 0;
  let timestamp = new Date().toISOString();
  let hostname = 'unknown';
  let content = text;

  // Check for syslog priority format <priority>
  const priorityMatch = text.match(/^<(\d+)>/);
  if (priorityMatch) {
    priority = parseInt(priorityMatch[1], 10);
    facility = Math.floor(priority / 8);
    severity = priority % 8;
    content = text.substring(priorityMatch[0].length);
  }

  // Try to extract timestamp (e.g., "Apr  1 04:30:00" or ISO format)
  const timestampMatch = content.match(/^(\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})/);
  if (timestampMatch) {
    const currentYear = new Date().getFullYear();
    const parsedDate = new Date(`${timestampMatch[1]} ${currentYear}`);
    if (!isNaN(parsedDate.getTime())) {
      timestamp = parsedDate.toISOString();
      content = content.substring(timestampMatch[0].length).trim();
    }
  }

  // Extract hostname from format "hostname program[pid]: message"
  const hostnameMatch = content.match(/^(\S+)\s+/);
  if (hostnameMatch) {
    hostname = hostnameMatch[1];
    content = content.substring(hostnameMatch[0].length).trim();
  }

  return {
    id: Date.now().toString(36) + Math.random().toString(36).substring(2, 9),
    timestamp,
    hostname,
    facility,
    severity,
    priority,
    message: content,
    raw: text,
    receivedAt: new Date().toISOString()
  };
}

/**
 * Start the syslog UDP server
 * @returns {Promise<void>}
 */
export async function startSyslogServer() {
  return new Promise((resolve, reject) => {
    const server = dgram.createSocket('udp4');

    server.on('error', (err) => {
      console.error('[Syslog] Server error:', err);
      server.close();
      reject(err);
    });

    server.on('message', async (msg, rinfo) => {
      try {
        const logEntry = parseSyslogMessage(msg);
        logEntry.sourceIP = rinfo.address;
        logEntry.sourcePort = rinfo.port;

        // Store in memory cache
        if (logsCache.length >= CACHE_SIZE) {
          logsCache.shift();
        }
        logsCache.push(logEntry);

        // Broadcast to SSE clients (non-blocking)
        broadcastLog(logEntry);

        // Persist to ClickHouse asynchronously
        try {
          await storage.insertLog(logEntry);
        } catch (err) {
          console.error('[Syslog] ClickHouse insert error:', err.message);
        }

        console.log(`[Syslog] Received from ${rinfo.address}:${rinfo.port} - ${logEntry.message.substring(0, 50)}`);
      } catch (err) {
        console.error('[Syslog] Error parsing message:', err);
      }
    });

    server.on('listening', () => {
      const address = server.address();
      console.log(`[Syslog] Server listening on ${address.address}:${address.port}`);
      resolve(server);
    });

    server.bind(config.syslog.port, config.syslog.host);
  });
}

/**
 * Get all cached logs (in-memory)
 * @returns {Array} Array of log entries
 */
export function getCachedLogs() {
  return [...logsCache].reverse();
}

/**
 * Get logs from ClickHouse with filtering
 * @param {Object} options - Filter options
 * @returns {Array} Log entries from ClickHouse
 */
export async function getLogs(options = {}) {
  // First try to get from cache for recent logs
  let results = [];
  
  // Get logs from ClickHouse for historical data
  const chLogs = await storage.queryLogs(options);
  results = chLogs.map(log => ({
    id: log.id,
    timestamp: log.timestamp,
    hostname: log.hostname,
    facility: log.facility,
    severity: log.severity,
    priority: log.priority,
    message: log.message,
    sourceIP: log.sourceIP,
    sourcePort: log.sourcePort,
    receivedAt: log.receivedAt
  }));

  // Merge with cached logs if no time filter
  if (!options.startTime && !options.endTime) {
    const cachedResults = [...logsCache].reverse();
    results = [...cachedResults, ...results];
    
    // Remove duplicates based on id
    const seen = new Set();
    results = results.filter(log => {
      const duplicate = seen.has(log.id);
      seen.add(log.id);
      return !duplicate;
    });
  }

  // Apply limit
  if (options.limit) {
    results = results.slice(0, options.limit);
  }

  return results;
}

/**
 * Get logs from in-memory cache only (for real-time display)
 * @param {Object} options - Filter options
 * @returns {Array} Filtered log entries
 */
export function getLiveLogs(options = {}) {
  let filtered = [...logsCache];

  if (options.severity !== undefined) {
    filtered = filtered.filter(log => log.severity === options.severity);
  }

  if (options.facility !== undefined) {
    filtered = filtered.filter(log => log.facility === options.facility);
  }

  if (options.hostname) {
    filtered = filtered.filter(log => log.hostname.includes(options.hostname));
  }

  if (options.search) {
    const searchLower = options.search.toLowerCase();
    filtered = filtered.filter(log => 
      log.message.toLowerCase().includes(searchLower) ||
      log.hostname.toLowerCase().includes(searchLower)
    );
  }

  // Apply limit
  if (options.limit) {
    filtered = filtered.slice(0, options.limit);
  }

  return filtered.reverse();
}

/**
 * Clear in-memory cache (not ClickHouse)
 */
export function clearCache() {
  logsCache.length = 0;
}

/**
 * Get syslog server statistics
 * @returns {Object} Statistics object
 */
export async function getStats() {
  // Get stats from ClickHouse
  const chStats = await storage.getStats();

  // Add cache stats
  const cacheBySeverity = {};
  const cacheByFacility = {};
  const cacheByHostname = {};

  logsCache.forEach(log => {
    cacheBySeverity[log.severity] = (cacheBySeverity[log.severity] || 0) + 1;
    cacheByFacility[log.facility] = (cacheByFacility[log.facility] || 0) + 1;
    cacheByHostname[log.hostname] = (cacheByHostname[log.hostname] || 0) + 1;
  });

  return {
    cache: {
      count: logsCache.length,
      maxSize: CACHE_SIZE,
      bySeverity: cacheBySeverity,
      byHostname: cacheByHostname
    },
    clickhouse: {
      total: chStats.total,
      bySeverity: chStats.bySeverity,
      byHostname: chStats.byHostname
    }
  };
}

/**
 * Get available hostnames from ClickHouse
 * @returns {Array} Array of hostnames
 */
export async function getHostnames() {
  return await storage.getHostnames();
}

export default {
  startSyslogServer,
  getCachedLogs,
  getLogs,
  getLiveLogs,
  clearCache,
  getStats,
  getHostnames
};