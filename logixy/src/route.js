/**
 * Fastify API Routes
 * API endpoints for frontend integration with ClickHouse storage
 */

import syslog from './syslog.js';

export async function registerRoutes(app) {
  // Health check
  app.get('/health', async (request, reply) => {
    return {
      status: 'ok',
      timestamp: new Date().toISOString(),
      uptime: process.uptime()
    };
  });

  // Get all logs (from ClickHouse + cache)
  // Query params: limit, search, severity, facility, hostname, startTime, endTime
  app.get('/api/logs', {
    schema: {
      querystring: {
        type: 'object',
        properties: {
          limit: { type: 'integer', minimum: 1, maximum: 1000 },
          search: { type: 'string' },
          severity: { type: 'integer', minimum: 0, maximum: 7 },
          facility: { type: 'integer', minimum: 0, maximum: 23 },
          hostname: { type: 'string' },
          startTime: { type: 'string' },
          endTime: { type: 'string' },
          source: { type: 'string', enum: ['cache', 'clickhouse', 'all'] }
        }
      }
    }
  }, async (request, reply) => {
    const { limit, search, severity, facility, hostname, startTime, endTime, source } = request.query;
    
    let logs;
    
    // Determine data source
    if (source === 'cache') {
      // Get only from in-memory cache (real-time)
      logs = syslog.getLiveLogs({ limit, search, severity, facility, hostname });
    } else if (source === 'clickhouse') {
      // Get only from ClickHouse (historical)
      logs = await syslog.getLogs({ limit, search, severity, facility, hostname, startTime, endTime });
    } else {
      // Default: get from both
      logs = await syslog.getLogs({ limit, search, severity, facility, hostname, startTime, endTime });
    }
    
    return {
      success: true,
      count: logs.length,
      data: logs
    };
  });

  // Get live/recent logs from cache only (for real-time monitoring)
  app.get('/api/logs/live', {
    schema: {
      querystring: {
        type: 'object',
        properties: {
          limit: { type: 'integer', minimum: 1, maximum: 500 },
          search: { type: 'string' },
          severity: { type: 'integer', minimum: 0, maximum: 7 },
          hostname: { type: 'string' }
        }
      }
    }
  }, async (request, reply) => {
    const { limit, search, severity, hostname } = request.query;
    const logs = syslog.getLiveLogs({ limit, search, severity, hostname });
    
    return {
      success: true,
      count: logs.length,
      data: logs
    };
  });

  // Get single log by ID
  app.get('/api/logs/:id', async (request, reply) => {
    const { id } = request.params;
    const logs = syslog.getCachedLogs();
    const log = logs.find(l => l.id === id);
    
    if (!log) {
      reply.code(404);
      return { success: false, error: 'Log not found' };
    }
    
    return { success: true, data: log };
  });

  // Get statistics (from both cache and ClickHouse)
  app.get('/api/stats', async (request, reply) => {
    const { since } = request.query;
    const stats = await syslog.getStats(since ? { since } : {});
    return {
      success: true,
      data: stats
    };
  });

  // Get available hostnames from ClickHouse
  app.get('/api/hosts', async (request, reply) => {
    const hosts = await syslog.getHostnames();
    return {
      success: true,
      data: hosts
    };
  });

  // Clear in-memory cache (not ClickHouse data)
  app.delete('/api/cache', async (request, reply) => {
    syslog.clearCache();
    return { success: true, message: 'In-memory cache cleared' };
  });

  // Clear all logs (both cache and ClickHouse - use with caution!)
  app.delete('/api/logs', async (request, reply) => {
    // Only clear cache, not ClickHouse (to preserve historical data)
    syslog.clearCache();
    return { success: true, message: 'In-memory cache cleared. Use /api/cleanup to remove ClickHouse data.' };
  });

  // Manual cleanup old ClickHouse data
  app.delete('/api/cleanup', {
    schema: {
      querystring: {
        type: 'object',
        properties: {
          days: { type: 'integer', minimum: 1, maximum: 365, default: 30 }
        }
      }
    }
  }, async (request, reply) => {
    const { days } = request.query;
    // This would call storage.cleanupOldLogs(days) if implemented
    return { success: true, message: `Cleanup request noted for ${days} days` };
  });

  // Get server info
  app.get('/api/info', async (request, reply) => {
    return {
      success: true,
      data: {
        version: '1.0.0',
        name: 'Logixy Syslog Server',
        syslogPort: 5150,
        apiPort: 3001,
        clickhouse: {
          enabled: true,
          url: process.env.CLICKHOUSE_URL || 'http://160.22.193.46:8123'
        },
        capabilities: [
          'UDP Syslog reception',
          'RFC 3164 parsing',
          'ClickHouse storage',
          'Log filtering',
          'Real-time + historical queries',
          'REST API'
        ]
      }
    };
  });
}

export default { registerRoutes };