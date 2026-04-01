/**
 * Logixy - Syslog Server & Fastify API with ClickHouse
 * Main application entry point
 */

import Fastify from 'fastify';
import cors from '@fastify/cors';
import swagger from '@fastify/swagger';
import swaggerUi from '@fastify/swagger-ui';
import { config } from './config.js';
import { startSyslogServer } from './syslog.js';
import { registerRoutes } from './route.js';
import storage from './storage.js';

// Initialize Fastify
const app = Fastify({
  logger: {
    level: 'info',
    transport: {
      target: 'pino-pretty',
      options: {
        colorize: true,
        translateTime: 'HH:MM:ss Z',
        ignore: 'pid,hostname'
      }
    }
  }
});

// Register Swagger for API documentation
await app.register(swagger, {
  openapi: {
    info: {
      title: 'Logixy API',
      description: 'Syslog Server & Fastify API with ClickHouse',
      version: '1.0.0'
    },
    servers: [
      {
        url: 'http://localhost:3001',
        description: 'Development server'
      }
    ]
  }
});

// Register Swagger UI
await app.register(swaggerUi, {
  routePrefix: '/docs',
  uiConfig: {
    docExpansion: 'list',
    deepLinking: false
  },
  staticCSP: true,
  transformSpecification: (swaggerObject) => swaggerObject
});

// Register routes
await registerRoutes(app);

// Register CORS for frontend integration
await app.register(cors, {
  origin: true,
  methods: ['GET', 'POST', 'PUT', 'DELETE', 'OPTIONS'],
  allowedHeaders: ['Content-Type', 'Authorization']
});

// Add route to download OpenAPI JSON
app.get('/openapi.json', async (request, reply) => {
  return app.swagger();
});

// Start Fastify API server
async function startApiServer() {
  try {
    await app.listen({ 
      port: config.api.port, 
      host: config.api.host 
    });
    console.log(`[API] Server running on http://${config.api.host}:${config.api.port}`);
  } catch (err) {
    app.log.error(err);
    process.exit(1);
  }
}

// Start syslog server
async function startSyslog() {
  try {
    await startSyslogServer();
    console.log(`[Syslog] Server listening on udp://${config.syslog.host}:${config.syslog.port}`);
  } catch (err) {
    console.error('[Syslog] Failed to start syslog server:', err);
    process.exit(1);
  }
}

// Graceful shutdown
async function shutdown() {
  console.log('\n[Logixy] Shutting down...');
  await storage.closeClickHouse();
  await app.close();
  process.exit(0);
}

process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);

// Start application
async function main() {
  // Initialize ClickHouse
  const chConnected = await storage.initClickHouse();
  if (!chConnected) {
    console.warn('[Warning] ClickHouse not connected, logs will only be stored in memory');
  }

  // Start both servers
  await Promise.all([startSyslog(), startApiServer()]);

  console.log(`
╔════════════════════════════════════════════════════════╗
║              Logixy - Ready!                           ║
╠════════════════════════════════════════════════════════╣
║  API Server:      http://localhost:3001                 ║
║  Syslog UDP:     udp://localhost:5150                  ║
║  ClickHouse:     ${chConnected ? 'Connected' : 'Not connected'}
║                                                       ║
║  API Endpoints:                                      ║
║    GET  /health           - Health check              ║
║    GET  /api/logs         - Get all logs              ║
║    GET  /api/logs/live   - Get live/recent logs     ║
║    GET  /api/logs/stream - SSE real-time stream      ║
║    GET  /api/logs/:id    - Get single log           ║
║    GET  /api/stats       - Get statistics            ║
║    GET  /api/hosts       - Get available hosts      ║
║    GET  /api/info        - Server info              ║
║    DELETE /api/logs      - Clear in-memory cache    ║
║    DELETE /api/cache     - Clear in-memory cache     ║
║    DELETE /api/cleanup   - Cleanup old CH data       ║
╠════════════════════════════════════════════════════════╣
║  Swagger / OpenAPI:                                 ║
║    GET  /docs            - Swagger UI               ║
║    GET  /openapi.json    - Download OpenAPI spec    ║
╠════════════════════════════════════════════════════════╣
║  Query Parameters (/api/logs):                        ║
║    ?limit=100        - Limit results                 ║
║    ?search=keyword   - Search message/hostname       ║
║    ?severity=0-7     - Filter by severity            ║
║    ?facility=0-23    - Filter by facility             ║
║    ?hostname=xxx     - Filter by hostname             ║
║    ?startTime=...    - Start time filter             ║
║    ?endTime=...      - End time filter                ║
║    ?source=cache|ch|all - Data source (default: all) ║
╚════════════════════════════════════════════════════════╝
`);
}

main();