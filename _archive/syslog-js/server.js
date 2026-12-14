import dgram from "dgram";
import Fastify from "fastify";
import fs from "fs";

// ── Global Error Handlers ─────────────────────────────────────────────────────
// Prevent silent process crashes that cause 501/503 errors

process.on('uncaughtException', (error) => {
  console.error('[FATAL] Uncaught Exception:', error);
  console.error('Stack:', error.stack);
  
  // Attempt graceful shutdown
  gracefulShutdown('uncaughtException');
});

process.on('unhandledRejection', (reason, promise) => {
  console.error('[FATAL] Unhandled Rejection at:', promise);
  console.error('Reason:', reason);
  
  // Attempt graceful shutdown
  gracefulShutdown('unhandledRejection');
});

// Graceful shutdown handler
function gracefulShutdown(signal) {
  console.log(`[SHUTDOWN] Received ${signal}, starting graceful shutdown...`);
  
  // Set flag to stop accepting new requests
  isSystemReady = false;
  
  // Close UDP server
  if (server) {
    server.close(() => {
      console.log('[SHUTDOWN] UDP server closed');
    });
  }
  
  // Close Fastify server
  if (fastify) {
    fastify.close(() => {
      console.log('[SHUTDOWN] HTTP server closed');
      process.exit(1);
    });
  } else {
    process.exit(1);
  }
  
  // Force exit after 10 seconds
  setTimeout(() => {
    console.error('[SHUTDOWN] Force exit after timeout');
    process.exit(1);
  }, 10000);
}

// Handle SIGTERM and SIGINT for container/systemd shutdowns
process.on('SIGTERM', () => gracefulShutdown('SIGTERM'));
process.on('SIGINT', () => gracefulShutdown('SIGINT'));
import { loadWebhookRules } from "./alert/webhook/webhookConfig.js";
import {
  fireThreatEvent,
  fireNewSenderEvent,
} from "./alert/webhook/webhookEngine.js";
import { registerWebhookRoutes } from "./alert/webhook/webhookRoutes.js";

import {
  detectApp,
  getAsnInfo,
  validateFingerprints,
  loadManualFingerprints,
  manualDomainStore,
  detectAppCached,
  clearDetectAppCache,
  getDetectAppCacheSize,
} from "./src/modules/fingerprints.js";
import { buildStatsPayload } from "./src/modules/statsBuilder.js";
import {
  pendingQueries,
  realtimeSummary,
  srcIPSummary,
  queryTimeSeries,
  threatTimeSeries,
  senderThreatTimeSeries,
  categoryTimeSeries,
  categoryTimeSeriesIndex,
  senderCategoryTimeSeries,
  senderCategoryTimeSeriesIndex,
  globalCounters,
  startTime,
  cachedSizes,
} from "./src/modules/state.js";
import {
  senderHosts,
  loadSenderHosts,
  saveSenderHosts,
  ignoredDomainsStore,
  loadIgnoredDomains,
  saveIgnoredDomains,
  isDomainIgnored,
  formatUptime,
} from "./src/modules/senderHosts.js";
import {
  tickTimeSeries,
  tickThreatTimeSeries,
  tickCategoryTimeSeries,
} from "./src/modules/timeseries.js";
import {
  API_PORT,
  API_HOST,
  UDP_PORT,
  INDEX_PAGE_HTML,
  SIZE_CACHE_TTL_MS,
  SUMMARY_STALE_TTL_MS,
  PENDING_TTL_MS,
  PENDING_CLEANUP_INTERVAL_MS,
  SUMMARY_CLEANUP_INTERVAL_MS,
  BLOCKLIST_REFRESH_INTERVAL_MS,
  DOMAIN_THREAT_REFRESH_INTERVAL_MS,
  DOMAIN_THREAT_FEEDS,
  THREAT_CATEGORIES,
  DETECT_APP_CACHE_MAX_SIZE,
  DETECT_APP_CACHE_EVICT_COUNT,
  REDIS_SUMMARY_TTL_SECONDS,
  BGP_API_URL,
} from "./src/modules/config.js";
import { registerBgpProxy } from "./src/modules/bgpProxy.js";

import {
  loadDomainThreats,
  checkDomain,
  getDomainSummary,
  getDomainThreatSnapshot,
} from "./src/modules/domainThreats.js";

// Global system state
let isSystemReady = false;
let fastify = null;
let server = null;

// ── Memory Management & Rate Limiting ─────────────────────────────────────────
const udpRateLimit = new Map(); // srcIP -> { count, resetTime }
const UDP_RATE_LIMIT = 1000; // max messages per minute per IP
const MEMORY_PRESSURE_THRESHOLD = 0.85; // 85% heap usage
let lastMemoryCheck = 0;
const MEMORY_CHECK_INTERVAL = 5000; // Check every 5 seconds

// ── Memory Monitoring Functions ──────────────────────────────────────────────
function checkMemoryPressure() {
  const now = Date.now();
  if (now - lastMemoryCheck < MEMORY_CHECK_INTERVAL) return false;
  
  lastMemoryCheck = now;
  const mem = process.memoryUsage();
  const heapUsageRatio = mem.heapUsed / mem.heapTotal;
  
  if (heapUsageRatio > MEMORY_PRESSURE_THRESHOLD) {
    console.warn(`[memory] High memory usage: ${(heapUsageRatio * 100).toFixed(1)}% (${formatBytes(mem.heapUsed)}/${formatBytes(mem.heapTotal)})`);
    return true;
  }
  return false;
}

function emergencyCleanup() {
  console.warn('[memory] EMERGENCY CLEANUP triggered');
  
  // Aggressive cleanup of pending queries
  const pendingSize = pendingQueries.size;
  if (pendingSize > 1000) {
    const entries = Array.from(pendingQueries.entries());
    entries.sort((a, b) => a[1].ts - b[1].ts); // Sort by timestamp (oldest first)
    const toRemove = Math.floor(pendingSize * 0.5); // Remove 50%
    
    for (let i = 0; i < toRemove; i++) {
      pendingQueries.delete(entries[i][0]);
    }
    console.warn(`[memory] Emergency: Removed ${toRemove} pending queries`);
  }
  
  // Aggressive cleanup of collective patterns
  const patternsSize = collectiveThreatPatterns.size;
  if (patternsSize > 5000) {
    const toRemove = Math.floor(patternsSize * 0.3); // Remove 30%
    evictOldestCollectivePatterns();
    console.warn(`[memory] Emergency: Cleaned collective patterns`);
  }
  
  // Clear detect app cache
  if (getDetectAppCacheSize() > 1000) {
    clearDetectAppCache();
    console.warn('[memory] Emergency: Cleared detect app cache');
  }
  
  // Force garbage collection if available
  if (global.gc) {
    global.gc();
    console.warn('[memory] Emergency: Forced garbage collection');
  }
}

function checkUDPRateLimit(srcIP) {
  const now = Date.now();
  const resetTime = Math.floor(now / 60000) * 60000; // Reset every minute
  
  let record = udpRateLimit.get(srcIP);
  if (!record || record.resetTime < resetTime) {
    record = { count: 0, resetTime: resetTime + 60000 };
    udpRateLimit.set(srcIP, record);
  }
  
  record.count++;
  
  // Cleanup old entries periodically
  if (udpRateLimit.size > 10000) {
    for (const [ip, data] of udpRateLimit.entries()) {
      if (data.resetTime < now) {
        udpRateLimit.delete(ip);
      }
    }
  }
  
  return record.count <= UDP_RATE_LIMIT;
}

function buildWeightedMap(keys, defaultWeight, overrides) {
  const base = Object.fromEntries((keys || []).map((k) => [k, defaultWeight]));
  return { ...base, ...overrides };
}

function readFingerprintCategories() {
  try {
    const content = fs.readFileSync(
      new URL("./fingerprints.js", import.meta.url),
      "utf8",
    );
    const re = /category:\s*"([^"]+)"/g;
    const set = new Set();
    for (const m of content.matchAll(re)) set.add(m[1]);
    return Array.from(set);
  } catch {
    return [];
  }
}

const IP_THREAT_WEIGHTS = Object.freeze(
  buildWeightedMap(THREAT_CATEGORIES, 15, {
    Malware: 35,
    Phishing: 28,
    Tor: 18,
    Spam: 20,
  }),
);

const DOMAIN_THREAT_WEIGHTS = Object.freeze(
  buildWeightedMap(Object.keys(DOMAIN_THREAT_FEEDS), 10, {
    c2_threatfox: 40,
    malware_abuse_ch: 35,
    threat_intel: 30,
    botnet_spam: 30,
    "Botnet/Spam": 30,
    c2_botnet: 40,
    botnet: 35,
    spam_domain: 18,
    fake_scam: 22,
    nrd_7d: 15,
    nrd_14d: 10,
    badware_hoster: 20,
    proxy_bypass: 5,
    url_shortener: 8,
    popup_ads: 12,
    // "1hosts_xtra": 8, // DISABLED: too sensitive/noisy
    adult_content: 12,
    gambling: 12,
    piracy: 12,
  }),
);

const CATEGORY_RISK_WEIGHTS = Object.freeze(
  buildWeightedMap(
    [...new Set([...readFingerprintCategories(), "Threats", "Unknown"])],
    0,
    {
      "Suspicious & Malicious": 18,
      Threats: 16,
      "Security & VPN": 5,
      "Software & Dev Tools": 5,
      "Advertising & Analytics": -4,
      "Social Media & Media": -16,
    },
  ),
);

const collectiveThreatPatterns = new Map();

// ── LRU Cache Configuration for collectiveThreatPatterns ──────────────────────
const COLLECTIVE_PATTERNS_MAX_SIZE = 10000; // Maximum 10k patterns
const COLLECTIVE_PATTERNS_EVICT_COUNT = 1000; // Evict 10% when full

/**
 * LRU-style eviction for collectiveThreatPatterns to prevent memory leak.
 * Evicts oldest entries when size limit is reached.
 */
function evictOldestCollectivePatterns() {
  if (collectiveThreatPatterns.size < COLLECTIVE_PATTERNS_MAX_SIZE) {
    return 0;
  }
  
  let evicted = 0;
  const entries = Array.from(collectiveThreatPatterns.entries());
  
  // Sort by lastSeen (oldest first) for more intelligent eviction
  entries.sort((a, b) => {
    const aTime = Date.parse(a[1].lastSeen || '1970-01-01');
    const bTime = Date.parse(b[1].lastSeen || '1970-01-01');
    return aTime - bTime;
  });
  
  // Evict oldest entries
  for (let i = 0; i < COLLECTIVE_PATTERNS_EVICT_COUNT && i < entries.length; i++) {
    const [key] = entries[i];
    collectiveThreatPatterns.delete(key);
    evicted++;
  }
  
  console.log(`[memory] Evicted ${evicted} old collective threat patterns (size: ${collectiveThreatPatterns.size})`);
  return evicted;
}

function scoreToThreatLevel(score) {
  return score >= 85
    ? "Critical"
    : score >= 65
      ? "High"
      : score >= 40
        ? "Medium"
        : "Low";
}

function buildCollectiveThreatPatternKey({ domain, dstIP, allThreats, category }) {
  const domainKey = String(domain || "")
    .trim()
    .toLowerCase();
  const dstKey = String(dstIP || "")
    .trim()
    .toLowerCase();
  const categoryKey = String(category || "")
    .trim()
    .toLowerCase();
  const threatsKey = [...new Set(allThreats || [])]
    .map((x) => String(x || "").trim().toLowerCase())
    .filter(Boolean)
    .sort()
    .join("|");
  const anchor = domainKey ? `domain:${domainKey}` : `dst:${dstKey || "-"}`;
  return `${anchor}|threats:${threatsKey || "-"}|cat:${categoryKey || "-"}`;
}

function applyCollectiveThreatRisk(risk, context) {
  const srcIP = String(context?.srcIP || "").trim();
  const allThreats = Array.isArray(context?.allThreats) ? context.allThreats : [];
  if (!srcIP || allThreats.length === 0 || risk?.score == null) {
    return { risk, collective: null };
  }

  const patternKey = buildCollectiveThreatPatternKey(context);
  let record = collectiveThreatPatterns.get(patternKey);
  const nowIso = new Date().toISOString();
  if (!record) {
    // Check if we need to evict before adding new entry
    evictOldestCollectivePatterns();
    
    record = {
      clients: new Set(),
      totalHits: 0,
      firstSeen: nowIso,
      lastSeen: nowIso,
    };
    collectiveThreatPatterns.set(patternKey, record);
  } else {
    // Move to end for LRU (delete and re-add)
    collectiveThreatPatterns.delete(patternKey);
    collectiveThreatPatterns.set(patternKey, record);
  }

  const previousClients = Array.from(record.clients);
  const alreadySeenClient = record.clients.has(srcIP);
  if (!alreadySeenClient) {
    record.clients.add(srcIP);
  }
  record.totalHits += 1;
  record.lastSeen = nowIso;

  const uniqueClients = record.clients.size;
  const collectiveBoost = Math.max(0, Math.min(20, uniqueClients - 1));
  const score = Math.max(1, Math.min(100, Number(risk.score || 0) + collectiveBoost));
  const reasons = Array.isArray(risk.reasons) ? [...risk.reasons] : [];
  if (collectiveBoost > 0) {
    reasons.push(`collective:unique_clients:+${collectiveBoost}`);
  }

  return {
    risk: {
      score,
      level: scoreToThreatLevel(score),
      reasons,
    },
    collective: {
      patternKey,
      uniqueClients,
      collectiveBoost,
      incremented: !alreadySeenClient && previousClients.length > 0,
      previousClients,
      totalHits: record.totalHits,
      firstSeen: record.firstSeen,
      lastSeen: record.lastSeen,
    },
  };
}

function computeThreatRiskContext({ ipThreats, domThreats, category }) {
  const ipList = [...new Set(Array.isArray(ipThreats) ? ipThreats : [])];
  const domList = [...new Set(Array.isArray(domThreats) ? domThreats : [])];
  const reasons = [];
  let score = 0;

  for (const t of ipList) {
    const w = IP_THREAT_WEIGHTS[t] ?? 15;
    score += w;
    reasons.push(`ip:${t}:${w >= 0 ? "+" : ""}${w}`);
  }

  for (const t of domList) {
    const w = DOMAIN_THREAT_WEIGHTS[t] ?? 10;
    score += w;
    reasons.push(`domain:${t}:${w >= 0 ? "+" : ""}${w}`);
  }

  if (ipList.length > 0 && domList.length > 0) {
    score += 15;
    reasons.push("correlation:ip+domain:+15");
  }

  if (category && CATEGORY_RISK_WEIGHTS[category] !== undefined) {
    const w = CATEGORY_RISK_WEIGHTS[category];
    score += w;
    reasons.push(`fingerprint:${category}:${w >= 0 ? "+" : ""}${w}`);
  }

  const combined = [...new Set([...ipList, ...domList])];
  if (combined.length === 0) {
    return { score: null, level: null, reasons: [] };
  }

  const clamped = Math.max(1, Math.min(100, score));
  const level = scoreToThreatLevel(clamped);
  return { score: clamped, level, reasons };
}

function parseThreatReason(reason) {
  const raw = String(reason || "");
  const parts = raw.split(":");
  if (parts.length < 3) {
    return { key: raw || "unknown", delta: 0 };
  }
  const source = parts[0];
  const signal = parts[1];
  const deltaRaw = parts[2];
  const delta = Number(String(deltaRaw).replace(/[^\d+-]/g, ""));
  return {
    key: `${source}:${signal}`,
    delta: Number.isFinite(delta) ? delta : 0,
  };
}

function buildThreatRiskBreakdown(items) {
  const acc = createRiskBreakdownAccumulator();

  for (const r of items || []) {
    accumulateRiskBreakdown(acc, r?.threatScore, r?.threatReasons || []);
  }

  return serializeRiskBreakdown(acc);
}

function createRiskBreakdownAccumulator() {
  return {
    scoredEvents: 0,
    histogram: {
      low_0_39: 0,
      medium_40_64: 0,
      high_65_84: 0,
      critical_85_100: 0,
    },
    reasons: {},
  };
}

function ensureRiskBreakdownAccumulator(obj) {
  const base = obj && typeof obj === "object" ? obj : {};
  if (!Number.isFinite(base.scoredEvents)) base.scoredEvents = 0;
  if (!base.histogram || typeof base.histogram !== "object") {
    base.histogram = {
      low_0_39: 0,
      medium_40_64: 0,
      high_65_84: 0,
      critical_85_100: 0,
    };
  }
  base.histogram.low_0_39 = Number(base.histogram.low_0_39 || 0);
  base.histogram.medium_40_64 = Number(base.histogram.medium_40_64 || 0);
  base.histogram.high_65_84 = Number(base.histogram.high_65_84 || 0);
  base.histogram.critical_85_100 = Number(base.histogram.critical_85_100 || 0);
  if (!base.reasons || typeof base.reasons !== "object") base.reasons = {};
  return base;
}

function accumulateRiskBreakdown(accumulator, scoreInput, reasonsInput) {
  const acc = ensureRiskBreakdownAccumulator(accumulator);
  const score = Number(scoreInput);
  if (Number.isFinite(score)) {
    acc.scoredEvents += 1;
    if (score >= 85) acc.histogram.critical_85_100 += 1;
    else if (score >= 65) acc.histogram.high_65_84 += 1;
    else if (score >= 40) acc.histogram.medium_40_64 += 1;
    else acc.histogram.low_0_39 += 1;
  }

  for (const reason of reasonsInput || []) {
    const parsed = parseThreatReason(reason);
    if (!acc.reasons[parsed.key]) {
      acc.reasons[parsed.key] = {
        key: parsed.key,
        hits: 0,
        totalDelta: 0,
        positiveHits: 0,
        negativeHits: 0,
      };
    }
    acc.reasons[parsed.key].hits += 1;
    acc.reasons[parsed.key].totalDelta += parsed.delta;
    if (parsed.delta > 0) acc.reasons[parsed.key].positiveHits += 1;
    if (parsed.delta < 0) acc.reasons[parsed.key].negativeHits += 1;
  }
  return acc;
}

function serializeRiskBreakdown(accumulator) {
  const acc = ensureRiskBreakdownAccumulator(accumulator);
  const topReasonContributors = Object.values(acc.reasons)
    .sort((a, b) => {
      const byImpact = Math.abs(b.totalDelta) - Math.abs(a.totalDelta);
      if (byImpact !== 0) return byImpact;
      return b.hits - a.hits;
    })
    .slice(0, 15)
    .map((x) => ({
      key: x.key,
      hits: x.hits,
      totalDelta: x.totalDelta,
      averageDelta: x.hits ? Number((x.totalDelta / x.hits).toFixed(2)) : 0,
      positiveHits: x.positiveHits,
      negativeHits: x.negativeHits,
    }));

  return {
    scoredEvents: acc.scoredEvents,
    histogram: acc.histogram,
    topReasonContributors,
  };
}
import {
  initMaxMind,
  lookupGeo,
  geoCache,
  roughSizeOfObject,
  formatBytes,
  updateBlocklists,
  checkThreat,
  getBlocklistSummary,
  getBlocklistsSnapshot,
} from "./src/modules/utils.js";
import redis, {
  saveToHash,
  saveToHashWithTTL,
  loadFromHash,
  incrHashField,
} from "./src/modules/redis.js";

fastify = Fastify({ 
  logger: true,
  requestTimeout: 30000, // 30 second timeout
  connectionTimeout: 60000, // 60 second connection timeout
  keepAliveTimeout: 5000, // 5 second keep-alive
  maxParamLength: 500, // Limit param length
  bodyLimit: 1048576, // 1MB body limit
});

// Add Fastify error handler with rate limiting
let errorCount = 0;
let lastErrorReset = Date.now();

fastify.setErrorHandler((error, request, reply) => {
  const now = Date.now();
  
  // Reset error count every minute
  if (now - lastErrorReset > 60000) {
    errorCount = 0;
    lastErrorReset = now;
  }
  
  errorCount++;
  
  // Only log first 10 errors per minute to prevent log flooding
  if (errorCount <= 10) {
    console.error('[HTTP] Request error:', error.message);
    console.error('Request URL:', request.url);
    console.error('Request method:', request.method);
  } else if (errorCount === 11) {
    console.error('[HTTP] Error rate limit reached, suppressing further error logs for this minute');
  }
  
  // Send appropriate error response
  const statusCode = error.statusCode || 500;
  reply.status(statusCode).send({
    error: true,
    code: statusCode,
    message: error.message || 'Internal Server Error',
    timestamp: new Date().toISOString()
  });
});

// Initialize MaxMind databases & helpers (moved to ./utils.js)
try {
  await initMaxMind();
  console.log("[startup] MaxMind databases initialized");
} catch (error) {
  console.error("[startup] MaxMind initialization failed:", error.message);
  // Continue anyway - geo lookup will just return empty results
}

// Validate fingerprints before serving
if (!validateFingerprints()) {
  console.error(
    "CRITICAL: Server startup aborted due to fingerprint validation failure.",
  );
  process.exit(1);
}

// Load blocklists from configured sources with timeout
try {
  console.log("[startup] Loading blocklists...");
  await Promise.race([
    updateBlocklists(),
    new Promise((_, reject) => 
      setTimeout(() => reject(new Error('Blocklist loading timeout')), 30000)
    )
  ]);
  console.log("[startup] Blocklists loaded successfully");
} catch (error) {
  console.error("[startup] Blocklist loading failed:", error.message);
  // Continue anyway - threat detection will work with empty blocklists
}

// refresh blocklists every 6 hours
setInterval(() => {
  try {
    updateBlocklists().catch((e) =>
      console.error("[blocklist] update failed", e),
    );
  } catch (error) {
    console.error("[blocklist] interval error", error);
  }
}, BLOCKLIST_REFRESH_INTERVAL_MS); // 6 hours

// Load manual fingerprints from extra.json
loadManualFingerprints();
clearDetectAppCache();
validateFingerprints();
console.log(
  `[fingerprints] Initialized with ${manualDomainStore.size} manual classifications.`,
);

// Load domain-based threat feeds with timeout
try {
  console.log("[startup] Loading domain threat feeds...");
  
  // Skip heavy feeds in production if memory is limited
  const skipHeavyFeeds = process.env.SKIP_HEAVY_FEEDS === 'true';
  if (skipHeavyFeeds) {
    console.log("[startup] Skipping heavy domain feeds (SKIP_HEAVY_FEEDS=true)");
  }
  
  await Promise.race([
    loadDomainThreats(),
    new Promise((_, reject) => 
      setTimeout(() => reject(new Error('Domain threats loading timeout')), 60000)
    )
  ]);
  console.log("[startup] Domain threat feeds loaded successfully");
} catch (error) {
  console.error("[startup] Domain threat feeds loading failed:", error.message);
  // Continue anyway - domain threat detection will work with empty feeds
}

setInterval(() => {
  try {
    loadManualFingerprints();
    clearDetectAppCache();
    loadDomainThreats().catch((e) => console.error("[domain] update failed", e));
  } catch (error) {
    console.error("[domain] interval error", error);
  }
}, DOMAIN_THREAT_REFRESH_INTERVAL_MS); // 6 hours

// Blocklist endpoints
fastify.get("/api/v1/blocklists", async (req, reply) => {
  return { summary: getBlocklistSummary() };
});

fastify.post("/api/v1/blocklists/reload", async (req, reply) => {
  try {
    await updateBlocklists();
    return { ok: true, summary: getBlocklistSummary() };
  } catch (e) {
    reply.code(500);
    return { ok: false, error: e.message };
  }
});

// Domain threat endpoints
fastify.get("/api/v1/domain-threats", async (req, reply) => {
  return { summary: getDomainSummary() };
});

fastify.post("/api/v1/domain-threats/reload", async (req, reply) => {
  try {
    await loadDomainThreats();
    return { ok: true, summary: getDomainSummary() };
  } catch (e) {
    reply.code(500);
    return { ok: false, error: e.message };
  }
});

// Emergency cleanup endpoint for manual memory management
fastify.post("/api/v1/system/emergency-cleanup", async (req, reply) => {
  try {
    const beforeMem = process.memoryUsage();
    const beforePending = pendingQueries.size;
    const beforePatterns = collectiveThreatPatterns.size;
    const beforeDetectCache = getDetectAppCacheSize();
    
    emergencyCleanup();
    
    const afterMem = process.memoryUsage();
    const afterPending = pendingQueries.size;
    const afterPatterns = collectiveThreatPatterns.size;
    const afterDetectCache = getDetectAppCacheSize();
    
    return {
      ok: true,
      message: "Emergency cleanup completed",
      before: {
        heapUsed: formatBytes(beforeMem.heapUsed),
        pendingQueries: beforePending,
        collectivePatterns: beforePatterns,
        detectAppCache: beforeDetectCache
      },
      after: {
        heapUsed: formatBytes(afterMem.heapUsed),
        pendingQueries: afterPending,
        collectivePatterns: afterPatterns,
        detectAppCache: afterDetectCache
      },
      freed: {
        heapBytes: beforeMem.heapUsed - afterMem.heapUsed,
        pendingQueries: beforePending - afterPending,
        collectivePatterns: beforePatterns - afterPatterns,
        detectAppCache: beforeDetectCache - afterDetectCache
      }
    };
  } catch (e) {
    reply.code(500);
    return { ok: false, error: e.message };
  }
});

function parsePagination(query) {
  const rawPage = Number.parseInt(query?.page, 10);
  const rawLimit = Number.parseInt(query?.limit, 10);
  const isTxt = String(query?.format || "").trim().toLowerCase() === "txt";
  const all =
    String(query?.all || "")
      .trim()
      .toLowerCase() === "1" ||
    String(query?.all || "")
      .trim()
      .toLowerCase() === "true";
  const page = Number.isFinite(rawPage) && rawPage > 0 ? rawPage : 1;
  const maxLimit = isTxt ? 1000000 : 1000;
  const defaultLimit = isTxt ? 10000 : 100;
  if (isTxt && all) {
    return { page: 1, limit: Number.MAX_SAFE_INTEGER };
  }
  const limit =
    Number.isFinite(rawLimit) && rawLimit > 0
      ? Math.min(rawLimit, maxLimit)
      : defaultLimit;
  return { page, limit };
}

function normalizeQueryFilter(query) {
  return {
    type: String(query?.type || "").trim().toLowerCase(),
    date: String(query?.date || "").trim(),
    format: String(query?.format || "json").trim().toLowerCase(),
    style: String(query?.style || "plain").trim().toLowerCase(),
  };
}

function applyDateFilter(items, date) {
  if (!date) return items;
  return items.filter((x) => String(x.lastSeen || x.lastUpdated || "").startsWith(date));
}

function paginate(items, page, limit) {
  const total = items.length;
  const totalPages = Math.max(1, Math.ceil(total / limit));
  const start = (page - 1) * limit;
  const data = items.slice(start, start + limit);
  return { total, totalPages, data };
}

function toDatasetResponse(endpoint, data, page, limit, total, totalPages, filters) {
  return {
    ok: true,
    endpoint,
    filters,
    pagination: { page, limit, total, totalPages },
    data,
  };
}

function wantsTxt(filters) {
  return filters.format === "txt";
}

function toTxtLines(items, mapper) {
  return items.map(mapper).filter(Boolean).join("\n");
}

function blacklistRowsToTxt(items, style) {
  if (style === "hosts") {
    return toTxtLines(items, (x) => {
      if (x.indicatorType !== "domain") return "";
      const v = String(x.indicator || "").trim();
      if (!v) return "";
      if (v.includes("*")) return "";
      return `0.0.0.0 ${v}`;
    });
  }
  return toTxtLines(items, (x) => String(x.indicator || "").trim());
}

function buildIPDatasetRows() {
  const byIp = new Map();
  for (const [srcIP, src] of Object.entries(srcIPSummary)) {
    if (!byIp.has(srcIP)) {
      byIp.set(srcIP, {
        ip: srcIP,
        roles: new Set(),
        totalQueries: 0,
        totalResolutions: 0,
        threatCount: 0,
        threatCategories: new Set(),
        firstSeen: null,
        lastSeen: null,
      });
    }
    const row = byIp.get(srcIP);
    row.roles.add("src");
    row.totalQueries += Number(src.total || 0);
    row.threatCount += Number(src.threatenedQueries || 0);
    for (const k of Object.keys(src.threatCounts || {})) row.threatCategories.add(k);
    if (!row.firstSeen || (src.firstSeen && src.firstSeen < row.firstSeen)) row.firstSeen = src.firstSeen || row.firstSeen;
    if (!row.lastSeen || (src.lastSeen && src.lastSeen > row.lastSeen)) row.lastSeen = src.lastSeen || row.lastSeen;
  }

  for (const summary of Object.values(realtimeSummary)) {
    for (const [dstIP, cnt] of Object.entries(summary.dstIPCounts || {})) {
      if (!byIp.has(dstIP)) {
        byIp.set(dstIP, {
          ip: dstIP,
          roles: new Set(),
          totalQueries: 0,
          totalResolutions: 0,
          threatCount: 0,
          threatCategories: new Set(),
          firstSeen: null,
          lastSeen: null,
        });
      }
      const row = byIp.get(dstIP);
      row.roles.add("dst");
      row.totalResolutions += Number(cnt || 0);
      for (const t of summary.dstIPThreats?.[dstIP] || []) row.threatCategories.add(t);
      if (!row.lastSeen || (summary.lastSeen && summary.lastSeen > row.lastSeen)) row.lastSeen = summary.lastSeen || row.lastSeen;
      if (!row.firstSeen || (summary.firstSeen && summary.firstSeen < row.firstSeen)) row.firstSeen = summary.firstSeen || row.firstSeen;
    }
  }

  return Array.from(byIp.values()).map((x) => ({
    ip: x.ip,
    roles: Array.from(x.roles).sort(),
    totalQueries: x.totalQueries,
    totalResolutions: x.totalResolutions,
    threatCount: x.threatCount,
    threatCategories: Array.from(x.threatCategories).sort(),
    isMalicious: x.threatCategories.size > 0,
    firstSeen: x.firstSeen,
    lastSeen: x.lastSeen,
  }));
}

function buildDomainDatasetRows() {
  const byDomain = new Map();
  for (const src of Object.values(srcIPSummary)) {
    for (const [domain, count] of Object.entries(src.domainCounts || {})) {
      if (!byDomain.has(domain)) {
        const det = detectAppCached(domain);
        byDomain.set(domain, {
          domain,
          totalQueries: 0,
          threatCategories: new Set(),
          app: det.app || null,
          category: det.category || null,
          firstSeen: src.firstSeen || null,
          lastSeen: src.lastSeen || null,
        });
      }
      const row = byDomain.get(domain);
      row.totalQueries += Number(count || 0);
      for (const t of src.domainThreats?.[domain] || []) row.threatCategories.add(t);
      if (src.firstSeen && (!row.firstSeen || src.firstSeen < row.firstSeen)) row.firstSeen = src.firstSeen;
      if (src.lastSeen && (!row.lastSeen || src.lastSeen > row.lastSeen)) row.lastSeen = src.lastSeen;
    }
  }
  return Array.from(byDomain.values()).map((x) => ({
    domain: x.domain,
    totalQueries: x.totalQueries,
    app: x.app,
    category: x.category,
    threatCategories: Array.from(x.threatCategories).sort(),
    isMalicious: x.threatCategories.size > 0,
    isValidated: true,
    firstSeen: x.firstSeen,
    lastSeen: x.lastSeen,
  }));
}

function buildBlacklistRows() {
  const rows = [];
  const ipSnapshot = getBlocklistsSnapshot();
  for (const [category, item] of Object.entries(ipSnapshot)) {
    for (const ip of item.ips || []) {
      rows.push({
        indicator: ip,
        indicatorType: "ip",
        category,
        sourceType: "ip_blocklist",
        sourceUrls: item.sources || [],
        lastUpdated: item.lastUpdated || null,
      });
    }
    for (const cidr of item.cidrs || []) {
      rows.push({
        indicator: cidr,
        indicatorType: "cidr",
        category,
        sourceType: "ip_blocklist",
        sourceUrls: item.sources || [],
        lastUpdated: item.lastUpdated || null,
      });
    }
  }

  const domainSnapshot = getDomainThreatSnapshot();
  const domainLastReloadAt = domainSnapshot?._meta?.lastReloadAt || null;
  for (const [category, item] of Object.entries(domainSnapshot || {})) {
    if (category === "_meta") continue;
    for (const domain of item.domains || []) {
      rows.push({
        indicator: domain,
        indicatorType: "domain",
        category,
        sourceType: "domain_feed",
        sourceUrls: item.url ? [item.url] : [],
        lastUpdated: domainLastReloadAt,
      });
    }
  }

  return rows;
}

function buildBlacklistPage(filters, page, limit) {
  const start = (page - 1) * limit;
  const end = start + limit;
  const type = filters.type;
  const fastType =
    !filters.date &&
    (!type ||
      type === "malicious" ||
      type === "ip" ||
      type === "cidr" ||
      type === "domain");

  if (fastType) {
    const ipSnapshot = getBlocklistsSnapshot();
    const domainSnapshot = getDomainThreatSnapshot();
    const domainLastReloadAt = domainSnapshot?._meta?.lastReloadAt || null;
    const includeIp = !type || type === "malicious" || type === "ip";
    const includeCidr = !type || type === "malicious" || type === "cidr";
    const includeDomain = !type || type === "malicious" || type === "domain";
    let total = 0;
    if (includeIp) {
      for (const item of Object.values(ipSnapshot)) total += (item.ips || []).length;
    }
    if (includeCidr) {
      for (const item of Object.values(ipSnapshot)) total += (item.cidrs || []).length;
    }
    if (includeDomain) {
      for (const [category, item] of Object.entries(domainSnapshot || {})) {
        if (category === "_meta") continue;
        total += (item.domains || []).length;
      }
    }

    const data = [];
    let idx = 0;
    const pushIfInPage = (row) => {
      if (idx >= start && idx < end) data.push(row);
      idx += 1;
    };

    if (includeIp) {
      for (const [category, item] of Object.entries(ipSnapshot)) {
        for (const ip of item.ips || []) {
          pushIfInPage({
            indicator: ip,
            indicatorType: "ip",
            category,
            sourceType: "ip_blocklist",
            sourceUrls: item.sources || [],
            lastUpdated: item.lastUpdated || null,
          });
          if (idx >= end) break;
        }
        if (idx >= end) break;
      }
    }

    if (includeCidr && idx < end) {
      for (const [category, item] of Object.entries(ipSnapshot)) {
        for (const cidr of item.cidrs || []) {
          pushIfInPage({
            indicator: cidr,
            indicatorType: "cidr",
            category,
            sourceType: "ip_blocklist",
            sourceUrls: item.sources || [],
            lastUpdated: item.lastUpdated || null,
          });
          if (idx >= end) break;
        }
        if (idx >= end) break;
      }
    }

    if (includeDomain && idx < end) {
      for (const [category, item] of Object.entries(domainSnapshot || {})) {
        if (category === "_meta") continue;
        for (const domain of item.domains || []) {
          pushIfInPage({
            indicator: domain,
            indicatorType: "domain",
            category,
            sourceType: "domain_feed",
            sourceUrls: item.url ? [item.url] : [],
            lastUpdated: domainLastReloadAt,
          });
          if (idx >= end) break;
        }
        if (idx >= end) break;
      }
    }

    return { total, totalPages: Math.max(1, Math.ceil(total / limit)), data };
  }

  let rows = buildBlacklistRows();
  if (filters.type) {
    if (filters.type !== "malicious") {
      rows = rows.filter(
        (x) =>
          x.indicatorType === filters.type ||
          String(x.category || "").toLowerCase().includes(filters.type) ||
          String(x.sourceType || "").toLowerCase().includes(filters.type),
      );
    }
  }
  rows = applyDateFilter(rows, filters.date);
  rows.sort((a, b) => {
    const byUpdated = String(b.lastUpdated || "").localeCompare(String(a.lastUpdated || ""));
    if (byUpdated !== 0) return byUpdated;
    return String(a.indicator).localeCompare(String(b.indicator));
  });
  return paginate(rows, page, limit);
}

fastify.get("/api/v1/dataset/ip", async (request, reply) => {
  const { page, limit } = parsePagination(request.query);
  const filters = normalizeQueryFilter(request.query);
  let rows = buildIPDatasetRows();
  if (filters.type) {
    if (filters.type === "malicious") rows = rows.filter((x) => x.isMalicious);
    else if (filters.type === "clean") rows = rows.filter((x) => !x.isMalicious);
    else rows = rows.filter((x) => x.roles.includes(filters.type));
  }
  rows = applyDateFilter(rows, filters.date);
  rows.sort((a, b) => {
    const byLastSeen = String(b.lastSeen || "").localeCompare(String(a.lastSeen || ""));
    if (byLastSeen !== 0) return byLastSeen;
    return b.totalQueries - a.totalQueries;
  });
  const pg = paginate(rows, page, limit);
  if (wantsTxt(filters)) {
    const txt = toTxtLines(pg.data, (x) => String(x.ip || "").trim());
    reply.type("text/plain; charset=utf-8");
    return txt;
  }
  return toDatasetResponse("/api/v1/dataset/ip", pg.data, page, limit, pg.total, pg.totalPages, filters);
});

fastify.get("/api/v1/dataset/domain", async (request, reply) => {
  const { page, limit } = parsePagination(request.query);
  const filters = normalizeQueryFilter(request.query);
  let rows = buildDomainDatasetRows();
  if (filters.type) {
    if (filters.type === "malicious") rows = rows.filter((x) => x.isMalicious);
    else if (filters.type === "clean") rows = rows.filter((x) => !x.isMalicious);
    else rows = rows.filter((x) => String(x.category || "").toLowerCase().includes(filters.type));
  }
  rows = applyDateFilter(rows, filters.date);
  rows.sort((a, b) => {
    const byCount = b.totalQueries - a.totalQueries;
    if (byCount !== 0) return byCount;
    return String(a.domain).localeCompare(String(b.domain));
  });
  const pg = paginate(rows, page, limit);
  if (wantsTxt(filters)) {
    const txt = toTxtLines(pg.data, (x) => String(x.domain || "").trim());
    reply.type("text/plain; charset=utf-8");
    return txt;
  }
  return toDatasetResponse("/api/v1/dataset/domain", pg.data, page, limit, pg.total, pg.totalPages, filters);
});

fastify.get("/api/v1/blacklist", async (request, reply) => {
  const { page, limit } = parsePagination(request.query);
  const filters = normalizeQueryFilter(request.query);
  const pg = buildBlacklistPage(filters, page, limit);
  if (wantsTxt(filters)) {
    const txt = blacklistRowsToTxt(pg.data, filters.style);
    reply.type("text/plain; charset=utf-8");
    return txt;
  }
  return toDatasetResponse("/api/v1/blacklist", pg.data, page, limit, pg.total, pg.totalPages, filters);
});

fastify.get("/api/v1/blacklist.txt", async (request, reply) => {
  const query = request.query || {};
  const merged = {
    ...query,
    format: "txt",
    page: query.page || "1",
    limit: query.limit || "10000",
  };
  const { page, limit } = parsePagination(merged);
  const filters = normalizeQueryFilter(merged);
  const pg = buildBlacklistPage(filters, page, limit);
  const txt = blacklistRowsToTxt(pg.data, filters.style);
  reply.type("text/plain; charset=utf-8");
  return txt;
});

fastify.get("/api/v1/docs/datasets", async () => {
  return {
    ok: true,
    endpoints: [
      {
        path: "/api/v1/dataset/ip",
        method: "GET",
        description: "Daftar IP final hasil pemrosesan yang sudah deduplikasi",
        query: {
          type: "malicious|clean|src|dst",
          date: "YYYY-MM-DD",
          format: "json|txt",
          page: "number >= 1",
          limit: "number >= 1 (json max 1000, txt max 1000000)",
          all: "1|true (khusus format=txt, abaikan page/limit)",
        },
      },
      {
        path: "/api/v1/dataset/domain",
        method: "GET",
        description: "Daftar domain tervalidasi tanpa data redundant",
        query: {
          type: "malicious|clean|<substring kategori>",
          date: "YYYY-MM-DD",
          format: "json|txt",
          page: "number >= 1",
          limit: "number >= 1 (json max 1000, txt max 1000000)",
          all: "1|true (khusus format=txt, abaikan page/limit)",
        },
      },
      {
        path: "/api/v1/blacklist",
        method: "GET",
        description: "Data blacklist matang gabungan IP/CIDR/domain feed",
        query: {
          type: "malicious|ip|cidr|domain|<substring kategori>",
          date: "YYYY-MM-DD",
          format: "json|txt",
          style: "plain|hosts (saat format=txt)",
          page: "number >= 1",
          limit: "number >= 1 (json max 1000, txt max 1000000)",
          all: "1|true (khusus format=txt, abaikan page/limit)",
        },
      },
      {
        path: "/api/v1/blacklist.txt",
        method: "GET",
        description: "Shortcut TXT feed untuk konsumsi eksternal",
        query: {
          type: "malicious|ip|cidr|domain|<substring kategori>",
          style: "plain|hosts",
          page: "number >= 1",
          limit: "number >= 1 (txt max 1000000)",
          all: "1|true (abaikan page/limit)",
        },
      },
    ],
  };
});

// helper route for administratively clearing redis data
fastify.post("/api/v1/redis/clear", async (req, reply) => {
  if (!redis) {
    reply.code(400);
    return { ok: false, error: "redis not configured" };
  }
  try {
    // flush the entire current database; use with care
    await redis.flushdb();
    // reset in‑memory summaries by clearing their keys (objects are const)
    for (const k of Object.keys(realtimeSummary)) delete realtimeSummary[k];
    for (const k of Object.keys(srcIPSummary)) delete srcIPSummary[k];
    globalCounters.totalQueriesAllTime = 0;
    globalCounters.totalThreatsAllTime = 0;
    globalCounters.totalThreatenedQueriesAllTime = 0;
    cachedSizes.computedAt = 0; // force refresh on next request
    reply.code(200);
    return { ok: true, message: "redis cleared" };
  } catch (e) {
    reply.code(500);
    return { ok: false, error: e.message };
  }
});

fastify.get("/api/v1/redis/clear", async (req, reply) => {
  reply.header("Allow", "POST");
  reply.code(405);
  return { ok: false, error: "method not allowed, use POST /api/v1/redis/clear" };
});

// ====== UDP Listener ======
server = dgram.createSocket("udp4");

// Load senderHosts and ignoredDomains from their module (senderHosts.js)
loadSenderHosts();
loadIgnoredDomains();
loadWebhookRules();

// Load global counters from Redis
if (redis) {
  try {
    // Clear Redis on startup if configured
    if (process.env.CLEAR_REDIS_ON_START === 'true') {
      console.log('[redis] CLEAR_REDIS_ON_START=true, clearing Redis database...');
      await redis.flushdb();
      console.log('[redis] Redis database cleared successfully');
      
      // Reset in-memory counters
      globalCounters.totalQueriesAllTime = 0;
      globalCounters.totalThreatsAllTime = 0;
      globalCounters.totalThreatenedQueriesAllTime = 0;
      console.log('[redis] In-memory counters reset');
    } else {
      // Load existing data from Redis
      const globalStats = (await redis.hgetall("stats:global")) || {};
      globalCounters.totalQueriesAllTime = parseInt(
        globalStats.totalQueries || 0,
      );
      globalCounters.totalThreatsAllTime = parseInt(
        globalStats.totalThreats || 0,
      );
      globalCounters.totalThreatenedQueriesAllTime = parseInt(
        globalStats.totalThreatenedQueries || 0,
      );
      console.log(
        `[redis] loaded global stats: queries=${globalCounters.totalQueriesAllTime}, threats=${globalCounters.totalThreatsAllTime}, threatenedQueries=${globalCounters.totalThreatenedQueriesAllTime}`,
      );

      // Load realtimeSummary from Redis using SCAN (non-blocking)
      let cursor = "0";
      const match = "summary:sender:*";
      do {
        const res = await redis.scan(cursor, "MATCH", match, "COUNT", 500);
        cursor = res[0];
        const keys = res[1] || [];
        for (const key of keys) {
          const senderIP = String(key).replace("summary:sender:", "");
          const data = await loadFromHash(key);
          if (data) {
            if (data.srcIPThreats) {
              for (const st of Object.values(data.srcIPThreats)) {
                if (!(st.domains instanceof Set)) {
                  try {
                    if (st.domains && typeof st.domains[Symbol.iterator] === "function") {
                      st.domains = new Set(st.domains);
                    } else {
                      st.domains = new Set();
                    }
                  } catch {
                    st.domains = new Set();
                  }
                }
                if (!(st.ips instanceof Set)) {
                  try {
                    if (st.ips && typeof st.ips[Symbol.iterator] === "function") {
                      st.ips = new Set(st.ips);
                    } else {
                      st.ips = new Set();
                    }
                  } catch {
                    st.ips = new Set();
                  }
                }
              }
            }
            realtimeSummary[senderIP] = data;
          }
        }
      } while (cursor !== "0");
      console.log(
        `[redis] loaded ${Object.keys(realtimeSummary).length} sender summaries`,
      );
    }
  } catch (e) {
    console.error("[redis] failed to load data from redis:", e.message);
  }
}

// getCachedSizes — refresh TTL-based size cache from state.js cachedSizes object
function getCachedSizes() {
  const now = Date.now();
  if (now - cachedSizes.computedAt > SIZE_CACHE_TTL_MS) {
    cachedSizes.summarySize = roughSizeOfObject(realtimeSummary);
    cachedSizes.pendingSize =
      roughSizeOfObject(pendingQueries) + pendingQueries.size * 50;
    cachedSizes.geoCacheSize = roughSizeOfObject(geoCache);
    cachedSizes.collectivePatternsSize = roughSizeOfObject(collectiveThreatPatterns);
    cachedSizes.computedAt = now;
  }
  return cachedSizes;
}

// Time-series pruning is handled by timeseries.js (its own setInterval on import).

// Cleanup stale sender/src summaries to bound memory growth

setInterval(() => {
  try {
    const now = Date.now();
    let removedSenders = 0;
    let removedSrcIPs = 0;
    let senderHostsModified = false;

    // Check memory pressure and trigger emergency cleanup if needed
    if (checkMemoryPressure()) {
      emergencyCleanup();
    }

    for (const senderIP of Object.keys(realtimeSummary)) {
      const s = realtimeSummary[senderIP];
      const lastSeenMs = s?.lastSeen ? Date.parse(s.lastSeen) : NaN;
      if (
        !Number.isFinite(lastSeenMs) ||
        now - lastSeenMs > SUMMARY_STALE_TTL_MS
      ) {
        delete realtimeSummary[senderIP];
        delete queryTimeSeries.clientPerMinute[senderIP];
        delete queryTimeSeries.clientPerMinuteIndex[senderIP];
        delete senderCategoryTimeSeries[senderIP];
        delete senderCategoryTimeSeriesIndex[senderIP];
        delete senderThreatTimeSeries[senderIP];
        // Remove auto-created senderHosts entries that have gone stale.
        // Manually configured entries are preserved so user config is not lost.
        if (senderHosts[senderIP]?.isAutoCreated) {
          delete senderHosts[senderIP];
          senderHostsModified = true;
        }
        removedSenders++;
      }
    }

    // Persist senderHosts to disk only when auto-created entries were pruned
    if (senderHostsModified) {
      saveSenderHosts();
    }

    for (const srcIP of Object.keys(srcIPSummary)) {
      const src = srcIPSummary[srcIP];
      const lastSeenMs = src?.lastSeen ? Date.parse(src.lastSeen) : NaN;
      if (
        !Number.isFinite(lastSeenMs) ||
        now - lastSeenMs > SUMMARY_STALE_TTL_MS
      ) {
        delete srcIPSummary[srcIP];
        removedSrcIPs++;
      }
    }

    let removedCollectivePatterns = 0;
    for (const [patternKey, record] of collectiveThreatPatterns.entries()) {
      const lastSeenMs = record?.lastSeen ? Date.parse(record.lastSeen) : NaN;
      if (
        !Number.isFinite(lastSeenMs) ||
        now - lastSeenMs > SUMMARY_STALE_TTL_MS
      ) {
        collectiveThreatPatterns.delete(patternKey);
        removedCollectivePatterns++;
      }
    }

    if (removedSenders > 0 || removedSrcIPs > 0 || removedCollectivePatterns > 0) {
      console.log(
        `[cleanup] Removed stale summaries: senders=${removedSenders}, srcIPs=${removedSrcIPs}, collectivePatterns=${removedCollectivePatterns}`,
      );
      console.log(
        `[memory] Current sizes: realtimeSummary=${Object.keys(realtimeSummary).length}, srcIPSummary=${Object.keys(srcIPSummary).length}, collectivePatterns=${collectiveThreatPatterns.size}`,
      );
    }
  } catch (error) {
    console.error("[cleanup] interval error", error);
  }
}, SUMMARY_CLEANUP_INTERVAL_MS); // every 10 minutes

// ====== Redis Sync with Retry Mechanism ======
if (redis) {
  let consecutiveFailures = 0;
  const MAX_CONSECUTIVE_FAILURES = 3;
  let isRedisHealthy = true;
  
  async function syncToRedisWithRetry(maxRetries = 3) {
    let attempt = 0;
    
    while (attempt < maxRetries) {
      try {
        console.log(`[redis] syncing summaries to redis... (attempt ${attempt + 1}/${maxRetries})`);
        
        // Check Redis connection health first
        await redis.ping();
        
        let syncedCount = 0;
        for (const [senderIP, summary] of Object.entries(realtimeSummary)) {
          await saveToHashWithTTL(
            `summary:sender:${senderIP}`,
            summary,
            REDIS_SUMMARY_TTL_SECONDS,
          );
          syncedCount++;
        }
        
        // Sync global counters
        await redis.hmset('stats:global', {
          totalQueries: globalCounters.totalQueriesAllTime,
          totalThreats: globalCounters.totalThreatsAllTime,
          totalThreatenedQueries: globalCounters.totalThreatenedQueriesAllTime,
          lastSync: new Date().toISOString()
        });
        
        console.log(`[redis] sync completed successfully (${syncedCount} summaries)`);
        
        // Reset failure counter on success
        if (consecutiveFailures > 0) {
          console.log(`[redis] connection recovered after ${consecutiveFailures} failures`);
          consecutiveFailures = 0;
          isRedisHealthy = true;
        }
        
        return true;
      } catch (e) {
        attempt++;
        console.error(`[redis] sync failed (attempt ${attempt}/${maxRetries}):`, e.message);
        
        if (attempt < maxRetries) {
          // Exponential backoff: 1s, 2s, 4s
          const backoffMs = Math.min(1000 * Math.pow(2, attempt - 1), 5000);
          console.log(`[redis] retrying in ${backoffMs}ms...`);
          await new Promise(resolve => setTimeout(resolve, backoffMs));
        }
      }
    }
    
    // All retries failed
    consecutiveFailures++;
    
    if (consecutiveFailures >= MAX_CONSECUTIVE_FAILURES && isRedisHealthy) {
      console.error(`[redis] CRITICAL: ${consecutiveFailures} consecutive sync failures - marking Redis as unhealthy`);
      isRedisHealthy = false;
    }
    
    return false;
  }
  
  // Periodic sync with retry
  setInterval(
    async () => {
      try {
        await syncToRedisWithRetry(3);
      } catch (error) {
        console.error("[redis] sync interval error", error);
      }
    },
    5 * 60 * 1000,
  ); // every 5 minutes
  
  // Expose Redis health status
  global.getRedisHealth = () => ({
    healthy: isRedisHealthy,
    consecutiveFailures,
    connected: redis.status === 'ready'
  });
}

// Add error handler for UDP server
server.on("error", (err) => {
  console.error("[UDP] Server error:", err);
  if (err.code === 'EADDRINUSE') {
    console.error(`[UDP] Port ${UDP_PORT} is already in use`);
    gracefulShutdown('UDP_PORT_IN_USE');
  }
});

server.on("message", (msg, rinfo) => {
  try {
    const log = msg.toString().trim();
    // rinfo.address = the actual syslog sender (device/router/DNS server sending syslog)
    const syslogSender = rinfo.address;

    // Check UDP rate limiting
    if (!checkUDPRateLimit(syslogSender)) {
      // Silently drop messages that exceed rate limit
      return;
    }

    // Check system readiness and memory pressure
    if (!isSystemReady) return;
    
    if (checkMemoryPressure()) {
      // Under memory pressure, drop non-critical messages
      return;
    }

    // Enforce sender permit flag (default allow if not configured yet)
    if (senderHosts[syslogSender]?.permit === false) return;

  // --- query ---
  const queryMatch = log.match(/query from ([\d.]+): #(\d+) ([\w\.-]+)\. A/);
  if (queryMatch) {
    const srcIP = queryMatch[1]; // DNS query source (client making the DNS query)
    const id = queryMatch[2];
    const domain = queryMatch[3];
    if (isDomainIgnored(domain)) return;
    pendingQueries.set(id, { srcIP, domain, syslogSender, ts: Date.now() });
    return;
  }

  // --- done query ---
  const doneMatch = log.match(/done query: #(\d+) ([\w\.-]+)\. ([\d.]+)/);
  if (doneMatch) {
    const id = doneMatch[1];
    const domain = doneMatch[2];
    const dstIP = doneMatch[3];

    if (isDomainIgnored(domain)) {
      pendingQueries.delete(id);
      return;
    }

    const pending = pendingQueries.get(id);
    if (pending) {
      const srcIP = pending.srcIP; // DNS query source
      const sender = pending.syslogSender || syslogSender; // syslog sender

      // --- Update realtime summary (keyed by syslog sender, NOT query srcIP) ---
      const now = new Date().toISOString();
      if (!realtimeSummary[sender]) {
        realtimeSummary[sender] = {
          domainCounts: {},
          dstIPCounts: {},
          domainToDstIP: {},
          countryCounts: {},
          asnCounts: {},
          appCounts: {},
          categoryCounts: {},
          // Track DNS query source IPs (srcIP from log)
          srcIPCounts: {},
          // threat tracking
          threatCounts: {},
          dstIPThreats: {},
          domainThreats: {},
          domainThreatCounts: {},
          // Per-srcIP threat tracking (which client triggered which threats)
          srcIPThreats: {}, // srcIP -> { total, threatCounts: {cat->n}, domains: Set, ips: Set }
          // recent: newest first, bounded to 20 entries
          recent: [],
          total: 0,
          threatCountAllTime: 0, // cumulative threat count since sender first seen
          threatenedQueries: 0, // count of queries that hit at least one threat
          riskBreakdownAllTime: createRiskBreakdownAccumulator(),
          firstSeen: now,
          lastSeen: now,
        };

        // Auto-create sender host entry if not exists
        if (!senderHosts[sender]) {
          senderHosts[sender] = {
            hostname: `sender-${sender.replace(/\./g, "-")}`, // e.g., sender-10-10-10-5
            description: null,
            location: null,
            permit: true, // default: allowed
            createdAt: now,
            isAutoCreated: true,
          };
          saveSenderHosts();
          console.log(`[senderHosts] Auto-created entry for ${sender}`);
          // Fire webhook: new syslog sender detected
          fireNewSenderEvent({
            senderIP: sender,
            hostname: senderHosts[sender].hostname,
          });
        }
      } // ensure realtimeSummary[sender] initialized

      const summary = realtimeSummary[sender];
      summary.riskBreakdownAllTime = ensureRiskBreakdownAccumulator(
        summary.riskBreakdownAllTime,
      );
      summary.domainCounts[domain] = (summary.domainCounts[domain] || 0) + 1;
      // Track dstIP counts and mapping for accurate aggregation
      summary.dstIPCounts[dstIP] = (summary.dstIPCounts[dstIP] || 0) + 1;
      summary.domainToDstIP[domain] = dstIP;
      // Track DNS query source IPs (srcIP from the log, i.e. who made the DNS query)
      summary.srcIPCounts[srcIP] = (summary.srcIPCounts[srcIP] || 0) + 1;
      // Pre-aggregate country & ASN
      const geo = lookupGeo(dstIP);
      const country = geo.country || "Unknown";
      summary.countryCounts[country] =
        (summary.countryCounts[country] || 0) + 1;
      const asnKey = geo.asn
        ? `${geo.asn}|${geo.asnOrg || "Unknown"}`
        : "Unknown|Unknown";
      summary.asnCounts[asnKey] = (summary.asnCounts[asnKey] || 0) + 1;

      // Pre-aggregate app & category
      const { app, category } = detectAppCached(domain);
      const appKey = app || "Unknown";
      summary.appCounts[appKey] = (summary.appCounts[appKey] || 0) + 1;
      summary.categoryCounts[category] =
        (summary.categoryCounts[category] || 0) + 1;

      // Tick time-series counters (keyed by syslog sender) BEFORE updating summary.total
      // to ensure consistency between time series and summary totals
      tickTimeSeries(sender);
      tickCategoryTimeSeries(category, sender);

      // Increment total and update lastSeen AFTER time series update
      summary.total = (summary.total || 0) + 1;
      // BUG FIX: Don't increment globalCounters here - it's incremented in tickTimeSeries to avoid double counting
      summary.lastSeen = now;

      // Check blocklists / threats for dstIP
      let ipThreats = [];
      try {
        ipThreats = checkThreat(dstIP) || [];
        if (ipThreats.length > 0) {
          summary.dstIPThreats[dstIP] = ipThreats;
        }
      } catch (e) {
        // ignore threat lookup errors
      }

      // Check domain-based threat feeds as complement
      let domThreats = [];
      try {
        domThreats = checkDomain(domain) || [];
        if (domThreats.length > 0) {
          for (const t of domThreats) {
            summary.domainThreatCounts[t] =
              (summary.domainThreatCounts[t] || 0) + 1;
          }
          summary.domainThreats[domain] = domThreats;
        }
      } catch (e) {
        // ignore domain threat lookup errors
      }

      // Track threats per srcIP (client-level threat tracking)
      const allThreats = Array.from(new Set([...ipThreats, ...domThreats]));
      
      // Count unique threats only once in threatCounts (avoid double counting)
      for (const t of allThreats) {
        summary.threatCounts[t] = (summary.threatCounts[t] || 0) + 1;
      }
      
      // BUG FIX: Count unique threats only once in threatCountAllTime
      if (allThreats.length > 0) {
        summary.threatCountAllTime += allThreats.length;
      }
      
      // Tick threat time series only once with all unique threats
      if (allThreats.length > 0) {
        tickThreatTimeSeries(allThreats, sender);
      }
      let risk = { score: null, level: null, reasons: [] };
      let collective = null;
      if (allThreats.length > 0) {
        risk = computeThreatRiskContext({
          ipThreats,
          domThreats,
          category,
        });
        const collectiveApplied = applyCollectiveThreatRisk(risk, {
          srcIP,
          domain,
          dstIP,
          category,
          allThreats,
        });
        risk = collectiveApplied.risk;
        collective = collectiveApplied.collective;
        accumulateRiskBreakdown(
          summary.riskBreakdownAllTime,
          risk.score,
          risk.reasons,
        );
        fireThreatEvent({
          senderIP: sender,
          hostname: senderHosts[sender]?.hostname || "unknown",
          srcIP,
          domain,
          dstIP,
          threats: allThreats,
          threatScore: risk.score,
          threatLevel: risk.level,
          threatReasons: risk.reasons,
          collectivePattern: collective?.patternKey || null,
          collectiveBoost: collective?.collectiveBoost ?? 0,
          collectiveUniqueClients: collective?.uniqueClients ?? 1,
          collectiveIncremented: !!collective?.incremented,
          collectivePreviousClients: collective?.previousClients || [],
          country: geo.country || null,
          city: geo.city || null,
          app: app || null,
          category: category || null,
          asn: geo.asn || null,
          asnOrg: geo.asnOrg || null,
        });
      }
      if (allThreats.length > 0) {
        summary.threatenedQueries = (summary.threatenedQueries || 0) + 1;
        globalCounters.totalThreatenedQueriesAllTime += 1;
        // BUG FIX: Don't double increment totalThreatsAllTime - it's already incremented in tickThreatTimeSeries
        if (redis) {
          redis
            .hincrby("stats:global", "totalThreatenedQueries", 1)
            .catch(() => {});
        }

        if (!summary.srcIPThreats[srcIP]) {
          summary.srcIPThreats[srcIP] = {
            total: 0,
            threatCounts: {},
            domains: new Set(),
            ips: new Set(),
          };
        }
        const st = summary.srcIPThreats[srcIP];
        st.total += allThreats.length;
        for (const t of allThreats) {
          st.threatCounts[t] = (st.threatCounts[t] || 0) + 1;
        }
        if (domThreats.length > 0) {
          if (!(st.domains instanceof Set)) {
            try {
              if (
                st.domains &&
                typeof st.domains[Symbol.iterator] === "function"
              ) {
                st.domains = new Set(st.domains);
              } else {
                st.domains = new Set();
              }
            } catch (e) {
              st.domains = new Set();
            }
          }
          st.domains.add(domain);
        }
        if (ipThreats.length > 0) {
          if (!(st.ips instanceof Set)) {
            try {
              if (st.ips && typeof st.ips[Symbol.iterator] === "function") {
                st.ips = new Set(st.ips);
              } else {
                st.ips = new Set();
              }
            } catch (e) {
              st.ips = new Set();
            }
          }
          st.ips.add(dstIP);
        }
      }

      // Add to recent (newest first). Keep only latest 20 entries.
      const recentEntry = {
        time: new Date().toISOString(),
        srcIP, // DNS query source (client that made the query)
        domain,
        dstIP,
        app: app || null,
        category: category || null,
        country: geo.country || null,
        countryCode: geo.countryCode || null,
        continent: geo.continent || null,
        city: geo.city || null,
        lat: geo.lat || null,
        lng: geo.lng || null,
        asn: geo.asn || null,
        asnOrg: geo.asnOrg || null,
        threats: Array.from(new Set([...ipThreats, ...domThreats])),
        threatScore: risk.score,
        threatLevel: risk.level,
        threatReasons: risk.reasons,
        collectivePattern: collective?.patternKey || null,
        collectiveBoost: collective?.collectiveBoost ?? 0,
        collectiveUniqueClients: collective?.uniqueClients ?? 1,
      };

      try {
        summary.recent.unshift(recentEntry);
        if (summary.recent.length > 20) summary.recent.length = 20;
      } catch (e) {
        // ignore errors when manipulating recent
      }

      // ====== Populate per-srcIP summary (for /api/v1/analyze/:ip) ======
      if (!srcIPSummary[srcIP]) {
        srcIPSummary[srcIP] = {
          domainCounts: {},
          dstIPCounts: {},
          domainToDstIP: {},
          countryCounts: {},
          asnCounts: {},
          appCounts: {},
          categoryCounts: {},
          threatCounts: {},
          threatenedQueries: 0,
          dstIPThreats: {},
          domainThreats: {},
          domainThreatCounts: {},
          riskBreakdownAllTime: createRiskBreakdownAccumulator(),
          recent: [],
          total: 0,
          firstSeen: now,
          lastSeen: now,
          senders: new Set(),
        };
      }
      const src = srcIPSummary[srcIP];
      src.riskBreakdownAllTime = ensureRiskBreakdownAccumulator(
        src.riskBreakdownAllTime,
      );
      src.domainCounts[domain] = (src.domainCounts[domain] || 0) + 1;
      src.dstIPCounts[dstIP] = (src.dstIPCounts[dstIP] || 0) + 1;
      src.domainToDstIP[domain] = dstIP;
      src.countryCounts[country] = (src.countryCounts[country] || 0) + 1;
      src.asnCounts[asnKey] = (src.asnCounts[asnKey] || 0) + 1;
      src.appCounts[appKey] = (src.appCounts[appKey] || 0) + 1;
      src.categoryCounts[category] = (src.categoryCounts[category] || 0) + 1;
      src.total += 1;
      if (allThreats.length > 0) {
        src.threatenedQueries = (src.threatenedQueries || 0) + 1;
        accumulateRiskBreakdown(src.riskBreakdownAllTime, risk.score, risk.reasons);
      }
      src.lastSeen = now;
      src.senders.add(sender);
      
      // Count unique threats only once in threatCounts (avoid double counting)
      for (const t of allThreats) {
        src.threatCounts[t] = (src.threatCounts[t] || 0) + 1;
      }
      
      // Store specific threat sources separately
      if (ipThreats.length > 0) {
        src.dstIPThreats[dstIP] = ipThreats;
      }
      if (domThreats.length > 0) {
        for (const t of domThreats) {
          src.domainThreatCounts[t] = (src.domainThreatCounts[t] || 0) + 1;
        }
        src.domainThreats[domain] = domThreats;
      }
      // recent per srcIP (keep 50) — clone to avoid shared-reference mutation
      src.recent.unshift({ ...recentEntry });
      if (src.recent.length > 50) src.recent.length = 50;

      // optional: log ke console
      // console.log({
      //   time: new Date().toISOString(),
      //   srcIP,
      //   domain,
      //   dstIP
      // });

      // Hapus pending
      pendingQueries.delete(id);
    }
    return;
  }
  } catch (error) {
    console.error('[UDP] Message processing error:', error);
    // Continue processing other messages
  }
});

await new Promise((resolve, reject) => {
  server.bind(UDP_PORT, () => {
    console.log(`DNS Syslog listener running on UDP ${UDP_PORT}`);
    resolve();
  });
  
  // Handle bind errors
  server.on('error', (err) => {
    console.error(`[UDP] Failed to bind to port ${UDP_PORT}:`, err);
    reject(err);
  });
});

// ── Pending Queries Configuration ─────────────────────────────────────────────
const PENDING_QUERIES_MAX_SIZE = 50000; // Maximum 50k pending queries
const PENDING_QUERIES_WARN_SIZE = 40000; // Warning threshold at 80%

// Auto-cleanup stale pending queries (older than Configured TTL)
// Enhanced with size monitoring and aggressive cleanup under pressure

setInterval(() => {
  try {
    const now = Date.now();
    let cleaned = 0;
    const currentSize = pendingQueries.size;
    
    // More aggressive cleanup - reduce interval threshold
    const isUnderPressure = currentSize > PENDING_QUERIES_WARN_SIZE;
    const cleanupThreshold = isUnderPressure ? PENDING_TTL_MS / 4 : PENDING_TTL_MS / 2; // More aggressive
    
    for (const [id, data] of pendingQueries.entries()) {
      if (now - data.ts > cleanupThreshold) {
        pendingQueries.delete(id);
        cleaned++;
      }
    }
    
    // Emergency cleanup: remove oldest entries if still over limit
    if (pendingQueries.size > PENDING_QUERIES_MAX_SIZE) {
      const entries = Array.from(pendingQueries.entries());
      entries.sort((a, b) => a[1].ts - b[1].ts); // Sort by timestamp (oldest first)
      
      const toRemove = pendingQueries.size - PENDING_QUERIES_WARN_SIZE;
      for (let i = 0; i < toRemove && i < entries.length; i++) {
        pendingQueries.delete(entries[i][0]);
        cleaned++;
      }
      console.warn(`[cleanup] EMERGENCY: Removed ${toRemove} oldest pending queries (size was ${currentSize})`);
    }
    
    if (cleaned > 0) {
      console.log(`[cleanup] Removed ${cleaned} stale pending queries (size: ${currentSize} -> ${pendingQueries.size})`);
    }
    
    // Warning if still high
    if (pendingQueries.size > PENDING_QUERIES_WARN_SIZE) {
      console.warn(`[cleanup] WARNING: Pending queries size is high: ${pendingQueries.size}/${PENDING_QUERIES_MAX_SIZE}`);
    }
  } catch (error) {
    console.error("[cleanup] pending queries interval error", error);
  }
}, 10000); // run every 10 seconds instead of 30

// ====== Fastify API ======

// Health check endpoint for monitoring & readiness probes
fastify.get("/health", (request, reply) => {
  const mem = process.memoryUsage();
  const heapUsageRatio = mem.heapUsed / mem.heapTotal;
  const memoryPressure = heapUsageRatio > MEMORY_PRESSURE_THRESHOLD;
  
  const pendingSize = pendingQueries.size;
  const pendingHealthy = pendingSize < PENDING_QUERIES_WARN_SIZE;
  const collectivePatternsSize = collectiveThreatPatterns.size;
  const collectivePatternsHealthy = collectivePatternsSize < COLLECTIVE_PATTERNS_MAX_SIZE * 0.9;
  
  // Get Redis health if available
  let redisHealth = { healthy: true, connected: false };
  if (typeof global.getRedisHealth === 'function') {
    redisHealth = global.getRedisHealth();
  }
  
  // Log health check details for debugging
  console.log(`[health] isSystemReady: ${isSystemReady}, memPressure: ${memoryPressure}, pending: ${pendingSize}, patterns: ${collectivePatternsSize}`);
  
  if (!isSystemReady) {
    return reply.code(503).send({
      status: "starting",
      uptime: formatUptime(process.uptime()),
      timestamp: new Date().toISOString(),
    });
  }
  
  // For Docker health check: if system is ready, return 200
  // Detailed health status is in the response body
  const isHealthy = pendingHealthy && collectivePatternsHealthy && !memoryPressure && (redisHealth.healthy || !redis);
  
  // Always return 200 if system is ready (for Docker health check)
  reply.code(200).send({
    status: isHealthy ? "healthy" : "degraded",
    uptime: formatUptime(process.uptime()),
    timestamp: new Date().toISOString(),
    memory: {
      heapUsed: formatBytes(mem.heapUsed),
      heapTotal: formatBytes(mem.heapTotal),
      heapUsedPercent: (heapUsageRatio * 100).toFixed(1) + '%',
      rss: formatBytes(mem.rss),
      pressure: memoryPressure,
      pressureThreshold: (MEMORY_PRESSURE_THRESHOLD * 100).toFixed(1) + '%'
    },
    pendingQueries: {
      size: pendingSize,
      maxSize: PENDING_QUERIES_MAX_SIZE,
      healthy: pendingHealthy,
      utilizationPercent: ((pendingSize / PENDING_QUERIES_MAX_SIZE) * 100).toFixed(1) + '%'
    },
    collectivePatterns: {
      size: collectivePatternsSize,
      maxSize: COLLECTIVE_PATTERNS_MAX_SIZE,
      healthy: collectivePatternsHealthy,
      utilizationPercent: ((collectivePatternsSize / COLLECTIVE_PATTERNS_MAX_SIZE) * 100).toFixed(1) + '%'
    },
    udpRateLimit: {
      activeIPs: udpRateLimit.size,
      rateLimitPerMinute: UDP_RATE_LIMIT
    },
    redis: redisHealth,
    caches: {
      detectApp: getDetectAppCacheSize(),
      geoCache: geoCache ? geoCache.size : 0
    }
  });
});

function buildAnalyzePayload(ip, summary) {
  const total = summary.total || 0;

  // --- Top Domains (with geo from actual dstIP, not dns.lookup) ---
  const allDomains = Object.entries(summary.domainCounts).sort(
    (a, b) => b[1] - a[1],
  );
  const top10Domains = allDomains.slice(0, 10);
  const topDomainsCountSum = top10Domains.reduce((s, [, c]) => s + c, 0);
  const othersDomainCount = total - topDomainsCountSum;

  let topDomains = top10Domains.map(([domain, count]) => {
    const dstIP = summary.domainToDstIP[domain];
    const geo = dstIP
      ? lookupGeo(dstIP)
      : { country: null, city: null, asn: null, asnOrg: null };
    const { app, category } = detectAppCached(domain);
    const asnInfo = geo.asn ? getAsnInfo(geo.asn) : null;
    return {
      domain,
      count,
      percent: total ? Number(((count / total) * 100).toFixed(2)) : 0,
      app,
      category,
      ...geo,
      asnCompany: asnInfo?.company || null,
      asnType: asnInfo?.type || null,
      domainThreats: summary.domainThreats[domain] || [],
    };
  });

  if (othersDomainCount > 0) {
    topDomains.push({
      domain: "others",
      count: othersDomainCount,
      percent: total
        ? Number(((othersDomainCount / total) * 100).toFixed(2))
        : 0,
      app: null,
      category: "Other",
      country: null,
      city: null,
      asn: null,
      asnOrg: null,
      asnCompany: null,
      asnType: null,
    });
  }

  // --- Top Destination IPs (with geo) ---
  const allDstIPs = Object.entries(summary.dstIPCounts).sort(
    (a, b) => b[1] - a[1],
  );
  const top10DstIPs = allDstIPs.slice(0, 10);
  const topDstIPsCountSum = top10DstIPs.reduce((s, [, c]) => s + c, 0);
  const othersDstCount = total - topDstIPsCountSum;

  let topDstIPs = top10DstIPs.map(([dstIP, count]) => {
    const geo = lookupGeo(dstIP);
    const asnInfo = geo.asn ? getAsnInfo(geo.asn) : null;
    return {
      dstIP,
      count,
      percent: total ? Number(((count / total) * 100).toFixed(2)) : 0,
      ...geo,
      asnCompany: asnInfo?.company || null,
      asnType: asnInfo?.type || null,
      threats: summary.dstIPThreats[dstIP] || [],
    };
  });

  if (othersDstCount > 0) {
    topDstIPs.push({
      dstIP: "others",
      count: othersDstCount,
      percent: total ? Number(((othersDstCount / total) * 100).toFixed(2)) : 0,
      country: null,
      city: null,
      asn: null,
      asnOrg: null,
      asnCompany: null,
      asnType: null,
    });
  }

  // --- Aggregasi per Country (pre-aggregated) ---
  const topCountries = Object.entries(summary.countryCounts)
    .sort((a, b) => b[1] - a[1])
    .map(([country, count]) => ({
      country,
      count,
      percent: total ? Number(((count / total) * 100).toFixed(2)) : 0,
    }));

  // --- Aggregasi per Threat Category (pre-aggregated) ---
  // Collect example domains and dst IPs per threat category (max 10 each)
  const threatExamples = {};
  // domainThreats: domain -> [cats]
  for (const [d, cats] of Object.entries(summary.domainThreats || {})) {
    for (const c of cats) {
      threatExamples[c] = threatExamples[c] || new Set();
      if (threatExamples[c].size < 10) threatExamples[c].add(`domain:${d}`);
    }
  }
  // dstIPThreats: ip -> [cats]
  for (const [ip, cats] of Object.entries(summary.dstIPThreats || {})) {
    for (const c of cats) {
      threatExamples[c] = threatExamples[c] || new Set();
      if (threatExamples[c].size < 10) threatExamples[c].add(`ip:${ip}`);
    }
  }

  const topThreats = Object.entries(summary.threatCounts || {})
    .sort((a, b) => b[1] - a[1])
    .map(([category, count]) => ({
      category,
      count,
      percent: total ? Number(((count / total) * 100).toFixed(2)) : 0,
      examples: threatExamples[category]
        ? Array.from(threatExamples[category]).slice(0, 10)
        : [],
    }));
  const recentThreatsForRisk = (summary.recent || []).filter(
    (r) => r.threats && r.threats.length > 0,
  );
  const threatRiskBreakdown = buildThreatRiskBreakdown(recentThreatsForRisk);
  const threatRiskBreakdownAllTime = serializeRiskBreakdown(
    summary.riskBreakdownAllTime,
  );

  // --- Aggregasi per ASN (pre-aggregated) ---
  const topASNs = Object.entries(summary.asnCounts)
    .sort((a, b) => b[1] - a[1])
    .map(([key, count]) => {
      const [asn, asnOrg] = key.split("|");
      const asnNum = asn === "Unknown" ? null : Number(asn);
      const asnInfo = asnNum ? getAsnInfo(asnNum) : null;
      return {
        asn: asnNum,
        asnOrg: asnOrg === "Unknown" ? null : asnOrg,
        asnCompany: asnInfo?.company || null,
        asnType: asnInfo?.type || null,
        count,
        percent: total ? Number(((count / total) * 100).toFixed(2)) : 0,
      };
    });

  // --- Aggregasi per App (pre-aggregated) ---
  const topApps = Object.entries(summary.appCounts)
    .sort((a, b) => b[1] - a[1])
    .map(([app, count]) => ({
      app: app === "Unknown" ? null : app,
      count,
      percent: total ? Number(((count / total) * 100).toFixed(2)) : 0,
    }));

  // --- Threat overview additions (additive) ---
  const totalThreatEvents = Object.values(summary.threatCounts || {}).reduce(
    (s, c) => s + c,
    0,
  );
  const totalDomainThreatEvents = Object.values(
    summary.domainThreatCounts || {},
  ).reduce((s, c) => s + c, 0);
  const totalIpThreatEvents = Math.max(
    0,
    totalThreatEvents - totalDomainThreatEvents,
  );
  const threatRate = total
    ? Number(((summary.threatenedQueries || 0) / total).toFixed(4))
    : 0;
  const recentThreats = (summary.recent || [])
    .filter((r) => r.threats && r.threats.length > 0)
    .slice(0, 20);
  // top threatened domains & IPs based on recent events frequency
  const threatenedDomainCounts = {};
  const threatenedIPCounts = {};
  for (const r of summary.recent || []) {
    if (r.threats && r.threats.length > 0) {
      if (r.domain)
        threatenedDomainCounts[r.domain] =
          (threatenedDomainCounts[r.domain] || 0) + 1;
      if (r.dstIP)
        threatenedIPCounts[r.dstIP] = (threatenedIPCounts[r.dstIP] || 0) + 1;
    }
  }
  const topThreatenedDomains = Object.entries(threatenedDomainCounts)
    .sort((a, b) => b[1] - a[1])
    .slice(0, 10)
    .map(([domain, count]) => ({ domain, count }));
  const topThreatenedIPs = Object.entries(threatenedIPCounts)
    .sort((a, b) => b[1] - a[1])
    .slice(0, 10)
    .map(([dstIP, count]) => ({ dstIP, count }));

  // Pre-build category → sample domains once in O(N) instead of O(N×M) per category
  const analyzeCategoryDomainSamples = {};
  for (const [d, dCount] of Object.entries(summary.domainCounts || {})) {
    const { category: dCat } = detectAppCached(d);
    if (!analyzeCategoryDomainSamples[dCat])
      analyzeCategoryDomainSamples[dCat] = [];
    if (analyzeCategoryDomainSamples[dCat].length < 10)
      analyzeCategoryDomainSamples[dCat].push({ domain: d, count: dCount });
  }

  // --- Aggregasi per Category (pre-aggregated) ---
  const topCategories = Object.entries(summary.categoryCounts)
    .sort((a, b) => b[1] - a[1])
    .map(([category, count]) => {
      // collect up to 10 real domain samples for this app-category
      const samples = analyzeCategoryDomainSamples[category] || [];
      return {
        category,
        count,
        percent: total ? Number(((count / total) * 100).toFixed(2)) : 0,
        samples,
      };
    });

  return {
    ip,
    totalQueries: summary.total,
    firstSeen: summary.firstSeen,
    lastSeen: summary.lastSeen,
    // Which syslog senders reported this srcIP
    senders: Array.from(summary.senders || []),
    // recent: newest first (up to 50)
    recent: summary.recent,
    topApps,
    topCategories,
    topDomains,
    topDstIPs,
    topCountries,
    topASNs,
    topThreats,
    threatRiskBreakdown,
    threatRiskBreakdownAllTime,
    // additive threat overview for analyze
    threatOverview: {
      totalEvents: totalThreatEvents,
      threatenedQueries: summary.threatenedQueries || 0,
      threatRate,
      ipVsDomainBreakdown: {
        ipEvents: totalIpThreatEvents,
        domainEvents: totalDomainThreatEvents,
        ipPercent: totalThreatEvents
          ? Number(((totalIpThreatEvents / totalThreatEvents) * 100).toFixed(2))
          : 0,
        domainPercent: totalThreatEvents
          ? Number(
              ((totalDomainThreatEvents / totalThreatEvents) * 100).toFixed(2),
            )
          : 0,
      },
      topThreatenedDomains,
      topThreatenedIPs,
      recentThreats,
    },
  };
}

fastify.get("/api/v1/analyze/:ip", async (request, reply) => {
  const ip = request.params.ip;
  const summary = srcIPSummary[ip];
  if (!summary) {
    return { ip, message: "No data yet" };
  }
  return buildAnalyzePayload(ip, summary);
});

function isTruthyParam(v) {
  const s = String(v || "")
    .trim()
    .toLowerCase();
  return s === "1" || s === "true" || s === "yes" || s === "on";
}

async function fetchExternalIpIntel(ip, providerInput) {
  const provider = String(providerInput || "ipwhois")
    .trim()
    .toLowerCase();
  // Timeout diperbesar menjadi 10 detik
  const timeoutMs = 10000;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    if (provider === "ipapi") {
      const url = `https://ipapi.co/${encodeURIComponent(ip)}/json/`;
      const res = await fetch(url, { signal: controller.signal });
      if (!res.ok) return { ok: false, provider, error: `http_${res.status}` };
      const data = await res.json();
      return {
        ok: true,
        provider,
        geo: {
          country: data.country_name || null,
          countryCode: data.country_code || null,
          city: data.city || null,
          continent: data.continent_code || null,
          lat: data.latitude || null,
          lng: data.longitude || null,
          timezone: data.timezone || null,
        },
        asn: {
          asn: data.asn ? Number(String(data.asn).replace(/^AS/i, "")) : null,
          asnOrg: data.org || null,
          asnCompany: data.org || null,
          asnType: null,
        },
      };
    }
    const url = `https://ipwho.is/${encodeURIComponent(ip)}`;
    const res = await fetch(url, { signal: controller.signal });
    if (!res.ok) return { ok: false, provider: "ipwhois", error: `http_${res.status}` };
    const data = await res.json();
    if (!data?.success) {
      return {
        ok: false,
        provider: "ipwhois",
        error: String(data?.message || "lookup_failed"),
      };
    }
    return {
      ok: true,
      provider: "ipwhois",
      geo: {
        country: data.country || null,
        countryCode: data.country_code || null,
        city: data.city || null,
        continent: data.continent || null,
        lat: data.latitude || null,
        lng: data.longitude || null,
        timezone: data.timezone?.id || null,
      },
      asn: {
        asn: data.connection?.asn || null,
        asnOrg: data.connection?.org || null,
        asnCompany: data.connection?.org || null,
        asnType: null,
      },
    };
  } catch (e) {
    return {
      ok: false,
      provider: provider === "ipapi" ? "ipapi" : "ipwhois",
      error: e?.name === "AbortError" ? "timeout" : String(e?.message || "request_failed"),
    };
  } finally {
    clearTimeout(timer);
  }
}

async function buildCheckIPPayload(ip, options = {}) {
  const enableFallback = !!options.enableFallback;
  const forceFallback = !!options.forceFallback;
  const fallbackProvider = options.fallbackProvider || "ipwhois";
  const geo = lookupGeo(ip);
  const asnInfo = geo.asn ? getAsnInfo(geo.asn) : null;
  const ipThreats = checkThreat(ip) || [];
  const summary = srcIPSummary[ip] || null;
  const hasLocalGeo = !!(geo.country || geo.asn);
  let external = null;
  if (enableFallback && (forceFallback || !hasLocalGeo)) {
    external = await fetchExternalIpIntel(ip, fallbackProvider);
  }
  const effGeo = external?.ok
    ? {
        country: external.geo?.country || geo.country || null,
        countryCode: external.geo?.countryCode || geo.countryCode || null,
        city: external.geo?.city || geo.city || null,
        continent: external.geo?.continent || geo.continent || null,
        lat: external.geo?.lat || geo.lat || null,
        lng: external.geo?.lng || geo.lng || null,
        timezone: external.geo?.timezone || geo.timezone || null,
      }
    : {
        country: geo.country || null,
        countryCode: geo.countryCode || null,
        city: geo.city || null,
        continent: geo.continent || null,
        lat: geo.lat || null,
        lng: geo.lng || null,
        timezone: geo.timezone || null,
      };
  const effAsn = external?.ok
    ? {
        asn: external.asn?.asn || geo.asn || null,
        asnOrg: external.asn?.asnOrg || geo.asnOrg || null,
        asnCompany: external.asn?.asnCompany || asnInfo?.company || null,
        asnType: external.asn?.asnType || asnInfo?.type || null,
      }
    : {
        asn: geo.asn || null,
        asnOrg: geo.asnOrg || null,
        asnCompany: asnInfo?.company || null,
        asnType: asnInfo?.type || null,
      };
  return {
    ok: true,
    kind: "ip",
    value: ip,
    found: ipThreats.length > 0 || !!summary,
    checks: {
      threatMatch: ipThreats.length > 0,
      hasAnalyzeData: !!summary,
      hasGeoData: !!(geo.country || geo.asn),
    },
    threat: {
      categories: ipThreats,
      totalCategories: ipThreats.length,
    },
    geo: effGeo,
    asn: effAsn,
    enrichment: {
      local: { mmdb: hasLocalGeo },
      external: external
        ? {
            attempted: true,
            ok: !!external.ok,
            provider: external.provider,
            error: external.ok ? null : external.error,
          }
        : {
            attempted: false,
            ok: false,
            provider: fallbackProvider,
            error: null,
          },
    },
    analyze: summary ? buildAnalyzePayload(ip, summary) : null,
    checkedAt: new Date().toISOString(),
  };
}

function buildCheckDomainPayload(domainInput) {
  const domain = String(domainInput || "")
    .trim()
    .toLowerCase()
    .replace(/\.$/, "");
  const domainThreats = checkDomain(domain) || [];
  const { app, category } = detectAppCached(domain);
  const usageRows = [];
  for (const [srcIP, s] of Object.entries(srcIPSummary)) {
    const count = Number(s?.domainCounts?.[domain] || 0);
    if (count > 0) {
      usageRows.push({
        srcIP,
        count,
        firstSeen: s.firstSeen || null,
        lastSeen: s.lastSeen || null,
      });
    }
  }
  usageRows.sort((a, b) => b.count - a.count);
  const totalQueries = usageRows.reduce((sum, x) => sum + x.count, 0);
  const topSrcIPs = usageRows.slice(0, 10);
  return {
    ok: true,
    kind: "domain",
    value: domain,
    found: domainThreats.length > 0 || totalQueries > 0 || !!app,
    checks: {
      threatMatch: domainThreats.length > 0,
      hasUsageData: totalQueries > 0,
      fingerprinted: !!app,
    },
    threat: {
      categories: domainThreats,
      totalCategories: domainThreats.length,
    },
    fingerprint: {
      app: app || null,
      category: category || null,
    },
    usage: {
      totalQueries,
      uniqueSrcIPs: usageRows.length,
      topSrcIPs,
    },
    checkedAt: new Date().toISOString(),
  };
}

fastify.get("/api/v1/check", async (request, reply) => {
  const kind = String(request.query?.kind || "").trim().toLowerCase();
  const value = String(request.query?.value || "").trim();
  const enableFallback = isTruthyParam(request.query?.fallback);
  const forceFallback = isTruthyParam(request.query?.fallback_force);
  const fallbackProvider = String(request.query?.provider || "ipwhois")
    .trim()
    .toLowerCase();
  if (!kind || !value) {
    reply.code(400);
    return { ok: false, error: "kind and value are required" };
  }
  if (kind === "ip") {
    return await buildCheckIPPayload(value, {
      enableFallback,
      forceFallback,
      fallbackProvider,
    });
  }
  if (kind === "domain") return buildCheckDomainPayload(value);
  reply.code(400);
  return { ok: false, error: "kind must be ip or domain" };
});

fastify.get("/api/v1/check/ip/:ip", async (request, reply) => {
  const ip = String(request.params?.ip || "").trim();
  const enableFallback = isTruthyParam(request.query?.fallback);
  const forceFallback = isTruthyParam(request.query?.fallback_force);
  const fallbackProvider = String(request.query?.provider || "ipwhois")
    .trim()
    .toLowerCase();
  if (!ip) {
    reply.code(400);
    return { ok: false, error: "ip is required" };
  }
  return await buildCheckIPPayload(ip, {
    enableFallback,
    forceFallback,
    fallbackProvider,
  });
});

fastify.get("/api/v1/check/domain/:domain", async (request, reply) => {
  const domain = String(request.params?.domain || "").trim();
  if (!domain) {
    reply.code(400);
    return { ok: false, error: "domain is required" };
  }
  return buildCheckDomainPayload(domain);
});

// List all tracked syslog senders (devices sending syslog)
fastify.get("/api/v1/clients", async (request, reply) => {
  const clients = Object.entries(realtimeSummary)
    .map(([senderIP, s]) => {
      const sh = senderHosts[senderIP];
      return {
        senderIP, // syslog sender (device sending syslog)
        hostname: sh?.hostname || "unknown",
        description: sh?.description || null,
        location: sh?.location || null,
        permit: sh?.permit !== undefined ? sh.permit : true,
        isAutoCreated: sh?.isAutoCreated || false,
        totalQueries: s.total,
        uniqueQuerySources: Object.keys(s.srcIPCounts || {}).length,
        topQuerySources: Object.entries(s.srcIPCounts || {})
          .sort((a, b) => b[1] - a[1])
          .slice(0, 5)
          .map(([srcIP, count]) => ({ srcIP, count })),
        firstSeen: s.firstSeen,
        lastSeen: s.lastSeen,
      };
    })
    .sort((a, b) => b.totalQueries - a.totalQueries);
  return { total: clients.length, clients };
});

// Get all sender hosts mapping
fastify.get("/api/v1/senders/hosts", async (request, reply) => {
  return {
    total: Object.keys(senderHosts).length,
    senders: Object.entries(senderHosts).map(([ip, data]) => {
      const live = realtimeSummary[ip];
      return {
        senderIP: ip,
        ...data,
        permit: data.permit !== undefined ? data.permit : true,
        totalQueries: live?.total || 0,
        firstSeen: live?.firstSeen || data.createdAt,
        lastSeen: live?.lastSeen || data.createdAt,
        isOnline: !!live,
      };
    }),
  };
});

// Update or add sender hostname
fastify.post("/api/v1/senders/hosts", async (request, reply) => {
  if (!request.body || typeof request.body !== "object") {
    reply.code(400);
    return { ok: false, error: "Request body is required (application/json)" };
  }
  const { senderIP, hostname, description, location, permit } = request.body;

  if (!senderIP || !hostname) {
    reply.code(400);
    return { ok: false, error: "senderIP and hostname required" };
  }

  const wasAutoCreated = senderHosts[senderIP]?.isAutoCreated || false;
  const prevPermit = senderHosts[senderIP]?.permit;

  senderHosts[senderIP] = {
    hostname,
    description: description || null,
    location: location || null,
    permit:
      permit !== undefined
        ? permit
        : prevPermit !== undefined
          ? prevPermit
          : true,
    createdAt: senderHosts[senderIP]?.createdAt || new Date().toISOString(),
    updatedAt: new Date().toISOString(),
    isAutoCreated: false, // mark as manually configured
  };

  saveSenderHosts();
  return {
    ok: true,
    senderIP,
    wasAutoCreated,
    data: senderHosts[senderIP],
  };
});

// Toggle permit for a sender
fastify.patch(
  "/api/v1/senders/hosts/:senderIP/permit",
  async (request, reply) => {
    const { senderIP } = request.params;

    if (!request.body || typeof request.body !== "object") {
      reply.code(400);
      return {
        ok: false,
        error: "Request body is required (application/json)",
      };
    }
    const { permit } = request.body;

    if (!senderHosts[senderIP]) {
      reply.code(404);
      return { ok: false, error: `No mapping found for ${senderIP}` };
    }

    if (typeof permit !== "boolean") {
      reply.code(400);
      return { ok: false, error: "permit must be boolean (true/false)" };
    }

    senderHosts[senderIP].permit = permit;
    senderHosts[senderIP].updatedAt = new Date().toISOString();
    saveSenderHosts();

    return { ok: true, senderIP, permit, data: senderHosts[senderIP] };
  },
);

// Delete sender hostname mapping
fastify.delete("/api/v1/senders/hosts/:senderIP", async (request, reply) => {
  const { senderIP } = request.params;

  if (senderHosts[senderIP]) {
    delete senderHosts[senderIP];
    saveSenderHosts();
    return { ok: true, message: `Deleted mapping for ${senderIP}` };
  }

  reply.code(404);
  return { ok: false, error: `No mapping found for ${senderIP}` };
});

// Ignored Domains Endpoints
fastify.get("/api/v1/ignored-domains", async (request, reply) => {
  return { ignoredDomains: ignoredDomainsStore.list };
});

fastify.post("/api/v1/ignored-domains", async (request, reply) => {
  if (!request.body || typeof request.body !== "object") {
    reply.code(400);
    return { ok: false, error: "Request body is required (application/json)" };
  }
  const { domains } = request.body;
  if (Array.isArray(domains)) {
    ignoredDomainsStore.list = domains.filter(
      (d) => typeof d === "string" && d.trim().length > 0,
    );
    await saveIgnoredDomains();
    return { ok: true, ignoredDomains: ignoredDomainsStore.list };
  }
  reply.code(400);
  return { ok: false, error: "domains must be an array of strings" };
});

// ── Static management pages ──
fastify.get("/", async (request, reply) => {
  const html = fs.readFileSync(INDEX_PAGE_HTML, "utf-8");
  reply.type("text/html").send(html);
});
fastify.get("/stats", async (request, reply) => {
  const html = fs.readFileSync(INDEX_PAGE_HTML, "utf-8");
  reply.type("text/html").send(html);
});

// ── BGP RTBH proxy (unified dashboard tab) ──
registerBgpProxy(fastify, BGP_API_URL);

// Helpers moved to ./utils.js

// ── Unmapped ASNs Endpoint ──
fastify.get("/api/v1/unmapped-asns", async (request, reply) => {
  const unmappedASNs = {};

  // Aggregate ASN counts across all syslog senders
  for (const [senderIP, s] of Object.entries(realtimeSummary)) {
    for (const [asnKey, count] of Object.entries(s.asnCounts || {})) {
      if (asnKey === "Unknown|Unknown") continue;

      // Extract ASN Number from the key format "ASN_ID|Org_Name"
      const [asnStr, orgName] = asnKey.split("|");
      const asnNum = parseInt(asnStr, 10);

      if (asnNum) {
        // Check if ASN exists in our fingerprints
        const mappedInfo = getAsnInfo(asnNum);

        // If it's NOT mapped in fingerprints.js
        if (!mappedInfo) {
          if (!unmappedASNs[asnNum]) {
            unmappedASNs[asnNum] = {
              asn: asnNum,
              org: orgName || "Unknown",
              count: 0,
            };
          }
          unmappedASNs[asnNum].count += count;
        }
      }
    }
  }

  // Convert to array and sort descending by query count
  const sortedUnmapped = Object.values(unmappedASNs).sort(
    (a, b) => b.count - a.count,
  );

  return {
    ok: true,
    totalUnmapped: sortedUnmapped.length,
    unmappedASNs: sortedUnmapped,
  };
});

// Collective threat patterns monitoring endpoint
fastify.get("/api/v1/collective-patterns", async (request, reply) => {
  const limit = parseInt(request.query.limit) || 100;
  const sortBy = request.query.sortBy || 'clients'; // 'clients', 'hits', 'lastSeen'
  
  const patterns = Array.from(collectiveThreatPatterns.entries()).map(([key, record]) => ({
    pattern: key,
    uniqueClients: record.clients.size,
    totalHits: record.totalHits,
    firstSeen: record.firstSeen,
    lastSeen: record.lastSeen,
    clients: Array.from(record.clients).slice(0, 10) // Show first 10 clients only
  }));
  
  // Sort patterns
  patterns.sort((a, b) => {
    switch (sortBy) {
      case 'hits':
        return b.totalHits - a.totalHits;
      case 'lastSeen':
        return new Date(b.lastSeen) - new Date(a.lastSeen);
      case 'clients':
      default:
        return b.uniqueClients - a.uniqueClients;
    }
  });
  
  return {
    totalPatterns: collectiveThreatPatterns.size,
    maxSize: COLLECTIVE_PATTERNS_MAX_SIZE,
    memoryUsage: `${((collectiveThreatPatterns.size / COLLECTIVE_PATTERNS_MAX_SIZE) * 100).toFixed(1)}%`,
    patterns: patterns.slice(0, limit)
  };
});

// Memory & stats endpoint — comprehensive dashboard data
// Cache the result to avoid expensive computation on every request
let statsCache = null;
let statsCacheTime = 0;
const STATS_CACHE_TTL = 10000; // 10 seconds cache (increased for production)

fastify.get("/api/v1/stats", async (request, reply) => {
  const now = Date.now();
  
  // Return cached result if still fresh
  if (statsCache && (now - statsCacheTime) < STATS_CACHE_TTL) {
    console.log('[stats] Returning cached stats');
    return statsCache;
  }
  
  console.log('[stats] Generating fresh stats...');
  
  try {
    // Set timeout for stats generation
    const statsPromise = Promise.resolve(buildStatsPayload({
      summaryMap: realtimeSummary,
      pendingQueries,
      srcIPSummary,
      queryTimeSeries,
      threatTimeSeries,
      senderThreatTimeSeries,
      categoryTimeSeries,
      senderCategoryTimeSeries,
      globalCounters,
      senderHosts,
      startTime,
      cachedSizes: getCachedSizes(),
      geoCache,
      senderIP: null, // global mode — pass globalCounters from state.js
    }));
    
    const timeoutPromise = new Promise((_, reject) => 
      setTimeout(() => reject(new Error('Stats generation timeout after 15 seconds')), 15000)
    );
    
    const result = await Promise.race([statsPromise, timeoutPromise]);
    
    // Cache the result
    statsCache = result;
    statsCacheTime = now;
    
    console.log('[stats] Stats generated successfully');
    return result;
  } catch (error) {
    console.error('[stats] Error generating stats:', error.message);
    reply.code(503);
    return { 
      error: 'Stats generation failed or timed out',
      message: error.message,
      hint: 'Try again in a few seconds. Stats are cached for 10 seconds.',
      timestamp: new Date().toISOString()
    };
  }
});

// ====== Per-sender stats endpoint (scoped by syslog sender device) ======
fastify.get("/api/v1/stats/:senderIP", async (request, reply) => {
  const senderIP = request.params.senderIP;
  const s = realtimeSummary[senderIP];

  if (!s) {
    return { senderIP, message: "No data yet for this sender" };
  }

  try {
    const statsPromise = Promise.resolve(buildStatsPayload({
      summaryMap: { [senderIP]: s },
      pendingQueries,
      srcIPSummary,
      queryTimeSeries,
      threatTimeSeries,
      senderThreatTimeSeries,
      categoryTimeSeries,
      senderCategoryTimeSeries,
      globalCounters,
      senderHosts,
      startTime,
      cachedSizes: getCachedSizes(),
      geoCache,
      senderIP, // per-sender mode
    }));
    
    const timeoutPromise = new Promise((_, reject) => 
      setTimeout(() => reject(new Error('Stats generation timeout')), 10000)
    );
    
    return await Promise.race([statsPromise, timeoutPromise]);
  } catch (error) {
    console.error(`[stats] Error generating stats for ${senderIP}:`, error.message);
    reply.code(503);
    return { 
      error: 'Stats generation failed or timed out',
      senderIP,
      message: error.message,
      timestamp: new Date().toISOString()
    };
  }
});

// ====== Specific Category Domain List ======
fastify.get("/api/v1/category/:category/domains", async (request, reply) => {
  const { category } = request.params;
  const { senderIP } = request.query;
  const decodedCategory = decodeURIComponent(category).toLowerCase();

  const categoryDomains = {};

  const summariesToScan =
    senderIP && realtimeSummary[senderIP]
      ? [realtimeSummary[senderIP]]
      : Object.values(realtimeSummary);

  for (const s of summariesToScan) {
    for (const [domain, count] of Object.entries(s.domainCounts || {})) {
      const { category: dCat, app } = detectAppCached(domain);
      if (dCat && dCat.toLowerCase() === decodedCategory) {
        if (!categoryDomains[domain]) {
          categoryDomains[domain] = { count: 0, app };
        }
        categoryDomains[domain].count += count;
      }
    }
  }

  const domains = Object.entries(categoryDomains)
    .sort((a, b) => b[1].count - a[1].count)
    .map(([domain, data]) => ({
      domain,
      count: data.count,
      app: data.app,
    }));

  return {
    category,
    senderIP: senderIP || "all",
    totalDomains: domains.length,
    domains,
  };
});

// ── Webhook management routes ──────────────────────────────────────────────────
registerWebhookRoutes(fastify);

// Wrap startup in async IIFE to ensure proper execution
(async () => {
  try {
    console.log("[startup] Starting Fastify server...");
    
    await fastify.listen({ port: API_PORT, host: API_HOST });
    console.log(`[startup] Fastify API running at http://${API_HOST}:${API_PORT}`);
    isSystemReady = true;
    console.log(`[startup] System is now ready and healthy!`);
  } catch (err) {
    console.error('[HTTP] Failed to start Fastify server:', err);
    gracefulShutdown('FASTIFY_START_ERROR');
  }
})();
