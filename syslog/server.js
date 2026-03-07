import dgram from "dgram";
import Fastify from "fastify";
import fs from "fs";
import path from "path";
import {
  detectApp,
  getAsnInfo,
  validateFingerprints,
  domainFingerprints,
  loadManualFingerprints,
  manualDomainStore,
} from "./fingerprints.js";
import {
  API_PORT,
  API_HOST,
  UDP_PORT,
  SENDER_HOSTS_FILE,
  IGNORED_DOMAINS_FILE,
  INDEX_PAGE_HTML,
  SIZE_CACHE_TTL_MS,
  SUMMARY_STALE_TTL_MS,
  PENDING_TTL_MS,
  PENDING_CLEANUP_INTERVAL_MS,
  SUMMARY_CLEANUP_INTERVAL_MS,
  TIMESERIES_PRUNE_INTERVAL_MS,
  TIMESERIES_MINUTE_RETENTION_MS,
  TIMESERIES_HOUR_RETENTION_MS,
  BLOCKLIST_REFRESH_INTERVAL_MS,
  DOMAIN_THREAT_REFRESH_INTERVAL_MS,
  DEFAULT_IGNORED_DOMAINS,
} from "./config.js";

import {
  loadDomainThreats,
  checkDomain,
  getDomainSummary,
} from "./domainThreats.js";
import { sendTelegramAlert } from "./alert/telegram.js";

// Persistent cache for detectApp — the function is pure (same domain → same result)
// so we can safely cache results for the lifetime of the process.
// This eliminates repeated fingerprint scanning for the same domain across all
// hot-path processing and every stats request.
const _detectAppCache = new Map(); // domain -> { app, category }

export function clearDetectAppCache() {
  _detectAppCache.clear();
  console.log("[server] detectApp cache cleared.");
}

function detectAppCached(domain) {
  let result = _detectAppCache.get(domain);
  if (!result) {
    result = detectApp(domain);

    // If native fingerprint leaves app as null, check if it's a known threat
    if (!result.app) {
      const threats = checkDomain(domain);
      if (threats && threats.length > 0) {
        const topThreat = threats[0];
        let appName = "Threats (Feed)";
        let catName = "Threats";

        // Mapping feed keys to friendly identities
        if (topThreat === "adult_content") {
          appName = "Pornography (Feed Match)";
          catName = "Threats";
        } else if (["malware_domain", "c2_botnet", "ransomware"].includes(topThreat)) {
          appName = "Malware (Feed)";
          catName = "Threats";
        } else if (["phishing_domain", "openphish", "scam"].includes(topThreat)) {
          appName = "Phishing/Scam (Feed)";
          catName = "Threats";
        } else if (topThreat === "cryptomining") {
          appName = "Cryptomining (Feed)";
          catName = "Threats";
        } else if (topThreat === "stalkerware") {
          appName = "Spyware (Feed)";
          catName = "Threats";
        } else if (topThreat === "spam_domain") {
          appName = "Spam (Feed)";
          catName = "Threats";
        } else if (["tracking_ads", "easyprivacy", "onehosts_xtra"].includes(topThreat)) {
          appName = "Ads/Tracking (Feed)";
          catName = "Advertising & Analytics";
        }

        result = {
          app: appName,
          category: catName
        };
      }
    }

    _detectAppCache.set(domain, result);
  }
  return result;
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
} from "./utils.js";
import redis, { saveToHash, loadFromHash, incrHashField } from "./redis.js";

const fastify = Fastify({ logger: true });

// Initialize MaxMind databases & helpers (moved to ./utils.js)
await initMaxMind();

// Validate fingerprints before serving
if (!validateFingerprints()) {
  console.error("CRITICAL: Server startup aborted due to fingerprint validation failure.");
  process.exit(1);
}
// Load blocklists from configured sources
await updateBlocklists();
// refresh blocklists every 6 hours
setInterval(() => {
  updateBlocklists().catch((e) =>
    console.error("[blocklist] update failed", e),
  );
}, BLOCKLIST_REFRESH_INTERVAL_MS); // 6 hours

// Load manual fingerprints from extra.json
loadManualFingerprints();
clearDetectAppCache();
validateFingerprints();
console.log(`[fingerprints] Initialized with ${manualDomainStore.size} manual classifications.`);

// Load domain-based threat feeds
await loadDomainThreats();

setInterval(() => {
  loadManualFingerprints();
  clearDetectAppCache();
  loadDomainThreats().catch((e) => console.error("[domain] update failed", e));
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

// helper route for administratively clearing redis data
// GET only so it can be triggered from browser/curl easily
fastify.get("/api/v1/redis/clear", async (req, reply) => {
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
    totalQueriesAllTime = 0;
    totalThreatsAllTime = 0;
    reply.code(200);
    return { ok: true, message: "redis cleared" };
  } catch (e) {
    reply.code(500);
    return { ok: false, error: e.message };
  }
});

// ====== UDP Listener ======
const server = dgram.createSocket("udp4");

// Load senderHosts mapping dari JSON file
let senderHosts = {};

function loadSenderHosts() {
  try {
    if (fs.existsSync(SENDER_HOSTS_FILE)) {
      const data = fs.readFileSync(SENDER_HOSTS_FILE, "utf-8");
      senderHosts = JSON.parse(data);
      console.log(
        `[senderHosts] Loaded ${Object.keys(senderHosts).length} entries from ${SENDER_HOSTS_FILE}`,
      );
    } else {
      senderHosts = {};
      console.log(`[senderHosts] File not found, starting with empty map`);
    }
  } catch (e) {
    console.error(`[senderHosts] Error loading file:`, e.message);
    senderHosts = {};
  }
}

async function saveSenderHosts() {
  try {
    await fs.promises.writeFile(
      SENDER_HOSTS_FILE,
      JSON.stringify(senderHosts, null, 2),
      "utf-8",
    );
  } catch (e) {
    console.error(`[senderHosts] Error saving file:`, e.message);
  }
}

// Global metrics
loadSenderHosts();

// ── Ignored Domains Config ──
let ignoredDomains = [];

function loadIgnoredDomains() {
  try {
    if (fs.existsSync(IGNORED_DOMAINS_FILE)) {
      const data = fs.readFileSync(IGNORED_DOMAINS_FILE, "utf-8");
      ignoredDomains = JSON.parse(data);
      console.log(
        `[ignoredDomains] Loaded ${ignoredDomains.length} entries from ${IGNORED_DOMAINS_FILE}`,
      );
    } else {
      ignoredDomains = [...DEFAULT_IGNORED_DOMAINS];
      saveIgnoredDomains();
      console.log(
        `[ignoredDomains] File not found, created default with ${ignoredDomains.length} entries`,
      );
    }
  } catch (e) {
    console.error(`[ignoredDomains] Error loading file:`, e.message);
    ignoredDomains = [...DEFAULT_IGNORED_DOMAINS];
  }
}

async function saveIgnoredDomains() {
  try {
    await fs.promises.writeFile(
      IGNORED_DOMAINS_FILE,
      JSON.stringify(ignoredDomains, null, 2),
      "utf-8",
    );
  } catch (e) {
    console.error(`[ignoredDomains] Error saving file:`, e.message);
  }
}

loadIgnoredDomains();

function isDomainIgnored(domain) {
  if (!domain) return false;
  const lower = domain.toLowerCase();
  return ignoredDomains.some((ignored) =>
    lower.endsWith(ignored.toLowerCase()),
  );
}

function formatUptime(seconds) {
  const s = Math.max(0, Number(seconds) || 0);
  const days = Math.floor(s / 86400);
  const hours = Math.floor((s % 86400) / 3600)
    .toString()
    .padStart(2, "0");
  const minutes = Math.floor((s % 3600) / 60)
    .toString()
    .padStart(2, "0");
  const secs = Math.floor(s % 60)
    .toString()
    .padStart(2, "0");
  return days > 0
    ? `${days}d ${hours}:${minutes}:${secs}`
    : `${hours}:${minutes}:${secs}`;
}

// Pending queries untuk matching query → done query
const pendingQueries = new Map();

// Realtime summary per syslog sender (keyed by rinfo.address = device sending syslog)
const realtimeSummary = {
  // senderIP -> { domainCounts, dstIPCounts, srcIPCounts, domainToDstIP, countryCounts, asnCounts, appCounts, categoryCounts, total, firstSeen, lastSeen }
};

// Realtime summary per DNS query source IP (keyed by srcIP from syslog message)
// Used by /api/v1/analyze/:ip endpoint
const srcIPSummary = {
  // srcIP -> { domainCounts, dstIPCounts, domainToDstIP, countryCounts, asnCounts, appCounts, categoryCounts, threatCounts, dstIPThreats, domainThreats, domainThreatCounts, recent, total, firstSeen, lastSeen, senders: Set }
};

// ====== Time-series & global counters for dashboard ======
// Per-minute query counts (rolling 60 minutes)
const queryTimeSeries = {
  // perMinute: array of { ts, count } — last 60 minutes
  perMinute: [],
  perMinuteIndex: new Map(), // ts -> entry
  // perHour: array of { ts, count } — last 24 hours
  perHour: [],
  perHourIndex: new Map(), // ts -> entry
  // per-client per-minute for rate calc
  clientPerMinute: {}, // senderIP -> [{ts, count}]
  clientPerMinuteIndex: {}, // senderIP -> Map(ts -> entry)
};
// Threat time-series (rolling, same buckets)
const threatTimeSeries = {
  perMinute: [], // { ts, count }
  perMinuteIndex: new Map(), // ts -> entry  (O(1) lookup)
  perHour: [], // { ts, count }
  perHourIndex: new Map(), // ts -> entry  (O(1) lookup)
};
// Per-sender threat time-series (rolling, same buckets as global)
// senderIP -> { perMinute: [], perMinuteIndex: Map, perHour: [], perHourIndex: Map }
const senderThreatTimeSeries = {};
// Per-category per-minute for sparklines
const categoryTimeSeries = {}; // category -> [{ts, count}]
const categoryTimeSeriesIndex = {}; // category -> Map(ts -> entry)  (O(1) lookup)
// Per-sender per-category per-minute for filtered sparklines
const senderCategoryTimeSeries = {}; // senderIP -> { category -> [{ts, count}] }
const senderCategoryTimeSeriesIndex = {}; // senderIP -> { category -> Map(ts -> entry) }
let totalQueriesAllTime = 0;
let totalThreatsAllTime = 0;
let totalThreatenedQueriesAllTime = 0;

// Load global counters from Redis
if (redis) {
  try {
    const globalStats = await redis.hgetall("stats:global") || {};
    totalQueriesAllTime = parseInt(globalStats.totalQueries || 0);
    totalThreatsAllTime = parseInt(globalStats.totalThreats || 0);
    totalThreatenedQueriesAllTime = parseInt(globalStats.totalThreatenedQueries || 0);
    console.log(`[redis] loaded global stats: queries=${totalQueriesAllTime}, threats=${totalThreatsAllTime}, threatenedQueries=${totalThreatenedQueriesAllTime}`);

    // Load realtimeSummary from Redis
    const keys = await redis.keys("summary:sender:*");
    for (const key of keys) {
      const senderIP = key.replace("summary:sender:", "");
      const data = await loadFromHash(key);
      if (data) {
        // normalize any stored srcIP threat entries that may
        // have been persisted before we started using Sets for
        // domains/ips.  Older summaries could serialize those
        // as arrays or plain objects which wouldn’t support
        // .add() and caused runtime errors.
        if (data.srcIPThreats) {
          for (const st of Object.values(data.srcIPThreats)) {
            if (!(st.domains instanceof Set)) {
              try {
                if (st.domains && typeof st.domains[Symbol.iterator] === 'function') {
                  st.domains = new Set(st.domains);
                } else {
                  st.domains = new Set();
                }
              } catch (e) {
                st.domains = new Set();
              }
            }
            if (!(st.ips instanceof Set)) {
              try {
                if (st.ips && typeof st.ips[Symbol.iterator] === 'function') {
                  st.ips = new Set(st.ips);
                } else {
                  st.ips = new Set();
                }
              } catch (e) {
                st.ips = new Set();
              }
            }
          }
        }
        realtimeSummary[senderIP] = data;
      }
    }
    console.log(`[redis] loaded ${Object.keys(realtimeSummary).length} sender summaries`);
  } catch (e) {
    console.error("[redis] failed to load data from redis:", e.message);
  }
}

const startTime = new Date().toISOString();

// Cached expensive size calculations for stats endpoints
let cachedSizes = {
  summarySize: 0,
  pendingSize: 0,
  geoCacheSize: 0,
  computedAt: 0,
};

function getCachedSizes() {
  const now = Date.now();
  if (now - cachedSizes.computedAt > SIZE_CACHE_TTL_MS) {
    cachedSizes = {
      summarySize: roughSizeOfObject(realtimeSummary),
      pendingSize: roughSizeOfObject(pendingQueries) + (pendingQueries.size * 50), // Map size approx
      geoCacheSize: roughSizeOfObject(geoCache),
      computedAt: now,
    };
  }
  return cachedSizes;
}

// Cache latest bucket keys to reduce Date object churn on hot path
let cachedMinuteBucket = "";
let cachedMinuteBucketMs = 0;
let cachedHourBucket = "";
let cachedHourBucketMs = 0;

// Bucket helper: get minute-bucket key
function getMinuteBucket() {
  const now = Date.now();
  const bucketMs = now - (now % 60000);
  if (bucketMs !== cachedMinuteBucketMs) {
    cachedMinuteBucketMs = bucketMs;
    cachedMinuteBucket = new Date(bucketMs).toISOString();
  }
  return cachedMinuteBucket;
}
function getHourBucket() {
  const now = Date.now();
  const bucketMs = now - (now % 3600000);
  if (bucketMs !== cachedHourBucketMs) {
    cachedHourBucketMs = bucketMs;
    cachedHourBucket = new Date(bucketMs).toISOString();
  }
  return cachedHourBucket;
}

// Increment time-series counters
function tickTimeSeries(senderIP) {
  const minKey = getMinuteBucket();
  const hourKey = getHourBucket();

  // Global per-minute (O(1) via index map)
  let minEntry = queryTimeSeries.perMinuteIndex.get(minKey);
  if (!minEntry) {
    minEntry = { ts: minKey, count: 0 };
    queryTimeSeries.perMinute.push(minEntry);
    queryTimeSeries.perMinuteIndex.set(minKey, minEntry);
  }
  minEntry.count++;

  // Global per-hour (O(1) via index map)
  let hourEntry = queryTimeSeries.perHourIndex.get(hourKey);
  if (!hourEntry) {
    hourEntry = { ts: hourKey, count: 0 };
    queryTimeSeries.perHour.push(hourEntry);
    queryTimeSeries.perHourIndex.set(hourKey, hourEntry);
  }
  hourEntry.count++;

  // Per-sender per-minute (O(1) via per-sender index map)
  if (!queryTimeSeries.clientPerMinute[senderIP]) {
    queryTimeSeries.clientPerMinute[senderIP] = [];
    queryTimeSeries.clientPerMinuteIndex[senderIP] = new Map();
  }
  let cEntry = queryTimeSeries.clientPerMinuteIndex[senderIP].get(minKey);
  if (!cEntry) {
    cEntry = { ts: minKey, count: 0 };
    queryTimeSeries.clientPerMinute[senderIP].push(cEntry);
    queryTimeSeries.clientPerMinuteIndex[senderIP].set(minKey, cEntry);
  }
  cEntry.count++;

  totalQueriesAllTime++;
  if (redis) {
    redis.hincrby("stats:global", "totalQueries", 1).catch(() => { });
    // Optional: store minute/hour counts in redis as well if needed for real multi-node sync
    // For now we just focus on global persistence
  }
}

// Increment threat time-series counters
function tickThreatTimeSeries(threatCategories, senderIP) {
  if (!threatCategories || threatCategories.length === 0) return;
  const minKey = getMinuteBucket();
  const hourKey = getHourBucket();
  const hitCount = threatCategories.length;

  // Global (O(1) via index map)
  let minEntry = threatTimeSeries.perMinuteIndex.get(minKey);
  if (!minEntry) {
    minEntry = { ts: minKey, count: 0 };
    threatTimeSeries.perMinute.push(minEntry);
    threatTimeSeries.perMinuteIndex.set(minKey, minEntry);
  }
  minEntry.count += hitCount;

  let hourEntry = threatTimeSeries.perHourIndex.get(hourKey);
  if (!hourEntry) {
    hourEntry = { ts: hourKey, count: 0 };
    threatTimeSeries.perHour.push(hourEntry);
    threatTimeSeries.perHourIndex.set(hourKey, hourEntry);
  }
  hourEntry.count += hitCount;

  // Per-sender (O(1) via index map)
  if (senderIP) {
    if (!senderThreatTimeSeries[senderIP]) {
      senderThreatTimeSeries[senderIP] = {
        perMinute: [],
        perMinuteIndex: new Map(),
        perHour: [],
        perHourIndex: new Map(),
      };
    }
    const sts = senderThreatTimeSeries[senderIP];
    let sMin = sts.perMinuteIndex.get(minKey);
    if (!sMin) {
      sMin = { ts: minKey, count: 0 };
      sts.perMinute.push(sMin);
      sts.perMinuteIndex.set(minKey, sMin);
    }
    sMin.count += hitCount;

    let sHour = sts.perHourIndex.get(hourKey);
    if (!sHour) {
      sHour = { ts: hourKey, count: 0 };
      sts.perHour.push(sHour);
      sts.perHourIndex.set(hourKey, sHour);
    }
    sHour.count += hitCount;
  }
  if (redis) {
    redis.hincrby("stats:global", "totalThreats", hitCount).catch(() => { });
  }
}

// Increment per-category time-series (global + per-sender)
function tickCategoryTimeSeries(category, senderIP) {
  if (!category) return;
  const minKey = getMinuteBucket();

  // Global (O(1) via index map)
  if (!categoryTimeSeries[category]) {
    categoryTimeSeries[category] = [];
    categoryTimeSeriesIndex[category] = new Map();
  }
  let entry = categoryTimeSeriesIndex[category].get(minKey);
  if (!entry) {
    entry = { ts: minKey, count: 0 };
    categoryTimeSeries[category].push(entry);
    categoryTimeSeriesIndex[category].set(minKey, entry);
  }
  entry.count++;

  // Per-sender (O(1) via index map)
  if (senderIP) {
    if (!senderCategoryTimeSeries[senderIP]) {
      senderCategoryTimeSeries[senderIP] = {};
      senderCategoryTimeSeriesIndex[senderIP] = {};
    }
    if (!senderCategoryTimeSeries[senderIP][category]) {
      senderCategoryTimeSeries[senderIP][category] = [];
      senderCategoryTimeSeriesIndex[senderIP][category] = new Map();
    }
    let sEntry = senderCategoryTimeSeriesIndex[senderIP][category].get(minKey);
    if (!sEntry) {
      sEntry = { ts: minKey, count: 0 };
      senderCategoryTimeSeries[senderIP][category].push(sEntry);
      senderCategoryTimeSeriesIndex[senderIP][category].set(minKey, sEntry);
    }
    sEntry.count++;
  }
}

// Prune old time-series entries periodically
// ISO UTC strings are lexicographically sortable, so we compare them directly
// as strings — zero Date object allocation needed.
setInterval(() => {
  const now = Date.now();
  const oneHourAgoISO = new Date(
    now - TIMESERIES_MINUTE_RETENTION_MS,
  ).toISOString();
  const twentyFourHoursAgoISO = new Date(
    now - TIMESERIES_HOUR_RETENTION_MS,
  ).toISOString();

  queryTimeSeries.perMinute = queryTimeSeries.perMinute.filter(
    (e) => e.ts > oneHourAgoISO,
  );
  queryTimeSeries.perMinuteIndex = new Map(
    queryTimeSeries.perMinute.map((e) => [e.ts, e]),
  );
  queryTimeSeries.perHour = queryTimeSeries.perHour.filter(
    (e) => e.ts > twentyFourHoursAgoISO,
  );
  queryTimeSeries.perHourIndex = new Map(
    queryTimeSeries.perHour.map((e) => [e.ts, e]),
  );
  // Prune threat time-series + rebuild indexes
  threatTimeSeries.perMinute = threatTimeSeries.perMinute.filter(
    (e) => e.ts > oneHourAgoISO,
  );
  threatTimeSeries.perMinuteIndex = new Map(
    threatTimeSeries.perMinute.map((e) => [e.ts, e]),
  );
  threatTimeSeries.perHour = threatTimeSeries.perHour.filter(
    (e) => e.ts > twentyFourHoursAgoISO,
  );
  threatTimeSeries.perHourIndex = new Map(
    threatTimeSeries.perHour.map((e) => [e.ts, e]),
  );
  // Prune per-sender threat time-series + rebuild indexes
  for (const ip in senderThreatTimeSeries) {
    const sts = senderThreatTimeSeries[ip];
    sts.perMinute = sts.perMinute.filter((e) => e.ts > oneHourAgoISO);
    sts.perMinuteIndex = new Map(sts.perMinute.map((e) => [e.ts, e]));
    sts.perHour = sts.perHour.filter((e) => e.ts > twentyFourHoursAgoISO);
    sts.perHourIndex = new Map(sts.perHour.map((e) => [e.ts, e]));
    if (sts.perMinute.length === 0 && sts.perHour.length === 0) {
      delete senderThreatTimeSeries[ip];
    }
  }
  // Prune category time-series (keep last 60 min) + rebuild indexes
  for (const cat in categoryTimeSeries) {
    categoryTimeSeries[cat] = categoryTimeSeries[cat].filter(
      (e) => e.ts > oneHourAgoISO,
    );
    if (categoryTimeSeries[cat].length === 0) {
      delete categoryTimeSeries[cat];
      delete categoryTimeSeriesIndex[cat];
    } else {
      categoryTimeSeriesIndex[cat] = new Map(
        categoryTimeSeries[cat].map((e) => [e.ts, e]),
      );
    }
  }
  // Prune per-sender category time-series + rebuild indexes
  for (const ip in senderCategoryTimeSeries) {
    for (const cat in senderCategoryTimeSeries[ip]) {
      senderCategoryTimeSeries[ip][cat] = senderCategoryTimeSeries[ip][
        cat
      ].filter((e) => e.ts > oneHourAgoISO);
      if (senderCategoryTimeSeries[ip][cat].length === 0) {
        delete senderCategoryTimeSeries[ip][cat];
        if (senderCategoryTimeSeriesIndex[ip])
          delete senderCategoryTimeSeriesIndex[ip][cat];
      } else {
        if (!senderCategoryTimeSeriesIndex[ip])
          senderCategoryTimeSeriesIndex[ip] = {};
        senderCategoryTimeSeriesIndex[ip][cat] = new Map(
          senderCategoryTimeSeries[ip][cat].map((e) => [e.ts, e]),
        );
      }
    }
    if (Object.keys(senderCategoryTimeSeries[ip]).length === 0) {
      delete senderCategoryTimeSeries[ip];
      delete senderCategoryTimeSeriesIndex[ip];
    }
  }
  // Prune per-client (keep last 60 min)
  for (const ip in queryTimeSeries.clientPerMinute) {
    queryTimeSeries.clientPerMinute[ip] = queryTimeSeries.clientPerMinute[
      ip
    ].filter((e) => e.ts > oneHourAgoISO);
    if (queryTimeSeries.clientPerMinute[ip].length === 0) {
      delete queryTimeSeries.clientPerMinute[ip];
      delete queryTimeSeries.clientPerMinuteIndex[ip];
    } else {
      queryTimeSeries.clientPerMinuteIndex[ip] = new Map(
        queryTimeSeries.clientPerMinute[ip].map((e) => [e.ts, e]),
      );
    }
  }
}, TIMESERIES_PRUNE_INTERVAL_MS); // every 1 minute

// Cleanup stale sender/src summaries to bound memory growth

setInterval(() => {
  const now = Date.now();
  let removedSenders = 0;
  let removedSrcIPs = 0;
  let senderHostsModified = false;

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

  if (removedSenders > 0 || removedSrcIPs > 0) {
    console.log(
      `[cleanup] Removed stale summaries: senders=${removedSenders}, srcIPs=${removedSrcIPs}`,
    );
  }
}, SUMMARY_CLEANUP_INTERVAL_MS); // every 10 minutes

// ====== Redis Sync ======
if (redis) {
  setInterval(async () => {
    try {
      console.log("[redis] syncing summaries to redis...");
      for (const [senderIP, summary] of Object.entries(realtimeSummary)) {
        await saveToHash(`summary:sender:${senderIP}`, summary);
      }
      // srcIPSummary can be very large, maybe only sync the most active ones?
      // For now, let's just sync everything or skip if too large.
      // let count = 0;
      // for (const [srcIP, summary] of Object.entries(srcIPSummary)) {
      //   await saveToHash(`summary:client:${srcIP}`, summary);
      //   if (++count > 1000) break; 
      // }
      console.log("[redis] sync completed");
    } catch (e) {
      console.error("[redis] sync failed:", e.message);
    }
  }, 5 * 60 * 1000); // every 5 minutes
}

server.on("message", (msg, rinfo) => {
  const log = msg.toString().trim();
  // rinfo.address = the actual syslog sender (device/router/DNS server sending syslog)
  const syslogSender = rinfo.address;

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
        }
      } // ensure realtimeSummary[sender] initialized

      const summary = realtimeSummary[sender];
      summary.domainCounts[domain] = (summary.domainCounts[domain] || 0) + 1;
      // Track dstIP counts and mapping for accurate aggregation
      summary.dstIPCounts[dstIP] = (summary.dstIPCounts[dstIP] || 0) + 1;
      summary.domainToDstIP[domain] = dstIP;
      // Track DNS query source IPs (srcIP from the log, i.e. who made the DNS query)
      summary.srcIPCounts[srcIP] = (summary.srcIPCounts[srcIP] || 0) + 1;
      // Increment total and update lastSeen
      summary.total = (summary.total || 0) + 1;
      summary.lastSeen = now;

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

      // Tick time-series counters (keyed by syslog sender)
      tickTimeSeries(sender);
      tickCategoryTimeSeries(category, sender);

      // Check blocklists / threats for dstIP
      let ipThreats = [];
      try {
        ipThreats = checkThreat(dstIP) || [];
        if (ipThreats.length > 0) {
          for (const t of ipThreats) {
            summary.threatCounts[t] = (summary.threatCounts[t] || 0) + 1;
          }
          summary.dstIPThreats[dstIP] = ipThreats;
          totalThreatsAllTime += ipThreats.length;
          summary.threatCountAllTime += ipThreats.length;
          tickThreatTimeSeries(ipThreats, sender);
          // === ALERT: Send Telegram notification with rate limit for IP ===
          const safeDstIP = dstIP.replace(/([\\`*_\[\]()~>#+\-=|{}.!])/g, '\\$1');
          const safeSender = sender.replace(/([\\`*_\[\]()~>#+\-=|{}.!])/g, '\\$1');
          const safeSrcIP = srcIP.replace(/([\\`*_\[\]()~>#+\-=|{}.!])/g, '\\$1');
          const safeCats = ipThreats.map(cat => cat.replace(/([\\`*_\[\]()~>#+\-=|{}.!])/g, '\\$1')).join(", ");
          const safeTime = nowStr.replace(/([\\`*_\[\]()~>#+\-=|{}.!])/g, '\\$1');
          const alertMsg = `🚨 *Threat IP Detected!*\nDstIP: \`${safeDstIP}\`\nCategory: *${safeCats}*\nSender: \`${safeSender}\`\nSrcIP: \`${safeSrcIP}\`\nTime: ${safeTime}`;
          sendTelegramAlert(alertMsg);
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
            // also include in global threatCounts for combined agg
            summary.threatCounts[t] = (summary.threatCounts[t] || 0) + 1;
          }
          summary.domainThreats[domain] = domThreats;
          totalThreatsAllTime += domThreats.length;
          summary.threatCountAllTime += domThreats.length;
          tickThreatTimeSeries(domThreats, sender);
        }
      } catch (e) {
        // ignore domain threat lookup errors
      }

      // Track threats per srcIP (client-level threat tracking)
      const allThreats = [...ipThreats, ...domThreats];
      if (allThreats.length > 0) {
        summary.threatenedQueries = (summary.threatenedQueries || 0) + 1;
        totalThreatenedQueriesAllTime += 1;
        if (redis) {
          redis.hincrby("stats:global", "totalThreatenedQueries", 1).catch(() => { });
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
              if (st.domains && typeof st.domains[Symbol.iterator] === 'function') {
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
              if (st.ips && typeof st.ips[Symbol.iterator] === 'function') {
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
          recent: [],
          total: 0,
          firstSeen: now,
          lastSeen: now,
          senders: new Set(),
        };
      }
      const src = srcIPSummary[srcIP];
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
      }
      src.lastSeen = now;
      src.senders.add(sender);
      // threats per srcIP
      if (ipThreats.length > 0) {
        for (const t of ipThreats)
          src.threatCounts[t] = (src.threatCounts[t] || 0) + 1;
        src.dstIPThreats[dstIP] = ipThreats;
      }
      if (domThreats.length > 0) {
        for (const t of domThreats) {
          src.domainThreatCounts[t] = (src.domainThreatCounts[t] || 0) + 1;
          src.threatCounts[t] = (src.threatCounts[t] || 0) + 1;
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
});

server.bind(UDP_PORT, () => {
  console.log(`DNS Syslog listener running on UDP ${UDP_PORT}`);
});

// Auto-cleanup stale pending queries (older than Configured TTL)

setInterval(() => {
  const now = Date.now();
  let cleaned = 0;
  for (const [id, data] of pendingQueries.entries()) {
    if (now - data.ts > PENDING_TTL_MS) {
      pendingQueries.delete(id);
      cleaned++;
    }
  }
  if (cleaned > 0) {
    console.log(`[cleanup] Removed ${cleaned} stale pending queries`);
  }
}, PENDING_CLEANUP_INTERVAL_MS); // run every 30 seconds

// ====== Fastify API ======

// Health check endpoint for monitoring & readiness probes
fastify.get("/health", (request, reply) => {
  reply.code(200).send({
    status: "ok",
    uptime: formatUptime(process.uptime()),
    timestamp: new Date().toISOString(),
  });
});

// Realtime analysis per IP
fastify.get("/api/v1/analyze/:ip", async (request, reply) => {
  const ip = request.params.ip;
  // Use srcIPSummary (keyed by DNS query source IP)
  const summary = srcIPSummary[ip];

  if (!summary) {
    return { ip, message: "No data yet" };
  }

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
    .map(([category, count]) => ({
      category,
      count,
      percent: total ? Number(((count / total) * 100).toFixed(2)) : 0,
      samples: analyzeCategoryDomainSamples[category] || [],
    }));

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
  };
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
  return { ignoredDomains };
});

fastify.post("/api/v1/ignored-domains", async (request, reply) => {
  if (!request.body || typeof request.body !== "object") {
    reply.code(400);
    return { ok: false, error: "Request body is required (application/json)" };
  }
  const { domains } = request.body;
  if (Array.isArray(domains)) {
    ignoredDomains = domains.filter(
      (d) => typeof d === "string" && d.trim().length > 0,
    );
    await saveIgnoredDomains();
    return { ok: true, ignoredDomains };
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
              count: 0
            };
          }
          unmappedASNs[asnNum].count += count;
        }
      }
    }
  }

  // Convert to array and sort descending by query count
  const sortedUnmapped = Object.values(unmappedASNs)
    .sort((a, b) => b.count - a.count);

  return {
    ok: true,
    totalUnmapped: sortedUnmapped.length,
    unmappedASNs: sortedUnmapped
  };
});

// Memory & stats endpoint — comprehensive dashboard data
fastify.get("/api/v1/stats", async (request, reply) => {
  const mem = process.memoryUsage();
  const { summarySize, pendingSize, geoCacheSize } = getCachedSizes();

  const clientCount = Object.keys(realtimeSummary).length;
  const totalQueries = Object.values(realtimeSummary).reduce(
    (s, c) => s + c.total,
    0,
  );
  const uptimeSeconds = Math.floor(process.uptime());

  // ── Pending queries analysis ──
  const now = Date.now();
  const pendingEntries = Array.from(pendingQueries.entries());
  const pendingCount = pendingEntries.length;
  const sortedPending = pendingEntries
    .map(([id, data]) => ({ id, ...data, ageMs: now - data.ts }))
    .sort((a, b) => b.ageMs - a.ageMs);
  const oldestPending = sortedPending.slice(0, 10);
  const pendingByAge = {
    lessThan10s: sortedPending.filter((p) => p.ageMs < 10000).length,
    from10sTo30s: sortedPending.filter(
      (p) => p.ageMs >= 10000 && p.ageMs < 30000,
    ).length,
    from30sTo60s: sortedPending.filter(
      (p) => p.ageMs >= 30000 && p.ageMs < 60000,
    ).length,
    moreThan60s: sortedPending.filter((p) => p.ageMs >= 60000).length,
  };

  // ── Query rate metrics ──
  const qps =
    uptimeSeconds > 0 ? Number((totalQueries / uptimeSeconds).toFixed(2)) : 0;
  const qpm =
    uptimeSeconds > 0
      ? Number((totalQueries / (uptimeSeconds / 60)).toFixed(2))
      : 0;
  // Realtime rate from last 5 minutes
  const fiveMinAgo = now - 5 * 60 * 1000;
  const fiveMinAgoISO = new Date(fiveMinAgo).toISOString();
  const recentMinBuckets = queryTimeSeries.perMinute.filter(
    (e) => e.ts > fiveMinAgoISO,
  );
  const recentQueryCount = recentMinBuckets.reduce((s, e) => s + e.count, 0);
  const realtimeQpm =
    recentMinBuckets.length > 0
      ? Number(
        (recentQueryCount / Math.min(recentMinBuckets.length, 5)).toFixed(2),
      )
      : 0;

  // ── Global aggregations across ALL syslog senders ──
  const globalDomains = {};
  const globalDstIPs = {};
  const globalSrcIPs = {}; // DNS query source IPs across all senders
  const globalCountries = {};
  const globalContinents = {};
  const globalASNs = {};
  const globalApps = {};
  const globalCategories = {};
  const globalRecentAll = [];
  const geoMapPoints = {}; // "lat,lng" -> { lat, lng, country, city, count, domains[], ips[] }
  const categoryAppMap = {}; // category -> { appName -> count }
  const countryCodeMap = {}; // country -> countryCode

  // Threats
  const threatAgg = {};
  const threatExamples = {};
  let totalThreatEvents = 0;
  let totalThreatenedQueries = 0;
  const sendersWithThreats = [];

  // Sender details for listing
  const senderDetails = [];

  for (const [senderIP, s] of Object.entries(realtimeSummary)) {
    // Aggregate domains
    for (const [d, c] of Object.entries(s.domainCounts || {})) {
      globalDomains[d] = (globalDomains[d] || 0) + c;
    }
    // Aggregate dstIPs
    for (const [ip, c] of Object.entries(s.dstIPCounts || {})) {
      globalDstIPs[ip] = (globalDstIPs[ip] || 0) + c;
    }
    // Aggregate DNS query source IPs
    for (const [ip, c] of Object.entries(s.srcIPCounts || {})) {
      globalSrcIPs[ip] = (globalSrcIPs[ip] || 0) + c;
    }
    // Aggregate countries
    for (const [co, c] of Object.entries(s.countryCounts || {})) {
      globalCountries[co] = (globalCountries[co] || 0) + c;
    }
    // Aggregate ASNs
    for (const [a, c] of Object.entries(s.asnCounts || {})) {
      globalASNs[a] = (globalASNs[a] || 0) + c;
    }
    // Aggregate apps
    for (const [a, c] of Object.entries(s.appCounts || {})) {
      globalApps[a] = (globalApps[a] || 0) + c;
    }
    // Aggregate categories
    for (const [cat, c] of Object.entries(s.categoryCounts || {})) {
      globalCategories[cat] = (globalCategories[cat] || 0) + c;
    }
    // Collect recent with senderIP + build geo map points
    for (const r of s.recent || []) {
      globalRecentAll.push({ ...r, senderIP });
      // Aggregate geo map points from recent entries (they have lat/lng)
      if (r.lat != null && r.lng != null) {
        const gKey = `${r.lat},${r.lng}`;
        if (!geoMapPoints[gKey]) {
          geoMapPoints[gKey] = {
            lat: r.lat,
            lng: r.lng,
            country: r.country,
            countryCode: r.countryCode || null,
            city: r.city,
            count: 0,
            domains: new Set(),
            ips: new Set(),
          };
        }
        geoMapPoints[gKey].count++;
        if (r.domain) geoMapPoints[gKey].domains.add(r.domain);
        if (r.dstIP) geoMapPoints[gKey].ips.add(r.dstIP);
      }
    }
    // Also build map from all dstIPs (full coverage, not just recent)
    for (const [dstIP, cnt] of Object.entries(s.dstIPCounts || {})) {
      const g = lookupGeo(dstIP);
      if (g.lat != null && g.lng != null) {
        const gKey = `${g.lat},${g.lng}`;
        if (!geoMapPoints[gKey]) {
          geoMapPoints[gKey] = {
            lat: g.lat,
            lng: g.lng,
            country: g.country,
            countryCode: g.countryCode || null,
            city: g.city,
            count: 0,
            domains: new Set(),
            ips: new Set(),
          };
        }
        geoMapPoints[gKey].count += cnt;
        geoMapPoints[gKey].ips.add(dstIP);
      }
      // Continent aggregation
      if (g.continent) {
        globalContinents[g.continent] =
          (globalContinents[g.continent] || 0) + cnt;
      }
      // Country code mapping
      if (g.country && g.countryCode) {
        countryCodeMap[g.country] = g.countryCode;
      }
    }
    // Category → App breakdown
    for (const [d] of Object.entries(s.domainCounts || {})) {
      const { app: dApp, category: dCat } = detectAppCached(d);
      if (!categoryAppMap[dCat]) categoryAppMap[dCat] = {};
      const appName = dApp || "Unknown";
      categoryAppMap[dCat][appName] =
        (categoryAppMap[dCat][appName] || 0) + (s.domainCounts[d] || 0);
    }

    // Threats
    const tcounts = s.threatCounts || {};
    const clientThreatTotal = Object.values(tcounts).reduce((a, b) => a + b, 0);
    for (const [d, cats] of Object.entries(s.domainThreats || {})) {
      for (const c of cats) {
        threatExamples[c] = threatExamples[c] || new Set();
        if (threatExamples[c].size < 10) threatExamples[c].add(`domain:${d}`);
      }
    }
    for (const [ip, cats] of Object.entries(s.dstIPThreats || {})) {
      for (const c of cats) {
        threatExamples[c] = threatExamples[c] || new Set();
        if (threatExamples[c].size < 10) threatExamples[c].add(`ip:${ip}`);
      }
    }
    if (clientThreatTotal > 0) {
      sendersWithThreats.push({
        senderIP,
        total: clientThreatTotal,
        threatenedQueries: s.threatenedQueries || 0,
        threats: tcounts,
      });
      totalThreatEvents += clientThreatTotal;
      totalThreatenedQueries += (s.threatenedQueries || 0);
      for (const [cat, cnt] of Object.entries(tcounts)) {
        threatAgg[cat] = (threatAgg[cat] || 0) + cnt;
      }
    }

    // Per-sender rate (last 5 minutes)
    const cBuckets = (queryTimeSeries.clientPerMinute[senderIP] || []).filter(
      (e) => e.ts > fiveMinAgoISO,
    );
    const cRecentCount = cBuckets.reduce((sum, e) => sum + e.count, 0);
    const cRate =
      cBuckets.length > 0
        ? Number((cRecentCount / Math.min(cBuckets.length, 5)).toFixed(2))
        : 0;

    // Count unique metrics
    const uniqueDomains = Object.keys(s.domainCounts || {}).length;
    const uniqueDstIPs = Object.keys(s.dstIPCounts || {}).length;
    const uniqueSrcIPs = Object.keys(s.srcIPCounts || {}).length;
    const uniqueCountries = Object.keys(s.countryCounts || {}).length;

    // Top 3 apps and categories for richer sender cards
    const sortedApps = Object.entries(s.appCounts || {})
      .filter(([a]) => a !== "Unknown")
      .sort((a, b) => b[1] - a[1]);
    const sortedCats = Object.entries(s.categoryCounts || {}).sort(
      (a, b) => b[1] - a[1],
    );
    const sortedThreats = Object.entries(s.threatCounts || {}).sort(
      (a, b) => b[1] - a[1],
    );
    const sortedSrcIPs = Object.entries(s.srcIPCounts || {}).sort(
      (a, b) => b[1] - a[1],
    );

    const sh = senderHosts[senderIP];
    senderDetails.push({
      senderIP, // syslog sender (device sending syslog)
      hostname: sh?.hostname || "unknown",
      description: sh?.description || null,
      location: sh?.location || null,
      permit: sh?.permit !== undefined ? sh.permit : true,
      isAutoCreated: sh?.isAutoCreated || false,
      totalQueries: s.total,
      firstSeen: s.firstSeen,
      lastSeen: s.lastSeen,
      rateQpm: cRate,
      uniqueDomains,
      uniqueDstIPs,
      uniqueSrcIPs, // number of DNS query source IPs via this sender
      uniqueCountries,
      threatCount: clientThreatTotal,
      topApp: sortedApps[0]?.[0] || null,
      topCategory: sortedCats[0]?.[0] || null,
      top3Apps: sortedApps.slice(0, 3).map(([app, count]) => ({ app, count })),
      top3Categories: sortedCats
        .slice(0, 3)
        .map(([category, count]) => ({ category, count })),
      top3SrcIPs: sortedSrcIPs
        .slice(0, 3)
        .map(([srcIP, count]) => ({ srcIP, count })),
      threatBreakdown: sortedThreats
        .slice(0, 5)
        .map(([category, count]) => ({ category, count })),
      lastDomain: s.recent && s.recent[0] ? s.recent[0].domain : null,
      isActive: cRate > 0,
    });
  }

  // Sort senders
  senderDetails.sort((a, b) => b.totalQueries - a.totalQueries);
  sendersWithThreats.sort((a, b) => b.total - a.total);

  // ── Build Top-N lists ──
  // Top 20 Domains globally
  const topDomains = Object.entries(globalDomains)
    .sort((a, b) => b[1] - a[1])
    .slice(0, 20)
    .map(([domain, count]) => {
      const { app, category } = detectAppCached(domain);
      return {
        domain,
        count,
        percent: totalQueries
          ? Number(((count / totalQueries) * 100).toFixed(2))
          : 0,
        app,
        category,
      };
    });

  // Top 20 Destination IPs globally
  const topDstIPs = Object.entries(globalDstIPs)
    .sort((a, b) => b[1] - a[1])
    .slice(0, 20)
    .map(([dstIP, count]) => {
      const geo = lookupGeo(dstIP);
      const asnInfo = geo.asn ? getAsnInfo(geo.asn) : null;
      return {
        dstIP,
        count,
        percent: totalQueries
          ? Number(((count / totalQueries) * 100).toFixed(2))
          : 0,
        ...geo,
        asnCompany: asnInfo?.company || null,
        asnType: asnInfo?.type || null,
        threats: summary.dstIPThreats[dstIP] || [],
      };
    });

  // Top countries (with countryCode for flag icons)
  const topCountries = Object.entries(globalCountries)
    .sort((a, b) => b[1] - a[1])
    .map(([country, count]) => ({
      country,
      count,
      countryCode: countryCodeMap[country] || null,
      percent: totalQueries
        ? Number(((count / totalQueries) * 100).toFixed(2))
        : 0,
    }));

  // Top ASNs (with enrichment)
  const topASNs = Object.entries(globalASNs)
    .sort((a, b) => b[1] - a[1])
    .slice(0, 20)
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
        percent: totalQueries
          ? Number(((count / totalQueries) * 100).toFixed(2))
          : 0,
      };
    });

  // Top Apps
  const topApps = Object.entries(globalApps)
    .sort((a, b) => b[1] - a[1])
    .slice(0, 20)
    .map(([app, count]) => ({
      app: app === "Unknown" ? null : app,
      count,
      percent: totalQueries
        ? Number(((count / totalQueries) * 100).toFixed(2))
        : 0,
    }));

  // Pre-build category → sample domains once in O(N) before mapping categories
  const globalCategoryDomainSamples = {};
  for (const [domain, dCount] of Object.entries(globalDomains)) {
    const { category: dCat } = detectAppCached(domain);
    if (!globalCategoryDomainSamples[dCat])
      globalCategoryDomainSamples[dCat] = [];
    if (globalCategoryDomainSamples[dCat].length < 10)
      globalCategoryDomainSamples[dCat].push({ domain, count: dCount });
  }

  // Top Categories
  const topCategories = Object.entries(globalCategories)
    .sort((a, b) => b[1] - a[1])
    .map(([category, count]) => ({
      category,
      count,
      percent: totalQueries
        ? Number(((count / totalQueries) * 100).toFixed(2))
        : 0,
      samples: globalCategoryDomainSamples[category] || [],
    }));

  // Threats list
  const aggThreatsList = Object.entries(threatAgg)
    .sort((a, b) => b[1] - a[1])
    .map(([category, count]) => ({
      category,
      count,
      percent: totalThreatEvents
        ? Number(((count / totalThreatEvents) * 100).toFixed(2))
        : 0,
      examples: threatExamples[category]
        ? Array.from(threatExamples[category]).slice(0, 10)
        : [],
    }));

  // Global recent (newest first, max 50)
  // ISO UTC strings are lexicographically sortable — no Date parsing needed
  globalRecentAll.sort((a, b) =>
    b.time > a.time ? 1 : b.time < a.time ? -1 : 0,
  );
  const globalRecent = globalRecentAll.slice(0, 50);

  // ── Network diversity / unique metrics ──
  const uniqueDomainsCount = Object.keys(globalDomains).length;
  const uniqueDstIPsCount = Object.keys(globalDstIPs).length;
  const uniqueSrcIPsCount = Object.keys(globalSrcIPs).length;
  const uniqueCountriesCount = Object.keys(globalCountries).length;
  const uniqueASNsCount = Object.keys(globalASNs).length;
  const uniqueAppsCount = Object.keys(globalApps).filter(
    (a) => a !== "Unknown",
  ).length;
  const uniqueCategoriesCount = Object.keys(globalCategories).length;

  const blockSummary = getBlocklistSummary();
  const domainFeedSummary = getDomainSummary();

  // ── Geo Map Points (for world map visualization) ──
  const geoMapData = Object.values(geoMapPoints)
    .map((p) => ({
      lat: p.lat,
      lng: p.lng,
      country: p.country,
      countryCode: p.countryCode,
      city: p.city,
      count: p.count,
      domains: Array.from(p.domains).slice(0, 5),
      ips: Array.from(p.ips).slice(0, 5),
    }))
    .sort((a, b) => b.count - a.count)
    .slice(0, 200); // max 200 points for performance

  // ── Continent aggregation ──
  const topContinents = Object.entries(globalContinents)
    .sort((a, b) => b[1] - a[1])
    .map(([continent, count]) => ({
      continent,
      count,
      percent: totalQueries
        ? Number(((count / totalQueries) * 100).toFixed(2))
        : 0,
    }));

  // ── Category → App breakdown (sunburst/treemap) ──
  const categoryAppBreakdown = Object.entries(categoryAppMap)
    .sort((a, b) => {
      const aTotal = Object.values(a[1]).reduce((s, c) => s + c, 0);
      const bTotal = Object.values(b[1]).reduce((s, c) => s + c, 0);
      return bTotal - aTotal;
    })
    .map(([category, apps]) => {
      const catTotal = Object.values(apps).reduce((s, c) => s + c, 0);
      return {
        category,
        total: catTotal,
        percent: totalQueries
          ? Number(((catTotal / totalQueries) * 100).toFixed(2))
          : 0,
        apps: Object.entries(apps)
          .filter(([a]) => a !== "Unknown")
          .sort((a, b) => b[1] - a[1])
          .slice(0, 10)
          .map(([app, count]) => ({
            app,
            count,
            percent: catTotal
              ? Number(((count / catTotal) * 100).toFixed(2))
              : 0,
          })),
      };
    });

  // ── Category sparklines (per-minute for last 60 min) ──
  const categorySparklines = {};
  for (const [cat, entries] of Object.entries(categoryTimeSeries)) {
    categorySparklines[cat] = entries.slice(-30); // last 30 minutes
  }

  // ── Threat recent (last 20 threat events from recentActivity) ──
  const recentThreats = globalRecent
    .filter((r) => r.threats && r.threats.length > 0)
    .slice(0, 20);

  // ── Clients (srcIP) with threats — aggregated from srcIPSummary ──
  const clientsWithThreats = [];
  for (const [srcIP, src] of Object.entries(srcIPSummary)) {
    const srcThreatTotal = Object.values(src.threatCounts || {}).reduce(
      (a, b) => a + b,
      0,
    );
    if (srcThreatTotal > 0) {
      const sortedCats = Object.entries(src.threatCounts).sort(
        (a, b) => b[1] - a[1],
      );
      clientsWithThreats.push({
        srcIP,
        total: srcThreatTotal,
        totalQueries: src.total,
        threatRate: src.total
          ? Number(((srcThreatTotal / src.total) * 100).toFixed(4))
          : 0,
        senders: Array.from(src.senders || []),
        threatBreakdown: sortedCats
          .slice(0, 5)
          .map(([category, count]) => ({ category, count })),
        threatenedDomains: Object.keys(src.domainThreats || {}).slice(0, 10),
        threatenedIPs: Object.keys(src.dstIPThreats || {}).slice(0, 10),
        lastSeen: src.lastSeen,
      });
    }
  }
  clientsWithThreats.sort((a, b) => b.total - a.total);

  // ── Active vs Inactive senders ──
  const activeSenders = senderDetails.filter((c) => c.isActive).length;
  const inactiveSenders = senderDetails.length - activeSenders;

  // ── Top DNS query source IPs (srcIP from log = clients making DNS queries) ──
  const topSrcIPs = Object.entries(globalSrcIPs)
    .sort((a, b) => b[1] - a[1])
    .slice(0, 20)
    .map(([srcIP, count]) => ({
      srcIP,
      count,
      percent: totalQueries
        ? Number(((count / totalQueries) * 100).toFixed(2))
        : 0,
    }));

  return {
    // ── Overview / KPI cards ──
    overview: {
      startedAt: startTime,
      serverTime: new Date().toISOString(),
      uptime: {
        seconds: uptimeSeconds,
        formatted: formatUptime(uptimeSeconds),
      },
      totalSenders: clientCount, // syslog sender devices
      activeSenders,
      inactiveSenders,
      totalQuerySources: uniqueSrcIPsCount, // DNS query source IPs
      totalQueries,
      totalThreats: totalThreatEvents, // total events
      totalThreatenedQueries,         // unique requests that were threats
      totalThreatsAllTime,
      totalThreatenedQueriesAllTime,
      sendersWithThreats: sendersWithThreats.length,
      clientsWithThreats: clientsWithThreats.length,
      threatRate: totalQueries
        ? Number(((totalThreatenedQueries / totalQueries) * 100).toFixed(4))
        : 0,
      avgQueriesPerSender:
        clientCount > 0 ? Number((totalQueries / clientCount).toFixed(0)) : 0,
    },

    // ── Query rate metrics ──
    queryRate: {
      averageQps: qps,
      averageQpm: qpm,
      realtimeQpm: realtimeQpm,
      last5MinQueries: recentQueryCount,
      peakQpm:
        queryTimeSeries.perMinute.length > 0
          ? Math.max(...queryTimeSeries.perMinute.map((e) => e.count))
          : 0,
    },

    // ── Time-series data (for line/area charts) ──
    timeSeries: {
      queries: {
        perMinute: queryTimeSeries.perMinute.slice(-60),
        perHour: queryTimeSeries.perHour.slice(-24),
      },
      threats: {
        perMinute: threatTimeSeries.perMinute.slice(-60),
        perHour: threatTimeSeries.perHour.slice(-24),
      },
    },

    // ── Per-category sparklines (mini time-series per category) ──
    categorySparklines,

    // ── Unique / diversity metrics ──
    diversity: {
      uniqueDomains: uniqueDomainsCount,
      uniqueDstIPs: uniqueDstIPsCount,
      uniqueSrcIPs: uniqueSrcIPsCount, // unique DNS query source IPs
      uniqueCountries: uniqueCountriesCount,
      uniqueContinents: Object.keys(globalContinents).length,
      uniqueASNs: uniqueASNsCount,
      uniqueApps: uniqueAppsCount,
      uniqueCategories: uniqueCategoriesCount,
    },

    // ── Syslog senders (with per-sender stats) ──
    senders: {
      total: senderDetails.length,
      active: activeSenders,
      inactive: inactiveSenders,
      list: senderDetails,
    },

    // ── Top DNS query source IPs (clients making DNS queries) ──
    topSrcIPs,

    // ── Global Top-N aggregations ──
    topDomains,
    topDstIPs,
    topCountries,
    topContinents,
    topASNs,
    topApps,
    topCategories,

    // ── Category → App breakdown (for sunburst/treemap) ──
    categoryAppBreakdown,

    // ── Geo Map data (for world map with lat/lng points) ──
    geoMap: geoMapData,

    // ── Global recent activity (last 50 across all clients) ──
    recentActivity: globalRecent,

    // ── Recent threats only (last 20 threat events) ──
    recentThreats,

    // ── Threats (detailed) ──
    threats: {
      totalEvents: totalThreatEvents,
      totalAllTime: totalThreatsAllTime,
      byCategory: aggThreatsList,
      sendersWithThreatsCount: sendersWithThreats.length,
      topSenders: sendersWithThreats.slice(0, 10),
      clientsWithThreatsCount: clientsWithThreats.length,
      topClients: clientsWithThreats.slice(0, 20),
      blocklistSummary: blockSummary,
      domainFeedSummary: domainFeedSummary,
    },

    // ── Pending queries ──
    pending: {
      total: pendingCount,
      byAge: pendingByAge,
      oldestSamples: oldestPending.map((p) => ({
        id: p.id,
        senderIP: p.syslogSender || null, // syslog sender device
        srcIP: p.srcIP, // DNS query source
        domain: p.domain,
        ageSec: Math.floor(p.ageMs / 1000),
      })),
    },

    // ── System / Process ──
    system: {
      process: {
        rss: { bytes: mem.rss, formatted: formatBytes(mem.rss) },
        heapTotal: {
          bytes: mem.heapTotal,
          formatted: formatBytes(mem.heapTotal),
        },
        heapUsed: { bytes: mem.heapUsed, formatted: formatBytes(mem.heapUsed) },
        external: { bytes: mem.external, formatted: formatBytes(mem.external) },
        heapUsedPercent: Number(
          ((mem.heapUsed / mem.heapTotal) * 100).toFixed(2),
        ),
      },
      data: {
        sendersTracked: clientCount,
        totalQueriesProcessed: totalQueries,
        pendingQueriesCount: pendingCount,
        geoCacheEntries: geoCache.size,
      },
      estimatedDataSize: {
        realtimeSummary: {
          bytes: summarySize,
          formatted: formatBytes(summarySize),
        },
        pendingQueries: {
          bytes: pendingSize,
          formatted: formatBytes(pendingSize),
        },
        geoCache: { bytes: geoCacheSize, formatted: formatBytes(geoCacheSize) },
        total: {
          bytes: summarySize + pendingSize + geoCacheSize,
          formatted: formatBytes(summarySize + pendingSize + geoCacheSize),
        },
      },
    },
  };
});

// ====== Per-sender stats endpoint (scoped by syslog sender device) ======
fastify.get("/api/v1/stats/:senderIP", async (request, reply) => {
  const senderIP = request.params.senderIP;
  const s = realtimeSummary[senderIP];

  if (!s) {
    return { senderIP, message: "No data yet for this sender" };
  }

  const uptimeSeconds = Math.floor(process.uptime());
  const now = Date.now();
  const fiveMinAgo = now - 5 * 60 * 1000;
  const total = s.total || 0;

  // ── Sender query rate ──
  const fiveMinAgoISO = new Date(fiveMinAgo).toISOString();
  const cBuckets = (queryTimeSeries.clientPerMinute[senderIP] || []).filter(
    (e) => e.ts > fiveMinAgoISO,
  );
  const cRecentCount = cBuckets.reduce((sum, e) => sum + e.count, 0);
  const cRealtimeQpm =
    cBuckets.length > 0
      ? Number((cRecentCount / Math.min(cBuckets.length, 5)).toFixed(2))
      : 0;
  const cAvgQps =
    uptimeSeconds > 0 ? Number((total / uptimeSeconds).toFixed(2)) : 0;
  const cAvgQpm =
    uptimeSeconds > 0 ? Number((total / (uptimeSeconds / 60)).toFixed(2)) : 0;

  // Sender per-minute time-series
  const senderMinuteSeries = (
    queryTimeSeries.clientPerMinute[senderIP] || []
  ).slice(-60);
  // Peak QPM for this sender
  const cPeakQpm =
    senderMinuteSeries.length > 0
      ? Math.max(...senderMinuteSeries.map((e) => e.count))
      : 0;

  // ── Sender per-hour time-series (aggregate from per-minute) ──
  const senderHourMap = {};
  for (const entry of queryTimeSeries.clientPerMinute[senderIP] || []) {
    const hd = new Date(entry.ts);
    hd.setMinutes(0, 0, 0);
    const hKey = hd.toISOString();
    senderHourMap[hKey] = (senderHourMap[hKey] || 0) + entry.count;
  }
  const senderHourSeries = Object.entries(senderHourMap)
    .map(([ts, count]) => ({ ts, count }))
    .sort((a, b) => a.ts.localeCompare(b.ts))
    .slice(-24);

  // ── Sender threat time-series (from dedicated senderThreatTimeSeries — accurate) ──
  const stts = senderThreatTimeSeries[senderIP];
  const senderThreatMinSeries = stts
    ? stts.perMinute
      .slice()
      .sort((a, b) => a.ts.localeCompare(b.ts))
      .slice(-60)
    : [];
  const senderThreatHourSeries = stts
    ? stts.perHour
      .slice()
      .sort((a, b) => a.ts.localeCompare(b.ts))
      .slice(-24)
    : [];

  // ── Top DNS query source IPs via this sender ──
  const topSrcIPs = Object.entries(s.srcIPCounts || {})
    .sort((a, b) => b[1] - a[1])
    .slice(0, 20)
    .map(([srcIP, count]) => ({
      srcIP,
      count,
      percent: total ? Number(((count / total) * 100).toFixed(2)) : 0,
    }));

  // ── Geo map, continents, countryCode from this sender's dstIPs ──
  const senderGeoMapPoints = {};
  const senderContinents = {};
  const senderCountryCodeMap = {};

  for (const [dstIP, cnt] of Object.entries(s.dstIPCounts || {})) {
    const g = lookupGeo(dstIP);
    if (g.lat != null && g.lng != null) {
      const gKey = `${g.lat},${g.lng}`;
      if (!senderGeoMapPoints[gKey]) {
        senderGeoMapPoints[gKey] = {
          lat: g.lat,
          lng: g.lng,
          country: g.country,
          countryCode: g.countryCode || null,
          city: g.city,
          count: 0,
          domains: new Set(),
          ips: new Set(),
        };
      }
      senderGeoMapPoints[gKey].count += cnt;
      senderGeoMapPoints[gKey].ips.add(dstIP);
    }
    if (g.continent)
      senderContinents[g.continent] =
        (senderContinents[g.continent] || 0) + cnt;
    if (g.country && g.countryCode)
      senderCountryCodeMap[g.country] = g.countryCode;
  }
  // Enrich geo map with domain info from domainToDstIP
  for (const [domain, dstIP] of Object.entries(s.domainToDstIP || {})) {
    const g = lookupGeo(dstIP);
    if (g.lat != null && g.lng != null) {
      const gKey = `${g.lat},${g.lng}`;
      if (senderGeoMapPoints[gKey])
        senderGeoMapPoints[gKey].domains.add(domain);
    }
  }

  const geoMapData = Object.values(senderGeoMapPoints)
    .map((p) => ({
      lat: p.lat,
      lng: p.lng,
      country: p.country,
      countryCode: p.countryCode,
      city: p.city,
      count: p.count,
      domains: Array.from(p.domains).slice(0, 5),
      ips: Array.from(p.ips).slice(0, 5),
    }))
    .sort((a, b) => b.count - a.count)
    .slice(0, 200);

  // ── Category → App breakdown for this client ──
  const clientCategoryAppMap = {};
  for (const [d, cnt] of Object.entries(s.domainCounts || {})) {
    const { app: dApp, category: dCat } = detectAppCached(d);
    if (!clientCategoryAppMap[dCat]) clientCategoryAppMap[dCat] = {};
    const appName = dApp || "Unknown";
    clientCategoryAppMap[dCat][appName] =
      (clientCategoryAppMap[dCat][appName] || 0) + cnt;
  }

  const categoryAppBreakdown = Object.entries(clientCategoryAppMap)
    .sort((a, b) => {
      const aT = Object.values(a[1]).reduce((x, c) => x + c, 0);
      const bT = Object.values(b[1]).reduce((x, c) => x + c, 0);
      return bT - aT;
    })
    .map(([category, apps]) => {
      const catTotal = Object.values(apps).reduce((x, c) => x + c, 0);
      return {
        category,
        total: catTotal,
        percent: total ? Number(((catTotal / total) * 100).toFixed(2)) : 0,
        apps: Object.entries(apps)
          .filter(([a]) => a !== "Unknown")
          .sort((a, b) => b[1] - a[1])
          .slice(0, 10)
          .map(([app, count]) => ({
            app,
            count,
            percent: catTotal
              ? Number(((count / catTotal) * 100).toFixed(2))
              : 0,
          })),
      };
    });

  // ── Top Domains ──
  const topDomains = Object.entries(s.domainCounts || {})
    .sort((a, b) => b[1] - a[1])
    .slice(0, 20)
    .map(([domain, count]) => {
      const dstIP = s.domainToDstIP[domain];
      const geo = dstIP ? lookupGeo(dstIP) : {};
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
        domainThreats: s.domainThreats?.[domain] || [],
      };
    });

  // ── Top Destination IPs ──
  const topDstIPs = Object.entries(s.dstIPCounts || {})
    .sort((a, b) => b[1] - a[1])
    .slice(0, 20)
    .map(([dstIP, count]) => {
      const geo = lookupGeo(dstIP);
      const asnInfo = geo.asn ? getAsnInfo(geo.asn) : null;
      return {
        dstIP,
        count,
        percent: total ? Number(((count / total) * 100).toFixed(2)) : 0,
        ...geo,
        asnCompany: asnInfo?.company || null,
        asnType: asnInfo?.type || null,
        threats: s.dstIPThreats?.[dstIP] || [],
      };
    });

  // ── Top Countries ──
  const topCountries = Object.entries(s.countryCounts || {})
    .sort((a, b) => b[1] - a[1])
    .map(([country, count]) => ({
      country,
      count,
      countryCode: senderCountryCodeMap[country] || null,
      percent: total ? Number(((count / total) * 100).toFixed(2)) : 0,
    }));

  // ── Top Continents ──
  const topContinents = Object.entries(senderContinents)
    .sort((a, b) => b[1] - a[1])
    .map(([continent, count]) => ({
      continent,
      count,
      percent: total ? Number(((count / total) * 100).toFixed(2)) : 0,
    }));

  // ── Top ASNs ──
  const topASNs = Object.entries(s.asnCounts || {})
    .sort((a, b) => b[1] - a[1])
    .slice(0, 20)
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

  // ── Top Apps ──
  const topApps = Object.entries(s.appCounts || {})
    .sort((a, b) => b[1] - a[1])
    .slice(0, 20)
    .map(([app, count]) => ({
      app: app === "Unknown" ? null : app,
      count,
      percent: total ? Number(((count / total) * 100).toFixed(2)) : 0,
    }));

  // Pre-build category → sample domains once in O(N) before mapping categories
  const senderCategoryDomainSamples = {};
  for (const [domain, dCount] of Object.entries(s.domainCounts || {})) {
    const { category: dCat } = detectAppCached(domain);
    if (!senderCategoryDomainSamples[dCat])
      senderCategoryDomainSamples[dCat] = [];
    if (senderCategoryDomainSamples[dCat].length < 10)
      senderCategoryDomainSamples[dCat].push({ domain, count: dCount });
  }

  // ── Top Categories ──
  const topCategories = Object.entries(s.categoryCounts || {})
    .sort((a, b) => b[1] - a[1])
    .map(([category, count]) => ({
      category,
      count,
      percent: total ? Number(((count / total) * 100).toFixed(2)) : 0,
      samples: senderCategoryDomainSamples[category] || [],
    }));

  // ── Threats ──
  const senderThreatTotal = Object.values(s.threatCounts || {}).reduce(
    (a, b) => a + b,
    0,
  );
  const threatExamples = {};
  for (const [d, cats] of Object.entries(s.domainThreats || {})) {
    for (const c of cats) {
      threatExamples[c] = threatExamples[c] || new Set();
      if (threatExamples[c].size < 10) threatExamples[c].add(`domain:${d}`);
    }
  }
  for (const [ip, cats] of Object.entries(s.dstIPThreats || {})) {
    for (const c of cats) {
      threatExamples[c] = threatExamples[c] || new Set();
      if (threatExamples[c].size < 10) threatExamples[c].add(`ip:${ip}`);
    }
  }
  const threatsByCategory = Object.entries(s.threatCounts || {})
    .sort((a, b) => b[1] - a[1])
    .map(([category, count]) => ({
      category,
      count,
      percent: s.threatenedQueries
        ? Number(((count / s.threatenedQueries) * 100).toFixed(2))
        : 0,
      examples: threatExamples[category]
        ? Array.from(threatExamples[category]).slice(0, 10)
        : [],
    }));

  // Update threatRate in the response for single sender
  const threatRate = total
    ? Number(((s.threatenedQueries || 0) / total) * 100).toFixed(4)
    : 0;

  // ── Clients (srcIP) with threats via this sender ──
  const senderClientsWithThreats = [];
  for (const [srcIP, st] of Object.entries(s.srcIPThreats || {})) {
    const sortedCats = Object.entries(st.threatCounts || {}).sort(
      (a, b) => b[1] - a[1],
    );
    senderClientsWithThreats.push({
      srcIP,
      total: st.total,
      totalQueries: s.srcIPCounts?.[srcIP] || 0,
      threatRate:
        (s.srcIPCounts?.[srcIP] || 0) > 0
          ? Number(((st.total / s.srcIPCounts[srcIP]) * 100).toFixed(4))
          : 0,
      threatBreakdown: sortedCats
        .slice(0, 5)
        .map(([category, count]) => ({ category, count })),
      threatenedDomains: st.domains ? Array.from(st.domains).slice(0, 10) : [],
      threatenedIPs: st.ips ? Array.from(st.ips).slice(0, 10) : [],
    });
  }
  senderClientsWithThreats.sort((a, b) => b.total - a.total);

  // Recent threats
  const recentThreats = (s.recent || [])
    .filter((r) => r.threats && r.threats.length > 0)
    .slice(0, 20);

  // ── Category sparklines for this sender (from per-sender tracking) ──
  const senderCatSparklines = {};
  const senderCatTS = senderCategoryTimeSeries[senderIP] || {};
  for (const cat of Object.keys(s.categoryCounts || {})) {
    if (senderCatTS[cat]) {
      senderCatSparklines[cat] = senderCatTS[cat].slice(-30);
    }
  }

  // ── Diversity ──
  const uniqueDomains = Object.keys(s.domainCounts || {}).length;
  const uniqueDstIPs = Object.keys(s.dstIPCounts || {}).length;
  const uniqueSrcIPs = Object.keys(s.srcIPCounts || {}).length;
  const uniqueCountries = Object.keys(s.countryCounts || {}).length;
  const uniqueASNs = Object.keys(s.asnCounts || {}).length;
  const uniqueApps = Object.keys(s.appCounts || {}).filter(
    (a) => a !== "Unknown",
  ).length;
  const uniqueCategories = Object.keys(s.categoryCounts || {}).length;

  // ── Pending queries for this sender ──
  const pendingEntries = Object.entries(pendingQueries);
  const senderPendingEntries = pendingEntries
    .filter(([, data]) => data.syslogSender === senderIP)
    .map(([id, data]) => ({ id, ...data, ageMs: now - data.ts }))
    .sort((a, b) => b.ageMs - a.ageMs);
  const senderPendingCount = senderPendingEntries.length;
  const senderPendingByAge = {
    lessThan10s: senderPendingEntries.filter((p) => p.ageMs < 10000).length,
    from10sTo30s: senderPendingEntries.filter(
      (p) => p.ageMs >= 10000 && p.ageMs < 30000,
    ).length,
    from30sTo60s: senderPendingEntries.filter(
      (p) => p.ageMs >= 30000 && p.ageMs < 60000,
    ).length,
    moreThan60s: senderPendingEntries.filter((p) => p.ageMs >= 60000).length,
  };

  // ── System / Process (same as global — server-level) ──
  const mem = process.memoryUsage();
  const { summarySize, pendingSize, geoCacheSize } = getCachedSizes();

  // ── Sender info as single-element list (matches senders.list structure) ──
  const sortedApps = Object.entries(s.appCounts || {})
    .filter(([a]) => a !== "Unknown")
    .sort((a, b) => b[1] - a[1]);
  const sortedCats = Object.entries(s.categoryCounts || {}).sort(
    (a, b) => b[1] - a[1],
  );
  const sortedThreats = Object.entries(s.threatCounts || {}).sort(
    (a, b) => b[1] - a[1],
  );
  const sortedSrcIPs = Object.entries(s.srcIPCounts || {}).sort(
    (a, b) => b[1] - a[1],
  );

  const senderDetailSelf = {
    senderIP,
    totalQueries: total,
    firstSeen: s.firstSeen,
    lastSeen: s.lastSeen,
    rateQpm: cRealtimeQpm,
    uniqueDomains,
    uniqueDstIPs,
    uniqueSrcIPs,
    uniqueCountries,
    threatCount: senderThreatTotal,
    topApp: sortedApps[0]?.[0] || null,
    topCategory: sortedCats[0]?.[0] || null,
    top3Apps: sortedApps.slice(0, 3).map(([app, count]) => ({ app, count })),
    top3Categories: sortedCats
      .slice(0, 3)
      .map(([category, count]) => ({ category, count })),
    top3SrcIPs: sortedSrcIPs
      .slice(0, 3)
      .map(([srcIP, count]) => ({ srcIP, count })),
    threatBreakdown: sortedThreats
      .slice(0, 5)
      .map(([category, count]) => ({ category, count })),
    lastDomain: s.recent && s.recent[0] ? s.recent[0].domain : null,
    isActive: cRealtimeQpm > 0,
  };

  const blockSummary = getBlocklistSummary();
  const domainFeedSummary = getDomainSummary();

  return {
    // ── Overview / KPI cards (same structure as global) ──
    overview: {
      startedAt: startTime,
      serverTime: new Date().toISOString(),
      uptime: {
        seconds: uptimeSeconds,
        formatted: formatUptime(uptimeSeconds),
      },
      totalSenders: 1, // this is 1 sender (filtered)
      activeSenders: cRealtimeQpm > 0 ? 1 : 0,
      inactiveSenders: cRealtimeQpm > 0 ? 0 : 1,
      totalQuerySources: uniqueSrcIPs,
      totalQueries: total,
      totalThreats: senderThreatTotal,
      totalThreatsAllTime: s.threatCountAllTime || 0,
      sendersWithThreats: senderThreatTotal > 0 ? 1 : 0,
      clientsWithThreats: senderClientsWithThreats.length,
      threatRate: total
        ? Number(((s.threatenedQueries || 0) / total) * 100).toFixed(4)
        : 0,
      avgQueriesPerSender: total, // 1 sender, so avg = total
    },

    // ── Query rate metrics ──
    queryRate: {
      averageQps: cAvgQps,
      averageQpm: cAvgQpm,
      realtimeQpm: cRealtimeQpm,
      last5MinQueries: cRecentCount,
      peakQpm: cPeakQpm,
    },

    // ── Time-series data (for line/area charts) ──
    timeSeries: {
      queries: {
        perMinute: senderMinuteSeries,
        perHour: senderHourSeries,
      },
      threats: {
        perMinute: senderThreatMinSeries,
        perHour: senderThreatHourSeries,
      },
    },

    // ── Per-category sparklines (mini time-series per category) ──
    categorySparklines: senderCatSparklines,

    // ── Unique / diversity metrics ──
    diversity: {
      uniqueDomains,
      uniqueDstIPs,
      uniqueSrcIPs,
      uniqueCountries,
      uniqueContinents: Object.keys(senderContinents).length,
      uniqueASNs,
      uniqueApps,
      uniqueCategories,
    },

    // ── Syslog senders (1 sender = self) ──
    senders: {
      total: 1,
      active: cRealtimeQpm > 0 ? 1 : 0,
      inactive: cRealtimeQpm > 0 ? 0 : 1,
      list: [senderDetailSelf],
    },

    // ── Top DNS query source IPs ──
    topSrcIPs,

    // ── Global Top-N aggregations ──
    topDomains,
    topDstIPs,
    topCountries,
    topContinents,
    topASNs,
    topApps,
    topCategories,

    // ── Category → App breakdown (for sunburst/treemap) ──
    categoryAppBreakdown,

    // ── Geo Map data (for world map with lat/lng points) ──
    geoMap: geoMapData,

    // ── Recent activity (last 50 for this sender) ──
    recentActivity: (s.recent || [])
      .slice(0, 50)
      .map((r) => ({ ...r, senderIP })),

    // ── Recent threats only (last 20 threat events) ──
    recentThreats: recentThreats.map((r) => ({ ...r, senderIP })),

    // ── Threats (detailed) ──
    threats: {
      totalEvents: senderThreatTotal,
      totalAllTime: senderThreatTotal,
      byCategory: threatsByCategory,
      sendersWithThreatsCount: senderThreatTotal > 0 ? 1 : 0,
      topSenders:
        senderThreatTotal > 0
          ? [
            {
              senderIP,
              total: senderThreatTotal,
              threats: s.threatCounts || {}
            },
          ]
          : [],
      clientsWithThreatsCount: senderClientsWithThreats.length,
      topClients: senderClientsWithThreats.slice(0, 20),
      blocklistSummary: blockSummary,
      domainFeedSummary: domainFeedSummary,
    },

    // ── Pending queries ──
    pending: {
      total: senderPendingCount,
      byAge: senderPendingByAge,
      oldestSamples: senderPendingEntries.slice(0, 10).map((p) => ({
        id: p.id,
        senderIP: p.syslogSender || null,
        srcIP: p.srcIP,
        domain: p.domain,
        ageSec: Math.floor(p.ageMs / 1000),
      })),
    },

    // ── System / Process ──
    system: {
      process: {
        rss: { bytes: mem.rss, formatted: formatBytes(mem.rss) },
        heapTotal: {
          bytes: mem.heapTotal,
          formatted: formatBytes(mem.heapTotal),
        },
        heapUsed: { bytes: mem.heapUsed, formatted: formatBytes(mem.heapUsed) },
        external: { bytes: mem.external, formatted: formatBytes(mem.external) },
        heapUsedPercent: Number(
          ((mem.heapUsed / mem.heapTotal) * 100).toFixed(2),
        ),
      },
      data: {
        sendersTracked: Object.keys(realtimeSummary).length,
        totalQueriesProcessed: Object.values(realtimeSummary).reduce(
          (sum, c) => sum + c.total,
          0,
        ),
        pendingQueriesCount: pendingQueries.size,
        geoCacheEntries: geoCache.size,
      },
      estimatedDataSize: {
        realtimeSummary: {
          bytes: summarySize,
          formatted: formatBytes(summarySize),
        },
        pendingQueries: {
          bytes: pendingSize,
          formatted: formatBytes(pendingSize),
        },
        geoCache: { bytes: geoCacheSize, formatted: formatBytes(geoCacheSize) },
        total: {
          bytes: summarySize + pendingSize + geoCacheSize,
          formatted: formatBytes(summarySize + pendingSize + geoCacheSize),
        },
      },
    },
  };
});

// ====== Specific Category Domain List ======
fastify.get("/api/v1/category/:category/domains", async (request, reply) => {
  const { category } = request.params;
  const { senderIP } = request.query;
  const decodedCategory = decodeURIComponent(category).toLowerCase();

  const categoryDomains = {};

  const summariesToScan = senderIP && realtimeSummary[senderIP]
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
      app: data.app
    }));

  return {
    category,
    senderIP: senderIP || "all",
    totalDomains: domains.length,
    domains
  };
});

// Start Fastify
fastify.listen({ port: API_PORT, host: API_HOST }, (err, address) => {
  if (err) throw err;
  console.log(`Fastify API running at ${address}`);
});
