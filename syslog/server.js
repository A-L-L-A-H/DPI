import dgram from "dgram";
import Fastify from "fastify";
import fs from "fs";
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
} from "./fingerprints.js";
import { buildStatsPayload } from "./statsBuilder.js";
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
} from "./state.js";
import {
  senderHosts,
  loadSenderHosts,
  saveSenderHosts,
  ignoredDomainsStore,
  loadIgnoredDomains,
  saveIgnoredDomains,
  isDomainIgnored,
  formatUptime,
} from "./senderHosts.js";
import {
  tickTimeSeries,
  tickThreatTimeSeries,
  tickCategoryTimeSeries,
} from "./timeseries.js";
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
} from "./config.js";

import {
  loadDomainThreats,
  checkDomain,
  getDomainSummary,
} from "./domainThreats.js";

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
        } else if (
          ["malware_domain", "c2_botnet", "ransomware"].includes(topThreat)
        ) {
          appName = "Malware (Feed)";
          catName = "Threats";
        } else if (
          ["phishing_domain", "openphish", "scam"].includes(topThreat)
        ) {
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
        } else if (
          ["tracking_ads", "easyprivacy", "onehosts_xtra"].includes(topThreat)
        ) {
          appName = "Ads/Tracking (Feed)";
          catName = "Advertising & Analytics";
        }

        result = {
          app: appName,
          category: catName,
        };
      }
    }

    _detectAppCache.set(domain, result);
  }
  return result;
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
    Spam: 12,
  }),
);

const DOMAIN_THREAT_WEIGHTS = Object.freeze(
  buildWeightedMap(Object.keys(DOMAIN_THREAT_FEEDS), 10, {
    c2_threatfox: 40,
    malware_abuse_ch: 35,
    threat_intel: 25,
    fake_scam: 22,
    nrd_7d: 15,
    nrd_14d: 10,
    badware_hoster: 20,
    proxy_bypass: 18,
    url_shortener: 8,
    popup_ads: 6,
    "1hosts_xtra": 8,
    adult_content: 6,
    gambling: 6,
    piracy: 6,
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
      "Social Media & Media": -8,
    },
  ),
);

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
  const level =
    clamped >= 85
      ? "Critical"
      : clamped >= 65
        ? "High"
        : clamped >= 40
          ? "Medium"
          : "Low";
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
} from "./utils.js";
import redis, { saveToHash, loadFromHash, incrHashField } from "./redis.js";

const fastify = Fastify({ logger: true });

// Initialize MaxMind databases & helpers (moved to ./utils.js)
await initMaxMind();

// Validate fingerprints before serving
if (!validateFingerprints()) {
  console.error(
    "CRITICAL: Server startup aborted due to fingerprint validation failure.",
  );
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
console.log(
  `[fingerprints] Initialized with ${manualDomainStore.size} manual classifications.`,
);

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

// ====== UDP Listener ======
const server = dgram.createSocket("udp4");

// Load senderHosts and ignoredDomains from their module (senderHosts.js)
loadSenderHosts();
loadIgnoredDomains();
loadWebhookRules();

// Load global counters from Redis
if (redis) {
  try {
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
          }
        }
        realtimeSummary[senderIP] = data;
      }
    }
    console.log(
      `[redis] loaded ${Object.keys(realtimeSummary).length} sender summaries`,
    );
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
    cachedSizes.computedAt = now;
  }
  return cachedSizes;
}

// Time-series pruning is handled by timeseries.js (its own setInterval on import).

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
  setInterval(
    async () => {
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
    },
    5 * 60 * 1000,
  ); // every 5 minutes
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
          globalCounters.totalThreatsAllTime += ipThreats.length;
          summary.threatCountAllTime += ipThreats.length;
          tickThreatTimeSeries(ipThreats, sender);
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
          globalCounters.totalThreatsAllTime += domThreats.length;
          summary.threatCountAllTime += domThreats.length;
          tickThreatTimeSeries(domThreats, sender);
        }
      } catch (e) {
        // ignore domain threat lookup errors
      }

      // Track threats per srcIP (client-level threat tracking)
      const allThreats = Array.from(new Set([...ipThreats, ...domThreats]));
      let risk = { score: null, level: null, reasons: [] };
      if (allThreats.length > 0) {
        risk = computeThreatRiskContext({
          ipThreats,
          domThreats,
          category,
        });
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

// Memory & stats endpoint — comprehensive dashboard data
fastify.get("/api/v1/stats", async (request, reply) => {
  return buildStatsPayload({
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
  });
});

// ====== Per-sender stats endpoint (scoped by syslog sender device) ======
fastify.get("/api/v1/stats/:senderIP", async (request, reply) => {
  const senderIP = request.params.senderIP;
  const s = realtimeSummary[senderIP];

  if (!s) {
    return { senderIP, message: "No data yet for this sender" };
  }

  return buildStatsPayload({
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
  });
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

// Start Fastify
fastify.listen({ port: API_PORT, host: API_HOST }, (err, address) => {
  if (err) throw err;
  console.log(`Fastify API running at ${address}`);
});
