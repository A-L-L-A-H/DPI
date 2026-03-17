/**
 * statsBuilder.js — Shared stats payload builder for /api/v1/stats (global)
 * and /api/v1/stats/:senderIP (per-sender).
 *
 * The two endpoints are structurally identical — they differ only in:
 *   - The set of sender summaries they operate on (all vs one)
 *   - How query-rate / time-series data is sourced
 *   - A few overview fields (totalSenders, allTime counters)
 *
 * This module exposes a single function:
 *
 *   buildStatsPayload(opts) → object
 *
 * Options shape:
 * {
 *   // Required — the slice of realtimeSummary to aggregate over.
 *   // For global: pass the full realtimeSummary object.
 *   // For per-sender: pass { [senderIP]: s }
 *   summaryMap: { [senderIP]: SenderSummary },
 *
 *   // Required — full pendingQueries Map (same for both modes)
 *   pendingQueries: Map,
 *
 *   // Required — full srcIPSummary (used for clientsWithThreats; global only meaningful)
 *   srcIPSummary: { [srcIP]: SrcIPSummary },
 *
 *   // Required — queryTimeSeries object from state.js
 *   queryTimeSeries: object,
 *
 *   // Required — threatTimeSeries object from state.js
 *   threatTimeSeries: object,
 *
 *   // Required — senderThreatTimeSeries object from state.js
 *   senderThreatTimeSeries: object,
 *
 *   // Required — categoryTimeSeries object from state.js
 *   categoryTimeSeries: object,
 *
 *   // Required — senderCategoryTimeSeries object from state.js
 *   senderCategoryTimeSeries: object,
 *
 *   // Required — globalCounters from state.js
 *   globalCounters: { totalThreatsAllTime, totalThreatenedQueriesAllTime, ... },
 *
 *   // Required — senderHosts registry for hostname/description/etc
 *   senderHosts: object,
 *
 *   // Required — server start time ISO string
 *   startTime: string,
 *
 *   // Required — cached sizes object from state.js
 *   cachedSizes: { summarySize, pendingSize, geoCacheSize },
 *
 *   // Required — geoCache reference (for .size reporting)
 *   geoCache: Map,
 *
 *   // Per-sender mode: set to the single senderIP being queried.
 *   // When set, query-rate and time-series are scoped to that sender only.
 *   // When null/undefined → global mode.
 *   senderIP: string | null,
 * }
 *
 * Dependencies:
 *   utils.js        : lookupGeo, formatBytes
 *   fingerprints.js : getAsnInfo
 *   server.js       : detectAppCached
 *   domainThreats.js: getDomainSummary
 *   utils.js        : getBlocklistSummary
 *   senderHosts.js  : formatUptime
 */

import { lookupGeo, formatBytes, getBlocklistSummary } from "./utils.js";
import { getAsnInfo, detectAppCached } from "./fingerprints.js";
import { getDomainSummary } from "./domainThreats.js";
import { formatUptime } from "./senderHosts.js";

// ── Internal helpers ──────────────────────────────────────────────────────────

/**
 * Build the "pending queries by age" breakdown and oldest samples.
 * Identical logic for both global and per-sender (filtered by syslogSender).
 */
function buildPendingStats(pendingQueries, filterSenderIP = null) {
  const now = Date.now();
  let entries = Array.from(pendingQueries.entries());

  if (filterSenderIP) {
    entries = entries.filter(
      ([, data]) => data.syslogSender === filterSenderIP,
    );
  }

  const withAge = entries
    .map(([id, data]) => ({ id, ...data, ageMs: now - data.ts }))
    .sort((a, b) => b.ageMs - a.ageMs);

  return {
    total: withAge.length,
    byAge: {
      lessThan10s: withAge.filter((p) => p.ageMs < 10_000).length,
      from10sTo30s: withAge.filter((p) => p.ageMs >= 10_000 && p.ageMs < 30_000)
        .length,
      from30sTo60s: withAge.filter((p) => p.ageMs >= 30_000 && p.ageMs < 60_000)
        .length,
      moreThan60s: withAge.filter((p) => p.ageMs >= 60_000).length,
    },
    oldestSamples: withAge.slice(0, 10).map((p) => ({
      id: p.id,
      senderIP: p.syslogSender || null,
      srcIP: p.srcIP,
      domain: p.domain,
      ageSec: Math.floor(p.ageMs / 1000),
    })),
  };
}

/**
 * Serialize geoMapPoints (object keyed "lat,lng") into a sorted array
 * capped at 200 entries for front-end performance.
 */
function serializeGeoMap(geoMapPoints) {
  return Object.values(geoMapPoints)
    .map((p) => ({
      lat: p.lat,
      lng: p.lng,
      country: p.country,
      countryCode: p.countryCode,
      city: p.city,
      count: p.count,
      threatCount: p.threatCount || 0,
      threatCategories: Object.entries(p.threatCategories || {})
        .sort((a, b) => b[1] - a[1])
        .slice(0, 5)
        .map(([category, count]) => ({ category, count })),
      domains: Array.from(p.domains).slice(0, 5),
      ips: Array.from(p.ips).slice(0, 5),
    }))
    .sort((a, b) => b.count - a.count)
    .slice(0, 200);
}

/**
 * Build categoryAppBreakdown from a categoryAppMap.
 * categoryAppMap: { [category]: { [appName]: count } }
 */
function buildCategoryAppBreakdown(categoryAppMap, totalQueries) {
  return Object.entries(categoryAppMap)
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
}

/**
 * Build the system section (process memory + data sizes).
 * Identical for both modes.
 */
function buildSystemSection(
  cachedSizes,
  geoCache,
  totalQueries,
  totalSendersTracked,
  pendingCount,
) {
  const mem = process.memoryUsage();
  const { summarySize, pendingSize, geoCacheSize } = cachedSizes;
  return {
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
      sendersTracked: totalSendersTracked,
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
  };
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

function buildThreatRiskBreakdown(recentThreats) {
  const acc = createRiskBreakdownAccumulator();

  for (const r of recentThreats || []) {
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

function mergeRiskBreakdownAccumulator(target, source) {
  const t = ensureRiskBreakdownAccumulator(target);
  const s = ensureRiskBreakdownAccumulator(source);
  t.scoredEvents += s.scoredEvents;
  t.histogram.low_0_39 += s.histogram.low_0_39;
  t.histogram.medium_40_64 += s.histogram.medium_40_64;
  t.histogram.high_65_84 += s.histogram.high_65_84;
  t.histogram.critical_85_100 += s.histogram.critical_85_100;
  for (const [key, v] of Object.entries(s.reasons)) {
    if (!t.reasons[key]) {
      t.reasons[key] = {
        key,
        hits: 0,
        totalDelta: 0,
        positiveHits: 0,
        negativeHits: 0,
      };
    }
    t.reasons[key].hits += Number(v.hits || 0);
    t.reasons[key].totalDelta += Number(v.totalDelta || 0);
    t.reasons[key].positiveHits += Number(v.positiveHits || 0);
    t.reasons[key].negativeHits += Number(v.negativeHits || 0);
  }
  return t;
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

/**
 * Build a sender detail card object. Used both when iterating all senders
 * (global mode) and for the single-sender card (per-sender mode).
 */
function buildSenderDetail(senderIP, s, senderHosts, rateQpm) {
  const sh = senderHosts[senderIP];
  const clientThreatTotal = Object.values(s.threatCounts || {}).reduce(
    (a, b) => a + b,
    0,
  );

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

  return {
    senderIP,
    hostname: sh?.hostname || "unknown",
    description: sh?.description || null,
    location: sh?.location || null,
    permit: sh?.permit !== undefined ? sh.permit : true,
    isAutoCreated: sh?.isAutoCreated || false,
    totalQueries: s.total,
    firstSeen: s.firstSeen,
    lastSeen: s.lastSeen,
    rateQpm,
    uniqueDomains: Object.keys(s.domainCounts || {}).length,
    uniqueDstIPs: Object.keys(s.dstIPCounts || {}).length,
    uniqueSrcIPs: Object.keys(s.srcIPCounts || {}).length,
    uniqueCountries: Object.keys(s.countryCounts || {}).length,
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
    isActive: rateQpm > 0,
  };
}

/**
 * Build top domains list from a domainCounts object + domainToDstIP + domainThreats.
 */
function buildTopDomains(
  domainCounts,
  domainToDstIP,
  domainThreats,
  totalQueries,
  limit = 20,
) {
  return Object.entries(domainCounts)
    .sort((a, b) => b[1] - a[1])
    .slice(0, limit)
    .map(([domain, count]) => {
      const dstIP = domainToDstIP?.[domain];
      const geo = dstIP ? lookupGeo(dstIP) : {};
      const { app, category } = detectAppCached(domain);
      const asnInfo = geo.asn ? getAsnInfo(geo.asn) : null;
      return {
        domain,
        count,
        percent: totalQueries
          ? Number(((count / totalQueries) * 100).toFixed(2))
          : 0,
        app,
        category,
        ...geo,
        asnCompany: asnInfo?.company || null,
        asnType: asnInfo?.type || null,
        domainThreats: domainThreats?.[domain] || [],
      };
    });
}

/**
 * Build top destination IPs list from a dstIPCounts + dstIPThreats.
 */
function buildTopDstIPs(dstIPCounts, dstIPThreats, totalQueries, limit = 20) {
  return Object.entries(dstIPCounts)
    .sort((a, b) => b[1] - a[1])
    .slice(0, limit)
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
        threats: dstIPThreats?.[dstIP] || [],
      };
    });
}

/**
 * Build top ASNs list from an asnCounts object.
 * asnCounts keys are "asnNumber|orgName" strings.
 */
function buildTopASNs(asnCounts, totalQueries, limit = 20) {
  return Object.entries(asnCounts)
    .sort((a, b) => b[1] - a[1])
    .slice(0, limit)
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
}

/**
 * Build clientsWithThreats list from srcIPSummary.
 * Used in both modes; in per-sender mode this scopes to srcIPs seen via that sender.
 */
function buildClientsWithThreats(srcIPSummary, filterSenders = null) {
  const result = [];
  for (const [srcIP, src] of Object.entries(srcIPSummary)) {
    // In per-sender mode, only include srcIPs that were seen via this sender
    if (filterSenders) {
      const senders =
        src.senders instanceof Set ? src.senders : new Set(src.senders || []);
      if (!filterSenders.some((s) => senders.has(s))) continue;
    }

    const srcThreatTotal = Object.values(src.threatCounts || {}).reduce(
      (a, b) => a + b,
      0,
    );
    if (srcThreatTotal === 0) continue;

    const sortedCats = Object.entries(src.threatCounts).sort(
      (a, b) => b[1] - a[1],
    );
    result.push({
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
  result.sort((a, b) => b.total - a.total);
  return result;
}

// ── Main builder ──────────────────────────────────────────────────────────────

/**
 * Build the full stats response payload.
 *
 * @param {object} opts  See module-level JSDoc for full shape.
 * @returns {object}     The stats response object — ready to return from a Fastify handler.
 */
export function buildStatsPayload(opts) {
  const {
    summaryMap,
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
    cachedSizes,
    geoCache,
    senderIP: filterSenderIP = null, // null = global mode
  } = opts;

  const isGlobal = !filterSenderIP;
  const uptimeSeconds = Math.floor(process.uptime());
  const now = Date.now();
  const fiveMinAgoISO = new Date(now - 5 * 60 * 1000).toISOString();

  // ── Aggregate across summaryMap ───────────────────────────────────────────

  const aggDomains = {};
  const aggDstIPs = {};
  const aggSrcIPs = {};
  const aggCountries = {};
  const aggContinents = {};
  const aggASNs = {};
  const aggApps = {};
  const aggCategories = {};
  const aggRecentAll = [];
  const geoMapPoints = {}; // "lat,lng" -> { lat, lng, country, countryCode, city, count, threatCount, threatCategories, domains: Set, ips: Set }
  const categoryAppMap = {}; // category -> { appName -> count }
  const countryCodeMap = {}; // country -> countryCode

  // Threat aggregation
  const threatAgg = {};
  const threatExamples = {}; // threatCat -> Set of "domain:x" | "ip:x"
  let totalThreatEvents = 0;
  let totalThreatenedQueries = 0;
  const sendersWithThreats = [];
  const riskBreakdownAllTimeAgg = createRiskBreakdownAccumulator();
  let totalDomainThreatEvents = 0;
  let totalIpThreatEvents = 0;

  // Sender detail cards
  const senderDetails = [];

  for (const [sIP, s] of Object.entries(summaryMap)) {
    // ── Aggregate counts ──
    for (const [d, c] of Object.entries(s.domainCounts || {}))
      aggDomains[d] = (aggDomains[d] || 0) + c;
    for (const [ip, c] of Object.entries(s.dstIPCounts || {}))
      aggDstIPs[ip] = (aggDstIPs[ip] || 0) + c;
    for (const [ip, c] of Object.entries(s.srcIPCounts || {}))
      aggSrcIPs[ip] = (aggSrcIPs[ip] || 0) + c;
    for (const [co, c] of Object.entries(s.countryCounts || {}))
      aggCountries[co] = (aggCountries[co] || 0) + c;
    for (const [a, c] of Object.entries(s.asnCounts || {}))
      aggASNs[a] = (aggASNs[a] || 0) + c;
    for (const [a, c] of Object.entries(s.appCounts || {}))
      aggApps[a] = (aggApps[a] || 0) + c;
    for (const [cat, c] of Object.entries(s.categoryCounts || {}))
      aggCategories[cat] = (aggCategories[cat] || 0) + c;

    // ── Recent + geo map from recent entries ──
    for (const r of s.recent || []) {
      aggRecentAll.push({ ...r, senderIP: sIP });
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
            threatCount: 0,
            threatCategories: {},
            domains: new Set(),
            ips: new Set(),
          };
        }
        geoMapPoints[gKey].count++;
        if (r.domain) geoMapPoints[gKey].domains.add(r.domain);
        if (r.dstIP) geoMapPoints[gKey].ips.add(r.dstIP);
      }
    }

    // ── Geo map from all dstIPs (full coverage) ──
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
            threatCount: 0,
            threatCategories: {},
            domains: new Set(),
            ips: new Set(),
          };
        }
        geoMapPoints[gKey].count += cnt;
        geoMapPoints[gKey].ips.add(dstIP);
      }
      if (g.continent)
        aggContinents[g.continent] = (aggContinents[g.continent] || 0) + cnt;
      if (g.country && g.countryCode) countryCodeMap[g.country] = g.countryCode;
    }

    // ── Geo map domain enrichment (from domainToDstIP) ──
    for (const [domain, dstIP] of Object.entries(s.domainToDstIP || {})) {
      const g = lookupGeo(dstIP);
      if (g.lat != null && g.lng != null) {
        const gKey = `${g.lat},${g.lng}`;
        if (geoMapPoints[gKey]) geoMapPoints[gKey].domains.add(domain);
      }
    }

    for (const [dstIP, cats] of Object.entries(s.dstIPThreats || {})) {
      const g = lookupGeo(dstIP);
      if (g.lat == null || g.lng == null) continue;
      const gKey = `${g.lat},${g.lng}`;
      if (!geoMapPoints[gKey]) {
        geoMapPoints[gKey] = {
          lat: g.lat,
          lng: g.lng,
          country: g.country,
          countryCode: g.countryCode || null,
          city: g.city,
          count: 0,
          threatCount: 0,
          threatCategories: {},
          domains: new Set(),
          ips: new Set(),
        };
      }
      const point = geoMapPoints[gKey];
      point.ips.add(dstIP);
      const categories = Array.isArray(cats) ? cats : [];
      for (const c of categories) {
        point.threatCount += 1;
        point.threatCategories[c] = (point.threatCategories[c] || 0) + 1;
      }
    }

    for (const [domain, cats] of Object.entries(s.domainThreats || {})) {
      const dstIP = s.domainToDstIP?.[domain];
      if (!dstIP) continue;
      const g = lookupGeo(dstIP);
      if (g.lat == null || g.lng == null) continue;
      const gKey = `${g.lat},${g.lng}`;
      if (!geoMapPoints[gKey]) {
        geoMapPoints[gKey] = {
          lat: g.lat,
          lng: g.lng,
          country: g.country,
          countryCode: g.countryCode || null,
          city: g.city,
          count: 0,
          threatCount: 0,
          threatCategories: {},
          domains: new Set(),
          ips: new Set(),
        };
      }
      const point = geoMapPoints[gKey];
      point.domains.add(domain);
      const categories = Array.isArray(cats) ? cats : [];
      for (const c of categories) {
        point.threatCount += 1;
        point.threatCategories[c] = (point.threatCategories[c] || 0) + 1;
      }
    }

    // ── Category → App breakdown ──
    for (const [d, cnt] of Object.entries(s.domainCounts || {})) {
      const { app: dApp, category: dCat } = detectAppCached(d);
      if (!categoryAppMap[dCat]) categoryAppMap[dCat] = {};
      const appName = dApp || "Unknown";
      categoryAppMap[dCat][appName] =
        (categoryAppMap[dCat][appName] || 0) + cnt;
    }

    // ── Threats ──
    const tcounts = s.threatCounts || {};
    const clientThreatTotal = Object.values(tcounts).reduce((a, b) => a + b, 0);
    for (const [d, cats] of Object.entries(s.domainThreats || {}))
      for (const c of cats) {
        threatExamples[c] = threatExamples[c] || new Set();
        if (threatExamples[c].size < 10) threatExamples[c].add(`domain:${d}`);
      }
    for (const [ip, cats] of Object.entries(s.dstIPThreats || {}))
      for (const c of cats) {
        threatExamples[c] = threatExamples[c] || new Set();
        if (threatExamples[c].size < 10) threatExamples[c].add(`ip:${ip}`);
      }
    if (clientThreatTotal > 0) {
      sendersWithThreats.push({
        senderIP: sIP,
        total: clientThreatTotal,
        threatenedQueries: s.threatenedQueries || 0,
        threats: tcounts,
      });
      // BUG FIX: Use threatCountAllTime instead of clientThreatTotal for consistency with time series
      // threatCountAllTime contains unique threat counts per query, matching tickThreatTimeSeries logic
      totalThreatEvents += s.threatCountAllTime || 0;
      totalThreatenedQueries += s.threatenedQueries || 0;
      for (const [cat, cnt] of Object.entries(tcounts))
        threatAgg[cat] = (threatAgg[cat] || 0) + cnt;
    }
    
    // Calculate domain and IP threat events separately for breakdown
    // But avoid double counting by using the raw threat data
    for (const cats of Object.values(s.domainThreats || {})) {
      totalDomainThreatEvents += Array.isArray(cats) ? cats.length : 0;
    }
    for (const cats of Object.values(s.dstIPThreats || {})) {
      totalIpThreatEvents += Array.isArray(cats) ? cats.length : 0;
    }
    
    mergeRiskBreakdownAccumulator(
      riskBreakdownAllTimeAgg,
      s.riskBreakdownAllTime,
    );

    // ── Per-sender rate (last 5 min) ──
    const cBuckets = (queryTimeSeries.clientPerMinute[sIP] || []).filter(
      (e) => e.ts > fiveMinAgoISO,
    );
    const cRecentCount = cBuckets.reduce((s2, e) => s2 + e.count, 0);
    const cRate =
      cBuckets.length > 0
        ? Number((cRecentCount / Math.min(cBuckets.length, 5)).toFixed(2))
        : 0;

    senderDetails.push(buildSenderDetail(sIP, s, senderHosts, cRate));
  }

  senderDetails.sort((a, b) => b.totalQueries - a.totalQueries);
  sendersWithThreats.sort((a, b) => b.total - a.total);

  // ── Derived totals ──────────────────────────────────────────────────────────
  const totalQueries = Object.values(summaryMap).reduce(
    (s, c) => s + c.total,
    0,
  );
  const clientCount = Object.keys(summaryMap).length;

  // ── Query rate ──────────────────────────────────────────────────────────────
  let averageQps, averageQpm, realtimeQpm, last5MinQueries, peakQpm;
  let tsQueries, tsThreats;
  let categorySparklines = {};

  if (isGlobal) {
    averageQps =
      uptimeSeconds > 0 ? Number((totalQueries / uptimeSeconds).toFixed(2)) : 0;
    averageQpm =
      uptimeSeconds > 0
        ? Number((totalQueries / (uptimeSeconds / 60)).toFixed(2))
        : 0;
    const recentMinBuckets = queryTimeSeries.perMinute.filter(
      (e) => e.ts > fiveMinAgoISO,
    );
    const recentQueryCount = recentMinBuckets.reduce((s, e) => s + e.count, 0);
    realtimeQpm =
      recentMinBuckets.length > 0
        ? Number(
            (recentQueryCount / Math.min(recentMinBuckets.length, 5)).toFixed(
              2,
            ),
          )
        : 0;
    last5MinQueries = recentQueryCount;
    peakQpm =
      queryTimeSeries.perMinute.length > 0
        ? Math.max(...queryTimeSeries.perMinute.map((e) => e.count))
        : 0;
    tsQueries = {
      perMinute: queryTimeSeries.perMinute.slice(-60),
      perHour: queryTimeSeries.perHour.slice(-24),
    };
    tsThreats = {
      perMinute: threatTimeSeries.perMinute.slice(-60),
      perHour: threatTimeSeries.perHour.slice(-24),
    };
    // Global category sparklines
    for (const [cat, entries] of Object.entries(categoryTimeSeries)) {
      categorySparklines[cat] = entries.slice(-30);
    }
  } else {
    // Per-sender mode — scope everything to filterSenderIP
    const cBuckets = (
      queryTimeSeries.clientPerMinute[filterSenderIP] || []
    ).filter((e) => e.ts > fiveMinAgoISO);
    const cRecentCount = cBuckets.reduce((s, e) => s + e.count, 0);
    realtimeQpm =
      cBuckets.length > 0
        ? Number((cRecentCount / Math.min(cBuckets.length, 5)).toFixed(2))
        : 0;
    last5MinQueries = cRecentCount;
    averageQps =
      uptimeSeconds > 0 ? Number((totalQueries / uptimeSeconds).toFixed(2)) : 0;
    averageQpm =
      uptimeSeconds > 0
        ? Number((totalQueries / (uptimeSeconds / 60)).toFixed(2))
        : 0;

    // Per-sender per-minute series (last 60)
    const senderMinuteSeries = (
      queryTimeSeries.clientPerMinute[filterSenderIP] || []
    ).slice(-60);
    peakQpm =
      senderMinuteSeries.length > 0
        ? Math.max(...senderMinuteSeries.map((e) => e.count))
        : 0;

    // Per-sender per-hour (aggregate from per-minute)
    const senderHourMap = {};
    for (const entry of queryTimeSeries.clientPerMinute[filterSenderIP] || []) {
      const hd = new Date(entry.ts);
      hd.setMinutes(0, 0, 0);
      const hKey = hd.toISOString();
      senderHourMap[hKey] = (senderHourMap[hKey] || 0) + entry.count;
    }
    const senderHourSeries = Object.entries(senderHourMap)
      .map(([ts, count]) => ({ ts, count }))
      .sort((a, b) => a.ts.localeCompare(b.ts))
      .slice(-24);

    // Per-sender threat time-series
    const stts = senderThreatTimeSeries[filterSenderIP];
    tsQueries = {
      perMinute: senderMinuteSeries,
      perHour: senderHourSeries,
    };
    tsThreats = {
      perMinute: stts
        ? stts.perMinute
            .slice()
            .sort((a, b) => a.ts.localeCompare(b.ts))
            .slice(-60)
        : [],
      perHour: stts
        ? stts.perHour
            .slice()
            .sort((a, b) => a.ts.localeCompare(b.ts))
            .slice(-24)
        : [],
    };

    // Per-sender category sparklines
    const senderCatTS = senderCategoryTimeSeries[filterSenderIP] || {};
    for (const cat of Object.keys(
      Object.values(summaryMap)[0]?.categoryCounts || {},
    )) {
      if (senderCatTS[cat]) {
        categorySparklines[cat] = senderCatTS[cat].slice(-30);
      }
    }
  }

  // ── Build Top-N lists ─────────────────────────────────────────────────────

  // ── Aggregate domainToDstIP (merged across all senders in summaryMap) ──
  const aggDomainToDstIP = {};
  const aggDomainThreats = {};
  const aggDstIPThreats = {};
  for (const s of Object.values(summaryMap)) {
    for (const [d, ip] of Object.entries(s.domainToDstIP || {}))
      aggDomainToDstIP[d] = ip;
    for (const [d, cats] of Object.entries(s.domainThreats || {}))
      aggDomainThreats[d] = cats;
    for (const [ip, cats] of Object.entries(s.dstIPThreats || {}))
      aggDstIPThreats[ip] = cats;
  }

  // Pre-build category → sample domains once (O(N)) before mapping categories
  const categoryDomainSamples = {};
  for (const [domain, dCount] of Object.entries(aggDomains)) {
    const { category: dCat } = detectAppCached(domain);
    if (!categoryDomainSamples[dCat]) categoryDomainSamples[dCat] = [];
    if (categoryDomainSamples[dCat].length < 10)
      categoryDomainSamples[dCat].push({ domain, count: dCount });
  }

  const topDomains = buildTopDomains(
    aggDomains,
    aggDomainToDstIP,
    aggDomainThreats,
    totalQueries,
  );
  const topDstIPs = buildTopDstIPs(aggDstIPs, aggDstIPThreats, totalQueries);
  const topASNs = buildTopASNs(aggASNs, totalQueries);

  const topCountries = Object.entries(aggCountries)
    .sort((a, b) => b[1] - a[1])
    .map(([country, count]) => ({
      country,
      count,
      countryCode: countryCodeMap[country] || null,
      percent: totalQueries
        ? Number(((count / totalQueries) * 100).toFixed(2))
        : 0,
    }));

  const topContinents = Object.entries(aggContinents)
    .sort((a, b) => b[1] - a[1])
    .map(([continent, count]) => ({
      continent,
      count,
      percent: totalQueries
        ? Number(((count / totalQueries) * 100).toFixed(2))
        : 0,
    }));

  const topApps = Object.entries(aggApps)
    .sort((a, b) => b[1] - a[1])
    .slice(0, 20)
    .map(([app, count]) => ({
      app: app === "Unknown" ? null : app,
      count,
      percent: totalQueries
        ? Number(((count / totalQueries) * 100).toFixed(2))
        : 0,
    }));

  const topCategories = Object.entries(aggCategories)
    .sort((a, b) => b[1] - a[1])
    .map(([category, count]) => ({
      category,
      count,
      percent: totalQueries
        ? Number(((count / totalQueries) * 100).toFixed(2))
        : 0,
      samples: categoryDomainSamples[category] || [],
    }));

  const topSrcIPs = Object.entries(aggSrcIPs)
    .sort((a, b) => b[1] - a[1])
    .slice(0, 20)
    .map(([srcIP, count]) => ({
      srcIP,
      count,
      percent: totalQueries
        ? Number(((count / totalQueries) * 100).toFixed(2))
        : 0,
    }));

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

  const categoryAppBreakdown = buildCategoryAppBreakdown(
    categoryAppMap,
    totalQueries,
  );

  // ── Recent activity ────────────────────────────────────────────────────────
  aggRecentAll.sort((a, b) => (b.time > a.time ? 1 : b.time < a.time ? -1 : 0));
  const globalRecent = aggRecentAll.slice(0, 50);
  const recentThreats = globalRecent
    .filter((r) => r.threats && r.threats.length > 0)
    .slice(0, 20);
  const threatRiskBreakdown = buildThreatRiskBreakdown(recentThreats);
  const threatRiskBreakdownAllTime = serializeRiskBreakdown(
    riskBreakdownAllTimeAgg,
  );

  // ── Clients with threats ───────────────────────────────────────────────────
  const clientsWithThreats = isGlobal
    ? buildClientsWithThreats(srcIPSummary)
    : buildClientsWithThreats(srcIPSummary, [filterSenderIP]);

  // ── Geo map serialized ────────────────────────────────────────────────────
  const geoMapData = serializeGeoMap(geoMapPoints);

  // ── Diversity metrics ─────────────────────────────────────────────────────
  const uniqueDomainsCount = Object.keys(aggDomains).length;
  const uniqueDstIPsCount = Object.keys(aggDstIPs).length;
  const uniqueSrcIPsCount = Object.keys(aggSrcIPs).length;
  const uniqueCountriesCount = Object.keys(aggCountries).length;
  const uniqueASNsCount = Object.keys(aggASNs).length;
  const uniqueAppsCount = Object.keys(aggApps).filter(
    (a) => a !== "Unknown",
  ).length;
  const uniqueCategoriesCount = Object.keys(aggCategories).length;

  // ── Active vs inactive senders ────────────────────────────────────────────
  const activeSenders = senderDetails.filter((c) => c.isActive).length;
  const inactiveSenders = senderDetails.length - activeSenders;

  // ── Blocklist / feed summaries ────────────────────────────────────────────
  const blockSummary = getBlocklistSummary();
  const domainFeedSummary = getDomainSummary();

  // ── Pending stats ─────────────────────────────────────────────────────────
  const pendingStats = buildPendingStats(pendingQueries, filterSenderIP);

  // ── System section ────────────────────────────────────────────────────────
  const systemSection = buildSystemSection(
    cachedSizes,
    geoCache,
    totalQueries,
    isGlobal ? clientCount : Object.keys(summaryMap).length,
    pendingStats.total,
  );

  // ── Per-sender extra fields (only in per-sender mode) ─────────────────────
  // In per-sender mode the single sender's detail card is exposed as senders.list[0]
  // AND used to fill overview fields that normally span all senders.
  const senderSelf = isGlobal ? null : senderDetails[0] || null;

  // ── Threat rate ───────────────────────────────────────────────────────────
  const threatenedQueriesTotal = isGlobal
    ? totalThreatenedQueries
    : Object.values(summaryMap)[0]?.threatenedQueries || 0;

  const threatRateValue = totalQueries
    ? Number(((threatenedQueriesTotal / totalQueries) * 100).toFixed(4))
    : 0;

  // ── Build and return final payload ───────────────────────────────────────
  return {
    // ── Overview / KPI cards ──
    overview: {
      startedAt: startTime,
      serverTime: new Date().toISOString(),
      uptime: {
        seconds: Math.floor(process.uptime()),
        formatted: formatUptime(Math.floor(process.uptime())),
      },
      totalSenders: isGlobal ? clientCount : 1,
      activeSenders: isGlobal ? activeSenders : senderSelf?.isActive ? 1 : 0,
      inactiveSenders: isGlobal
        ? inactiveSenders
        : senderSelf?.isActive
          ? 0
          : 1,
      totalQuerySources: uniqueSrcIPsCount,
      totalQueries,
      totalThreats: totalThreatEvents,
      totalThreatenedQueries: threatenedQueriesTotal,
      ...(isGlobal
        ? {
            totalThreatsAllTime: globalCounters.totalThreatsAllTime,
            totalThreatenedQueriesAllTime:
              globalCounters.totalThreatenedQueriesAllTime,
          }
        : {
            totalThreatsAllTime:
              Object.values(summaryMap)[0]?.threatCountAllTime || 0,
          }),
      sendersWithThreats: isGlobal
        ? sendersWithThreats.length
        : totalThreatEvents > 0
          ? 1
          : 0,
      clientsWithThreats: clientsWithThreats.length,
      threatRate: threatRateValue,
      avgQueriesPerSender:
        clientCount > 0 ? Number((totalQueries / clientCount).toFixed(0)) : 0,
    },

    // ── Query rate metrics ──
    queryRate: {
      averageQps: averageQps,
      averageQpm: averageQpm,
      realtimeQpm: realtimeQpm,
      last5MinQueries: last5MinQueries,
      peakQpm: peakQpm,
    },

    // ── Time-series data (for line/area charts) ──
    timeSeries: {
      queries: {
        perMinute: tsQueries.perMinute,
        perHour: tsQueries.perHour,
      },
      threats: {
        perMinute: tsThreats.perMinute,
        perHour: tsThreats.perHour,
      },
    },

    // ── Per-category sparklines (mini time-series per category) ──
    categorySparklines,

    // ── Unique / diversity metrics ──
    diversity: {
      uniqueDomains: uniqueDomainsCount,
      uniqueDstIPs: uniqueDstIPsCount,
      uniqueSrcIPs: uniqueSrcIPsCount,
      uniqueCountries: uniqueCountriesCount,
      uniqueContinents: Object.keys(aggContinents).length,
      uniqueASNs: uniqueASNsCount,
      uniqueApps: uniqueAppsCount,
      uniqueCategories: uniqueCategoriesCount,
    },

    // ── Syslog senders ──
    senders: {
      total: isGlobal ? senderDetails.length : 1,
      active: isGlobal ? activeSenders : senderSelf?.isActive ? 1 : 0,
      inactive: isGlobal ? inactiveSenders : senderSelf?.isActive ? 0 : 1,
      list: senderDetails,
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

    // ── Category → App breakdown (sunburst/treemap) ──
    categoryAppBreakdown,

    // ── Geo Map data ──
    geoMap: geoMapData,

    // ── Recent activity (newest first, max 50) ──
    recentActivity: globalRecent,

    // ── Recent threats only (last 20 threat events) ──
    recentThreats,

    // ── Threats (detailed) ──
    threats: {
      totalEvents: totalThreatEvents,
      totalAllTime: isGlobal
        ? globalCounters.totalThreatsAllTime
        : Object.values(summaryMap)[0]?.threatCountAllTime || 0,
      byCategory: aggThreatsList,
      sendersWithThreatsCount: isGlobal
        ? sendersWithThreats.length
        : totalThreatEvents > 0
          ? 1
          : 0,
      topSenders: sendersWithThreats.slice(0, 10),
      clientsWithThreatsCount: clientsWithThreats.length,
      topClients: clientsWithThreats.slice(0, 20),
      blocklistSummary: blockSummary,
      domainFeedSummary: domainFeedSummary,
      riskBreakdown: threatRiskBreakdown,
      riskBreakdownAllTime: threatRiskBreakdownAllTime,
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
    },

    // ── Pending queries ──
    pending: {
      total: pendingStats.total,
      byAge: pendingStats.byAge,
      oldestSamples: pendingStats.oldestSamples,
    },

    // ── System / Process ──
    system: systemSection,
  };
}
