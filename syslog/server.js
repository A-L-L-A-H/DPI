import dgram from "dgram";
import Fastify from "fastify";
import { detectApp, getAsnInfo } from "./fingerprints.js";
import { initMaxMind, lookupGeo, geoCache, roughSizeOfObject, formatBytes, updateBlocklists, checkThreat, getBlocklistSummary } from "./utils.js";
import { loadDomainThreats, checkDomain, getDomainSummary } from "./domainThreats.js";

const fastify = Fastify({ logger: true });
const API_PORT = 3000;
const HOST = "0.0.0.0";

// Initialize MaxMind databases & helpers (moved to ./utils.js)
await initMaxMind();
// Load blocklists from configured sources
await updateBlocklists();
// refresh blocklists every 6 hours
setInterval(() => {
  updateBlocklists().catch(e => console.error('[blocklist] update failed', e));
}, 6 * 3600 * 1000); // 6 hours

// Load domain-based threat feeds
await loadDomainThreats();
setInterval(() => {
  loadDomainThreats().catch(e => console.error('[domain] update failed', e));
}, 6 * 3600 * 1000); // 6 hours

// Blocklist endpoints
fastify.get('/api/v1/blocklists', async (req, reply) => {
  return { summary: getBlocklistSummary() };
});

fastify.post('/api/v1/blocklists/reload', async (req, reply) => {
  try {
    await updateBlocklists();
    return { ok: true, summary: getBlocklistSummary() };
  } catch (e) {
    reply.code(500);
    return { ok: false, error: e.message };
  }
});

// Domain threat endpoints
fastify.get('/api/v1/domain-threats', async (req, reply) => {
  return { summary: getDomainSummary() };
});

fastify.post('/api/v1/domain-threats/reload', async (req, reply) => {
  try {
    await loadDomainThreats();
    return { ok: true, summary: getDomainSummary() };
  } catch (e) {
    reply.code(500);
    return { ok: false, error: e.message };
  }
});

// ====== UDP Listener ======
const server = dgram.createSocket("udp4");

// Pending queries untuk matching query → done query
const pendingQueries = {};

// Realtime summary per srcIP
const realtimeSummary = {
  // srcIP -> { domainCounts, dstIPCounts, domainToDstIP, countryCounts, asnCounts, appCounts, categoryCounts, total, firstSeen, lastSeen }
};

server.on("message", (msg) => {
  const log = msg.toString().trim();

  // --- query ---
  const queryMatch = log.match(/query from ([\d.]+): #(\d+) ([\w\.-]+)\. A/);
  if (queryMatch) {
    const srcIP = queryMatch[1];
    const id = queryMatch[2];
    const domain = queryMatch[3];
    pendingQueries[id] = { srcIP, domain, ts: Date.now() };
    return;
  }

  // --- done query ---
  const doneMatch = log.match(/done query: #(\d+) ([\w\.-]+)\. ([\d.]+)/);
  if (doneMatch) {
    const id = doneMatch[1];
    const domain = doneMatch[2];
    const dstIP = doneMatch[3];

    if (pendingQueries[id]) {
      const srcIP = pendingQueries[id].srcIP;

      // --- Update realtime summary ---
      const now = new Date().toISOString();
      if (!realtimeSummary[srcIP]) {
        realtimeSummary[srcIP] = {
          domainCounts: {},
          dstIPCounts: {},
          domainToDstIP: {},
          countryCounts: {},
          asnCounts: {},
          appCounts: {},
          categoryCounts: {},
          // threat tracking
          threatCounts: {},
          dstIPThreats: {},
          domainThreats: {},
          domainThreatCounts: {},
          // recent: newest first, bounded to 20 entries
          recent: [],
          total: 0,
          firstSeen: now,
          lastSeen: now
        };
      } // ensure realtimeSummary[srcIP] initialized

      const summary = realtimeSummary[srcIP];
      summary.domainCounts[domain] = (summary.domainCounts[domain] || 0) + 1;
      // Track dstIP counts and mapping for accurate aggregation
      summary.dstIPCounts[dstIP] = (summary.dstIPCounts[dstIP] || 0) + 1;
      summary.domainToDstIP[domain] = dstIP;
      // Increment total and update lastSeen
      summary.total = (summary.total || 0) + 1;
      summary.lastSeen = now;

      // Pre-aggregate country & ASN
      const geo = lookupGeo(dstIP);
      const country = geo.country || "Unknown";
      summary.countryCounts[country] = (summary.countryCounts[country] || 0) + 1;
      const asnKey = geo.asn ? `${geo.asn}|${geo.asnOrg || "Unknown"}` : "Unknown|Unknown";
      summary.asnCounts[asnKey] = (summary.asnCounts[asnKey] || 0) + 1;

      // Pre-aggregate app & category
      const { app, category } = detectApp(domain);
      const appKey = app || "Unknown";
      summary.appCounts[appKey] = (summary.appCounts[appKey] || 0) + 1;
      summary.categoryCounts[category] = (summary.categoryCounts[category] || 0) + 1;

      // Check blocklists / threats for dstIP
      try {
        const threats = checkThreat(dstIP) || [];
        if (threats.length > 0) {
          for (const t of threats) {
            summary.threatCounts[t] = (summary.threatCounts[t] || 0) + 1;
          }
          summary.dstIPThreats[dstIP] = threats;
        }
      } catch (e) {
        // ignore threat lookup errors
      }

      // Check domain-based threat feeds as complement
      try {
        const dthreats = checkDomain(domain) || [];
        if (dthreats.length > 0) {
          for (const t of dthreats) {
            summary.domainThreatCounts[t] = (summary.domainThreatCounts[t] || 0) + 1;
            // also include in global threatCounts for combined agg
            summary.threatCounts[t] = (summary.threatCounts[t] || 0) + 1;
          }
          summary.domainThreats[domain] = dthreats;
        }
      } catch (e) {
        // ignore domain threat lookup errors
      }

      // Add to recent (newest first). Keep only latest 20 entries.
      try {
        const recentEntry = {
          time: new Date().toISOString(),
          domain,
          dstIP,
          app: app || null,
          category: category || null,
          country: geo.country || null,
          city: geo.city || null,
          asn: geo.asn || null,
          asnOrg: geo.asnOrg || null,
          threats: Array.from(new Set([...(summary.dstIPThreats[dstIP] || []), ...(summary.domainThreats[domain] || [])]))
        };
        summary.recent.unshift(recentEntry);
        if (summary.recent.length > 20) summary.recent.length = 20;
      } catch (e) {
        // ignore errors when manipulating recent
      }

      // optional: log ke console
      // console.log({
      //   time: new Date().toISOString(),
      //   srcIP,
      //   domain,
      //   dstIP
      // });

      // Hapus pending
      delete pendingQueries[id];
    }
    return;
  }
});

server.bind(514, () => {
  console.log("DNS Syslog listener running on UDP 514");
});

// Auto-cleanup stale pending queries (older than 60 seconds)
const PENDING_TTL_MS = 60 * 1000;
setInterval(() => {
  const now = Date.now();
  let cleaned = 0;
  for (const id in pendingQueries) {
    if (now - pendingQueries[id].ts > PENDING_TTL_MS) {
      delete pendingQueries[id];
      cleaned++;
    }
  }
  if (cleaned > 0) {
    console.log(`[cleanup] Removed ${cleaned} stale pending queries`);
  }
}, 30 * 1000); // run every 30 seconds

// ====== Fastify API ======
// Realtime analysis per IP
fastify.get("/api/v1/analyze/:ip", async (request, reply) => {
  const ip = request.params.ip;
  const summary = realtimeSummary[ip];

  if (!summary) {
    return { ip, message: "No data yet" };
  }

  // Recompute totals and counts if older data lacked them (retro-compat)
  // total: prefer stored value, else sum domainCounts
  const total = (summary.total && summary.total > 0) ? summary.total : Object.values(summary.domainCounts || {}).reduce((s, c) => s + c, 0);
  summary.total = total;
  // If dstIPCounts missing (older records), rebuild from recent entries
  if (Object.keys(summary.dstIPCounts || {}).length === 0 && Array.isArray(summary.recent)) {
    for (const r of summary.recent) {
      if (r.dstIP) {
        summary.dstIPCounts[r.dstIP] = (summary.dstIPCounts[r.dstIP] || 0) + 1;
      }
      if (r.domain && r.dstIP) {
        summary.domainToDstIP[r.domain] = summary.domainToDstIP[r.domain] || r.dstIP;
      }
    }
  }

  // --- Top Domains (with geo from actual dstIP, not dns.lookup) ---
  const allDomains = Object.entries(summary.domainCounts)
    .sort((a, b) => b[1] - a[1]);
  const top10Domains = allDomains.slice(0, 10);
  const topDomainsCountSum = top10Domains.reduce((s, [, c]) => s + c, 0);
  const othersDomainCount = total - topDomainsCountSum;

  let topDomains = top10Domains.map(([domain, count]) => {
    const dstIP = summary.domainToDstIP[domain];
    const geo = dstIP ? lookupGeo(dstIP) : { country: null, city: null, asn: null, asnOrg: null };
    const { app, category } = detectApp(domain);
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
      domainThreats: summary.domainThreats[domain] || []
    };
  });

  if (othersDomainCount > 0) {
    topDomains.push({
      domain: "others",
      count: othersDomainCount,
      percent: total ? Number(((othersDomainCount / total) * 100).toFixed(2)) : 0,
      app: null, category: "Other",
      country: null, city: null, asn: null, asnOrg: null, asnCompany: null, asnType: null
    });
  }

  // --- Top Destination IPs (with geo) ---
  const allDstIPs = Object.entries(summary.dstIPCounts)
    .sort((a, b) => b[1] - a[1]);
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
      threats: summary.dstIPThreats[dstIP] || []
    };
  });

  if (othersDstCount > 0) {
    topDstIPs.push({
      dstIP: "others",
      count: othersDstCount,
      percent: total ? Number(((othersDstCount / total) * 100).toFixed(2)) : 0,
      country: null, city: null, asn: null, asnOrg: null, asnCompany: null, asnType: null
    });
  }

  // --- Aggregasi per Country (pre-aggregated) ---
  const topCountries = Object.entries(summary.countryCounts)
    .sort((a, b) => b[1] - a[1])
    .map(([country, count]) => ({
      country,
      count,
      percent: total ? Number(((count / total) * 100).toFixed(2)) : 0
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
      examples: (threatExamples[category] ? Array.from(threatExamples[category]).slice(0,10) : [])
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
        percent: total ? Number(((count / total) * 100).toFixed(2)) : 0
      };
    });

  // --- Aggregasi per App (pre-aggregated) ---
  const topApps = Object.entries(summary.appCounts)
    .sort((a, b) => b[1] - a[1])
    .map(([app, count]) => ({
      app: app === "Unknown" ? null : app,
      count,
      percent: total ? Number(((count / total) * 100).toFixed(2)) : 0
    }));

  // --- Aggregasi per Category (pre-aggregated) ---
  const topCategories = Object.entries(summary.categoryCounts)
    .sort((a, b) => b[1] - a[1])
    .map(([category, count]) => {
      // collect up to 10 real samples (domains or dstIPs) for this client
      const samples = [];
      // prefer domain samples (if any domain threats exist)
      for (const [d, cats] of Object.entries(summary.domainThreats || {})) {
        if (cats.includes(category)) {
          samples.push(d);
          if (samples.length >= 10) break;
        }
      }
      // if not enough, add dstIP samples
      if (samples.length < 10) {
        for (const [ip, cats] of Object.entries(summary.dstIPThreats || {})) {
          if (cats.includes(category)) {
            samples.push(ip);
            if (samples.length >= 10) break;
          }
        }
      }
      return {
        category,
        count,
        percent: total ? Number(((count / total) * 100).toFixed(2)) : 0,
        samples
      };
    });

  return {
    ip,
    totalQueries: summary.total,
    firstSeen: summary.firstSeen,
    lastSeen: summary.lastSeen,
    // recent: newest first (up to 20)
    recent: summary.recent,
    topApps,
    topCategories,
    topDomains,
    topDstIPs,
    topCountries,
    topASNs,
    topThreats
  };
});

// List all tracked clients
fastify.get("/api/v1/clients", async (request, reply) => {
  const clients = Object.entries(realtimeSummary)
    .map(([ip, s]) => ({
      ip,
      totalQueries: s.total,
      firstSeen: s.firstSeen,
      lastSeen: s.lastSeen
    }))
    .sort((a, b) => b.totalQueries - a.totalQueries);
  return { total: clients.length, clients };
});

// Helpers moved to ./utils.js

// Memory & stats endpoint
fastify.get("/api/v1/stats", async (request, reply) => {
  const mem = process.memoryUsage();
  const summarySize = roughSizeOfObject(realtimeSummary);
  const pendingSize = roughSizeOfObject(pendingQueries);
  const geoCacheSize = roughSizeOfObject(Object.fromEntries(geoCache));

  const clientCount = Object.keys(realtimeSummary).length;
  const totalQueries = Object.values(realtimeSummary).reduce((s, c) => s + c.total, 0);

  // Pending queries analysis
  const now = Date.now();
  const pendingEntries = Object.entries(pendingQueries);
  const pendingCount = pendingEntries.length;
  
  // Sort by oldest first
  const sortedPending = pendingEntries
    .map(([id, data]) => ({ id, ...data, ageMs: now - data.ts }))
    .sort((a, b) => b.ageMs - a.ageMs);
  
  const oldestPending = sortedPending.slice(0, 10); // top 10 oldest
  const pendingByAge = {
    lessThan10s: sortedPending.filter(p => p.ageMs < 10000).length,
    from10sTo30s: sortedPending.filter(p => p.ageMs >= 10000 && p.ageMs < 30000).length,
    from30sTo60s: sortedPending.filter(p => p.ageMs >= 30000 && p.ageMs < 60000).length,
    moreThan60s: sortedPending.filter(p => p.ageMs >= 60000).length
  };

  // Threats aggregation across realtimeSummary (with example domains/IPs)
  const threatAgg = {};
  const threatExamples = {}; // cat -> Set(samples)
  let totalThreatEvents = 0;
  const clientsWithThreats = [];
  for (const [clientIp, s] of Object.entries(realtimeSummary)) {
    const tcounts = s.threatCounts || {};
    const clientTotal = Object.values(tcounts).reduce((a, b) => a + b, 0);

    // collect examples from client level
    for (const [d, cats] of Object.entries(s.domainThreats || {})) {
      for (const c of cats) {
        threatExamples[c] = threatExamples[c] || new Set();
        if (threatExamples[c].size < 10) threatExamples[c].add(d);
      }
    }
    for (const [ip, cats] of Object.entries(s.dstIPThreats || {})) {
      for (const c of cats) {
        threatExamples[c] = threatExamples[c] || new Set();
        if (threatExamples[c].size < 10) threatExamples[c].add(ip);
      }
    }

    if (clientTotal > 0) {
      clientsWithThreats.push({ ip: clientIp, total: clientTotal, threats: tcounts });
      totalThreatEvents += clientTotal;
      for (const [cat, cnt] of Object.entries(tcounts)) {
        threatAgg[cat] = (threatAgg[cat] || 0) + cnt;
      }
    }
  }
  clientsWithThreats.sort((a, b) => b.total - a.total);
  const topClientsByThreat = clientsWithThreats.slice(0, 10);

  // Convert threatAgg to list including examples
  const aggThreatsList = Object.entries(threatAgg)
    .sort((a, b) => b[1] - a[1])
    .map(([category, count]) => ({
      category,
      count,
      percent: totalThreatEvents ? Number(((count / totalThreatEvents) * 100).toFixed(2)) : 0,
      examples: threatExamples[category] ? Array.from(threatExamples[category]).slice(0,10) : []
    }));

  const blockSummary = getBlocklistSummary();
  const domainFeedSummary = getDomainSummary();

  return {
    uptime: {
      seconds: Math.floor(process.uptime()),
      formatted: new Date(process.uptime() * 1000).toISOString().substr(11, 8)
    },
    process: {
      rss: { bytes: mem.rss, formatted: formatBytes(mem.rss) },
      heapTotal: { bytes: mem.heapTotal, formatted: formatBytes(mem.heapTotal) },
      heapUsed: { bytes: mem.heapUsed, formatted: formatBytes(mem.heapUsed) },
      external: { bytes: mem.external, formatted: formatBytes(mem.external) }
    },
    data: {
      clientsTracked: clientCount,
      totalQueriesProcessed: totalQueries,
      pendingQueriesCount: pendingCount,
      geoCacheEntries: geoCache.size
    },
    pending: {
      total: pendingCount,
      byAge: pendingByAge,
      oldestSamples: oldestPending.map(p => ({
        id: p.id,
        srcIP: p.srcIP,
        domain: p.domain,
        ageSec: Math.floor(p.ageMs / 1000)
      }))
    },
    threats: {
      totalEvents: totalThreatEvents,
      byCategory: aggThreatsList,
      clientsWithThreatsCount: clientsWithThreats.length,
      topClients: topClientsByThreat,
      blocklistSummary: blockSummary,
      domainFeedSummary: domainFeedSummary
    },
    estimatedDataSize: {
      realtimeSummary: { bytes: summarySize, formatted: formatBytes(summarySize) },
      pendingQueries: { bytes: pendingSize, formatted: formatBytes(pendingSize) },
      geoCache: { bytes: geoCacheSize, formatted: formatBytes(geoCacheSize) },
      total: { bytes: summarySize + pendingSize + geoCacheSize, formatted: formatBytes(summarySize + pendingSize + geoCacheSize) }
    }
  };
});

// Start Fastify
fastify.listen({ port: API_PORT, host: HOST }, (err, address) => {
  if (err) throw err;
  console.log(`Fastify API running at ${address}`);
});
