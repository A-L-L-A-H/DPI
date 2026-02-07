import dgram from "dgram";
import Fastify from "fastify";
import { Reader } from "@maxmind/geoip2-node";
import { detectApp, getAsnInfo } from "./fingerprints.js";

const fastify = Fastify({ logger: true });
const API_PORT = 3000;
const HOST = "0.0.0.0";

// Load MaxMind databases
let countryReader, cityReader, asnReader;
try {
  countryReader = await Reader.open("GeoLite2-Country.mmdb");
  cityReader = await Reader.open("GeoLite2-City.mmdb");
  asnReader = await Reader.open("GeoLite2-ASN.mmdb");
  console.log("MaxMind databases loaded successfully");
} catch (err) {
  console.error("Failed to load MaxMind databases:", err.message);
}

// Helper: lookup geo info for an IP (with in-memory cache)
const geoCache = new Map();
function lookupGeo(ip) {
  if (geoCache.has(ip)) return geoCache.get(ip);
  const geo = { country: null, city: null, asn: null, asnOrg: null };
  try {
    if (countryReader) geo.country = countryReader.country(ip).country?.names?.en ?? null;
  } catch {}
  try {
    if (cityReader) geo.city = cityReader.city(ip).city?.names?.en ?? null;
  } catch {}
  try {
    if (asnReader) {
      const asnResult = asnReader.asn(ip);
      geo.asn = asnResult.autonomousSystemNumber ?? null;
      geo.asnOrg = asnResult.autonomousSystemOrganization ?? null;
    }
  } catch {}
  geoCache.set(ip, geo);
  return geo;
}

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
          // recent: newest first, bounded to 20 entries
          recent: [],
          total: 0,
          firstSeen: now,
          lastSeen: now
        };
      }

      const summary = realtimeSummary[srcIP];
      summary.domainCounts[domain] = (summary.domainCounts[domain] || 0) + 1;
      summary.dstIPCounts[dstIP] = (summary.dstIPCounts[dstIP] || 0) + 1;
      summary.domainToDstIP[domain] = dstIP; // keep latest resolved IP
      summary.total += 1;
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
          asnOrg: geo.asnOrg || null
        };
        summary.recent.unshift(recentEntry);
        if (summary.recent.length > 20) summary.recent.length = 20;
      } catch (e) {
        // ignore errors when manipulating recent
      }

      // optional: log ke console
      console.log({
        time: new Date().toISOString(),
        srcIP,
        domain,
        dstIP
      });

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

  // --- Top Domains (with geo from actual dstIP, not dns.lookup) ---
  const allDomains = Object.entries(summary.domainCounts)
    .sort((a, b) => b[1] - a[1]);
  const top10Domains = allDomains.slice(0, 10);
  const topDomainsCountSum = top10Domains.reduce((s, [, c]) => s + c, 0);
  const othersDomainCount = summary.total - topDomainsCountSum;

  let topDomains = top10Domains.map(([domain, count]) => {
    const dstIP = summary.domainToDstIP[domain];
    const geo = dstIP ? lookupGeo(dstIP) : { country: null, city: null, asn: null, asnOrg: null };
    const { app, category } = detectApp(domain);
    const asnInfo = geo.asn ? getAsnInfo(geo.asn) : null;
    return {
      domain,
      count,
      percent: Number(((count / summary.total) * 100).toFixed(2)),
      app,
      category,
      ...geo,
      asnCompany: asnInfo?.company || null,
      asnType: asnInfo?.type || null
    };
  });

  if (othersDomainCount > 0) {
    topDomains.push({
      domain: "others",
      count: othersDomainCount,
      percent: Number(((othersDomainCount / summary.total) * 100).toFixed(2)),
      app: null, category: "Other",
      country: null, city: null, asn: null, asnOrg: null, asnCompany: null, asnType: null
    });
  }

  // --- Top Destination IPs (with geo) ---
  const allDstIPs = Object.entries(summary.dstIPCounts)
    .sort((a, b) => b[1] - a[1]);
  const top10DstIPs = allDstIPs.slice(0, 10);
  const topDstIPsCountSum = top10DstIPs.reduce((s, [, c]) => s + c, 0);
  const othersDstCount = summary.total - topDstIPsCountSum;

  let topDstIPs = top10DstIPs.map(([dstIP, count]) => {
    const geo = lookupGeo(dstIP);
    const asnInfo = geo.asn ? getAsnInfo(geo.asn) : null;
    return {
      dstIP,
      count,
      percent: Number(((count / summary.total) * 100).toFixed(2)),
      ...geo,
      asnCompany: asnInfo?.company || null,
      asnType: asnInfo?.type || null
    };
  });

  if (othersDstCount > 0) {
    topDstIPs.push({
      dstIP: "others",
      count: othersDstCount,
      percent: Number(((othersDstCount / summary.total) * 100).toFixed(2)),
      country: null, city: null, asn: null, asnOrg: null, asnCompany: null, asnType: null
    });
  }

  // --- Aggregasi per Country (pre-aggregated) ---
  const topCountries = Object.entries(summary.countryCounts)
    .sort((a, b) => b[1] - a[1])
    .map(([country, count]) => ({
      country,
      count,
      percent: Number(((count / summary.total) * 100).toFixed(2))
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
        percent: Number(((count / summary.total) * 100).toFixed(2))
      };
    });

  // --- Aggregasi per App (pre-aggregated) ---
  const topApps = Object.entries(summary.appCounts)
    .sort((a, b) => b[1] - a[1])
    .map(([app, count]) => ({
      app: app === "Unknown" ? null : app,
      count,
      percent: Number(((count / summary.total) * 100).toFixed(2))
    }));

  // --- Aggregasi per Category (pre-aggregated) ---
  const topCategories = Object.entries(summary.categoryCounts)
    .sort((a, b) => b[1] - a[1])
    .map(([category, count]) => ({
      category,
      count,
      percent: Number(((count / summary.total) * 100).toFixed(2))
    }));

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
    topASNs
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

// Helper: estimate object size in bytes (rough approximation)
function roughSizeOfObject(obj) {
  const seen = new WeakSet();
  function sizeOf(o) {
    if (o === null || o === undefined) return 0;
    if (typeof o === "boolean") return 4;
    if (typeof o === "number") return 8;
    if (typeof o === "string") return o.length * 2;
    if (typeof o === "object") {
      if (seen.has(o)) return 0;
      seen.add(o);
      let bytes = 0;
      if (Array.isArray(o)) {
        for (const item of o) bytes += sizeOf(item);
      } else if (o instanceof Map) {
        for (const [k, v] of o) bytes += sizeOf(k) + sizeOf(v);
      } else {
        for (const key in o) {
          if (Object.hasOwn(o, key)) bytes += sizeOf(key) + sizeOf(o[key]);
        }
      }
      return bytes;
    }
    return 0;
  }
  return sizeOf(obj);
}

function formatBytes(bytes) {
  if (bytes === 0) return "0 B";
  const k = 1024;
  const sizes = ["B", "KB", "MB", "GB"];
  const i = Math.floor(Math.log(bytes) / Math.log(k));
  return (bytes / Math.pow(k, i)).toFixed(2) + " " + sizes[i];
}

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
