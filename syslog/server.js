import dgram from "dgram";
import Fastify from "fastify";
import { Reader } from "@maxmind/geoip2-node";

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
  // srcIP -> { domainCounts, dstIPCounts, domainToDstIP, countryCounts, asnCounts, total, firstSeen, lastSeen }
};

server.on("message", (msg) => {
  const log = msg.toString().trim();

  // --- query ---
  const queryMatch = log.match(/query from ([\d.]+): #(\d+) ([\w\.-]+)\. A/);
  if (queryMatch) {
    const srcIP = queryMatch[1];
    const id = queryMatch[2];
    const domain = queryMatch[3];
    pendingQueries[id] = { srcIP, domain };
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
    return {
      domain,
      count,
      percent: Number(((count / summary.total) * 100).toFixed(2)),
      ...geo
    };
  });

  if (othersDomainCount > 0) {
    topDomains.push({
      domain: "others",
      count: othersDomainCount,
      percent: Number(((othersDomainCount / summary.total) * 100).toFixed(2)),
      country: null, city: null, asn: null, asnOrg: null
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
    return {
      dstIP,
      count,
      percent: Number(((count / summary.total) * 100).toFixed(2)),
      ...geo
    };
  });

  if (othersDstCount > 0) {
    topDstIPs.push({
      dstIP: "others",
      count: othersDstCount,
      percent: Number(((othersDstCount / summary.total) * 100).toFixed(2)),
      country: null, city: null, asn: null, asnOrg: null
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
      return {
        asn: asn === "Unknown" ? null : Number(asn),
        asnOrg: asnOrg === "Unknown" ? null : asnOrg,
        count,
        percent: Number(((count / summary.total) * 100).toFixed(2))
      };
    });

  return {
    ip,
    totalQueries: summary.total,
    firstSeen: summary.firstSeen,
    lastSeen: summary.lastSeen,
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

// Start Fastify
fastify.listen({ port: API_PORT, host: HOST }, (err, address) => {
  if (err) throw err;
  console.log(`Fastify API running at ${address}`);
});
