import dgram from "dgram";
import Fastify from "fastify";

const fastify = Fastify({ logger: true });
const API_PORT = 3000;
const HOST = "0.0.0.0";
// ====== UDP Listener ======
const server = dgram.createSocket("udp4");

// Pending queries untuk matching query → done query
const pendingQueries = {};

// Realtime summary per srcIP
const realtimeSummary = {
  // srcIP -> { domainCounts: {}, dstIPCounts: {}, total: 0 }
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
      if (!realtimeSummary[srcIP]) {
        realtimeSummary[srcIP] = { domainCounts: {}, dstIPCounts: {}, total: 0 };
      }

      const summary = realtimeSummary[srcIP];
      summary.domainCounts[domain] = (summary.domainCounts[domain] || 0) + 1;
      summary.dstIPCounts[dstIP] = (summary.dstIPCounts[dstIP] || 0) + 1;
      summary.total += 1;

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

  // Sort top domains
  const topDomains = Object.entries(summary.domainCounts)
    .sort((a, b) => b[1] - a[1])
    .map(([domain, count]) => ({
      domain,
      count,
      percent: Number(((count / summary.total) * 100).toFixed(2))
    }))
    .slice(0, 10);
  
  // Add 'others' bucket so reported percents sum closer to 100%
  const topDomainsCountSum = topDomains.reduce((s, it) => s + it.count, 0);
  const othersDomainCount = summary.total - topDomainsCountSum;
  if (othersDomainCount > 0) {
    topDomains.push({
      domain: "others",
      count: othersDomainCount,
      percent: Number(((othersDomainCount / summary.total) * 100).toFixed(2))
    });
  }

  // Add percentOfTop (normalize over the displayed slices, including 'others')
  const topDomainsDisplayedSum = topDomains.reduce((s, it) => s + it.count, 0) || 1;
  topDomains = topDomains.map((it) => ({
    ...it,
    percentOfTop: Number(((it.count / topDomainsDisplayedSum) * 100).toFixed(2))
  }));

  // Sort top dstIPs
  const topDstIPs = Object.entries(summary.dstIPCounts)
    .sort((a, b) => b[1] - a[1])
    .map(([dstIP, count]) => ({
      dstIP,
      count,
      percent: Number(((count / summary.total) * 100).toFixed(2))
    }))
    .slice(0, 10);
  
  // Add 'others' bucket so reported percents sum closer to 100%
  const topDstIPsCountSum = topDstIPs.reduce((s, it) => s + it.count, 0);
  const othersDstCount = summary.total - topDstIPsCountSum;
  if (othersDstCount > 0) {
    topDstIPs.push({
      dstIP: "others",
      count: othersDstCount,
      percent: Number(((othersDstCount / summary.total) * 100).toFixed(2))
    });
  }

  // Add percentOfTop for dstIPs
  const topDstIPsDisplayedSum = topDstIPs.reduce((s, it) => s + it.count, 0) || 1;
  topDstIPs = topDstIPs.map((it) => ({
    ...it,
    percentOfTop: Number(((it.count / topDstIPsDisplayedSum) * 100).toFixed(2))
  }));

  return {
    ip,
    totalQueries: summary.total,
    topDomains,
    topDstIPs
  };
});

// Start Fastify
fastify.listen({ port: API_PORT, host: HOST }, (err, address) => {
  if (err) throw err;
  console.log(`Fastify API running at ${address}`);
});
