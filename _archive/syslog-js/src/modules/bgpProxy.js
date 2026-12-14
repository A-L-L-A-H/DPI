/**
 * bgpProxy.js — proxies /api/bgp/* from the syslog dashboard to the bgp-rtbh
 * API, so the two dashboards can live on one page without CORS problems.
 * The BGP service's own Basic Auth is preserved by forwarding the client's
 * Authorization header and the upstream 401 challenge.
 */

// Maps a dashboard path to the upstream BGP API URL, or null when the path
// is not a /api/bgp route (fail closed — never proxy anything else).
export function buildBgpTarget(baseUrl, path) {
  if (typeof path !== "string" || !path.startsWith("/api/bgp/")) return null;
  const rest = path.slice("/api/bgp".length);
  if (rest.includes("..") || rest.includes("\\")) return null;
  const base = String(baseUrl || "").replace(/\/+$/, "");
  return `${base}/api${rest}`;
}

export function registerBgpProxy(fastify, baseUrl) {
  fastify.all("/api/bgp/*", async (request, reply) => {
    const target = buildBgpTarget(baseUrl, request.url);
    if (!target) return reply.code(404).send({ error: "not a bgp proxy path" });
    try {
      const upstream = await fetch(target, {
        method: request.method,
        headers: {
          ...(request.headers.authorization
            ? { authorization: request.headers.authorization }
            : {}),
          ...(request.body && request.headers["content-type"]
            ? { "content-type": request.headers["content-type"] }
            : {}),
        },
        ...(request.body && request.method !== "GET" && request.method !== "HEAD"
          ? { body: typeof request.body === "string" ? request.body : JSON.stringify(request.body) }
          : {}),
      });
      reply.code(upstream.status);
      const challenge = upstream.headers.get("www-authenticate");
      if (challenge) reply.header("www-authenticate", challenge);
      reply.header("content-type", upstream.headers.get("content-type") || "application/json");
      reply.send(await upstream.text());
    } catch (err) {
      reply.code(502).send({ error: `bgp upstream unreachable: ${err.message}` });
    }
  });
}
