import https from "https";

const FEEDS = {
  malware_domain: "https://urlhaus.abuse.ch/downloads/text/",
  phishing_domain: "https://phishing.army/download/phishing_army_blocklist.txt",
};

// Fetch timeout and payload size guard — mirrors utils.js fetchTextWithTimeout
const FETCH_TIMEOUT_MS = 15_000;
const MAX_PAYLOAD_BYTES = 4 * 1024 * 1024; // 4 MB

let store = {}; // category -> Set(domains)

// Per-domain result cache — cleared on every reload so stale results never escape.
// Simple unbounded Map is fine here: the number of unique queried domains is
// already tracked in realtimeSummary.domainCounts, so the cache grows at the
// same rate and would be invalidated together with the feed reload.
let domainCheckCache = new Map(); // domain -> string[]  (hit categories)

function fetchText(url) {
  return new Promise((resolve, reject) => {
    const req = https.get(url, (res) => {
      // Follow a single redirect level (some feeds use 301/302)
      if (
        (res.statusCode === 301 || res.statusCode === 302) &&
        res.headers.location
      ) {
        fetchText(res.headers.location).then(resolve).catch(reject);
        res.resume();
        return;
      }

      if (res.statusCode !== 200) {
        res.resume();
        reject(new Error(`HTTP ${res.statusCode}`));
        return;
      }

      let data = "";
      let bytesSeen = 0;

      res.on("data", (chunk) => {
        bytesSeen += Buffer.byteLength(chunk);
        if (bytesSeen > MAX_PAYLOAD_BYTES) {
          req.destroy();
          reject(
            new Error(
              `payload too large (>${MAX_PAYLOAD_BYTES / 1024 / 1024} MB)`,
            ),
          );
          return;
        }
        data += chunk;
      });

      res.on("end", () => resolve(data));
      res.on("error", reject);
    });

    // Hard deadline — abort if the server never finishes
    req.setTimeout(FETCH_TIMEOUT_MS, () => {
      req.destroy();
      reject(new Error(`fetch timeout after ${FETCH_TIMEOUT_MS}ms`));
    });

    req.on("error", reject);
  });
}

export async function loadDomainThreats() {
  const newstore = {};

  for (const [category, url] of Object.entries(FEEDS)) {
    try {
      const raw = await fetchText(url);
      newstore[category] = new Set(
        raw
          .split(/\r?\n/)
          .filter((l) => l && !l.startsWith("#"))
          .map((d) => d.trim().toLowerCase())
          .filter(Boolean),
      );
      console.log(
        `[domain] loaded ${category}: ${newstore[category].size} entries`,
      );
    } catch (e) {
      console.error(
        `[domain] failed to load ${category} from ${url}:`,
        e.message,
      );
      // Keep existing data for this category if available, else empty
      newstore[category] = store[category] ?? new Set();
    }
  }

  store = newstore;

  // Invalidate per-domain result cache after any reload
  domainCheckCache = new Map();
  console.log("[domain] domain check cache cleared");

  return store;
}

export function checkDomain(domain) {
  if (!domain) return [];

  const lower = domain.toLowerCase();

  // Return cached result if available
  if (domainCheckCache.has(lower)) return domainCheckCache.get(lower);

  const hits = [];
  for (const [category, list] of Object.entries(store)) {
    if (list.has(lower)) hits.push(category);
  }

  domainCheckCache.set(lower, hits);
  return hits;
}

export function getDomainSummary() {
  const res = {};
  for (const [cat, list] of Object.entries(store)) {
    res[cat] = { domains: list.size };
  }
  return res;
}
