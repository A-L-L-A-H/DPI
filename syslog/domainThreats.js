import https from "https";
import {
  DOMAIN_THREAT_FEEDS,
  FETCH_TIMEOUT_MS,
  DOMAIN_FEED_MAX_PAYLOAD_BYTES,
} from "./config.js";

const FEEDS = DOMAIN_THREAT_FEEDS;

let store = {}; // category -> Set(domains)

// Per-domain result cache — cleared on every reload so stale results never escape.
// Simple unbounded Map is fine here: the number of unique queried domains is
// already tracked in realtimeSummary.domainCounts, so the cache grows at the
// same rate and would be invalidated together with the feed reload.
let domainCheckCache = new Map(); // domain -> string[]  (hit categories)

// Memory to hold extra.json manual overrides: domain -> { category, type }
let manualDomainStore = new Map();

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
        if (bytesSeen > DOMAIN_FEED_MAX_PAYLOAD_BYTES) {
          req.destroy();
          reject(
            new Error(
              `payload too large (>${DOMAIN_FEED_MAX_PAYLOAD_BYTES / 1024 / 1024} MB)`,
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
  const allDomains = new Set();
  let totalDeduplicated = 0;

  // 1. Group categories by URL to avoid redundant fetches and memory
  const urlGroups = new Map(); // url -> category[]
  for (const [category, url] of Object.entries(FEEDS)) {
    if (!urlGroups.has(url)) urlGroups.set(url, []);
    urlGroups.get(url).push(category);
  }

  // 2. Fetch and parse each unique URL
  const uniqueSources = [];
  for (const [url, categories] of urlGroups.entries()) {
    try {
      const raw = await fetchText(url);
      const domainsFromUrl = new Set();
      const lines = raw.split(/\r?\n/);

      for (let line of lines) {
        line = line.trim();
        if (!line || line.startsWith("#")) continue;

        const parts = line.split(/\s+/);
        let domain = "";
        if (parts.length >= 2 && (parts[0] === "0.0.0.0" || parts[0] === "127.0.0.1")) {
          domain = parts[1].toLowerCase();
        } else {
          domain = parts[0].toLowerCase();
        }
        if (domain) domainsFromUrl.add(domain);
      }

      uniqueSources.push({
        url,
        categories,
        domains: domainsFromUrl,
        size: domainsFromUrl.size
      });
    } catch (e) {
      console.error(`[domain] failed to fetch ${url}:`, e.message);
      // Fallback: put empty sets for these categories or keep old if available
      for (const cat of categories) {
        newstore[cat] = store[cat] ?? new Set();
      }
    }
  }

  // 3. Sort sources by weight (smallest number of domains first)
  // This ensures specific feeds own the domain before large generic feeds do.
  uniqueSources.sort((a, b) => a.size - b.size);

  // 4. Attribution with cross-source deduplication
  for (const source of uniqueSources) {
    const optimizedSet = new Set();
    for (const domain of source.domains) {
      if (allDomains.has(domain)) {
        totalDeduplicated++;
        continue;
      }
      allDomains.add(domain);
      optimizedSet.add(domain);
    }

    // Shared URL categories Point to the same optimized Set instance
    for (const cat of source.categories) {
      newstore[cat] = optimizedSet;
      console.log(`[domain] loaded ${cat}: ${optimizedSet.size} entries (source total: ${source.size})`);
    }
  }

  if (totalDeduplicated > 0) {
    console.log(`[domain] optimization complete: removed ${totalDeduplicated} cross-category duplicates.`);
  }

  store = newstore;

  // 5. Load Manual Classifications (extra.json)
  try {
    const extraPath = new URL('../extra.json', import.meta.url);
    if (fs.existsSync(extraPath)) {
      const extraRaw = fs.readFileSync(extraPath, 'utf8');
      const extraArr = JSON.parse(extraRaw);

      manualDomainStore.clear();
      for (const item of extraArr) {
        if (item.domain && item.category) {
          manualDomainStore.set(item.domain.toLowerCase(), item);
        }
      }
      console.log(`[domain] loaded ${manualDomainStore.size} manual classifications from extra.json`);
    } else {
      manualDomainStore.clear();
    }
  } catch (e) {
    console.error(`[domain] failed to load extra.json:`, e.message);
  }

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

  const hits = new Set();
  const parts = lower.split(".");

  // Recursive check: www.xvideos2.com -> xvideos2.com -> com (last part ignored)
  for (let i = 0; i < parts.length - 1; i++) {
    const sub = parts.slice(i).join(".");

    // 2. Standard Blocklists Checks
    for (const [category, list] of Object.entries(store)) {
      if (list.has(sub)) hits.add(category);
    }
  }

  const result = Array.from(hits);
  domainCheckCache.set(lower, result);
  return result;
}

export function checkManualOverride(domain) {
  if (!domain) return null;
  const lower = domain.toLowerCase();
  const parts = lower.split(".");
  // Recursive check
  for (let i = 0; i < parts.length; i++) {
    const sub = parts.slice(i).join(".");
    if (manualDomainStore.has(sub)) {
      return manualDomainStore.get(sub); // Returns { domain, category, type }
    }
  }
  return null;
}


export function getDomainSummary() {
  const res = {};
  for (const [cat, list] of Object.entries(store)) {
    res[cat] = { domains: list.size };
  }
  return res;
}
