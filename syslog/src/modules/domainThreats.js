import https from "https";
import fs from "fs";
import path from "path";
import { fileURLToPath } from "url";
import {
  DOMAIN_THREAT_FEEDS,
  FETCH_TIMEOUT_MS,
  DOMAIN_FEED_MAX_PAYLOAD_BYTES,
} from "./config.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));

const FEEDS = DOMAIN_THREAT_FEEDS;

let store = {}; // category -> Set(domains)
let lastReloadAt = null;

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
  
  // Skip heavy feeds if configured (for production with limited memory)
  const skipHeavyFeeds = process.env.SKIP_HEAVY_FEEDS === 'true';
  const heavyFeeds = ['nrd_7d', 'nrd_14d', /*'1hosts_xtra',*/ 'threat_intel']; // '1hosts_xtra' DISABLED

  // 1. Group categories by URL to avoid redundant fetches and memory
  const urlGroups = new Map(); // url -> category[]
  for (const [category, url] of Object.entries(FEEDS)) {
    // Skip heavy feeds if configured
    if (skipHeavyFeeds && heavyFeeds.includes(category)) {
      console.log(`[domain] Skipping heavy feed: ${category}`);
      continue;
    }
    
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

  // 5. Load Manual Threats from extra.json
  try {
    const extraPath = path.join(__dirname, '../../data/extra.json');
    if (fs.existsSync(extraPath)) {
      const extraRaw = fs.readFileSync(extraPath, 'utf8');
      const extraArr = JSON.parse(extraRaw);
      let localCount = 0;

      for (const item of extraArr) {
        // Only process items explicitly marked as Threats
        if (item.domain && item.type === 'Threats') {
          const cat = item.category || 'Manual Blocklist';
          const dom = item.domain.toLowerCase();

          // Initialize set if not exists
          if (!newstore[cat]) {
            newstore[cat] = new Set();
          }
          
          // Add to store
          newstore[cat].add(dom);
          
          // Also add to allDomains to ensure global tracking (optional but consistent)
          allDomains.add(dom);
          
          localCount++;
        }
      }
      if (localCount > 0) {
        console.log(`[domain] loaded ${localCount} manual threats from extra.json`);
      }
    }
  } catch (e) {
    console.error(`[domain] failed to load manual threats from extra.json:`, e.message);
  }

  store = newstore;

  // Invalidate per-domain result cache after any reload
  domainCheckCache.clear();
  console.log("[domain] domain check cache cleared");
  lastReloadAt = new Date().toISOString();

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


export function getDomainSummary() {
  const res = { _meta: { lastReloadAt } };
  for (const [cat, list] of Object.entries(store)) {
    res[cat] = { domains: list.size, url: FEEDS[cat] || null };
  }
  return res;
}

export function getDomainThreatSnapshot() {
  const res = { _meta: { lastReloadAt } };
  for (const [cat, list] of Object.entries(store)) {
    res[cat] = {
      domains: Array.from(list),
      url: FEEDS[cat] || null,
    };
  }
  return res;
}
