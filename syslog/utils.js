import { Reader } from "@maxmind/geoip2-node";
import {
  MAXMIND_COUNTRY_DB,
  MAXMIND_CITY_DB,
  MAXMIND_ASN_DB,
  GEO_CACHE_MAX_SIZE,
  GEO_CACHE_EVICT_COUNT,
  THREAT_CACHE_MAX_SIZE,
  THREAT_CACHE_EVICT_COUNT,
  THREAT_CATEGORIES,
  BLOCKLIST_CACHE_DIR,
  BLOCKLIST_SOURCES_FILE,
  FETCH_TIMEOUT_MS,
  BLOCKLIST_MAX_PAYLOAD_BYTES,
} from "./config.js";

let countryReader = null;
let cityReader = null;
let asnReader = null;

// ── GeoCache with LRU-style eviction ──────────────────────────────────────────
// Map preserves insertion order; we evict the oldest entries when the cap is hit.

export const geoCache = new Map();

export async function initMaxMind() {
  try {
    countryReader = await Reader.open(MAXMIND_COUNTRY_DB);
    cityReader = await Reader.open(MAXMIND_CITY_DB);
    asnReader = await Reader.open(MAXMIND_ASN_DB);
    console.log("MaxMind databases loaded successfully (utils)");
  } catch (err) {
    console.error("Failed to load MaxMind databases:", err.message);
  }
}

export function lookupGeo(ip) {
  if (geoCache.has(ip)) return geoCache.get(ip);

  const geo = {
    country: null,
    city: null,
    lat: null,
    lng: null,
    timezone: null,
    continent: null,
    countryCode: null,
    asn: null,
    asnOrg: null,
  };

  try {
    if (countryReader) {
      const cResult = countryReader.country(ip);
      geo.country = cResult.country?.names?.en ?? null;
      geo.countryCode = cResult.country?.isoCode ?? null;
      geo.continent = cResult.continent?.names?.en ?? null;
    }
  } catch { }

  try {
    if (cityReader) {
      const cityResult = cityReader.city(ip);
      geo.city = cityResult.city?.names?.en ?? null;
      geo.lat = cityResult.location?.latitude ?? null;
      geo.lng = cityResult.location?.longitude ?? null;
      geo.timezone = cityResult.location?.timeZone ?? null;
      if (!geo.country) geo.country = cityResult.country?.names?.en ?? null;
      if (!geo.countryCode)
        geo.countryCode = cityResult.country?.isoCode ?? null;
      if (!geo.continent)
        geo.continent = cityResult.continent?.names?.en ?? null;
    }
  } catch { }

  try {
    if (asnReader) {
      const asnResult = asnReader.asn(ip);
      geo.asn = asnResult.autonomousSystemNumber ?? null;
      geo.asnOrg = asnResult.autonomousSystemOrganization ?? null;
    }
  } catch { }

  // Evict oldest entries before inserting a new one
  if (geoCache.size >= GEO_CACHE_MAX_SIZE) {
    let evicted = 0;
    for (const key of geoCache.keys()) {
      geoCache.delete(key);
      if (++evicted >= GEO_CACHE_EVICT_COUNT) break;
    }
  }

  geoCache.set(ip, geo);
  return geo;
}

// ── roughSizeOfObject — now handles Set in addition to Map/Array/Object ───────
export function roughSizeOfObject(obj) {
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
      } else if (o instanceof Set) {
        // Fixed: Set was previously falling through to plain-object branch
        // which yields 0 because Set has no own enumerable string keys.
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

export function formatBytes(bytes) {
  if (bytes === 0) return "0 B";
  const k = 1024;
  const sizes = ["B", "KB", "MB", "GB"];
  const i = Math.floor(Math.log(bytes) / Math.log(k));
  return (bytes / Math.pow(k, i)).toFixed(2) + " " + sizes[i];
}

// ── Blocklist / Threat helpers ────────────────────────────────────────────────
import fs from "fs/promises";
import path from "path";
import IPCIDR from "ip-cidr";

// Per-category runtime structure:
//   ips:           Set<string>   — exact IP matches (O(1) lookup)
//   cidrs:         string[]      — raw CIDR strings (kept for cache serialisation)
//   compiledCidrs: IPCIDR[]      — pre-compiled objects (no allocation at query time)
const blocklists = {};
const blocklistMeta = {};
for (const c of THREAT_CATEGORIES) {
  blocklists[c] = { ips: new Set(), cidrs: [], compiledCidrs: [] };
  blocklistMeta[c] = { lastUpdated: null, sources: [] };
}

// Per-IP threat result cache — cleared whenever blocklists are reloaded so
// stale results never escape.  Bounded to 100 k entries with the same LRU
// eviction strategy used by geoCache.

const threatCheckCache = new Map(); // ip -> string[]

function clearThreatCache() {
  threatCheckCache.clear();
}

// Compile raw CIDR strings into IPCIDR objects once per reload.
// Invalid CIDRs are silently skipped (same behaviour as the old inline try/catch).
function compileBlocklistCidrs(category) {
  const compiled = [];
  for (const cidr of blocklists[category].cidrs) {
    try {
      const obj = new IPCIDR(cidr);
      if (obj.isValid()) compiled.push(obj);
    } catch {
      // skip invalid entries
    }
  }
  blocklists[category].compiledCidrs = compiled;
}

async function ensureCacheDir() {
  try {
    await fs.mkdir(BLOCKLIST_CACHE_DIR, { recursive: true });
  } catch { }
}

async function fetchTextWithTimeout(url, timeoutMs = FETCH_TIMEOUT_MS) {
  const controller = new AbortController();
  const id = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(url, { signal: controller.signal });
    clearTimeout(id);
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const text = await res.text();
    if (text.length > BLOCKLIST_MAX_PAYLOAD_BYTES)
      throw new Error("payload too large");
    return text;
  } finally {
    clearTimeout(id);
  }
}

function parseLinesToCategory(category, text) {
  const lines = text.split(/\r?\n/);
  for (let l of lines) {
    l = l.trim();
    if (!l || l.startsWith("#") || l.startsWith("set ")) continue;
    const tok = l.split(/\s+/)[0];
    if (!tok) continue;
    if (tok.includes("/")) {
      blocklists[category].cidrs.push(tok);
    } else {
      if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(tok))
        blocklists[category].ips.add(tok);
    }
  }
}

async function writeCache(category) {
  const out = {
    ips: Array.from(blocklists[category].ips),
    cidrs: Array.from(new Set(blocklists[category].cidrs)),
    updatedAt: new Date().toISOString(),
    sources: blocklistMeta[category].sources || [],
  };
  const tmp = path.join(BLOCKLIST_CACHE_DIR, `${category}.json.tmp`);
  const dest = path.join(BLOCKLIST_CACHE_DIR, `${category}.json`);
  await fs.writeFile(tmp, JSON.stringify(out), "utf8");
  await fs.rename(tmp, dest);
}

async function readCache(category) {
  try {
    const file = path.join(BLOCKLIST_CACHE_DIR, `${category}.json`);
    const txt = await fs.readFile(file, "utf8");
    const parsed = JSON.parse(txt);
    blocklists[category].ips = new Set(parsed.ips || []);
    blocklists[category].cidrs = parsed.cidrs || [];
    blocklistMeta[category].lastUpdated = parsed.updatedAt || null;
    blocklistMeta[category].sources = parsed.sources || [];
    // Pre-compile CIDRs loaded from disk
    compileBlocklistCidrs(category);
    return true;
  } catch {
    return false;
  }
}

export async function updateBlocklists() {
  await ensureCacheDir();

  let sources = {};
  try {
    const s = await fs.readFile(BLOCKLIST_SOURCES_FILE, "utf8");
    sources = JSON.parse(s);
  } catch {
    sources = {};
  }

  for (const c of THREAT_CATEGORIES) {
    // Reset runtime data for this category
    blocklists[c].ips.clear();
    blocklists[c].cidrs.length = 0;
    blocklists[c].compiledCidrs.length = 0;
    blocklistMeta[c].sources = sources[c] || [];
    const urls = sources[c] || [];

    let success = false;
    for (const url of urls) {
      try {
        const txt = await fetchTextWithTimeout(url);
        parseLinesToCategory(c, txt);
        success = true;
        console.log(`[blocklist] fetched ${url} for ${c}`);
      } catch (e) {
        console.error(
          `[blocklist] failed to fetch ${url} for ${c}:`,
          e.message,
        );
      }
    }

    if (!success) {
      const ok = await readCache(c); // readCache already calls compileBlocklistCidrs
      if (ok) console.log(`[blocklist] used cache for ${c}`);
      else console.log(`[blocklist] no data for ${c}`);
    } else {
      // Dedupe raw strings, compile, then persist
      blocklists[c].cidrs = Array.from(new Set(blocklists[c].cidrs));
      compileBlocklistCidrs(c);
      blocklistMeta[c].lastUpdated = new Date().toISOString();
      await writeCache(c);
    }
  }

  // Final validation and deduplication across categories
  validateBlocklists();

  // Invalidate per-IP threat cache after any blocklist update
  clearThreatCache();
  console.log("[blocklist] threat result cache cleared");
}

/**
 * Validates and optimizes blocklists by removing cross-category duplicates
 * and redundant IPs (those already covered by CIDRs).
 */
export function validateBlocklists() {
  const allIps = new Map(); // ip -> category
  let totalDeduplicated = 0;
  let totalRedundant = 0;

  for (const c of THREAT_CATEGORIES) {
    const list = blocklists[c];

    // 1. Cross-category Deduplication
    for (const ip of list.ips) {
      if (allIps.has(ip)) {
        const otherCat = allIps.get(ip);
        if (otherCat !== c) {
          // console.log(`[blocklist] info: IP ${ip} removed from ${c} (already in ${otherCat})`);
          list.ips.delete(ip);
          totalDeduplicated++;
        }
      } else {
        allIps.set(ip, c);
      }
    }

    // 2. IP-in-CIDR Redundancy Check
    // We check if an IP in category A is covered by a CIDR in category A
    for (const ip of list.ips) {
      for (const cidrObj of list.compiledCidrs) {
        if (cidrObj.contains(ip)) {
          // console.log(`[blocklist] info: IP ${ip} removed from ${c} (redundant, covered by ${cidrObj.toDisplayString()})`);
          list.ips.delete(ip);
          totalRedundant++;
          break;
        }
      }
    }
  }

  if (totalDeduplicated > 0 || totalRedundant > 0) {
    console.log(`[blocklist] optimization complete: removed ${totalDeduplicated} duplicates and ${totalRedundant} redundant IPs.`);
  }
}

// checkThreat — O(1) for IPs already in cache, otherwise:
//   O(1) for exact-IP match, O(compiledCidrs) for CIDR scan.
// compiledCidrs are pre-built IPCIDR objects so there is zero allocation
// per call beyond the cache Map operations.
export function checkThreat(ip) {
  if (threatCheckCache.has(ip)) return threatCheckCache.get(ip);

  const hits = [];
  for (const c of THREAT_CATEGORIES) {
    if (blocklists[c].ips.has(ip)) {
      hits.push(c);
      continue; // no need to check CIDRs if exact match found
    }
    for (const cidrObj of blocklists[c].compiledCidrs) {
      if (cidrObj.contains(ip)) {
        hits.push(c);
        break;
      }
    }
  }

  // Store in cache with LRU eviction
  if (threatCheckCache.size >= THREAT_CACHE_MAX_SIZE) {
    let evicted = 0;
    for (const key of threatCheckCache.keys()) {
      threatCheckCache.delete(key);
      if (++evicted >= THREAT_CACHE_EVICT_COUNT) break;
    }
  }
  threatCheckCache.set(ip, hits);

  return hits;
}

export function getBlocklistSummary() {
  const res = {};
  for (const c of THREAT_CATEGORIES) {
    res[c] = {
      ips: blocklists[c].ips.size,
      cidrs: blocklists[c].cidrs.length,
      compiledCidrs: blocklists[c].compiledCidrs.length,
      lastUpdated: blocklistMeta[c].lastUpdated,
      sources: blocklistMeta[c].sources,
    };
  }
  return res;
}

export function getBlocklistsSnapshot() {
  const res = {};
  for (const c of THREAT_CATEGORIES) {
    res[c] = {
      ips: Array.from(blocklists[c].ips),
      cidrs: Array.from(blocklists[c].cidrs),
      lastUpdated: blocklistMeta[c].lastUpdated,
      sources: Array.from(blocklistMeta[c].sources || []),
    };
  }
  return res;
}
