import { Reader } from "@maxmind/geoip2-node";

let countryReader = null;
let cityReader = null;
let asnReader = null;

export const geoCache = new Map();

export async function initMaxMind() {
  try {
    countryReader = await Reader.open("GeoLite2-Country.mmdb");
    cityReader = await Reader.open("GeoLite2-City.mmdb");
    asnReader = await Reader.open("GeoLite2-ASN.mmdb");
    console.log("MaxMind databases loaded successfully (utils)");
  } catch (err) {
    console.error("Failed to load MaxMind databases:", err.message);
  }
}

export function lookupGeo(ip) {
  if (geoCache.has(ip)) return geoCache.get(ip);
  const geo = { country: null, city: null, lat: null, lng: null, timezone: null, continent: null, countryCode: null, asn: null, asnOrg: null };
  try {
    if (countryReader) {
      const cResult = countryReader.country(ip);
      geo.country = cResult.country?.names?.en ?? null;
      geo.countryCode = cResult.country?.isoCode ?? null;
      geo.continent = cResult.continent?.names?.en ?? null;
    }
  } catch {}
  try {
    if (cityReader) {
      const cityResult = cityReader.city(ip);
      geo.city = cityResult.city?.names?.en ?? null;
      geo.lat = cityResult.location?.latitude ?? null;
      geo.lng = cityResult.location?.longitude ?? null;
      geo.timezone = cityResult.location?.timeZone ?? null;
      // fallback country/continent from city if not set
      if (!geo.country) geo.country = cityResult.country?.names?.en ?? null;
      if (!geo.countryCode) geo.countryCode = cityResult.country?.isoCode ?? null;
      if (!geo.continent) geo.continent = cityResult.continent?.names?.en ?? null;
    }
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

// ===== Blocklist / Threat helpers (auto-fetch + cache) =====
import fs from "fs/promises";
import path from "path";
import IPCIDR from "ip-cidr";

import { fileURLToPath } from 'url';
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const BLOCKLIST_DIR = path.join(__dirname, 'blocklists');
const CACHE_DIR = path.join(BLOCKLIST_DIR, 'cache');
const SOURCES_FILE = path.join(BLOCKLIST_DIR, 'sources.json');
export const THREAT_CATEGORIES = ['Malware', 'Phishing', 'Spam', 'Tor']; // reduced default subset (smaller memory)

// per-category structure: { ips: Set, cidrs: Array<string> }
const blocklists = {};
const blocklistMeta = {}; // store lastUpdated and sourceUrls per category
for (const c of THREAT_CATEGORIES) {
  blocklists[c] = { ips: new Set(), cidrs: [] };
  blocklistMeta[c] = { lastUpdated: null, sources: [] };
}

async function ensureCacheDir() {
  try {
    await fs.mkdir(CACHE_DIR, { recursive: true });
  } catch (e) {}
}

async function fetchTextWithTimeout(url, timeoutMs = 15000) {
  const controller = new AbortController();
  const id = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(url, { signal: controller.signal });
    clearTimeout(id);
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const text = await res.text();
    // safety: limit size (~2MB)
    if (text.length > 2 * 1024 * 1024) throw new Error('payload too large');
    return text;
  } finally {
    clearTimeout(id);
  }
}

function parseLinesToCategory(category, text) {
  const lines = text.split(/\r?\n/);
  for (let l of lines) {
    l = l.trim();
    if (!l || l.startsWith('#') || l.startsWith('set ')) continue;
    // ipset lines may contain comments or other tokens; take first token that looks like ip/cidr
    const tok = l.split(/\s+/)[0];
    if (!tok) continue;
    if (tok.includes('/')) {
      blocklists[category].cidrs.push(tok);
    } else {
      // simple ipv4 check
      if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(tok)) blocklists[category].ips.add(tok);
    }
  }
}

async function writeCache(category) {
  const out = {
    ips: Array.from(blocklists[category].ips),
    cidrs: Array.from(new Set(blocklists[category].cidrs)),
    updatedAt: new Date().toISOString(),
    sources: blocklistMeta[category].sources || []
  };
  const tmp = path.join(CACHE_DIR, `${category}.json.tmp`);
  const dest = path.join(CACHE_DIR, `${category}.json`);
  await fs.writeFile(tmp, JSON.stringify(out), 'utf8');
  await fs.rename(tmp, dest);
}

async function readCache(category) {
  try {
    const file = path.join(CACHE_DIR, `${category}.json`);
    const txt = await fs.readFile(file, 'utf8');
    const parsed = JSON.parse(txt);
    blocklists[category].ips = new Set(parsed.ips || []);
    blocklists[category].cidrs = parsed.cidrs || [];
    blocklistMeta[category].lastUpdated = parsed.updatedAt || null;
    blocklistMeta[category].sources = parsed.sources || [];
    return true;
  } catch (e) {
    return false;
  }
}

export async function updateBlocklists() {
  await ensureCacheDir();

  let sources = {};
  try {
    const s = await fs.readFile(SOURCES_FILE, 'utf8');
    sources = JSON.parse(s);
  } catch (e) {
    // no sources.json: use empty sources
    sources = {};
  }

  // For each category, try to fetch each source; if all fails, fallback to cache
  for (const c of THREAT_CATEGORIES) {
    // reset
    blocklists[c].ips.clear();
    blocklists[c].cidrs.length = 0;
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
        console.error(`[blocklist] failed to fetch ${url} for ${c}:`, e.message);
      }
    }

    if (!success) {
      const ok = await readCache(c);
      if (ok) console.log(`[blocklist] used cache for ${c}`);
      else console.log(`[blocklist] no data for ${c}`);
    } else {
      // dedupe cidrs and write cache
      blocklists[c].cidrs = Array.from(new Set(blocklists[c].cidrs));
      blocklistMeta[c].lastUpdated = new Date().toISOString();
      await writeCache(c);
    }
  }
}

export function checkThreat(ip) {
  const hits = [];
  for (const c of THREAT_CATEGORIES) {
    if (blocklists[c].ips.has(ip)) {
      hits.push(c);
      continue;
    }
    for (const cidr of blocklists[c].cidrs) {
      try {
        const cidrObj = new IPCIDR(cidr);
        if (cidrObj.contains(ip)) {
          hits.push(c);
          break;
        }
      } catch (e) {
        // ignore invalid cidr
      }
    }
  }
  return hits;
}

export function getBlocklistSummary() {
  const res = {};
  for (const c of THREAT_CATEGORIES) {
    res[c] = { ips: blocklists[c].ips.size, cidrs: blocklists[c].cidrs.length, lastUpdated: blocklistMeta[c].lastUpdated, sources: blocklistMeta[c].sources };
  }
  return res;
}
