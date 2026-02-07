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
