/**
 * appCache.js — Cached wrapper around detectApp() with domain-threat-feed fallback.
 *
 * Why this exists:
 *   detectApp() scans the full fingerprint list on every call. Since the same
 *   domain appears thousands of times across hot-path processing AND every stats
 *   request, we cache results for the lifetime of the process (the function is
 *   pure: same domain → same result).
 *
 *   If the native fingerprint returns no app, we fall back to checkDomain() from
 *   domainThreats.js and map the top threat key to a friendly app/category name.
 *
 * Exports:
 *   detectAppCached(domain)  → { app: string|null, category: string|null }
 *   clearDetectAppCache()    → void  (call after reloading fingerprints/feeds)
 *
 * Dependencies:
 *   fingerprints.js   : detectApp()
 *   domainThreats.js  : checkDomain()
 */

import { detectApp } from "./fingerprints.js";
import { checkDomain } from "./domainThreats.js";

// domain -> { app: string|null, category: string|null }
const _cache = new Map();

/**
 * Clear the detectApp cache.
 * Must be called after reloading fingerprints (loadManualFingerprints) or
 * domain threat feeds (loadDomainThreats) so stale results don't persist.
 */
export function clearDetectAppCache() {
  _cache.clear();
  console.log("[appCache] detectApp cache cleared.");
}

/**
 * Resolve app + category for a domain, with result caching.
 *
 * Resolution order:
 *   1. Cache hit → return immediately
 *   2. detectApp(domain) → if app found, cache + return
 *   3. checkDomain(domain) → map top threat key to friendly app/category names
 *   4. Cache + return (even null results, to avoid repeated misses)
 *
 * @param   {string} domain
 * @returns {{ app: string|null, category: string|null }}
 */
export function detectAppCached(domain) {
  const cached = _cache.get(domain);
  if (cached !== undefined) return cached;

  let result = detectApp(domain);

  // If native fingerprint leaves app as null, try domain threat feeds
  if (!result.app) {
    const threats = checkDomain(domain);
    if (threats && threats.length > 0) {
      const topThreat = threats[0];
      let appName = "Threats (Feed)";
      let catName = "Threats";

      if (topThreat === "adult_content") {
        appName = "Pornography (Feed Match)";
        catName = "Threats";
      } else if (["malware_domain", "c2_botnet", "ransomware"].includes(topThreat)) {
        appName = "Malware (Feed)";
        catName = "Threats";
      } else if (["phishing_domain", "openphish", "scam"].includes(topThreat)) {
        appName = "Phishing/Scam (Feed)";
        catName = "Threats";
      } else if (topThreat === "cryptomining") {
        appName = "Cryptomining (Feed)";
        catName = "Threats";
      } else if (topThreat === "stalkerware") {
        appName = "Spyware (Feed)";
        catName = "Threats";
      } else if (topThreat === "spam_domain") {
        appName = "Spam (Feed)";
        catName = "Threats";
      } else if (["tracking_ads", "easyprivacy", "onehosts_xtra"].includes(topThreat)) {
        appName = "Ads/Tracking (Feed)";
        catName = "Advertising & Analytics";
      }

      result = { app: appName, category: catName };
    }
  }

  _cache.set(domain, result);
  return result;
}
