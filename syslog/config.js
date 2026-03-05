/**
 * config.js — Centralized configuration for the DNS Syslog DPI system.
 *
 * All tuneable constants from server.js, utils.js, and domainThreats.js
 * are declared here so they can be adjusted from a single place.
 */

import path from "path";
import { fileURLToPath } from "url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));

// ── HTTP / API Server ─────────────────────────────────────────────────────────

/** TCP port Fastify listens on for the REST API. */
export const API_PORT = 3000;

/** Host/interface Fastify binds to. Use "0.0.0.0" to accept all interfaces. */
export const API_HOST = "0.0.0.0";

// ── UDP / Syslog Listener ─────────────────────────────────────────────────────

/** UDP port the syslog listener binds to (standard syslog port = 514). */
export const UDP_PORT = 514;

// ── File Paths ────────────────────────────────────────────────────────────────

/** JSON file storing sender-host metadata (hostname, description, permit …). */
export const SENDER_HOSTS_FILE = path.join(__dirname, "senderHosts.json");

/** JSON file storing domains to ignore when parsing syslog messages. */
export const IGNORED_DOMAINS_FILE = path.join(__dirname, "ignoredDomains.json");

/** MaxMind GeoLite2 database files (must reside in the same directory). */
export const MAXMIND_COUNTRY_DB = "GeoLite2-Country.mmdb";
export const MAXMIND_CITY_DB = "GeoLite2-City.mmdb";
export const MAXMIND_ASN_DB = "GeoLite2-ASN.mmdb";

/** Root directory for blocklist data. */
export const BLOCKLIST_DIR = path.join(__dirname, "blocklists");

/** Sub-directory where per-category JSON cache files are stored. */
export const BLOCKLIST_CACHE_DIR = path.join(BLOCKLIST_DIR, "cache");

/** JSON file listing blocklist source URLs keyed by threat category. */
export const BLOCKLIST_SOURCES_FILE = path.join(BLOCKLIST_DIR, "sources.json");

/** Path to the static HTML file for the sender management page. */
export const SENDERS_PAGE_HTML = path.join(__dirname, "public", "senders.html");

// ── Threat Categories & Domain Feed URLs ──────────────────────────────────────

/**
 * Ordered list of IP-based threat categories handled by the blocklist engine.
 * The same names are used as keys in blocklist files, cache files, and API responses.
 */
export const THREAT_CATEGORIES = ["Malware", "Phishing", "Spam", "Tor"];

/**
 * Remote feeds for domain-based threat detection (used by domainThreats.js).
 * Key = internal category name, value = URL to a plain-text domain list.
 */
export const DOMAIN_THREAT_FEEDS = {
  malware_domain: "https://urlhaus.abuse.ch/downloads/text/",
  phishing_domain: "https://phishing.army/download/phishing_army_blocklist.txt",
};

// ── HTTP Fetch Settings ───────────────────────────────────────────────────────

/** Maximum time (ms) to wait for a remote feed/blocklist response. */
export const FETCH_TIMEOUT_MS = 15_000; // 15 seconds

/**
 * Maximum allowed response body size when fetching IP blocklists.
 * Requests exceeding this limit are rejected to prevent memory exhaustion.
 */
export const BLOCKLIST_MAX_PAYLOAD_BYTES = 2 * 1024 * 1024; // 2 MB

/**
 * Maximum allowed response body size when fetching domain threat feeds.
 * Domain feeds tend to be larger than IP blocklists.
 */
export const DOMAIN_FEED_MAX_PAYLOAD_BYTES = 4 * 1024 * 1024; // 4 MB

// ── In-Memory Cache Sizes & Eviction ─────────────────────────────────────────

/** Maximum number of geo-lookup results kept in the LRU geo cache. */
export const GEO_CACHE_MAX_SIZE = 50_000;

/**
 * Number of oldest entries evicted from the geo cache in a single pass
 * when the cache reaches GEO_CACHE_MAX_SIZE (≈ 10 % of capacity).
 */
export const GEO_CACHE_EVICT_COUNT = Math.floor(GEO_CACHE_MAX_SIZE * 0.1);

/** Maximum number of per-IP threat-check results kept in the threat cache. */
export const THREAT_CACHE_MAX_SIZE = 100_000;

/**
 * Number of oldest entries evicted from the threat cache in a single pass
 * when the cache reaches THREAT_CACHE_MAX_SIZE (≈ 10 % of capacity).
 */
export const THREAT_CACHE_EVICT_COUNT = Math.floor(THREAT_CACHE_MAX_SIZE * 0.1);

/**
 * How long (ms) the pre-computed data-size estimates (realtimeSummary,
 * pendingQueries, geoCache) are considered valid before being recalculated.
 */
export const SIZE_CACHE_TTL_MS = 15 * 1000; // 15 seconds

// ── TTLs ──────────────────────────────────────────────────────────────────────

/**
 * How long (ms) a pending DNS query entry is kept while waiting for the
 * corresponding "done query" log line before being discarded.
 */
export const PENDING_TTL_MS = 60 * 1000; // 60 seconds

/**
 * How long (ms) a sender or srcIP summary entry can remain without receiving
 * new traffic before it is considered stale and removed from memory.
 */
export const SUMMARY_STALE_TTL_MS = 24 * 60 * 60 * 1000; // 24 hours

// ── Periodic Interval Schedule ────────────────────────────────────────────────

/** How often (ms) the stale-pending-query cleanup job runs. */
export const PENDING_CLEANUP_INTERVAL_MS = 30 * 1000; // 30 seconds

/** How often (ms) the stale sender/srcIP summary cleanup job runs. */
export const SUMMARY_CLEANUP_INTERVAL_MS = 10 * 60 * 1000; // 10 minutes

/** How often (ms) old time-series buckets are pruned from all rolling arrays. */
export const TIMESERIES_PRUNE_INTERVAL_MS = 60 * 1000; // 1 minute

/** How often (ms) the IP-based blocklists are re-fetched from remote sources. */
export const BLOCKLIST_REFRESH_INTERVAL_MS = 6 * 3600 * 1000; // 6 hours

/** How often (ms) the domain threat feeds are re-fetched from remote sources. */
export const DOMAIN_THREAT_REFRESH_INTERVAL_MS = 6 * 3600 * 1000; // 6 hours

// ── Time-Series Retention Windows ─────────────────────────────────────────────

/**
 * Per-minute bucket retention window.
 * Entries older than this are removed during the prune pass.
 */
export const TIMESERIES_MINUTE_RETENTION_MS = 60 * 60 * 1000; // 1 hour

/**
 * Per-hour bucket retention window.
 * Entries older than this are removed during the prune pass.
 */
export const TIMESERIES_HOUR_RETENTION_MS = 24 * 60 * 60 * 1000; // 24 hours

// ── Application Defaults ──────────────────────────────────────────────────────

/**
 * Domain suffixes that are silently ignored when no ignoredDomains.json file
 * exists yet.  The file is created on first startup using these values.
 */
export const DEFAULT_IGNORED_DOMAINS = ["root-servers.net", "pool.ntp.org"];
