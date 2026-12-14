/**
 * config.js — Centralized configuration for the DNS Syslog DPI system.
 */

import path from "path";
import { fileURLToPath } from "url";
import dotenv from "dotenv";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.join(__dirname, '../..');

// Load environment variables from .env
dotenv.config({ path: path.join(rootDir, ".env") });

// ── Redis Configuration ───────────────────────────────────────────────────────
export const REDIS_URL = process.env.REDIS_URL || "redis://localhost:6379";
export const REDIS_ENABLED = !!process.env.REDIS_URL;

// ── ClickHouse Configuration ──────────────────────────────────────────────────
export const CLICKHOUSE_URL =
  process.env.CLICKHOUSE_URL || "http://localhost:8123";
export const CLICKHOUSE_USER = process.env.CLICKHOUSE_USER || "default";
export const CLICKHOUSE_PASSWORD = process.env.CLICKHOUSE_PASSWORD || "";
export const CLICKHOUSE_DATABASE = process.env.CLICKHOUSE_DATABASE || "default";

// ── HTTP / API Server ─────────────────────────────────────────────────────────
export const API_PORT = 3000;
export const API_HOST = "0.0.0.0";

// ── BGP RTBH API (proxied under /api/bgp/* for the unified dashboard) ───────
export const BGP_API_URL = process.env.BGP_API_URL || "http://localhost:8082";

// ── UDP / Syslog Listener ─────────────────────────────────────────────────────
export const UDP_PORT = 514;

// ── File Paths ────────────────────────────────────────────────────────────────
export const DATA_DIR = process.env.DATA_DIR || path.join(rootDir, "data");
export const SENDER_HOSTS_FILE = path.join(DATA_DIR, "senderHosts.json");
export const IGNORED_DOMAINS_FILE = path.join(DATA_DIR, "ignoredDomains.json");

export const MAXMIND_COUNTRY_DB = "src/database/GeoLite2-Country.mmdb";
export const MAXMIND_CITY_DB = "src/database/GeoLite2-City.mmdb";
export const MAXMIND_ASN_DB = "src/database/GeoLite2-ASN.mmdb";

export const BLOCKLIST_DIR = path.join(rootDir, "blocklists");
export const BLOCKLIST_CACHE_DIR = path.join(BLOCKLIST_DIR, "cache");
export const BLOCKLIST_SOURCES_FILE = path.join(BLOCKLIST_DIR, "sources.json");
export const INDEX_PAGE_HTML = path.join(rootDir, "public", "index.html");

// ── Threat Categories & Domain Feed URLs ──────────────────────────────────────

export const THREAT_CATEGORIES = ["Malware", "Phishing", "Spam", "Tor"];

/**
 * Update Hasil Browsing:
 * - Ransomware: Diubah dari allowlist ke ransomware.txt (Blocklist).
 * - Ukuran: Beberapa feed (Hagezi/StevenBlack) melebihi 10MB.
 */
export const DOMAIN_THREAT_FEEDS = {
  // ── Threat Intelligence (Malware, Phishing, Scam, Spam, Crypto) ─────────────
  // Hagezi TIF is highly recommended and combines multiple specific threats
  threat_intel:
    "https://gitlab.com/hagezi/mirror/-/raw/main/dns-blocklists/wildcard/tif.txt",

  // ── Specific Content Categories ────────────────────────────────────────────
  adult_content:
    "https://gitlab.com/hagezi/mirror/-/raw/main/dns-blocklists/wildcard/nsfw-onlydomains.txt",
  gambling:
    "https://gitlab.com/hagezi/mirror/-/raw/main/dns-blocklists/wildcard/gambling-onlydomains.txt",
  piracy:
    "https://gitlab.com/hagezi/mirror/-/raw/main/dns-blocklists/wildcard/anti.piracy-onlydomains.txt",

  // ── Infrastructure & Security ──────────────────────────────────────────────
  badware_hoster:
    "https://gitlab.com/hagezi/mirror/-/raw/main/dns-blocklists/wildcard/hoster-onlydomains.txt",
  proxy_bypass:
    "https://gitlab.com/hagezi/mirror/-/raw/main/dns-blocklists/wildcard/doh-vpn-proxy-bypass-onlydomains.txt",
  url_shortener:
    "https://gitlab.com/hagezi/mirror/-/raw/main/dns-blocklists/wildcard/urlshortener-onlydomains.txt",

  // ── Advanced Threats ───────────────────────────────────────────────────────
  fake_scam:
    "https://gitlab.com/hagezi/mirror/-/raw/main/dns-blocklists/wildcard/fake-onlydomains.txt",
  popup_ads:
    "https://gitlab.com/hagezi/mirror/-/raw/main/dns-blocklists/wildcard/popupads-onlydomains.txt",

  // ── Newly Registered Domains (NRD) ─────────────────────────────────────────
  nrd_7d: "https://cebeerre.github.io/dnsblocklists/NRD/nrd7_asterisk.txt",
  nrd_14d: "https://cebeerre.github.io/dnsblocklists/NRD/nrd14-8_asterisk.txt",

  // ── High Volume Ads & Tracking ─────────────────────────────────────────────
  // "1hosts_xtra": "https://badmojr.github.io/1Hosts/Lite/domains.txt", // DISABLED: too sensitive/noisy

  // ── Legacy/Additional Malware Sources ──────────────────────────────────────
  malware_abuse_ch: "https://urlhaus.abuse.ch/downloads/text/",
  c2_threatfox: "https://threatfox.abuse.ch/downloads/hostfile.txt",
};

// ── HTTP Fetch Settings ───────────────────────────────────────────────────────

export const FETCH_TIMEOUT_MS = 60_000; // Dinaikkan ke 60s agar API tidak cepat timeout

export const BLOCKLIST_MAX_PAYLOAD_BYTES = 5 * 1024 * 1024; // 5 MB untuk IP Blocklist

/**
 * PERBAIKAN: Dinaikkan ke 100MB.
 * Alasannya: Feed 'nrd_7d' dan list besar lainnya saat ini melebihi 25MB.
 */
export const DOMAIN_FEED_MAX_PAYLOAD_BYTES = 100 * 1024 * 1024;

// ── In-Memory Cache Sizes & Eviction ─────────────────────────────────────────

export const GEO_CACHE_MAX_SIZE = 50_000;
export const GEO_CACHE_EVICT_COUNT = Math.floor(GEO_CACHE_MAX_SIZE * 0.1);

export const THREAT_CACHE_MAX_SIZE = 100_000;
export const THREAT_CACHE_EVICT_COUNT = Math.floor(THREAT_CACHE_MAX_SIZE * 0.1);

export const SIZE_CACHE_TTL_MS = 15 * 1000;

// ── TTLs ──────────────────────────────────────────────────────────────────────

export const PENDING_TTL_MS = 10 * 1000;
export const SUMMARY_STALE_TTL_MS = 24 * 60 * 60 * 1000;

// ── Periodic Interval Schedule ────────────────────────────────────────────────

export const PENDING_CLEANUP_INTERVAL_MS = 30 * 1000;
export const SUMMARY_CLEANUP_INTERVAL_MS = 10 * 60 * 1000;
export const TIMESERIES_PRUNE_INTERVAL_MS = 60 * 1000;
export const BLOCKLIST_REFRESH_INTERVAL_MS = 12 * 3600 * 1000; // Diperpanjang ke 12 jam (efisiensi bandwith)
export const DOMAIN_THREAT_REFRESH_INTERVAL_MS = 12 * 3600 * 1000;

// ── Time-Series Retention Windows ─────────────────────────────────────────────

export const TIMESERIES_MINUTE_RETENTION_MS = 60 * 60 * 1000;
export const TIMESERIES_HOUR_RETENTION_MS = 24 * 60 * 60 * 1000;

// ── Redis Key TTLs ────────────────────────────────────────────────────────────
// Secara default, samakan TTL Redis untuk summary sender dengan window "stale".
// Tambahkan buffer 10 menit agar tidak expired saat jarang aktif tapi masih relevan.
export const REDIS_SUMMARY_TTL_SECONDS =
  Number.parseInt(process.env.REDIS_SUMMARY_TTL_SECONDS || "", 10) ||
  Math.ceil(SUMMARY_STALE_TTL_MS / 1000) + 600;

// ── Application Defaults ──────────────────────────────────────────────────────

export const DEFAULT_IGNORED_DOMAINS = [
  "root-servers.net",
  "pool.ntp.org",
  "localhost",
  "local",
];

// ── Webhook / Alert Configuration ─────────────────────────────────────────────
export const WEBHOOK_FILE = path.join(
  DATA_DIR,
  "webhooks.json",
);
export const WEBHOOK_ENABLED = process.env.WEBHOOK_ENABLED !== "false"; // default: true

// ── App Cache Bounds ──────────────────────────────────────────────────────────
// Batasi cache hasil detectApp agar memory tidak tumbuh tak terbatas.
export const DETECT_APP_CACHE_MAX_SIZE =
  Number.parseInt(process.env.DETECT_APP_CACHE_MAX_SIZE || "", 10) || 100_000;
export const DETECT_APP_CACHE_EVICT_COUNT = Math.floor(
  DETECT_APP_CACHE_MAX_SIZE * 0.1,
);
