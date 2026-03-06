/**
 * config.js — Centralized configuration for the DNS Syslog DPI system.
 */

import path from "path";
import { fileURLToPath } from "url";
import dotenv from "dotenv";

const __dirname = path.dirname(fileURLToPath(import.meta.url));

// Load environment variables from .env
dotenv.config({ path: path.join(__dirname, ".env") });

// ── Redis Configuration ───────────────────────────────────────────────────────
export const REDIS_URL = process.env.REDIS_URL || "redis://localhost:6379";
export const REDIS_ENABLED = !!process.env.REDIS_URL;

// ── ClickHouse Configuration ──────────────────────────────────────────────────
export const CLICKHOUSE_URL = process.env.CLICKHOUSE_URL || "http://localhost:8123";
export const CLICKHOUSE_USER = process.env.CLICKHOUSE_USER || "default";
export const CLICKHOUSE_PASSWORD = process.env.CLICKHOUSE_PASSWORD || "";
export const CLICKHOUSE_DATABASE = process.env.CLICKHOUSE_DATABASE || "default";

// ── HTTP / API Server ─────────────────────────────────────────────────────────
export const API_PORT = 3000;
export const API_HOST = "0.0.0.0";

// ── UDP / Syslog Listener ─────────────────────────────────────────────────────
export const UDP_PORT = 514;

// ── File Paths ────────────────────────────────────────────────────────────────
export const SENDER_HOSTS_FILE = path.join(__dirname, "senderHosts.json");
export const IGNORED_DOMAINS_FILE = path.join(__dirname, "ignoredDomains.json");

export const MAXMIND_COUNTRY_DB = "GeoLite2-Country.mmdb";
export const MAXMIND_CITY_DB = "GeoLite2-City.mmdb";
export const MAXMIND_ASN_DB = "GeoLite2-ASN.mmdb";

export const BLOCKLIST_DIR = path.join(__dirname, "blocklists");
export const BLOCKLIST_CACHE_DIR = path.join(BLOCKLIST_DIR, "cache");
export const BLOCKLIST_SOURCES_FILE = path.join(BLOCKLIST_DIR, "sources.json");
export const SENDERS_PAGE_HTML = path.join(__dirname, "public", "senders.html");

// ── Threat Categories & Domain Feed URLs ──────────────────────────────────────

export const THREAT_CATEGORIES = ["Malware", "Phishing", "Spam", "Tor"];

/**
 * Update Hasil Browsing:
 * - Ransomware: Diubah dari allowlist ke ransomware.txt (Blocklist).
 * - Ukuran: Beberapa feed (Hagezi/StevenBlack) melebihi 10MB.
 */
export const DOMAIN_THREAT_FEEDS = {
  // ── Malware & Exploit ──────────────────────────────────────────────────────
  malware_domain: "https://urlhaus.abuse.ch/downloads/text/",
  // PERBAIKAN: Feodotracker domain list sudah 404, pindah ke ThreatFox Hostfile
  c2_botnet: "https://threatfox.abuse.ch/downloads/hostfile.txt",
  // PERBAIKAN: Hagezi ransomware.txt, personal.txt, dan spam.mails.txt sudah digabung ke TIF (Threat Intelligence Feeds)
  ransomware: "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/domains/tif.txt",

  // ── Phishing & Scam ────────────────────────────────────────────────────────
  phishing_domain: "https://phishing.army/download/phishing_army_blocklist.txt",
  openphish: "https://openphish.com/feed.txt",
  scam: "https://raw.githubusercontent.com/durablenapkin/scamblocklist/master/hosts.txt",

  // ── Tracking & Ads ────────────────────────────────────────────────────────
  // CATATAN: File ini berukuran +/- 14MB
  tracking_ads: "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/domains/pro.txt",
  easyprivacy: "https://v.firebog.net/hosts/Easyprivacy.txt",
  onehosts_xtra: "https://badmojr.github.io/1Hosts/Xtra/domains.txt",

  // ── Cryptomining ─────────────────────────────────────────────────────────
  // PERBAIKAN: CoinBlockerLists sudah tidak aktif (403), menggunakan Hagezi TIF
  cryptomining: "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/domains/tif.txt",

  // ── Stalkerware / Spy ─────────────────────────────────────────────────────
  // PERBAIKAN: Menggunakan Hagezi TIF (Personal/Spyware list lama sudah 404)
  stalkerware: "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/domains/tif.txt",

  // ── Spam ─────────────────────────────────────────────────────────────────
  // PERBAIKAN: Menggunakan Hagezi TIF
  spam_domain: "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/domains/tif.txt",

  // ── Adult Content ─────────────────────────────────────────────────────────
  // CATATAN: File ini berukuran +/- 16MB
  adult_content: "https://raw.githubusercontent.com/StevenBlack/hosts/master/alternates/porn/hosts",
};

// ── HTTP Fetch Settings ───────────────────────────────────────────────────────

export const FETCH_TIMEOUT_MS = 30_000; // Dinaikkan ke 30s karena file besar butuh waktu download

export const BLOCKLIST_MAX_PAYLOAD_BYTES = 5 * 1024 * 1024; // 5 MB untuk IP Blocklist

/**
 * PERBAIKAN: Dinaikkan ke 25MB. 
 * Alasannya: Feed 'pro.txt' (Hagezi) dan 'porn/hosts' (StevenBlack) 
 * saat ini sudah mencapai 14-18MB. Jika diset 4MB, fetch akan gagal.
 */
export const DOMAIN_FEED_MAX_PAYLOAD_BYTES = 25 * 1024 * 1024;

// ── In-Memory Cache Sizes & Eviction ─────────────────────────────────────────

export const GEO_CACHE_MAX_SIZE = 50_000;
export const GEO_CACHE_EVICT_COUNT = Math.floor(GEO_CACHE_MAX_SIZE * 0.1);

export const THREAT_CACHE_MAX_SIZE = 100_000;
export const THREAT_CACHE_EVICT_COUNT = Math.floor(THREAT_CACHE_MAX_SIZE * 0.1);

export const SIZE_CACHE_TTL_MS = 15 * 1000;

// ── TTLs ──────────────────────────────────────────────────────────────────────

export const PENDING_TTL_MS = 60 * 1000;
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

// ── Application Defaults ──────────────────────────────────────────────────────

export const DEFAULT_IGNORED_DOMAINS = ["root-servers.net", "pool.ntp.org", "localhost", "local"];