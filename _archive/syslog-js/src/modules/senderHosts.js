/**
 * senderHosts.js — Sender host registry and ignored domains management.
 *
 * Responsibilities:
 *   - senderHosts object: IP -> { hostname, description, location, permit, ... }
 *   - loadSenderHosts() / saveSenderHosts()   — JSON file persistence
 *   - ignoredDomains array: domains to silently skip during syslog processing
 *   - loadIgnoredDomains() / saveIgnoredDomains() — JSON file persistence
 *   - isDomainIgnored(domain) — fast suffix-match check
 *   - formatUptime(seconds)   — human-readable uptime string (placed here as
 *     a pure helper; used by stats endpoints alongside sender data)
 *
 * Dependencies:
 *   config.js  : SENDER_HOSTS_FILE, IGNORED_DOMAINS_FILE, DEFAULT_IGNORED_DOMAINS
 *
 * NOTE:
 *   senderHosts is exported as a plain object (not a Map) so callers can mutate
 *   it directly with bracket notation — same pattern as original server.js.
 *   All mutations must call saveSenderHosts() to persist changes.
 */

import fs from "fs";
import path from "path";
import {
  SENDER_HOSTS_FILE,
  IGNORED_DOMAINS_FILE,
  DEFAULT_IGNORED_DOMAINS,
} from "./config.js";

// ── Sender Hosts ──────────────────────────────────────────────────────────────
// senderIP -> {
//   hostname: string,
//   description: string|null,
//   location: string|null,
//   permit: boolean,
//   createdAt: ISOString,
//   updatedAt: ISOString|undefined,
//   isAutoCreated: boolean,
// }
export const senderHosts = {};

/**
 * Load senderHosts from JSON file into the exported senderHosts object.
 * Called once at startup. Errors are logged and result in an empty map.
 */
export function loadSenderHosts() {
  // Clear existing entries (supports re-load without restart)
  for (const key of Object.keys(senderHosts)) {
    delete senderHosts[key];
  }

  try {
    fs.mkdirSync(path.dirname(SENDER_HOSTS_FILE), { recursive: true });
    if (fs.existsSync(SENDER_HOSTS_FILE)) {
      const data = fs.readFileSync(SENDER_HOSTS_FILE, "utf-8");
      const parsed = JSON.parse(data);
      Object.assign(senderHosts, parsed);
      console.log(
        `[senderHosts] Loaded ${Object.keys(senderHosts).length} entries from ${SENDER_HOSTS_FILE}`,
      );
    } else {
      console.log(`[senderHosts] File not found, starting with empty map`);
    }
  } catch (e) {
    console.error(`[senderHosts] Error loading file:`, e.message);
  }
}

/**
 * Persist senderHosts to JSON file asynchronously.
 * Errors are logged but not re-thrown — a failed write should not crash the server.
 */
export async function saveSenderHosts() {
  try {
    fs.mkdirSync(path.dirname(SENDER_HOSTS_FILE), { recursive: true });
    await fs.promises.writeFile(
      SENDER_HOSTS_FILE,
      JSON.stringify(senderHosts, null, 2),
      "utf-8",
    );
  } catch (e) {
    console.error(`[senderHosts] Error saving file:`, e.message);
  }
}

// ── Ignored Domains ───────────────────────────────────────────────────────────
// Domains (or suffixes) to silently discard during syslog processing.
// e.g. ["root-servers.net", "pool.ntp.org", "localhost", "local"]
// Exported as an object wrapper so callers can replace the array by reference:
//   ignoredDomainsStore.list = newArray
export const ignoredDomainsStore = {
  list: /** @type {string[]} */ ([]),
};

/**
 * Load ignoredDomains from JSON file.
 * If the file does not exist, writes the default list and uses it.
 * Called once at startup. Errors fall back to DEFAULT_IGNORED_DOMAINS.
 */
export function loadIgnoredDomains() {
  try {
    fs.mkdirSync(path.dirname(IGNORED_DOMAINS_FILE), { recursive: true });
    if (fs.existsSync(IGNORED_DOMAINS_FILE)) {
      const data = fs.readFileSync(IGNORED_DOMAINS_FILE, "utf-8");
      ignoredDomainsStore.list = JSON.parse(data);
      console.log(
        `[ignoredDomains] Loaded ${ignoredDomainsStore.list.length} entries from ${IGNORED_DOMAINS_FILE}`,
      );
    } else {
      ignoredDomainsStore.list = [...DEFAULT_IGNORED_DOMAINS];
      // Create the file with defaults so the user can see and edit it
      saveIgnoredDomains();
      console.log(
        `[ignoredDomains] File not found, created default with ${ignoredDomainsStore.list.length} entries`,
      );
    }
  } catch (e) {
    console.error(`[ignoredDomains] Error loading file:`, e.message);
    ignoredDomainsStore.list = [...DEFAULT_IGNORED_DOMAINS];
  }
}

/**
 * Persist ignoredDomains to JSON file asynchronously.
 * Errors are logged but not re-thrown.
 */
export async function saveIgnoredDomains() {
  try {
    fs.mkdirSync(path.dirname(IGNORED_DOMAINS_FILE), { recursive: true });
    await fs.promises.writeFile(
      IGNORED_DOMAINS_FILE,
      JSON.stringify(ignoredDomainsStore.list, null, 2),
      "utf-8",
    );
  } catch (e) {
    console.error(`[ignoredDomains] Error saving file:`, e.message);
  }
}

/**
 * Returns true if the given domain matches any entry in ignoredDomains
 * using a suffix match (e.g. "pool.ntp.org" matches "ntp.org").
 *
 * @param {string} domain
 * @returns {boolean}
 */
export function isDomainIgnored(domain) {
  if (!domain) return false;
  const lower = domain.toLowerCase();
  return ignoredDomainsStore.list.some((ignored) =>
    lower.endsWith(ignored.toLowerCase()),
  );
}

// ── Utility ───────────────────────────────────────────────────────────────────

/**
 * Format a duration in seconds to a human-readable uptime string.
 *
 * Examples:
 *   formatUptime(3661)   → "01:01:01"
 *   formatUptime(90061)  → "1d 01:01:01"
 *
 * @param {number} seconds
 * @returns {string}
 */
export function formatUptime(seconds) {
  const s = Math.max(0, Number(seconds) || 0);
  const days    = Math.floor(s / 86400);
  const hours   = Math.floor((s % 86400) / 3600).toString().padStart(2, "0");
  const minutes = Math.floor((s % 3600) / 60).toString().padStart(2, "0");
  const secs    = Math.floor(s % 60).toString().padStart(2, "0");
  return days > 0
    ? `${days}d ${hours}:${minutes}:${secs}`
    : `${hours}:${minutes}:${secs}`;
}
