/**
 * state.js — Centralized shared in-memory state for the DNS Syslog DPI system.
 *
 * RULES:
 * - This file contains ONLY data declarations, zero logic.
 * - No imports from other local modules (only external allowed: redis for initial load).
 * - All other modules import from here — never cross-import state between modules.
 */

// ── Pending Queries ───────────────────────────────────────────────────────────
// Temporary store for "query" syslog lines waiting to be matched with "done query"
// id -> { srcIP, domain, syslogSender, ts }
export const pendingQueries = new Map();

// ── Realtime Summary: per Syslog Sender ──────────────────────────────────────
// Keyed by rinfo.address (the device/router sending syslog to us)
// senderIP -> {
//   domainCounts, dstIPCounts, srcIPCounts, domainToDstIP,
//   countryCounts, asnCounts, appCounts, categoryCounts,
//   threatCounts, dstIPThreats, domainThreats, domainThreatCounts,
//   srcIPThreats,   // srcIP -> { total, threatCounts, domains: Set, ips: Set }
//   recent,         // newest first, max 20 entries
//   total,
//   threatCountAllTime,
//   threatenedQueries,
//   firstSeen, lastSeen
// }
export const realtimeSummary = {};

// ── Realtime Summary: per DNS Query Source IP ─────────────────────────────────
// Keyed by srcIP extracted from syslog message (the client making the DNS query)
// Used by /api/v1/analyze/:ip endpoint
// srcIP -> {
//   domainCounts, dstIPCounts, domainToDstIP,
//   countryCounts, asnCounts, appCounts, categoryCounts,
//   threatCounts, threatenedQueries,
//   dstIPThreats, domainThreats, domainThreatCounts,
//   recent,     // newest first, max 50 entries
//   total,
//   firstSeen, lastSeen,
//   senders: Set<string>
// }
export const srcIPSummary = {};

// ── Query Time-Series ─────────────────────────────────────────────────────────
// Rolling windows: per-minute (last 60 min), per-hour (last 24 h)
export const queryTimeSeries = {
  perMinute: [],           // { ts: ISOString, count: number }[]
  perMinuteIndex: new Map(), // ts -> entry  (O(1) lookup)
  perHour: [],             // { ts: ISOString, count: number }[]
  perHourIndex: new Map(), // ts -> entry  (O(1) lookup)
  // Per syslog-sender per-minute (for per-client rate calculation)
  clientPerMinute: {},       // senderIP -> { ts, count }[]
  clientPerMinuteIndex: {},  // senderIP -> Map(ts -> entry)
};

// ── Threat Time-Series ────────────────────────────────────────────────────────
// Parallel rolling windows for threat events only
export const threatTimeSeries = {
  perMinute: [],           // { ts, count }
  perMinuteIndex: new Map(),
  perHour: [],             // { ts, count }
  perHourIndex: new Map(),
};

// ── Per-Sender Threat Time-Series ─────────────────────────────────────────────
// senderIP -> { perMinute: [], perMinuteIndex: Map, perHour: [], perHourIndex: Map }
export const senderThreatTimeSeries = {};

// ── Category Time-Series ──────────────────────────────────────────────────────
// Per-category per-minute sparkline data (global)
// category -> { ts, count }[]
export const categoryTimeSeries = {};
// category -> Map(ts -> entry)  (O(1) lookup)
export const categoryTimeSeriesIndex = {};

// ── Per-Sender Category Time-Series ──────────────────────────────────────────
// senderIP -> { category -> { ts, count }[] }
export const senderCategoryTimeSeries = {};
// senderIP -> { category -> Map(ts -> entry) }
export const senderCategoryTimeSeriesIndex = {};

// ── All-Time Global Counters ──────────────────────────────────────────────────
// These are mutated directly by udpListener and tickTimeSeries.
// Exported as a single object so that mutations are visible to importers
// (plain `let` exports cannot be re-assigned from outside in ES modules).
export const globalCounters = {
  totalQueriesAllTime: 0,
  totalThreatsAllTime: 0,
  totalThreatenedQueriesAllTime: 0,
};

// ── Server Start Time ─────────────────────────────────────────────────────────
// Set once at process startup; read by stats endpoints.
export const startTime = new Date().toISOString();

// ── Size Cache ────────────────────────────────────────────────────────────────
// Cached result of roughSizeOfObject() calls — expensive to recompute every request.
// getCachedSizes() in server.js refreshes this when TTL expires.
export const cachedSizes = {
  summarySize: 0,
  pendingSize: 0,
  geoCacheSize: 0,
  collectivePatternsSize: 0,
  computedAt: 0,
};
