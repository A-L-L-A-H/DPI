/**
 * timeseries.js — Time-series bucket helpers, tick functions, and prune interval.
 *
 * Responsibilities:
 * - Maintain minute/hour bucket key cache (zero Date churn on hot path)
 * - tickTimeSeries()         — increment query counts (global + per-sender)
 * - tickThreatTimeSeries()   — increment threat counts (global + per-sender)
 * - tickCategoryTimeSeries() — increment category counts (global + per-sender)
 * - Prune stale entries every TIMESERIES_PRUNE_INTERVAL_MS
 *
 * Dependencies:
 * - state.js      : all time-series Maps/objects + globalCounters
 * - config.js     : retention + interval constants
 * - redis.js      : optional persistence of global counters
 */

import {
  queryTimeSeries,
  threatTimeSeries,
  senderThreatTimeSeries,
  categoryTimeSeries,
  categoryTimeSeriesIndex,
  senderCategoryTimeSeries,
  senderCategoryTimeSeriesIndex,
  globalCounters,
} from "./state.js";

import {
  TIMESERIES_MINUTE_RETENTION_MS,
  TIMESERIES_HOUR_RETENTION_MS,
  TIMESERIES_PRUNE_INTERVAL_MS,
} from "./config.js";

import redis from "./redis.js";

// ── Bucket Key Cache ──────────────────────────────────────────────────────────
// Avoids creating new Date objects on every syslog message (hot path).
// Keys are ISO strings, which are lexicographically sortable — used directly
// for time-series comparisons without further parsing.

let _cachedMinuteBucket = "";
let _cachedMinuteBucketMs = 0;
let _cachedHourBucket = "";
let _cachedHourBucketMs = 0;

/**
 * Returns the ISO string for the current minute bucket (floored to :00 sec).
 * Result is cached — only one new Date per minute.
 */
export function getMinuteBucket() {
  const now = Date.now();
  const bucketMs = now - (now % 60_000);
  if (bucketMs !== _cachedMinuteBucketMs) {
    _cachedMinuteBucketMs = bucketMs;
    _cachedMinuteBucket = new Date(bucketMs).toISOString();
  }
  return _cachedMinuteBucket;
}

/**
 * Returns the ISO string for the current hour bucket (floored to :00:00).
 * Result is cached — only one new Date per hour.
 */
export function getHourBucket() {
  const now = Date.now();
  const bucketMs = now - (now % 3_600_000);
  if (bucketMs !== _cachedHourBucketMs) {
    _cachedHourBucketMs = bucketMs;
    _cachedHourBucket = new Date(bucketMs).toISOString();
  }
  return _cachedHourBucket;
}

// ── Tick Functions ────────────────────────────────────────────────────────────

/**
 * Increment query time-series counters for a syslog sender.
 * Called once per resolved DNS query (on "done query" syslog line).
 *
 * @param {string} senderIP  — syslog sender IP (rinfo.address)
 */
export function tickTimeSeries(senderIP) {
  const minKey = getMinuteBucket();
  const hourKey = getHourBucket();

  // ── Global per-minute (O(1) via index map) ──
  let minEntry = queryTimeSeries.perMinuteIndex.get(minKey);
  if (!minEntry) {
    minEntry = { ts: minKey, count: 0 };
    queryTimeSeries.perMinute.push(minEntry);
    queryTimeSeries.perMinuteIndex.set(minKey, minEntry);
  }
  minEntry.count++;

  // ── Global per-hour (O(1) via index map) ──
  let hourEntry = queryTimeSeries.perHourIndex.get(hourKey);
  if (!hourEntry) {
    hourEntry = { ts: hourKey, count: 0 };
    queryTimeSeries.perHour.push(hourEntry);
    queryTimeSeries.perHourIndex.set(hourKey, hourEntry);
  }
  hourEntry.count++;

  // ── Per-sender per-minute (O(1) via per-sender index map) ──
  if (!queryTimeSeries.clientPerMinute[senderIP]) {
    queryTimeSeries.clientPerMinute[senderIP] = [];
    queryTimeSeries.clientPerMinuteIndex[senderIP] = new Map();
  }
  let cEntry = queryTimeSeries.clientPerMinuteIndex[senderIP].get(minKey);
  if (!cEntry) {
    cEntry = { ts: minKey, count: 0 };
    queryTimeSeries.clientPerMinute[senderIP].push(cEntry);
    queryTimeSeries.clientPerMinuteIndex[senderIP].set(minKey, cEntry);
  }
  cEntry.count++;

  // ── Global all-time counter + Redis persistence ──
  globalCounters.totalQueriesAllTime++;
  if (redis) {
    redis.hincrby("stats:global", "totalQueries", 1).catch(() => {});
  }
}

/**
 * Increment threat time-series counters.
 * Called for each resolved DNS query that matched one or more threat categories.
 *
 * @param {string[]} threatCategories  — list of matched threat category names
 * @param {string}   senderIP          — syslog sender IP
 */
export function tickThreatTimeSeries(threatCategories, senderIP) {
  if (!threatCategories || threatCategories.length === 0) return;

  const minKey = getMinuteBucket();
  const hourKey = getHourBucket();
  const hitCount = threatCategories.length;

  // ── Global per-minute ──
  let minEntry = threatTimeSeries.perMinuteIndex.get(minKey);
  if (!minEntry) {
    minEntry = { ts: minKey, count: 0 };
    threatTimeSeries.perMinute.push(minEntry);
    threatTimeSeries.perMinuteIndex.set(minKey, minEntry);
  }
  minEntry.count += hitCount;

  // ── Global per-hour ──
  let hourEntry = threatTimeSeries.perHourIndex.get(hourKey);
  if (!hourEntry) {
    hourEntry = { ts: hourKey, count: 0 };
    threatTimeSeries.perHour.push(hourEntry);
    threatTimeSeries.perHourIndex.set(hourKey, hourEntry);
  }
  hourEntry.count += hitCount;

  // ── Per-sender ──
  if (senderIP) {
    if (!senderThreatTimeSeries[senderIP]) {
      senderThreatTimeSeries[senderIP] = {
        perMinute: [],
        perMinuteIndex: new Map(),
        perHour: [],
        perHourIndex: new Map(),
      };
    }
    const sts = senderThreatTimeSeries[senderIP];

    let sMin = sts.perMinuteIndex.get(minKey);
    if (!sMin) {
      sMin = { ts: minKey, count: 0 };
      sts.perMinute.push(sMin);
      sts.perMinuteIndex.set(minKey, sMin);
    }
    sMin.count += hitCount;

    let sHour = sts.perHourIndex.get(hourKey);
    if (!sHour) {
      sHour = { ts: hourKey, count: 0 };
      sts.perHour.push(sHour);
      sts.perHourIndex.set(hourKey, sHour);
    }
    sHour.count += hitCount;
  }

  // ── Redis persistence + in-memory global counter ──
  globalCounters.totalThreatsAllTime += hitCount;
  if (redis) {
    redis.hincrby("stats:global", "totalThreats", hitCount).catch(() => {});
  }
}

/**
 * Increment per-category time-series counters (global + per-sender).
 * Called once per resolved DNS query with the detected app category.
 *
 * @param {string} category  — detected app category (e.g. "Social Media")
 * @param {string} senderIP  — syslog sender IP
 */
export function tickCategoryTimeSeries(category, senderIP) {
  if (!category) return;

  const minKey = getMinuteBucket();

  // ── Global ──
  if (!categoryTimeSeries[category]) {
    categoryTimeSeries[category] = [];
    categoryTimeSeriesIndex[category] = new Map();
  }
  let entry = categoryTimeSeriesIndex[category].get(minKey);
  if (!entry) {
    entry = { ts: minKey, count: 0 };
    categoryTimeSeries[category].push(entry);
    categoryTimeSeriesIndex[category].set(minKey, entry);
  }
  entry.count++;

  // ── Per-sender ──
  if (senderIP) {
    if (!senderCategoryTimeSeries[senderIP]) {
      senderCategoryTimeSeries[senderIP] = {};
      senderCategoryTimeSeriesIndex[senderIP] = {};
    }
    if (!senderCategoryTimeSeries[senderIP][category]) {
      senderCategoryTimeSeries[senderIP][category] = [];
      senderCategoryTimeSeriesIndex[senderIP][category] = new Map();
    }
    let sEntry = senderCategoryTimeSeriesIndex[senderIP][category].get(minKey);
    if (!sEntry) {
      sEntry = { ts: minKey, count: 0 };
      senderCategoryTimeSeries[senderIP][category].push(sEntry);
      senderCategoryTimeSeriesIndex[senderIP][category].set(minKey, sEntry);
    }
    sEntry.count++;
  }
}

// ── Prune Interval ────────────────────────────────────────────────────────────
// Runs every TIMESERIES_PRUNE_INTERVAL_MS (1 minute).
// ISO UTC strings are lexicographically sortable — compared as strings directly,
// zero Date object allocation needed per entry.

setInterval(() => {
  const now = Date.now();
  const oneHourAgoISO = new Date(now - TIMESERIES_MINUTE_RETENTION_MS).toISOString();
  const twentyFourHoursAgoISO = new Date(now - TIMESERIES_HOUR_RETENTION_MS).toISOString();

  // ── Query time-series ──
  queryTimeSeries.perMinute = queryTimeSeries.perMinute.filter(
    (e) => e.ts > oneHourAgoISO,
  );
  queryTimeSeries.perMinuteIndex = new Map(
    queryTimeSeries.perMinute.map((e) => [e.ts, e]),
  );
  queryTimeSeries.perHour = queryTimeSeries.perHour.filter(
    (e) => e.ts > twentyFourHoursAgoISO,
  );
  queryTimeSeries.perHourIndex = new Map(
    queryTimeSeries.perHour.map((e) => [e.ts, e]),
  );

  // ── Threat time-series ──
  threatTimeSeries.perMinute = threatTimeSeries.perMinute.filter(
    (e) => e.ts > oneHourAgoISO,
  );
  threatTimeSeries.perMinuteIndex = new Map(
    threatTimeSeries.perMinute.map((e) => [e.ts, e]),
  );
  threatTimeSeries.perHour = threatTimeSeries.perHour.filter(
    (e) => e.ts > twentyFourHoursAgoISO,
  );
  threatTimeSeries.perHourIndex = new Map(
    threatTimeSeries.perHour.map((e) => [e.ts, e]),
  );

  // ── Per-sender threat time-series ──
  for (const ip in senderThreatTimeSeries) {
    const sts = senderThreatTimeSeries[ip];
    sts.perMinute = sts.perMinute.filter((e) => e.ts > oneHourAgoISO);
    sts.perMinuteIndex = new Map(sts.perMinute.map((e) => [e.ts, e]));
    sts.perHour = sts.perHour.filter((e) => e.ts > twentyFourHoursAgoISO);
    sts.perHourIndex = new Map(sts.perHour.map((e) => [e.ts, e]));
    // Remove sender entry entirely when both windows are empty
    if (sts.perMinute.length === 0 && sts.perHour.length === 0) {
      delete senderThreatTimeSeries[ip];
    }
  }

  // ── Global category time-series (last 60 min only) ──
  for (const cat in categoryTimeSeries) {
    categoryTimeSeries[cat] = categoryTimeSeries[cat].filter(
      (e) => e.ts > oneHourAgoISO,
    );
    if (categoryTimeSeries[cat].length === 0) {
      delete categoryTimeSeries[cat];
      delete categoryTimeSeriesIndex[cat];
    } else {
      categoryTimeSeriesIndex[cat] = new Map(
        categoryTimeSeries[cat].map((e) => [e.ts, e]),
      );
    }
  }

  // ── Per-sender category time-series ──
  for (const ip in senderCategoryTimeSeries) {
    for (const cat in senderCategoryTimeSeries[ip]) {
      senderCategoryTimeSeries[ip][cat] = senderCategoryTimeSeries[ip][
        cat
      ].filter((e) => e.ts > oneHourAgoISO);

      if (senderCategoryTimeSeries[ip][cat].length === 0) {
        delete senderCategoryTimeSeries[ip][cat];
        if (senderCategoryTimeSeriesIndex[ip]) {
          delete senderCategoryTimeSeriesIndex[ip][cat];
        }
      } else {
        if (!senderCategoryTimeSeriesIndex[ip]) {
          senderCategoryTimeSeriesIndex[ip] = {};
        }
        senderCategoryTimeSeriesIndex[ip][cat] = new Map(
          senderCategoryTimeSeries[ip][cat].map((e) => [e.ts, e]),
        );
      }
    }
    // Remove sender entry entirely when all categories are empty
    if (Object.keys(senderCategoryTimeSeries[ip]).length === 0) {
      delete senderCategoryTimeSeries[ip];
      delete senderCategoryTimeSeriesIndex[ip];
    }
  }

  // ── Per-client query per-minute (keep last 60 min) ──
  for (const ip in queryTimeSeries.clientPerMinute) {
    queryTimeSeries.clientPerMinute[ip] = queryTimeSeries.clientPerMinute[
      ip
    ].filter((e) => e.ts > oneHourAgoISO);

    if (queryTimeSeries.clientPerMinute[ip].length === 0) {
      delete queryTimeSeries.clientPerMinute[ip];
      delete queryTimeSeries.clientPerMinuteIndex[ip];
    } else {
      queryTimeSeries.clientPerMinuteIndex[ip] = new Map(
        queryTimeSeries.clientPerMinute[ip].map((e) => [e.ts, e]),
      );
    }
  }
}, TIMESERIES_PRUNE_INTERVAL_MS);
