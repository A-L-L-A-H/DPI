/**
 * webhookEngine.js — Evaluates incoming events against webhook rules and dispatches alerts.
 *
 * Events emitted by server.js (via fireEvent()):
 *   - "threat"      : a DNS query matched a threat category
 *   - "new_sender"  : a new syslog sender was auto-created
 *   - "high_qpm"    : queries-per-minute exceeded a rule threshold
 *
 * Usage (from server.js):
 *   import { fireEvent } from "./alert/webhook/webhookEngine.js";
 *
 *   // On threat detected:
 *   fireEvent("threat", {
 *     senderIP, srcIP, domain, dstIP,
 *     threats: [...],  // array of threat category strings
 *     country, app, category,
 *     hostname,
 *   });
 *
 *   // On new sender:
 *   fireEvent("new_sender", { senderIP, hostname });
 *
 *   // On high QPM (called from tick / stats check):
 *   fireEvent("high_qpm", { senderIP, hostname, qpm, threshold });
 *
 * Dependencies:
 *   webhookConfig.js  : rule store + cooldown helpers
 *   webhookSender.js  : delivery (Telegram / URL)
 */

import {
  getAllRules,
  isOnCooldown,
  markFired,
  isRecentlyAttempted,
  markAttempted,
} from "./webhookConfig.js";

import { sendWebhook } from "./webhookSender.js";

// ── Internal delivery queue (simple in-process, non-blocking) ─────────────────
// We fire-and-forget each delivery in a microtask so the hot UDP path
// is never blocked waiting for HTTP responses.

/**
 * Build the normalized alert payload that gets sent to every destination.
 *
 * @param {string} event   — "threat" | "new_sender" | "high_qpm"
 * @param {object} data    — raw event data from server
 * @param {object} rule    — the matching rule (used to embed rule metadata)
 * @returns {object}
 */
function buildPayload(event, data, rule) {
  return {
    // ── Meta ──
    event,
    ruleName:  rule.name,
    ruleId:    rule.id,
    timestamp: new Date().toISOString(),

    // ── Common fields ──
    senderIP:  data.senderIP  || null,
    hostname:  data.hostname  || null,

    // ── Threat-specific ──
    srcIP:     data.srcIP     || null,
    domain:    data.domain    || null,
    dstIP:     data.dstIP     || null,
    threats:   data.threats   || [],
    threatScore: data.threatScore ?? null,
    threatLevel: data.threatLevel ?? null,
    threatReasons: data.threatReasons || [],
    collectivePattern: data.collectivePattern || null,
    collectiveBoost: data.collectiveBoost ?? 0,
    collectiveUniqueClients: data.collectiveUniqueClients ?? 1,
    collectiveIncremented: !!data.collectiveIncremented,
    collectivePreviousClients: data.collectivePreviousClients || [],
    country:   data.country   || null,
    city:      data.city      || null,
    app:       data.app       || null,
    category:  data.category  || null,
    asn:       data.asn       || null,
    asnOrg:    data.asnOrg    || null,

    // ── QPM-specific ──
    qpm:       data.qpm       || null,
    threshold: data.threshold || null,
  };
}

// ── Rule matching ─────────────────────────────────────────────────────────────

/**
 * Check whether a rule should fire for a given event + data.
 *
 * @param {object} rule   — webhook rule
 * @param {string} event  — event type
 * @param {object} data   — event data
 * @returns {boolean}
 */
function matchesRule(rule, event, data) {
  if (!rule.enabled) return false;

  const t = rule.triggers || {};

  // ── Event type gate ──
  if (event === "threat"     && !t.onThreat)    return false;
  if (event === "new_sender" && !t.onNewSender) return false;
  if (event === "high_qpm"   && !t.onHighQpm)   return false;

  // ── Sender filter ([] = all senders) ──
  if (t.senderFilter?.length > 0 && data.senderIP) {
    if (!t.senderFilter.includes(data.senderIP)) return false;
  }

  // ── Threat-specific filters ──
  if (event === "threat") {
    // Category filter ([] = all categories)
    if (t.threatCategories?.length > 0 && data.threats?.length > 0) {
      const hasMatch = data.threats.some((cat) =>
        t.threatCategories.includes(cat),
      );
      if (!hasMatch) return false;
    }

    // Minimum threat count debounce
    const count = data.threats?.length || 0;
    if (count < (t.minThreatCount || 1)) return false;
  }

  // ── QPM threshold ──
  if (event === "high_qpm") {
    if ((data.qpm || 0) < (t.qpmThreshold || 1000)) return false;
  }

  return true;
}

// ── Main entry point ──────────────────────────────────────────────────────────

/**
 * Evaluate all enabled rules against an incoming event.
 * Matching rules that are not in cooldown will have their alert dispatched.
 *
 * This function is intentionally synchronous at the evaluation layer —
 * HTTP delivery happens async (fire-and-forget) via Promise chains so
 * the caller (hot UDP path) is never blocked.
 *
 * @param {string} event  — "threat" | "new_sender" | "high_qpm"
 * @param {object} data   — event-specific data object
 */
export function fireEvent(event, data) {
  const rules = getAllRules();

  for (const rule of rules) {
    if (!matchesRule(rule, event, data)) continue;
    if (isOnCooldown(rule)) continue;
    if (isRecentlyAttempted(rule)) continue; // Prevent spam attempts

    // Mark attempt immediately to prevent rapid retries
    markAttempted(rule.id);

    const payload = buildPayload(event, data, rule);

    // Fire-and-forget — errors are caught inside sendWebhook
    sendWebhook(rule, payload)
      .then((result) => {
        if (!result.ok) {
          console.warn(
            `[webhookEngine] Rule "${rule.name}" (${rule.type}) delivery failed:`,
            result.error || `HTTP ${result.status}`,
          );
          // Don't mark as fired if delivery failed - allow retry on next matching event
          // (but attempt tracking prevents immediate spam)
        } else {
          console.log(
            `[webhookEngine] Rule "${rule.name}" (${rule.type}) fired for event="${event}"`,
          );
          // Only mark fired after successful delivery to activate cooldown
          markFired(rule.id);
        }
      })
      .catch((e) => {
        console.error(
          `[webhookEngine] Unexpected error in rule "${rule.name}":`,
          e.message,
        );
        // Don't mark as fired if delivery failed - allow retry on next matching event
        // (but attempt tracking prevents immediate spam)
      });
  }
}

// ── Convenience wrappers ──────────────────────────────────────────────────────
// These are thin helpers so call sites don't need to remember field names.

/**
 * Fire a "threat" alert event.
 *
 * @param {{
 *   senderIP: string,
 *   hostname: string,
 *   srcIP: string,
 *   domain: string,
 *   dstIP: string,
 *   threats: string[],
 *   country?: string,
 *   city?: string,
 *   app?: string,
 *   category?: string,
 *   asn?: number,
 *   asnOrg?: string,
 * }} data
 */
export function fireThreatEvent(data) {
  fireEvent("threat", data);
}

/**
 * Fire a "new_sender" alert event.
 *
 * @param {{ senderIP: string, hostname: string }} data
 */
export function fireNewSenderEvent(data) {
  fireEvent("new_sender", data);
}

/**
 * Fire a "high_qpm" alert event.
 *
 * @param {{ senderIP: string, hostname: string, qpm: number, threshold: number }} data
 */
export function fireHighQpmEvent(data) {
  fireEvent("high_qpm", data);
}
