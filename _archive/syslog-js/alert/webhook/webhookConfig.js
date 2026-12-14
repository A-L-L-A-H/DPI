/**
 * webhookConfig.js — Persistent webhook configuration manager.
 *
 * Stores webhook rules in a JSON file (webhooks.json).
 * Each rule defines:
 *   - WHERE to send (Telegram bot or custom HTTP URL)
 *   - WHAT to watch (threat categories, senders, threshold)
 *   - HOW OFTEN to fire (cooldown to prevent spam)
 *
 * Rule shape:
 * {
 *   id:          string,   // nanoid — unique rule identifier
 *   name:        string,   // human label
 *   enabled:     boolean,
 *   type:        "telegram" | "url",
 *
 *   // ── Telegram ──
 *   telegram: {
 *     botToken:  string,
 *     chatId:    string,   // can be negative for groups
 *     parseMode: "HTML" | "Markdown",  // default "HTML"
 *   },
 *
 *   // ── Generic URL ──
 *   url: {
 *     endpoint:  string,   // full URL, e.g. https://hooks.slack.com/...
 *     method:    "POST" | "GET",
 *     headers:   { [key]: string },   // extra headers (auth, content-type override)
 *     bodyTemplate: string | null,    // optional JSON template string with {{placeholders}}
 *   },
 *
 *   // ── Trigger Conditions ──
 *   triggers: {
 *     onThreat:         boolean,  // fire when a threat is detected
 *     onNewSender:      boolean,  // fire when a new syslog sender appears
 *     onHighQpm:        boolean,  // fire when QPM exceeds threshold
 *     qpmThreshold:     number,   // QPM value that triggers onHighQpm
 *     threatCategories: string[], // [] = all categories, else filter list
 *     senderFilter:     string[], // [] = all senders, else specific IPs
 *     minThreatCount:   number,   // minimum threat events before firing (debounce)
 *   },
 *
 *   // ── Rate Limiting ──
 *   cooldownMs:  number,   // minimum ms between firings for this rule (default 60000)
 *   _lastFiredAt: number,  // internal — epoch ms of last fire (not persisted to file)
 *
 *   createdAt:   string,   // ISO
 *   updatedAt:   string,   // ISO
 * }
 */

import fs from "fs";
import path from "path";
import { WEBHOOK_FILE } from "../../src/modules/config.js";

const WEBHOOKS_FILE = WEBHOOK_FILE;

// In-memory store: id -> rule object
const _rules = new Map();

// ── Persistence ───────────────────────────────────────────────────────────────

/**
 * Load rules from webhooks.json into memory.
 * Called once at startup.
 */
export function loadWebhookRules() {
  _rules.clear();
  try {
    fs.mkdirSync(path.dirname(WEBHOOKS_FILE), { recursive: true });
    if (fs.existsSync(WEBHOOKS_FILE)) {
      const raw = fs.readFileSync(WEBHOOKS_FILE, "utf-8");
      const arr = JSON.parse(raw);
      if (Array.isArray(arr)) {
        for (const rule of arr) {
          if (rule && rule.id) {
            rule._lastFiredAt = 0; // reset on boot — don't persist cooldown state
            _rules.set(rule.id, rule);
          }
        }
      }
      console.log(`[webhook] Loaded ${_rules.size} rules from ${WEBHOOKS_FILE}`);
    } else {
      console.log("[webhook] No webhooks.json found, starting with empty rules.");
      _saveWebhookRules(); // create empty file
    }
  } catch (e) {
    console.error("[webhook] Failed to load webhooks.json:", e.message);
  }
}

/**
 * Persist current rules to webhooks.json (async, errors logged not thrown).
 */
async function _saveWebhookRules() {
  try {
    fs.mkdirSync(path.dirname(WEBHOOKS_FILE), { recursive: true });
    // Strip internal runtime fields before saving
    const arr = Array.from(_rules.values()).map((r) => {
      const { _lastFiredAt, ...rest } = r;
      return rest;
    });
    await fs.promises.writeFile(WEBHOOKS_FILE, JSON.stringify(arr, null, 2), "utf-8");
  } catch (e) {
    console.error("[webhook] Failed to save webhooks.json:", e.message);
  }
}

// ── CRUD ──────────────────────────────────────────────────────────────────────

/**
 * Return all rules as an array (runtime _lastFiredAt included for status display).
 */
export function getAllRules() {
  return Array.from(_rules.values());
}

/**
 * Return a single rule by id, or null.
 */
export function getRuleById(id) {
  return _rules.get(id) || null;
}

/**
 * Add a new rule. Generates an id and timestamps.
 * Returns the created rule.
 */
export function addRule(data) {
  const id = _generateId();
  const now = new Date().toISOString();
  const rule = _buildRule({ ...data, id, createdAt: now, updatedAt: now });
  _rules.set(id, rule);
  _saveWebhookRules();
  return rule;
}

/**
 * Update an existing rule by id.
 * Returns updated rule, or null if not found.
 */
export function updateRule(id, patch) {
  const existing = _rules.get(id);
  if (!existing) return null;
  const nextType = patch?.type || existing.type;
  const mergedTriggers = {
    ...(existing.triggers || {}),
    ...(patch.triggers || {}),
  };
  const mergedTelegram =
    nextType === "telegram"
      ? {
          ...(existing.telegram || {}),
          ...(patch.telegram || {}),
        }
      : undefined;
  if (nextType === "telegram") {
    const incomingToken = patch?.telegram?.botToken;
    if (
      incomingToken === undefined ||
      incomingToken === null ||
      incomingToken === "" ||
      (typeof incomingToken === "string" && incomingToken.includes("*"))
    ) {
      mergedTelegram.botToken = existing.telegram?.botToken || "";
    }
  }
  const mergedUrl =
    nextType === "url"
      ? {
          ...(existing.url || {}),
          ...(patch.url || {}),
        }
      : undefined;
  const updated = _buildRule({
    ...existing,
    ...patch,
    type: nextType,
    triggers: mergedTriggers,
    telegram: mergedTelegram,
    url: mergedUrl,
    id,
    createdAt: existing.createdAt,
    updatedAt: new Date().toISOString(),
    _lastFiredAt: existing._lastFiredAt,
  });
  _rules.set(id, updated);
  _saveWebhookRules();
  return updated;
}

/**
 * Delete a rule by id.
 * Returns true if deleted, false if not found.
 */
export function deleteRule(id) {
  if (!_rules.has(id)) return false;
  _rules.delete(id);
  _saveWebhookRules();
  return true;
}

/**
 * Toggle enabled state of a rule.
 * Returns the updated rule or null.
 */
export function toggleRule(id, enabled) {
  return updateRule(id, { enabled: Boolean(enabled) });
}

// ── Cooldown helpers (mutate in-memory only, not persisted) ──────────────────

/**
 * Check if a rule is currently in cooldown.
 */
export function isOnCooldown(rule) {
  if (!rule._lastFiredAt) return false;
  return Date.now() - rule._lastFiredAt < (rule.cooldownMs || 60_000);
}

/**
 * Record that a rule just fired (update _lastFiredAt in-memory).
 */
export function markFired(id) {
  const rule = _rules.get(id);
  if (rule) rule._lastFiredAt = Date.now();
}

/**
 * Check if a rule has been attempted recently (for spam prevention).
 * This is separate from cooldown - prevents rapid retry attempts.
 */
export function isRecentlyAttempted(rule) {
  if (!rule._lastAttemptAt) return false;
  // Prevent attempts more than once per 10 seconds to avoid spam
  return Date.now() - rule._lastAttemptAt < 10_000;
}

/**
 * Record that a rule delivery was attempted (regardless of success).
 */
export function markAttempted(id) {
  const rule = _rules.get(id);
  if (rule) rule._lastAttemptAt = Date.now();
}

// ── Internal helpers ──────────────────────────────────────────────────────────

function _generateId() {
  // Simple timestamp + random suffix — no external dep needed
  return `wh_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 7)}`;
}

/**
 * Normalize + apply defaults to a raw rule object.
 */
function _buildRule(data) {
  const type = data.type === "url" ? "url" : "telegram";
  return {
    id:          data.id,
    name:        data.name        || "Unnamed Rule",
    enabled:     data.enabled     !== false,
    type,

    telegram: type === "telegram" ? {
      botToken:  data.telegram?.botToken  || "",
      chatId:    data.telegram?.chatId    || "",
      parseMode: data.telegram?.parseMode || "HTML",
    } : undefined,

    url: type === "url" ? {
      endpoint:     data.url?.endpoint     || "",
      method:       data.url?.method       || "POST",
      headers:      data.url?.headers      || {},
      bodyTemplate: data.url?.bodyTemplate || null,
    } : undefined,

    triggers: {
      onThreat:         data.triggers?.onThreat         !== false,
      onNewSender:      data.triggers?.onNewSender       || false,
      onHighQpm:        data.triggers?.onHighQpm         || false,
      qpmThreshold:     data.triggers?.qpmThreshold      || 1000,
      threatCategories: data.triggers?.threatCategories  || [],
      senderFilter:     data.triggers?.senderFilter      || [],
      minThreatCount:   data.triggers?.minThreatCount    || 1,
    },

    cooldownMs:   data.cooldownMs   || 60_000,
    _lastFiredAt: data._lastFiredAt || 0,

    createdAt: data.createdAt || new Date().toISOString(),
    updatedAt: data.updatedAt || new Date().toISOString(),
  };
}
