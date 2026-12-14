/**
 * webhookRoutes.js — Fastify route handlers for webhook rule management.
 *
 * Register in server.js:
 *   import { registerWebhookRoutes } from "./alert/webhook/webhookRoutes.js";
 *   registerWebhookRoutes(fastify);
 *
 * Endpoints:
 *   GET    /api/v1/webhooks              — list all rules
 *   POST   /api/v1/webhooks              — create a new rule
 *   GET    /api/v1/webhooks/:id          — get a single rule
 *   PUT    /api/v1/webhooks/:id          — replace a rule
 *   PATCH  /api/v1/webhooks/:id          — partial update
 *   DELETE /api/v1/webhooks/:id          — delete a rule
 *   PATCH  /api/v1/webhooks/:id/toggle   — enable / disable
 *   POST   /api/v1/webhooks/:id/test     — send a test alert
 */

import {
  getAllRules,
  getRuleById,
  addRule,
  updateRule,
  deleteRule,
  toggleRule,
} from "./webhookConfig.js";

import { sendWebhook } from "./webhookSender.js";

// ── Validation helpers ────────────────────────────────────────────────────────

const VALID_TYPES = ["telegram", "url"];
const VALID_METHODS = ["POST", "PUT", "PATCH", "GET"];
const VALID_PARSE_MODES = ["HTML", "Markdown"];
const VALID_EVENTS = ["threat", "new_sender", "high_qpm"];

/**
 * Validate a rule body (for POST and PUT).
 * Returns null if valid, or an error string if invalid.
 *
 * @param {object} body
 * @param {boolean} requireAll  — true for POST (all required fields), false for PATCH
 * @returns {string|null}
 */
function validateRuleBody(body, requireAll = true) {
  if (!body || typeof body !== "object") return "Request body must be a JSON object.";

  if (requireAll) {
    if (!body.name || typeof body.name !== "string" || !body.name.trim()) {
      return "Field 'name' is required and must be a non-empty string.";
    }
    if (!VALID_TYPES.includes(body.type)) {
      return `Field 'type' must be one of: ${VALID_TYPES.join(", ")}.`;
    }
  }

  if (body.type === "telegram" || (requireAll && body.type === "telegram")) {
    const tg = body.telegram;
    if (!tg || typeof tg !== "object") return "Field 'telegram' object is required for type='telegram'.";
    if (!tg.botToken || typeof tg.botToken !== "string" || !tg.botToken.trim()) {
      return "Field 'telegram.botToken' is required and must be a non-empty string.";
    }
    if (!tg.chatId) return "Field 'telegram.chatId' is required.";
    if (tg.parseMode && !VALID_PARSE_MODES.includes(tg.parseMode)) {
      return `Field 'telegram.parseMode' must be one of: ${VALID_PARSE_MODES.join(", ")}.`;
    }
  }

  if (body.type === "url" || (requireAll && body.type === "url")) {
    const u = body.url;
    if (!u || typeof u !== "object") return "Field 'url' object is required for type='url'.";
    if (!u.endpoint || typeof u.endpoint !== "string" || !u.endpoint.trim()) {
      return "Field 'url.endpoint' is required and must be a non-empty string.";
    }
    try {
      new URL(u.endpoint);
    } catch {
      return "Field 'url.endpoint' must be a valid URL (e.g. https://hooks.example.com/...).";
    }
    if (u.method && !VALID_METHODS.includes(u.method.toUpperCase())) {
      return `Field 'url.method' must be one of: ${VALID_METHODS.join(", ")}.`;
    }
    if (u.headers && typeof u.headers !== "object") {
      return "Field 'url.headers' must be a plain object of string key-value pairs.";
    }
  }

  if (body.triggers !== undefined) {
    const tr = body.triggers;
    if (typeof tr !== "object") return "Field 'triggers' must be an object.";
    if (tr.qpmThreshold !== undefined && (typeof tr.qpmThreshold !== "number" || tr.qpmThreshold < 1)) {
      return "Field 'triggers.qpmThreshold' must be a positive number.";
    }
    if (tr.minThreatCount !== undefined && (typeof tr.minThreatCount !== "number" || tr.minThreatCount < 1)) {
      return "Field 'triggers.minThreatCount' must be a positive number.";
    }
    if (tr.threatCategories !== undefined && !Array.isArray(tr.threatCategories)) {
      return "Field 'triggers.threatCategories' must be an array of strings.";
    }
    if (tr.senderFilter !== undefined && !Array.isArray(tr.senderFilter)) {
      return "Field 'triggers.senderFilter' must be an array of IP strings.";
    }
  }

  if (body.cooldownMs !== undefined) {
    if (typeof body.cooldownMs !== "number" || body.cooldownMs < 1000) {
      return "Field 'cooldownMs' must be a number >= 1000 (1 second minimum).";
    }
  }

  return null; // valid
}

/**
 * Strip internal runtime fields from a rule before returning to client.
 *
 * @param {object} rule
 * @returns {object}
 */
function sanitizeRule(rule) {
  if (!rule) return null;
  const { _lastFiredAt, ...rest } = rule;
  // Add computed lastFiredAt as ISO string for UI display (if ever fired)
  rest.lastFiredAt = _lastFiredAt ? new Date(_lastFiredAt).toISOString() : null;
  // Mask botToken partially for security
  if (rest.telegram?.botToken) {
    const raw = rest.telegram.botToken;
    rest.telegram = {
      ...rest.telegram,
      botToken: raw.length > 10
        ? `${raw.slice(0, 6)}${"*".repeat(raw.length - 10)}${raw.slice(-4)}`
        : "***",
    };
  }
  return rest;
}

// ── Route registration ────────────────────────────────────────────────────────

/**
 * Register all webhook management routes on a Fastify instance.
 *
 * @param {import("fastify").FastifyInstance} fastify
 */
export function registerWebhookRoutes(fastify) {

  // ── GET /api/v1/webhooks — list all rules ──────────────────────────────────
  fastify.get("/api/v1/webhooks", async (request, reply) => {
    const rules = getAllRules();
    return {
      total: rules.length,
      webhooks: rules.map(sanitizeRule),
    };
  });

  // ── POST /api/v1/webhooks — create a new rule ──────────────────────────────
  fastify.post("/api/v1/webhooks", async (request, reply) => {
    const err = validateRuleBody(request.body, true);
    if (err) {
      reply.code(400);
      return { ok: false, error: err };
    }

    const rule = addRule(request.body);
    reply.code(201);
    return { ok: true, webhook: sanitizeRule(rule) };
  });

  // ── GET /api/v1/webhooks/:id — get a single rule ───────────────────────────
  fastify.get("/api/v1/webhooks/:id", async (request, reply) => {
    const rule = getRuleById(request.params.id);
    if (!rule) {
      reply.code(404);
      return { ok: false, error: `Webhook rule '${request.params.id}' not found.` };
    }
    return { ok: true, webhook: sanitizeRule(rule) };
  });

  // ── PUT /api/v1/webhooks/:id — replace a rule ──────────────────────────────
  fastify.put("/api/v1/webhooks/:id", async (request, reply) => {
    const existing = getRuleById(request.params.id);
    if (!existing) {
      reply.code(404);
      return { ok: false, error: `Webhook rule '${request.params.id}' not found.` };
    }

    const err = validateRuleBody(request.body, true);
    if (err) {
      reply.code(400);
      return { ok: false, error: err };
    }

    const updated = updateRule(request.params.id, request.body);
    return { ok: true, webhook: sanitizeRule(updated) };
  });

  // ── PATCH /api/v1/webhooks/:id — partial update ───────────────────────────
  fastify.patch("/api/v1/webhooks/:id", async (request, reply) => {
    const existing = getRuleById(request.params.id);
    if (!existing) {
      reply.code(404);
      return { ok: false, error: `Webhook rule '${request.params.id}' not found.` };
    }

    // For PATCH we do not require all fields — only validate what's present
    const err = validateRuleBody(request.body, false);
    if (err) {
      reply.code(400);
      return { ok: false, error: err };
    }

    const updated = updateRule(request.params.id, request.body);
    return { ok: true, webhook: sanitizeRule(updated) };
  });

  // ── DELETE /api/v1/webhooks/:id — delete a rule ───────────────────────────
  fastify.delete("/api/v1/webhooks/:id", async (request, reply) => {
    const deleted = deleteRule(request.params.id);
    if (!deleted) {
      reply.code(404);
      return { ok: false, error: `Webhook rule '${request.params.id}' not found.` };
    }
    return { ok: true, message: `Webhook rule '${request.params.id}' deleted.` };
  });

  // ── PATCH /api/v1/webhooks/:id/toggle — enable / disable ─────────────────
  fastify.patch("/api/v1/webhooks/:id/toggle", async (request, reply) => {
    const existing = getRuleById(request.params.id);
    if (!existing) {
      reply.code(404);
      return { ok: false, error: `Webhook rule '${request.params.id}' not found.` };
    }

    const { enabled } = request.body || {};
    if (typeof enabled !== "boolean") {
      reply.code(400);
      return { ok: false, error: "Field 'enabled' must be a boolean (true/false)." };
    }

    const updated = toggleRule(request.params.id, enabled);
    return {
      ok: true,
      message: `Webhook rule '${updated.name}' ${enabled ? "enabled" : "disabled"}.`,
      webhook: sanitizeRule(updated),
    };
  });

  // ── POST /api/v1/webhooks/:id/test — send a test alert ───────────────────
  fastify.post("/api/v1/webhooks/:id/test", async (request, reply) => {
    const rule = getRuleById(request.params.id);
    if (!rule) {
      reply.code(404);
      return { ok: false, error: `Webhook rule '${request.params.id}' not found.` };
    }

    // Allow caller to specify which event type to simulate
    const event = VALID_EVENTS.includes(request.body?.event)
      ? request.body.event
      : "threat";

    // Build a realistic test payload based on event type
    const testPayload = {
      event,
      ruleName:  rule.name,
      ruleId:    rule.id,
      timestamp: new Date().toISOString(),
      senderIP:  request.body?.senderIP  || "10.0.0.1",
      hostname:  request.body?.hostname  || "test-router",
      // threat-specific
      srcIP:    "192.168.1.100",
      domain:   "malware-test.example.com",
      dstIP:    "1.2.3.4",
      threats:  ["malware_domain"],
      country:  "US",
      city:     "New York",
      app:      "Malware (Feed)",
      category: "Threats",
      asn:      12345,
      asnOrg:   "Example ISP",
      // qpm-specific
      qpm:       request.body?.qpm       || 1500,
      threshold: request.body?.threshold || rule.triggers?.qpmThreshold || 1000,
    };

    const result = await sendWebhook(rule, testPayload);

    if (result.ok) {
      return {
        ok: true,
        message: `Test alert sent successfully via ${rule.type}.`,
        status: result.status,
        responseBody: result.responseBody ?? null,
      };
    }

    reply.code(502);
    return {
      ok: false,
      message: `Test alert delivery failed via ${rule.type}.`,
      error:  result.error,
      status: result.status,
    };
  });
}
