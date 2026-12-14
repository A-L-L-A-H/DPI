/**
 * webhookSender.js — Delivers alert payloads to Telegram bots or generic HTTP endpoints.
 *
 * Exports:
 *   sendTelegram(rule, payload)  → Promise<{ ok, status?, error? }>
 *   sendUrl(rule, payload)       → Promise<{ ok, status?, error? }>
 *   sendWebhook(rule, payload)   → Promise<{ ok, status?, error? }>  (auto-dispatch)
 *
 * Dependencies:
 *   axios (already in package.json)
 */

import axios from "axios";

const DEFAULT_TIMEOUT_MS = 10_000;

// ── Telegram ──────────────────────────────────────────────────────────────────

/**
 * Format a payload object into a Telegram HTML message string.
 *
 * @param {object} payload  — alert payload from webhookEngine
 * @returns {string}
 */
function formatTelegramMessage(payload) {
  const esc = (s) =>
    String(s ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;");
  const parseRiskReason = (reason) => {
    const raw = String(reason || "");
    const parts = raw.split(":");
    if (parts.length < 3) {
      return {
        sourceLabel: "Signal",
        key: raw,
        deltaRaw: "0",
        deltaNum: 0,
      };
    }
    const [source, key, delta] = parts;
    const sourceLabel =
      source === "ip"
        ? "IP"
        : source === "domain"
          ? "Domain"
          : source === "fingerprint"
            ? "Fingerprint"
            : source === "correlation"
              ? "Correlation"
          : source === "collective"
            ? "Collective"
              : source;
    const deltaNum = Number(String(delta).replace(/[^\d+-]/g, ""));
    return {
      sourceLabel,
      key,
      deltaRaw: delta,
      deltaNum: Number.isFinite(deltaNum) ? deltaNum : 0,
    };
  };
  const formatRiskReason = (reason) => {
    const parsed = parseRiskReason(reason);
    const emoji =
      parsed.deltaNum >= 30
        ? "🔴"
        : parsed.deltaNum >= 15
          ? "🟠"
          : parsed.deltaNum > 0
            ? "🟡"
            : parsed.deltaNum < 0
              ? "🟢"
              : "⚪";
    return `${emoji} ${esc(parsed.sourceLabel)} ${esc(parsed.key)} (${esc(parsed.deltaRaw)})`;
  };

  const lines = [];

  // ── Header ──
  const icon =
    payload.event === "threat"     ? "🚨" :
    payload.event === "new_sender" ? "🆕" :
    payload.event === "high_qpm"   ? "⚡" : "🔔";

  lines.push(`${icon} <b>[DPI Alert] ${esc(payload.event?.toUpperCase())}</b>`);
  lines.push(`🕐 <i>${esc(payload.timestamp)}</i>`);
  lines.push("");

  // ── Sender info ──
  if (payload.senderIP) {
    lines.push(`📡 <b>Sender:</b> <code>${esc(payload.senderIP)}</code>`);
    if (payload.hostname && payload.hostname !== "unknown") {
      lines.push(`   <b>Host:</b> ${esc(payload.hostname)}`);
    }
  }

  // ── Event-specific fields ──
  if (payload.event === "threat") {
    if (payload.srcIP) {
      lines.push(`👤 <b>Client:</b> <code>${esc(payload.srcIP)}</code>`);
    }
    if (payload.domain) {
      lines.push(`🌐 <b>Domain:</b> <code>${esc(payload.domain)}</code>`);
    }
    if (payload.dstIP) {
      lines.push(`🎯 <b>Dst IP:</b> <code>${esc(payload.dstIP)}</code>`);
    }
    if (payload.threats?.length) {
      lines.push(`⚠️ <b>Threats:</b> ${payload.threats.map(esc).join(", ")}`);
    }
    if (payload.threatScore !== null && payload.threatScore !== undefined) {
      const level = payload.threatLevel ? ` (${esc(payload.threatLevel)})` : "";
      lines.push(`📊 <b>Threat Score:</b> ${esc(payload.threatScore)}/100${level}`);
    }
    if ((payload.collectiveBoost || 0) > 0) {
      lines.push(
        `🧬 <b>Collective Boost:</b> +${esc(payload.collectiveBoost)} (unique clients: ${esc(payload.collectiveUniqueClients || 1)})`,
      );
      if (
        payload.collectiveIncremented &&
        Array.isArray(payload.collectivePreviousClients) &&
        payload.collectivePreviousClients.length > 0
      ) {
        const prev = payload.collectivePreviousClients
          .slice(-10)
          .map((ip) => `<code>${esc(ip)}</code>`)
          .join(", ");
        lines.push(`👥 <b>Previously Seen Clients:</b> ${prev}`);
      }
    }
    if (Array.isArray(payload.threatReasons) && payload.threatReasons.length > 0) {
      const sortedReasons = [...payload.threatReasons].sort((a, b) => {
        const da = Math.abs(parseRiskReason(a).deltaNum);
        const db = Math.abs(parseRiskReason(b).deltaNum);
        return db - da;
      });
      lines.push(`🧠 <b>Risk Signals:</b>`);
      for (const reason of sortedReasons) {
        lines.push(`   ${formatRiskReason(reason)}`);
      }
    }
    if (payload.country) {
      lines.push(`🗺️ <b>Country:</b> ${esc(payload.country)}`);
    }
    if (payload.city) {
      lines.push(`🏙️ <b>City:</b> ${esc(payload.city)}`);
    }
    if (payload.asn || payload.asnOrg) {
      const asnValue = payload.asn ? `AS${esc(payload.asn)}` : "-";
      const asnOrgValue = payload.asnOrg ? esc(payload.asnOrg) : "-";
      lines.push(`🏢 <b>ASN:</b> ${asnValue} | ${asnOrgValue}`);
    }
    if (payload.app) {
      lines.push(`📱 <b>App:</b> ${esc(payload.app)}`);
    }
    if (payload.category) {
      lines.push(`🏷️ <b>Category:</b> ${esc(payload.category)}`);
    }
  }

  if (payload.event === "high_qpm") {
    lines.push(`📈 <b>QPM:</b> ${esc(payload.qpm)} (threshold: ${esc(payload.threshold)})`);
  }

  if (payload.event === "new_sender") {
    lines.push(`ℹ️ New syslog sender detected: <code>${esc(payload.senderIP)}</code>`);
  }

  // ── Rule name footer ──
  lines.push("");
  lines.push(`🔖 Rule: <i>${esc(payload.ruleName)}</i>`);

  return lines.join("\n");
}

/**
 * Send a Telegram message via Bot API.
 *
 * @param {object} rule     — webhook rule from webhookConfig
 * @param {object} payload  — alert payload
 * @returns {Promise<{ ok: boolean, status?: number, error?: string }>}
 */
export async function sendTelegram(rule, payload) {
  const { botToken, chatId, parseMode = "HTML" } = rule.telegram || {};

  if (!botToken || !chatId) {
    return { ok: false, error: "Missing botToken or chatId in telegram config" };
  }

  const text =
    parseMode === "HTML"
      ? formatTelegramMessage(payload)
      : formatTelegramMessage(payload).replace(/<[^>]+>/g, ""); // strip HTML tags for Markdown mode

  const url = `https://api.telegram.org/bot${botToken}/sendMessage`;

  try {
    const res = await axios.post(
      url,
      {
        chat_id:    chatId,
        text,
        parse_mode: parseMode,
        disable_web_page_preview: true,
      },
      { timeout: DEFAULT_TIMEOUT_MS },
    );

    if (res.data?.ok) {
      return { ok: true, status: res.status };
    }

    return {
      ok: false,
      status: res.status,
      error: res.data?.description || "Telegram API returned ok=false",
    };
  } catch (e) {
    const status  = e.response?.status;
    const errBody = e.response?.data?.description || e.message;
    console.error(`[webhook/telegram] Rule "${rule.name}" failed: ${errBody}`);
    return { ok: false, status, error: errBody };
  }
}

// ── Generic URL ───────────────────────────────────────────────────────────────

/**
 * Interpolate a body template string.
 * Replaces {{key}} with payload[key] (JSON-stringified if object).
 *
 * Example template:
 *   '{"text": "Alert: {{event}} from {{senderIP}}"}'
 *
 * @param {string} template
 * @param {object} payload
 * @returns {string}
 */
function interpolateTemplate(template, payload) {
  return template.replace(/\{\{(\w+)\}\}/g, (_, key) => {
    const val = payload[key];
    if (val === undefined || val === null) return "";
    if (typeof val === "object") return JSON.stringify(val);
    return String(val);
  });
}

/**
 * Send payload to a generic HTTP endpoint.
 *
 * @param {object} rule     — webhook rule from webhookConfig
 * @param {object} payload  — alert payload
 * @returns {Promise<{ ok: boolean, status?: number, error?: string }>}
 */
export async function sendUrl(rule, payload) {
  const {
    endpoint,
    method    = "POST",
    headers   = {},
    bodyTemplate = null,
  } = rule.url || {};

  if (!endpoint) {
    return { ok: false, error: "Missing endpoint in url config" };
  }

  // Build body
  let body;
  let contentType = headers["Content-Type"] || headers["content-type"] || "application/json";

  if (bodyTemplate) {
    // Custom template — keep as string
    body = interpolateTemplate(bodyTemplate, payload);
    // If template looks like JSON, send as JSON, else as plain text
    contentType = contentType || "application/json";
  } else {
    // Default: send full payload as JSON
    body = payload;
    contentType = "application/json";
  }

  const mergedHeaders = {
    "Content-Type": contentType,
    "User-Agent":   "DPI-Webhook/1.0",
    ...headers,
  };

  try {
    const config = {
      method:  method.toUpperCase(),
      url:     endpoint,
      headers: mergedHeaders,
      timeout: DEFAULT_TIMEOUT_MS,
    };

    // Only attach body for methods that support it
    if (["POST", "PUT", "PATCH"].includes(config.method)) {
      config.data = body;
    }

    const res = await axios(config);

    const ok = res.status >= 200 && res.status < 300;
    const responseBody =
      typeof res.data === "string"
        ? res.data.slice(0, 2000)
        : JSON.stringify(res.data ?? null).slice(0, 2000);
    return { ok, status: res.status, responseBody };
  } catch (e) {
    const status  = e.response?.status;
    const errBody = e.response?.data
      ? JSON.stringify(e.response.data).slice(0, 200)
      : e.message;
    console.error(`[webhook/url] Rule "${rule.name}" → ${endpoint} failed: ${errBody}`);
    return { ok: false, status, error: errBody };
  }
}

// ── Auto-dispatch ─────────────────────────────────────────────────────────────

/**
 * Dispatch to the correct sender based on rule.type.
 *
 * @param {object} rule     — webhook rule
 * @param {object} payload  — alert payload
 * @returns {Promise<{ ok: boolean, status?: number, error?: string }>}
 */
export async function sendWebhook(rule, payload) {
  if (rule.type === "telegram") {
    return sendTelegram(rule, payload);
  }
  if (rule.type === "url") {
    return sendUrl(rule, payload);
  }
  return { ok: false, error: `Unknown rule type: ${rule.type}` };
}
