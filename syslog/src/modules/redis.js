import Redis from "ioredis";
import { REDIS_URL, REDIS_ENABLED } from "./config.js";

let redis = null;

if (REDIS_ENABLED) {
    try {
        console.log("[redis] connecting to", REDIS_URL);
        redis = new Redis(REDIS_URL, {
            maxRetriesPerRequest: 3,
            retryStrategy(times) {
                const delay = Math.min(times * 50, 2000);
                return delay;
            },
        });

        redis.on("error", (err) => {
            console.error("[redis] error:", err.message);
        });

        redis.on("connect", () => {
            console.log("[redis] connected to server");
        });
    } catch (e) {
        console.error("[redis] initialization failed:", e.message);
    }
}

// Custom replacer for Set/Map
function jsonReplacer(key, value) {
    if (value instanceof Set) {
        return { _type: "Set", value: Array.from(value) };
    }
    if (value instanceof Map) {
        return { _type: "Map", value: Array.from(value.entries()) };
    }
    return value;
}

// Custom reviver for Set/Map
function jsonReviver(key, value) {
    if (value && typeof value === "object") {
        if (value._type === "Set") return new Set(value.value);
        if (value._type === "Map") return new Map(value.value);
    }
    return value;
}

/**
 * Persist an object to a Redis Hash
 */
export async function saveToHash(key, obj) {
    if (!redis || !obj) return;
    try {
        const flatObj = {};
        for (const [k, v] of Object.entries(obj)) {
            flatObj[k] = typeof v === "object" ? JSON.stringify(v, jsonReplacer) : v;
        }
        if (Object.keys(flatObj).length > 0) {
            await redis.hmset(key, flatObj);
        }
    } catch (e) {
        console.error(`[redis] failed to save hash ${key}:`, e.message);
    }
}

/**
 * Load an object from a Redis Hash
 */
export async function loadFromHash(key) {
    if (!redis) return null;
    try {
        const data = await redis.hgetall(key);
        if (!data || Object.keys(data).length === 0) return null;

        const obj = {};
        for (const [k, v] of Object.entries(data)) {
            try {
                obj[k] = JSON.parse(v, jsonReviver);
            } catch {
                obj[k] = v;
            }
        }
        return obj;
    } catch (e) {
        console.error(`[redis] failed to load hash ${key}:`, e.message);
        return null;
    }
}

/**
 * Increment a value in a Redis Hash
 */
export async function incrHashField(hashKey, field, by = 1) {
    if (!redis) return;
    try {
        await redis.hincrby(hashKey, field, by);
    } catch (e) {
        console.error(`[redis] failed to incr hash field ${hashKey}:${field}:`, e.message);
    }
}

/**
 * Persist an object to a Redis Hash with TTL
 */
export async function saveToHashWithTTL(key, obj, ttlSeconds) {
    if (!redis || !obj) return;
    try {
        const flatObj = {};
        for (const [k, v] of Object.entries(obj)) {
            flatObj[k] = typeof v === "object" ? JSON.stringify(v, jsonReplacer) : v;
        }
        if (Object.keys(flatObj).length > 0) {
            const pipeline = redis.multi();
            pipeline.hmset(key, flatObj);
            if (Number.isFinite(ttlSeconds) && ttlSeconds > 0) {
                pipeline.expire(key, Math.floor(ttlSeconds));
            }
            await pipeline.exec();
        }
    } catch (e) {
        console.error(`[redis] failed to save hash with TTL ${key}:`, e.message);
    }
}

export default redis;
