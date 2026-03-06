import Redis from "ioredis";
import { REDIS_URL, REDIS_ENABLED } from "./config.js";

let redis = null;

if (REDIS_ENABLED) {
    try {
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

/**
 * Persist an object to a Redis Hash
 */
export async function saveToHash(key, obj) {
    if (!redis || !obj) return;
    try {
        const flatObj = {};
        for (const [k, v] of Object.entries(obj)) {
            flatObj[k] = typeof v === "object" ? JSON.stringify(v) : v;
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
                obj[k] = JSON.parse(v);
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

export default redis;
