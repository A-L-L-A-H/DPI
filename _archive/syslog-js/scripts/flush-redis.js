// flush-redis.js
// Script untuk menghapus semua data di Redis (FLUSHALL)
// Jalankan: node flush-redis.js

import Redis from "ioredis";

const REDIS_URL = "redis://default:FlJCyHIhQMcfMW1vHFeypu7aDiE0GpQzZlPh2rCTKJJrZOKPXJ3y7WgtvkE7brzT@160.22.193.46:9379/0";

async function flushAll() {
  const redis = new Redis(REDIS_URL);
  try {
    console.log("[redis] Connecting...");
    await redis.ping();
    const before = await redis.dbsize();
    console.log(`[redis] Connected. Total keys before flush: ${before}`);
    console.log("[redis] Flushing all data...");
    const result = await redis.flushall();
    const after = await redis.dbsize();
    if (result === 'OK') {
      console.log(`[redis] All data flushed (FLUSHALL success), total keys before: ${before}, after: ${after}`);
    } else {
      console.warn(`[redis] FLUSHALL returned: ${result}, total keys before: ${before}, after: ${after}`);
    }
  } catch (e) {
    console.error("[redis] Error:", e.message);
  } finally {
    redis.disconnect();
  }
}

flushAll();
