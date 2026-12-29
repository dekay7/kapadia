/**
 * Fixed-window rate limiter (per-IP / IPv6 /64, per-endpoint, 60 s default window).
 *
 * Uses an atomic in-isolate counter paired with best-effort Cloudflare Cache API
 * sync within the edge location, avoiding Workers KV writes (Free tier: 1,000/day)
 * so heavy traffic can never exhaust KV quota and lock out unrelated visitors.
 * Also supports a native Cloudflare Rate Limiting binding (env.RATE_LIMITER) if bound.
 *
 * Gracefully degrades to a no-op when neither a binding nor edge Cache API is present
 * (local dev / unit tests with empty env).
 */

import { cors } from './cors.js';
import { rateLimitClientKey } from './ip.js';

// [maxRequests, windowSeconds]
export const LIMITS = {
  info:      [60, 60],
  dns:       [20, 60],
  link:      [10, 60],
  chain:     [5,  60],
  osint:     [5,  60],
  leak:      [30, 60],
  scan:      [5,  60],
  mcp:       [30, 60],
  'drop-code': [20, 60],
  'drop-lan':  [30, 60],
  stream:      [60, 60],
};

const MAX_ENTRIES = 10000;
const CACHE_SYNC_INTERVAL_MS = 1000;
const memWindows = new Map();

export function resetRateLimitState() {
  memWindows.clear();
}

function pruneExpired(nowSec) {
  if (memWindows.size <= 2000) return;
  for (const [k, entry] of memWindows) {
    if (entry.expiresAt <= nowSec) memWindows.delete(k);
  }
  while (memWindows.size >= MAX_ENTRIES) {
    const oldest = memWindows.keys().next().value;
    if (oldest === undefined) break;
    memWindows.delete(oldest);
  }
}

async function readCacheCount(cache, cacheUrl) {
  try {
    const hit = await cache.match(cacheUrl);
    if (!hit) return 0;
    const n = parseInt(await hit.text(), 10);
    return Number.isFinite(n) && n > 0 ? n : 0;
  } catch {
    return 0;
  }
}

async function writeCacheCount(cache, cacheUrl, count, ttlSec) {
  try {
    await cache.put(cacheUrl, new Response(String(count), {
      headers: { 'Cache-Control': `public, max-age=${ttlSec}` },
    }));
  } catch {
    // Best-effort cross-isolate sync; never fail closed to 429 on cache errors.
  }
}

export async function enforceRateLimit(env, endpoint, ip, opts = {}) {
  const cache = opts.cache ?? (typeof caches !== 'undefined' ? caches?.default ?? null : null);
  const nativeLimiter = typeof env?.RATE_LIMITER?.limit === 'function' ? env.RATE_LIMITER : null;
  const active = Boolean(opts.force || nativeLimiter || env?.RATE_LIMIT || cache);
  if (!active) return null;

  const [max, window] = LIMITS[endpoint] ?? [30, 60];
  const clientKey = rateLimitClientKey(ip);
  const tooMany = () => cors({ error: 'Too many requests. Please wait before trying again.' }, 429);

  if (nativeLimiter) {
    try {
      const { success } = await nativeLimiter.limit({ key: `${endpoint}:${clientKey}` });
      if (!success) return tooMany();
    } catch {
      // Fall through to in-isolate limiter if native binding errors.
    }
  }

  const nowMs = opts.now ?? Date.now();
  const nowSec = Math.floor(nowMs / 1000);
  const windowId = Math.floor(nowSec / window);
  const key = `${endpoint}:${clientKey}:${windowId}`;

  pruneExpired(nowSec);

  let entry = memWindows.get(key);
  if (!entry) {
    entry = {
      base: 0,
      local: 0,
      lastWritten: 0,
      lastSync: 0,
      syncing: null,
      expiresAt: (windowId + 1) * window,
    };
    memWindows.set(key, entry);
  }

  // Reserve a slot synchronously before any await so concurrent bursts cannot race.
  if (entry.base + entry.local >= max) return tooMany();
  const slot = ++entry.local;

  if (cache) {
    const cacheUrl = `https://rate-limit.kapadia.internal/${encodeURIComponent(endpoint)}/${encodeURIComponent(clientKey)}/${windowId}`;
    if (!entry.lastSync || nowMs - entry.lastSync >= CACHE_SYNC_INTERVAL_MS) {
      if (!entry.syncing) {
        entry.syncing = readCacheCount(cache, cacheUrl).then(cached => {
          if (cached > entry.lastWritten) {
            entry.base += cached - entry.lastWritten;
            entry.lastWritten = cached;
          }
          entry.lastSync = opts.now ?? Date.now();
        }).finally(() => {
          entry.syncing = null;
        });
      }
      await entry.syncing;
    }

    if (entry.base + slot > max) return tooMany();

    const total = Math.min(max, entry.base + entry.local);
    if (total > entry.lastWritten) {
      entry.lastWritten = total;
      const ttl = Math.max(1, entry.expiresAt - nowSec);
      await writeCacheCount(cache, cacheUrl, total, ttl);
    }
  }

  return null;
}
