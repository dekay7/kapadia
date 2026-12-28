/**
 * KV-based fixed-window rate limiter (per-IP, per-endpoint, 60 s default window).
 *
 * Requires a KV namespace bound as RATE_LIMIT in wrangler.toml.
 * Gracefully degrades to a no-op when the binding is absent (local dev).
 *
 * Usage:
 *   const limited = await enforceRateLimit(context.env, 'dns', ip);
 *   if (limited) return limited;
 */

import { cors } from './cors.js';

// [maxRequests, windowSeconds]
const LIMITS = {
  dns:       [20, 60],
  link:      [10, 60],
  chain:     [5,  60],
  osint:     [5,  60],
  leak:      [30, 60],
  scan:      [5,  60],
};

export async function enforceRateLimit(env, endpoint, ip) {
  if (!env.RATE_LIMIT) return null;

  const [max, window] = LIMITS[endpoint] ?? [30, 60];
  // The window number is in the key, so renewing the TTL never extends a block.
  const key = `${endpoint}:${ip}:${Math.floor(Date.now() / 1000 / window)}`;
  const tooMany = () => cors({ error: 'Too many requests. Please wait before trying again.' }, 429);

  const count = parseInt(await env.RATE_LIMIT.get(key), 10) || 0;
  if (count >= max) return tooMany();
  try {
    // KV rejects expirationTtl under 60 s.
    await env.RATE_LIMIT.put(key, String(count + 1), { expirationTtl: Math.max(60, window) });
  } catch {
    return tooMany(); // KV refuses rapid writes to one key
  }
  return null;
}
