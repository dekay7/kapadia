/**
 * GET /api/dns?domain=example.com
 * Fetches common DNS records using Cloudflare's DoH API.
 */

import { cors, corsOptions } from '../lib/cors.js';
import { enforceRateLimit } from '../lib/rate-limit.js';
import { dohLookup } from '../lib/doh.js';

const TYPES = ['A', 'AAAA', 'MX', 'TXT', 'CNAME', 'NS', 'SOA'];

export const meta = {
  path: '/api/dns',
  tool: 'dns',
  mcpName: 'dns_lookup',
  summary: 'Look up A, AAAA, CNAME, MX, NS, TXT, and SOA DNS records for a domain, unscored. For a security verdict use security_scan.',
  returns: 'A, AAAA, CNAME, MX, NS, TXT, SOA',
  rateLimit: '20/min',
  params: [
    { name: 'domain', description: 'Domain name to query, e.g. example.com', required: true },
  ],
  responses: { 400: 'Invalid domain', 404: 'Domain does not exist', 429: 'Rate limit exceeded', 502: 'Upstream DNS lookup failed' },
};

/** Accepts a pasted URL. Returns the bare domain, or null if it is not one. */
export function normalizeDomain(raw) {
  const domain = raw.trim().toLowerCase()
    .replace(/^https?:\/\//, '')
    .split(/[/?#]/)[0]
    .replace(/\.$/, '');
  const labels = domain.split('.');
  const valid = domain.length <= 253
    && labels.length >= 2
    && labels.every(l => /^[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?$/.test(l))
    && /^([a-z]{2,}|xn--[a-z0-9-]+)$/.test(labels.at(-1));
  return valid ? domain : null;
}

export async function onRequestGet(context) {
  const { request, env } = context;

  const ip = request.headers.get('CF-Connecting-IP') || 'unknown';
  const limited = await enforceRateLimit(env, 'dns', ip);
  if (limited) return limited;

  const rawDomain = new URL(request.url).searchParams.get('domain');
  if (!rawDomain) return cors({ error: 'Missing domain parameter' }, 400);

  const domain = normalizeDomain(rawDomain);
  if (!domain) return cors({ error: 'Invalid domain format' }, 400);

  const lookups = await Promise.all(TYPES.map(type => dohLookup(domain, type)));
  const results = {};
  TYPES.forEach((type, i) => {
    results[type] = lookups[i].records.map(r => ({ name: r.name, ttl: r.TTL, data: r.data }));
  });

  // Types whose lookup failed, so an empty list is not read as "no record".
  const failed = TYPES.filter((_, i) => !lookups[i].ok);
  if (failed.length) results.failed = failed;

  if (lookups.every(l => !l.records.length)) {
    if (lookups.some(l => l.status === 3)) return cors({ error: 'domain does not exist' }, 404);
    // An empty result is only trustworthy if every lookup worked.
    if (lookups.some(l => !l.ok)) return cors({ error: 'dns lookup failed. try again' }, 502);
  }

  return cors(results);
}

export { corsOptions as onRequestOptions };
