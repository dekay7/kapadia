/**
 * SSRF-checked URL validation and fetching.
 */

import { isBlockedHost, isIPHost, isPrivateAddress, normalizeHost } from './ip.js';
import { dohLookup } from './doh.js';

export const MAX_REDIRECTS = 5;

/** Returns an error message, or null if the URL may be requested (before DNS). */
export function validateUrl(raw) {
  let parsed;
  try { parsed = new URL(raw); } catch { return 'Invalid URL format.'; }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return `Scheme "${parsed.protocol}" is not allowed. Only http and https are supported.`;
  }
  if (isBlockedHost(parsed.hostname)) return 'Private, reserved and internal hosts are not allowed.';
  return null;
}

/** validateUrl, then check every address the hostname resolves to. */
export async function ssrfCheck(url) {
  const err = validateUrl(url);
  if (err) return err;
  const host = normalizeHost(new URL(url).hostname);
  if (isIPHost(host)) return null;

  const lookups = await Promise.all([dohLookup(host, 'A'), dohLookup(host, 'AAAA')]);
  if (lookups.every(l => !l.ok)) return 'Could not resolve the hostname to check it.';
  const bad = lookups.flatMap(l => l.records).find(r => isPrivateAddress(r.data));
  return bad ? `Resolved address "${bad.data}" is in a private or reserved range.` : null;
}

export class BlockedError extends Error {}

/** fetch() that follows redirects by hand and re-validates every hop. */
export async function safeFetch(startUrl, init = {}) {
  let url = startUrl;
  for (let hop = 0; hop <= MAX_REDIRECTS; hop++) {
    const err = await ssrfCheck(url);
    if (err) throw new BlockedError(err);
    const res = await fetch(url, { ...init, redirect: 'manual' });
    const location = [301, 302, 303, 307, 308].includes(res.status) && res.headers.get('location');
    if (!location) return { res, url };
    await res.body?.cancel();
    url = new URL(location, url).href;
  }
  throw new BlockedError('Too many redirects.');
}
