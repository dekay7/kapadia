/**
 * GET /api/chain
 * Supply Chain Auditor for kapadia.org
 *
 * Query params:
 *   url = page URL to audit (URL-encoded)
 *
 * Security:
 *   - Only http: and https: schemes accepted
 *   - Private/reserved IP ranges blocked (SSRF prevention)
 *   - DoH pre-resolution applied to target page URL AND each extracted resource URL
 *   - Redirects followed by hand (max 5), every hop re-checked
 *   - Max 20 external resources analyzed
 *   - HTML body capped at 128 KB; resource bodies capped at 256 KB
 *   - CORS restricted to kapadia.org; responses never cached
 */

export const meta = {
  path: '/api/chain',
  tool: 'chain',
  mcpName: 'audit_chain',
  summary: 'Audit external scripts and stylesheets loaded by a public web page for SRI hashes, matches with cdnjs hashes, and supply-chain risk. Covers third-party files only, not the site\'s own security.',
  returns: 'external scripts, SRI/npm hashes, risk',
  rateLimit: '5/min',
  params: [
    { name: 'url', description: 'Public http(s) web page URL to audit. Only ports 80 and 443, with no username or password', required: true, format: 'uri' },
  ],
  responses: { 400: 'Invalid or private/internal URL, too many redirects, or a name that could not be checked', 429: 'Rate limit exceeded', 502: 'Target page unreachable' },
};

import { cors, corsOptions } from '../lib/cors.js';
import { enforceRateLimit } from '../lib/rate-limit.js';
import { BlockedError, safeFetch, validateUrl } from '../lib/safe-fetch.js';
import { baseUrlOf, parseTags } from '../lib/html.js';

const SERVICE_UA     = 'kapadia.org-chain/1.0 (https://kapadia.org/chain/)';

const MAX_RESOURCES  = 20;
const MAX_PER_ORIGIN = 4;
const HTML_TIMEOUT   = 8000;
const RES_TIMEOUT    = 6000;
const NPM_TIMEOUT    = 5000;
const HTML_CAP_BYTES = 131072;  // 128 KB
const RES_CAP_BYTES  = 262144;  // 256 KB

// ── Streaming body reader with cap ────────────────────────────────────────────

export async function readCapped(res, maxBytes) {
  if (!res.body) return { buf: new Uint8Array(0), truncated: false };
  const reader = res.body.getReader();
  const chunks = [];
  let total = 0;
  try {
    // Read past the cap so that "exactly the cap" is not called truncated
    while (total <= maxBytes) {
      const { done, value } = await reader.read();
      if (done) break;
      chunks.push(value);
      total += value.length;
    }
  } finally {
    reader.cancel().catch(() => {});
  }
  const buf = new Uint8Array(Math.min(total, maxBytes));
  let off = 0;
  for (const c of chunks) {
    const part = c.subarray(0, buf.length - off);
    buf.set(part, off);
    off += part.length;
  }
  return { buf, truncated: total > maxBytes };
}

// ── Hash computation ──────────────────────────────────────────────────────────

function bufToHex(ab) {
  return Array.from(new Uint8Array(ab)).map(b => b.toString(16).padStart(2, '0')).join('');
}

function bufToBase64(ab) {
  const bytes = new Uint8Array(ab);
  let bin = '';
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin);
}

export async function computeHashes(buffer) {
  const [raw256, raw384, raw512] = await Promise.all(
    ['SHA-256', 'SHA-384', 'SHA-512'].map(alg => crypto.subtle.digest(alg, buffer)),
  );
  return {
    sha256: bufToHex(raw256),
    sha256b64: bufToBase64(raw256),
    sha384b64: bufToBase64(raw384),
    sha512: bufToHex(raw512),
    sha512b64: bufToBase64(raw512),
  };
}

// ── HTML parsing helpers ──────────────────────────────────────────────────────

/**
 * External scripts and stylesheets as [{ url, integrity }], keyed on the full URL.
 * skipped, on the returned array, counts the ones over the limits, which are not audited.
 */
export function extractResources(html, pageUrl) {
  const origin = new URL(pageUrl).origin;
  const baseUrl = baseUrlOf(html, pageUrl);
  const found = new Map();
  const skipped = new Set();
  const perOrigin = new Map();
  const tags = parseTags(html);
  const scripts = tags.filter(t => t.name === 'script').map(t => [t.attrs.src, t.attrs.integrity]);
  const styles = tags
    .filter(t => t.name === 'link' && t.attrs.rel?.toLowerCase().split(/\s+/).includes('stylesheet'))
    .map(t => [t.attrs.href, t.attrs.integrity]);

  for (const [raw, attr] of [...scripts, ...styles]) {
    if (!raw?.trim()) continue;
    let url;
    try { url = new URL(raw.trim(), baseUrl); } catch { continue; }
    if (url.protocol !== 'http:' && url.protocol !== 'https:') continue;
    if (url.origin === origin) continue;  // same-origin, skip
    url.hash = '';

    const integrity = attr?.trim() || null;
    const seen = found.get(url.href);
    if (seen) {
      seen.integrity ||= integrity;
    } else if (found.size < MAX_RESOURCES && (perOrigin.get(url.origin) || 0) < MAX_PER_ORIGIN) {
      perOrigin.set(url.origin, (perOrigin.get(url.origin) || 0) + 1);
      found.set(url.href, { url: url.href, integrity });
    } else {
      skipped.add(url.href);
    }
  }

  return Object.assign([...found.values()], { skipped: skipped.size });
}

const PAYMENT_HOSTS = /(^|\.)(js\.stripe\.com|checkout\.stripe\.com|paypal\.com|paypalobjects\.com|braintreegateway\.com|checkout\.razorpay\.com|adyen\.com|squareup\.com|squarecdn\.com|paddle\.com|pay\.google\.com)$/;
const PAYMENT_FIELD = /credit[-_]?card|card[-_]?(number|num|exp)|\bcc-(number|csc|exp|name)|cvv|cvc|checkout|payment|stripe|paypal/i;
const PAYMENT_ATTRS = ['name', 'id', 'autocomplete', 'action', 'data-stripe', 'data-braintree-name'];

function isPaymentScript(src) {
  try { return PAYMENT_HOSTS.test(new URL(src, 'https://relative.invalid').hostname); } catch { return false; }
}

export function detectSensitivity(html) {
  const tags = parseTags(html);
  const hasAuthForm = tags.some(t => t.name === 'input' && /^(password|email)$/i.test(t.attrs.type || ''));

  const hasPaymentForm = tags.some(({ name, attrs }) => {
    if (name === 'script') return Boolean(attrs.src) && isPaymentScript(attrs.src);
    if (name !== 'form' && name !== 'input' && name !== 'select') return false;
    return PAYMENT_ATTRS.some(a => PAYMENT_FIELD.test(attrs[a] || ''));
  });

  return { hasAuthForm, hasPaymentForm };
}

// ── npm CDN pattern matching ──────────────────────────────────────────────────

function matchCdnPattern(url) {
  const u = new URL(url);

  // jsDelivr: cdn.jsdelivr.net/npm/@scope/pkg@ver/file  or  cdn.jsdelivr.net/npm/pkg@ver/file
  const jsdelivr = u.hostname === 'cdn.jsdelivr.net'
    && u.pathname.startsWith('/npm/');
  if (jsdelivr) {
    const path = u.pathname.slice(5); // strip /npm/
    const m = path.match(/^(@[^/]+\/[^@/]+|[^@/]+)@([^/]+)\/(.+)$/);
    if (m) return { cdn: 'jsdelivr', pkg: m[1], version: m[2], file: m[3] };
  }

  // unpkg: unpkg.com/@scope/pkg@ver/file  or  unpkg.com/pkg@ver/file
  if (u.hostname === 'unpkg.com') {
    const path = u.pathname.slice(1);
    const m = path.match(/^(@[^/]+\/[^@/]+|[^@/]+)@([^/]+)\/(.+)$/);
    if (m) return { cdn: 'unpkg', pkg: m[1], version: m[2], file: m[3] };
  }

  // cdnjs: cdnjs.cloudflare.com/ajax/libs/pkg/ver/file
  if (u.hostname === 'cdnjs.cloudflare.com' && u.pathname.startsWith('/ajax/libs/')) {
    const path = u.pathname.slice(11);
    const m = path.match(/^([^/]+)\/([^/]+)\/(.+)$/);
    if (m) {
      let file = m[3];
      try { file = decodeURIComponent(file); } catch { /* keep as written */ }
      return { cdn: 'cdnjs', pkg: m[1], version: m[2], file };
    }
  }

  return null;
}

async function npmResolve(url) {
  const cdn = matchCdnPattern(url);
  if (!cdn) return null;

  try {
    if (cdn.cdn === 'cdnjs') {
      const apiUrl = `https://api.cdnjs.com/libraries/${encodeURIComponent(cdn.pkg)}/${encodeURIComponent(cdn.version)}?fields=sri`;
      const res = await fetch(apiUrl, { signal: AbortSignal.timeout(NPM_TIMEOUT), headers: { 'User-Agent': SERVICE_UA } });
      if (!res.ok) return { cdn: cdn.cdn, pkg: cdn.pkg, version: cdn.version, file: cdn.file, integrity: null, integrity_type: 'file', error: 'unavailable' };
      const data = await res.json();
      const sri = data.sri && Object.hasOwn(data.sri, cdn.file) ? data.sri[cdn.file] : null;
      return { cdn: cdn.cdn, pkg: cdn.pkg, version: cdn.version, file: cdn.file, integrity: sri, integrity_type: 'file' };
    }

    // jsDelivr / unpkg → npm registry
    const regUrl = `https://registry.npmjs.org/${encodeURIComponent(cdn.pkg)}/${encodeURIComponent(cdn.version)}`;
    const res = await fetch(regUrl, { signal: AbortSignal.timeout(NPM_TIMEOUT), headers: { Accept: 'application/json', 'User-Agent': SERVICE_UA } });
    if (!res.ok) return { cdn: cdn.cdn, pkg: cdn.pkg, version: cdn.version, file: cdn.file, integrity: null, integrity_type: 'tarball', error: 'unavailable' };
    const data = await res.json();
    const integrity = data.dist?.integrity || null;
    return { cdn: cdn.cdn, pkg: cdn.pkg, version: cdn.version, file: cdn.file, integrity, integrity_type: 'tarball' };
  } catch {
    return { cdn: cdn?.cdn, pkg: cdn?.pkg, version: cdn?.version, file: cdn?.file, integrity: null, integrity_type: null, error: 'unavailable' };
  }
}

// ── SRI comparison ────────────────────────────────────────────────────────────

const SRI_ALGORITHMS = ['sha512', 'sha384', 'sha256'];  // strongest first

/** The hashes a browser would enforce (strongest algorithm only), or null. */
function sriTokens(value) {
  const tokens = (value || '').trim().split(/\s+/)
    .map(t => t.match(/^(sha256|sha384|sha512)-([A-Za-z0-9+/_-]+={0,2})(\?.*)?$/))
    .filter(Boolean);
  const alg = SRI_ALGORITHMS.find(a => tokens.some(t => t[1] === a));
  if (!alg) return null;
  const plain = d => d.replace(/-/g, '+').replace(/_/g, '/').replace(/=+$/, '');
  return { alg, digests: tokens.filter(t => t[1] === alg).map(t => plain(t[2])) };
}

export function checkSri(hashes, sriValue) {
  const sri = sriTokens(sriValue);
  if (!sri) return null;
  return sri.digests.includes(hashes[`${sri.alg}b64`].replace(/=+$/, ''));
}

// cdnjs publishes a hash of the file itself. The npm registry only hashes the
// tarball, which cannot be compared with a single file.
export function npmIntegrityMatch(npmInfo, hashes) {
  if (!hashes || npmInfo?.integrity_type !== 'file') return null;
  return checkSri(hashes, npmInfo.integrity);
}

// ── Per-resource risk scoring ─────────────────────────────────────────────────

export function scoreResource(sri_present, sri_match, npm_match, consensus_match) {
  let score = 0;

  if (!sri_present)                        score += 10;
  if (sri_present && sri_match === false)  score += 40;
  if (npm_match === false)                 score += 20;
  if (consensus_match === false)           score += 25;
  if (npm_match === true && !sri_present)  score -= 5;

  if (score >= 40) return { score, level: 'critical' };
  if (score >= 20) return { score, level: 'high' };
  if (score >= 10) return { score, level: 'medium' };
  return { score: Math.max(0, score), level: 'low' };
}

// ── Analyze a single resource ─────────────────────────────────────────────────

async function fetchResource(url, checked) {
  const { res } = await safeFetch(url, {
    signal: AbortSignal.timeout(RES_TIMEOUT),
    headers: { 'Accept-Encoding': 'identity', 'User-Agent': SERVICE_UA },
  }, checked);
  if (!res.ok) {
    await res.body?.cancel();
    throw new BlockedError(`HTTP ${res.status}`);
  }
  return readCapped(res, RES_CAP_BYTES);
}

export async function analyzeResource({ url, integrity }, checked = new Map()) {
  const sriPresent = sriTokens(integrity) !== null;
  const base = {
    src: url,
    sha256: null, sha256b64: null, sha512: null, sha512b64: null,
    sri_expected: integrity,
    sri_present: sriPresent,
    sri_match: null,
    consensus_match: null,
    npm: null,
    npm_match: null,
    truncated: false,
    risk: 'unknown',
    risk_score: 0,
    error: null,
  };

  let first;
  try {
    first = await fetchResource(url, checked);
  } catch (err) {
    return { ...base, error: err instanceof BlockedError ? err.message : 'fetch_failed' };
  }

  if (first.truncated) {
    // Nothing can be verified. A missing SRI attribute is still a finding.
    const known = sriPresent ? {} : { risk: 'medium', risk_score: 10 };
    return { ...base, ...known, truncated: true, npm: await npmResolve(url) };
  }

  const hashes = await computeHashes(first.buf);
  const sriMatch = sriPresent ? checkSri(hashes, integrity) : null;

  // Second fetch for consensus check, skipped when SRI already confirmed a match
  let consensusMatch = null;
  if (sriMatch !== true) {
    try {
      const second = await fetchResource(url, checked);
      consensusMatch = !second.truncated && (await computeHashes(second.buf)).sha256 === hashes.sha256;
    } catch { /* leave as null: network hiccup, not evidence of tampering */ }
  }

  // npm registry cross-reference
  const npmInfo = await npmResolve(url);
  const npmMatch = npmIntegrityMatch(npmInfo, hashes);

  const { score, level } = scoreResource(sriPresent, sriMatch, npmMatch, consensusMatch);

  return {
    ...base,
    sha256: hashes.sha256,
    sha256b64: hashes.sha256b64,
    sha512: hashes.sha512,
    sha512b64: hashes.sha512b64,
    sri_match: sriMatch,
    consensus_match: consensusMatch,
    npm: npmInfo,
    npm_match: npmMatch,
    risk: level,
    risk_score: score,
  };
}

// ── Overall risk computation ──────────────────────────────────────────────────

export function computeOverallRisk(resources, sensitivity) {
  let total = resources.reduce((s, r) => s + (r.risk_score || 0), 0);

  if (sensitivity.hasPaymentForm) total *= 1.5;
  else if (sensitivity.hasAuthForm) total *= 1.2;

  total = Math.round(total);

  let level = total > 60 ? 'critical' : total > 30 ? 'high' : total > 10 ? 'medium' : 'low';
  if (level === 'low' && resources.some(r => r.error || r.truncated)) level = 'unknown';
  return { overall_score: total, overall_risk: level };
}

// ── Main request handler ──────────────────────────────────────────────────────

export async function onRequestGet(context) {
  const { request, env } = context;

  const ip = request.headers.get('CF-Connecting-IP') || 'unknown';
  const limited = await enforceRateLimit(env, 'chain', ip);
  if (limited) return limited;

  const { searchParams } = new URL(request.url);
  const rawUrl = searchParams.get('url');

  if (!rawUrl) {
    return cors({ error: 'Missing required parameter: url' }, 400);
  }

  const validErr = validateUrl(rawUrl);
  if (validErr) return cors({ error: validErr }, 400);

  // Fetch the target page HTML
  let html, fetchedUrl;
  let truncated = false;
  try {
    const { res, url } = await safeFetch(rawUrl, {
      signal: AbortSignal.timeout(HTML_TIMEOUT),
      headers: { 'User-Agent': SERVICE_UA, Accept: 'text/html,*/*' },
    });
    if (!res.ok) {
      await res.body?.cancel();
      return cors({ error: `The target URL returned HTTP ${res.status}, so the page could not be audited.` }, 502);
    }
    fetchedUrl = url;
    const { buf, truncated: t } = await readCapped(res, HTML_CAP_BYTES);
    truncated = t;
    html = new TextDecoder('utf-8', { fatal: false }).decode(buf);
  } catch (err) {
    if (err instanceof BlockedError) return cors({ error: err.message }, 400);
    return cors({ error: 'Failed to fetch the target URL. It may be unreachable or blocking automated requests.' }, 502);
  }

  const sensitivity = detectSensitivity(html);
  const found = extractResources(html, fetchedUrl);
  const checked = new Map();

  // Analyze all resources concurrently
  const settled = await Promise.allSettled(found.map(r => analyzeResource(r, checked)));
  const resources = settled.map((r, i) =>
    r.status === 'fulfilled'
      ? r.value
      : {
        src: found[i].url, sri_present: found[i].integrity !== null, truncated: false,
        npm_match: null, error: 'analysis_failed', risk: 'unknown', risk_score: 0,
      }
  );

  // unprotected, unverified and the rest (protected) do not overlap
  const unverifiedCount = resources.filter(r => r.error || r.truncated).length;
  const unprotectedCount = resources.filter(r => !r.sri_present && !r.error && !r.truncated).length;
  const overall = computeOverallRisk(resources, sensitivity);
  const { overall_score } = overall;
  // Low would say more than was checked when part of the page was left out.
  const partial = truncated || found.skipped > 0;
  const overall_risk = overall.overall_risk === 'low' && partial ? 'unknown' : overall.overall_risk;

  return cors({
    url: rawUrl,
    fetched_url: fetchedUrl,
    truncated,
    resource_count: resources.length,
    unprotected_count: unprotectedCount,
    unverified_count: unverifiedCount,
    protected_count: resources.filter(r => r.sri_present && r.sri_match === true && !r.error && !r.truncated).length,
    mismatch_count: resources.filter(r => r.sri_match === false && !r.error && !r.truncated).length,
    skipped_count: found.skipped,
    has_auth_form: sensitivity.hasAuthForm,
    has_payment_form: sensitivity.hasPaymentForm,
    overall_score,
    overall_risk,
    resources,
    timestamp: new Date().toISOString(),
  });
}

export { corsOptions as onRequestOptions };
