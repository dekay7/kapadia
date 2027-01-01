/**
 * GET /api/link
 * Link Inspector for kapadia.org
 *
 * Query params:
 *   url = URL to inspect (URL-encoded)
 *
 * Security:
 *   - Only http: and https: schemes accepted
 *   - Private/reserved IP ranges blocked (SSRF prevention)
 *   - DoH pre-resolution checks all resolved IPs before fetching
 *   - Each redirect hop re-validated before following
 *   - Max 10 hops, 8 s timeout per hop; only the first 16 KB of HTML is read
 *   - CORS restricted to kapadia.org; responses never cached
 */

export const meta = {
  path: '/api/link',
  tool: 'link',
  mcpName: 'inspect_link',
  summary: 'Judge whether one link is safe to open: trace its redirects from the server, check the destination against VirusTotal, and return a safety grade and domain age. To grade how well a site is secured use security_scan.',
  returns: 'redirects, safety grade, known threats, registration',
  rateLimit: '10/min',
  params: [
    { name: 'url', description: 'Public http(s) URL to inspect. Only ports 80 and 443, with no username or password', required: true, format: 'uri' },
  ],
  responses: { 400: 'Invalid URL, or a private address or internal name', 429: 'Rate limit exceeded' },
};

import { getBaseDomain, normalizeHost } from '../lib/ip.js';
import { dohLookup } from '../lib/doh.js';
import { ssrfCheck, validateUrl } from '../lib/safe-fetch.js';
import { baseUrlOf, decodeEntities, parseTags } from '../lib/html.js';
import { cors, corsOptions } from '../lib/cors.js';
import { enforceRateLimit } from '../lib/rate-limit.js';
import { fetchRdapJson } from '../lib/rdap.js';
import { queryVirusTotal, virusTotalLevel } from '../lib/threat-intel.js';

const RDAP_BASE  = 'https://rdap.org/domain/';

// Mimics a real browser to defeat trivial bot-detection and anti-forensics by threat actors
const BROWSER_UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/136.0.0.0 Safari/537.36';
// Used for RDAP lookups, not for the URL under inspection
const SERVICE_UA = 'kapadia.org-link/1.0 (https://kapadia.org/link/)';

const MAX_HOPS        = 10;
const HOP_TIMEOUT_MS  = 8000;
const RDAP_TIMEOUT_MS = 5000;
const BODY_PEEK_BYTES = 16384; // 16 KB, enough to cover the <head> of any page

// ── Static lookup sets ────────────────────────────────────────────────────────

const SUSPICIOUS_TLDS = new Set([
  'tk', 'ml', 'ga', 'cf', 'gq', 'xyz', 'top', 'click', 'work',
  'party', 'stream', 'download', 'racing', 'win', 'review', 'trade',
  'date', 'faith', 'bid', 'cricket', 'science', 'accountant', 'loan',
  'men', 'gdn', 'vip',
]);

const URL_SHORTENERS = new Set([
  'bit.ly', 't.co', 'tinyurl.com', 'is.gd', 'ow.ly', 'buff.ly',
  'short.link', 'rb.gy', 'cutt.ly', 'shorturl.at', 'tiny.one',
  'snip.ly', 'rebrand.ly', 'bl.ink', 't.ly', 'goo.gl', 'adf.ly',
  'bc.vc', 'lnkd.in', 'dlvr.it',
]);

// ── IP utilities: see ../lib/ip.js ────────────────────────────────────────────

function isIPv4Host(h) { return /^\d{1,3}(\.\d{1,3}){3}$/.test(h); }
function isIPv6Host(h) { return h.startsWith('[') && h.endsWith(']'); }

// ── Domain utilities ──────────────────────────────────────────────────────────

function getTld(hostname) {
  if (isIPv4Host(hostname) || isIPv6Host(hostname)) return null;
  const parts = hostname.split('.');
  return parts[parts.length - 1].toLowerCase();
}

function hasPunycode(hostname) {
  return hostname.split('.').some(l => l.toLowerCase().startsWith('xn--'));
}

// ── Browser-mimicry helpers ───────────────────────────────────────────────────

function tryParseUrl(url) {
  try { return new URL(url); } catch { return null; }
}

// Builds request headers that mirror a real Chrome navigation, including Sec-Fetch-* and Referer.
function browserHeaders(currentUrl, prevUrl) {
  const parsed     = new URL(currentUrl);
  const prevParsed = prevUrl ? tryParseUrl(prevUrl) : null;

  let fetchSite = 'none';
  if (prevParsed) {
    const curBase  = getBaseDomain(parsed.hostname);
    const prevBase = getBaseDomain(prevParsed.hostname);
    if (parsed.origin === prevParsed.origin) {
      fetchSite = 'same-origin';
    } else if (curBase === prevBase) {
      fetchSite = 'same-site';
    } else {
      fetchSite = 'cross-site';
    }
  }

  const hdrs = {
    'User-Agent':                BROWSER_UA,
    'Accept':                    'text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7',
    'Accept-Language':           'en-US,en;q=0.9',
    'Accept-Encoding':           'gzip, deflate, br',
    'Upgrade-Insecure-Requests': '1',
    'Sec-Fetch-Dest':            'document',
    'Sec-Fetch-Mode':            'navigate',
    'Sec-Fetch-Site':            fetchSite,
  };

  // Sec-Fetch-User is only present on user-initiated navigations (the first request)
  if (!prevUrl) hdrs['Sec-Fetch-User'] = '?1';

  // Chrome sends Referer for same-origin/same-site navigations, strips it cross-site
  if (prevParsed && fetchSite !== 'cross-site') hdrs['Referer'] = prevUrl;

  return hdrs;
}

// Per-base-domain cookie jar: lets session and redirect cookies persist through the chain
class CookieJar {
  constructor() { this._jar = new Map(); }

  ingest(hostname, res) {
    const key = getBaseDomain(hostname);
    if (!this._jar.has(key)) this._jar.set(key, new Map());
    const store = this._jar.get(key);
    // Workers support getAll() for set-cookie; fall back to splitting the joined value
    const values = typeof res.headers.getAll === 'function'
      ? res.headers.getAll('set-cookie')
      : (res.headers.get('set-cookie') || '').split(/,(?=\s*[^\s=;,]+=)/);
    for (const raw of values) {
      const [nameVal] = raw.split(';');
      const eq = nameVal.indexOf('=');
      if (eq < 0) continue;
      const name = nameVal.slice(0, eq).trim();
      if (name) store.set(name, nameVal.slice(eq + 1).trim());
    }
  }

  get(hostname) {
    const store = this._jar.get(getBaseDomain(hostname));
    if (!store || store.size === 0) return null;
    return [...store.entries()].map(([k, v]) => `${k}=${v}`).join('; ');
  }
}

// Reads up to BODY_PEEK_BYTES of an HTML response body; returns null for non-HTML.
// Browsers guess the type when none is given, so a page without one is read too.
async function peekHtmlBody(res) {
  const ct = (res.headers.get('content-type') || '').split(';')[0].trim().toLowerCase();
  const guessed = !/^[^/\s]+\/[^/\s]+$/.test(ct) || ct === '*/*' || ct === 'unknown/unknown';
  if (!(guessed || ct.includes('html')) || !res.body) { await res.body?.cancel(); return null; }
  const reader = res.body.getReader();
  const chunks = [];
  let total = 0;
  try {
    while (total < BODY_PEEK_BYTES) {
      const { done, value } = await reader.read();
      if (done) break;
      chunks.push(value);
      total += value.length;
    }
  } finally {
    reader.cancel().catch(() => {});
  }
  const buf = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) { buf.set(c, off); off += c.length; }
  return new TextDecoder('utf-8', { fatal: false }).decode(buf);
}

// Returns the URL in "5; url=/next", the form a refresh takes in a tag and in a header
export function refreshTarget(content) {
  const m = (content || '').trim().match(/^[\d.]+(?:\s*[;,]\s*|\s+)(?:url\s*=\s*)?(\S[\s\S]*)$/i);
  if (!m) return null;
  const quoted = m[1].match(/^(["'])([\s\S]*?)(?:\1|$)/);
  return (quoted ? quoted[2] : m[1]).trim() || null;
}

// Returns the URL from a <meta http-equiv="refresh"> tag, or null if absent
export function detectMetaRefresh(html) {
  if (!html) return null;
  for (const { name, attrs } of parseTags(html)) {
    if (name !== 'meta' || attrs['http-equiv']?.trim().toLowerCase() !== 'refresh') continue;
    const url = refreshTarget(attrs.content);
    // A second pass covers pages that double-encode the query string
    if (url) return decodeEntities(url);
  }
  return null;
}

// Returns true if the HTML contains common JavaScript redirect patterns
export function detectJsRedirect(html) {
  if (!html) return false;
  return JS_REDIRECTS.some(re => re.test(html));
}

const JS_REDIRECTS = [
  /(?<![\w$-])(?:window|document|top|self|parent|globalThis)\s*\.\s*location\s*=(?!=)/,
  /(?<![\w$-])location\s*\.\s*(?:href\s*=(?!=)|(?:replace|assign)\s*\()/,
  /(?<![\w$.?&-])location\s*=\s*["'`]/,
];

// ── Redirect following ────────────────────────────────────────────────────────

async function followRedirects(startUrl) {
  const hops         = [];
  const jar          = new CookieJar();
  let current        = new URL(startUrl).href; // so a page that refreshes to itself is seen as the same page
  let prevUrl        = null;
  let prevProtocol   = null;
  let hasDowngrade   = false;
  let domainChanges  = 0;
  let hasMetaRefresh = false;
  let hasJsRedirect  = false;

  for (let i = 0; i < MAX_HOPS; i++) {
    const blocked = await ssrfCheck(current);
    if (blocked) { hops.push({ url: current, error: blocked }); break; }
    const parsed = new URL(current);

    const reqHeaders = browserHeaders(current, prevUrl);
    const cookieHdr  = jar.get(parsed.hostname);
    if (cookieHdr) reqHeaders['Cookie'] = cookieHdr;

    let res;
    try {
      res = await fetch(current, {
        method: 'GET',
        redirect: 'manual',
        signal: AbortSignal.timeout(HOP_TIMEOUT_MS),
        headers: reqHeaders,
      });
    } catch {
      hops.push({ url: current, status: null, unreachable: true });
      break;
    }

    jar.ingest(parsed.hostname, res);

    const hop = { url: current, status: res.status };

    if (prevProtocol === 'https:' && parsed.protocol === 'http:') {
      hasDowngrade = true;
      hop.downgrade = true;
    }

    if (res.status >= 300 && res.status < 400) {
      const location = res.headers.get('location');
      await res.body?.cancel();

      if (!location) { hops.push(hop); break; }

      let nextUrl;
      try { nextUrl = new URL(location, current).href; } catch {
        hop.error = 'The redirect target is not a valid URL.';
        hops.push(hop);
        break;
      }

      const curBase  = getBaseDomain(parsed.hostname);
      const nextBase = getBaseDomain(new URL(nextUrl).hostname);
      hop.location      = nextUrl;
      hop.domainChanged = curBase !== nextBase;
      if (hop.domainChanged) domainChanges++;

      hops.push(hop);
      prevProtocol = parsed.protocol;
      prevUrl      = current;
      current      = nextUrl;
    } else {
      // Peek into the HTML body to catch non-HTTP redirect techniques
      let html = null;
      try {
        html = await peekHtmlBody(res);
      } catch {
        hop.error = 'The page body could not be read.';
      }
      // Browsers obey a Refresh header as well as the tag, whatever the body is.
      const headerUrl = refreshTarget(res.headers.get('refresh'));
      const metaUrl = headerUrl || detectMetaRefresh(html);

      let nextUrl = null;
      if (metaUrl) {
        try { nextUrl = new URL(metaUrl, headerUrl ? current : baseUrlOf(html, current)).href; } catch { hop.error = 'The meta refresh target is not a valid URL.'; }
      }
      // A page refreshing itself is not a redirect. Blocked targets are
      // rejected at the top of the loop and leave the chain unverified.
      if (nextUrl && nextUrl !== current) {
        hasMetaRefresh = true;
        const curBase  = getBaseDomain(parsed.hostname);
        const nextBase = getBaseDomain(new URL(nextUrl).hostname);
        hop.metaRefresh   = nextUrl;
        hop.domainChanged = curBase !== nextBase;
        if (hop.domainChanged) domainChanges++;
        hops.push(hop);
        prevProtocol = parsed.protocol;
        prevUrl      = current;
        current      = nextUrl;
        continue;
      }

      if (detectJsRedirect(html)) hasJsRedirect = true;

      hops.push(hop);
      break;
    }
  }

  return { hops, hasDowngrade, domainChanges, hasMetaRefresh, hasJsRedirect };
}

// ── RDAP lookup ───────────────────────────────────────────────────────────────

async function rdapLookup(domain) {
  try {
    const res = await fetchRdapJson(domain, { 'User-Agent': SERVICE_UA }, RDAP_TIMEOUT_MS);
    if (!res.ok || !res.data) return { error: 'not_found' };
    const data = res.data;

    const events    = Array.isArray(data.events) ? data.events : [];
    const findEvent = a => events.find(e => e.eventAction === a)?.eventDate || null;

    let registrar = null;
    if (Array.isArray(data.entities)) {
      for (const entity of data.entities) {
        if (Array.isArray(entity.roles) && entity.roles.includes('registrar')) {
          const vcard = entity.vcardArray;
          if (Array.isArray(vcard) && Array.isArray(vcard[1])) {
            const fn = vcard[1].find(p => p[0] === 'fn');
            if (fn) registrar = fn[3];
          }
          if (!registrar && entity.handle) registrar = entity.handle;
          break;
        }
      }
    }

    return {
      registrar,
      regDate:     findEvent('registration'),
      expDate:     findEvent('expiration'),
      updDate:     findEvent('last changed'),
      nameservers: (data.nameservers || []).map(ns => (ns.ldhName || '').toLowerCase()).filter(Boolean),
      status:      Array.isArray(data.status) ? data.status : [],
    };
  } catch { return { error: 'unavailable' }; }
}

// ── DNS records ───────────────────────────────────────────────────────────────

async function getDnsRecords(hostname) {
  if (isIPv4Host(hostname)) return { a: [hostname], aaaa: [] };
  if (isIPv6Host(hostname)) return { a: [], aaaa: [hostname.slice(1, -1)] };
  const [a, aaaa] = await Promise.all([
    dohLookup(normalizeHost(hostname), 'A'),
    dohLookup(normalizeHost(hostname), 'AAAA'),
  ]);
  return {
    a:    a.records.map(r => r.data),
    aaaa: aaaa.records.map(r => r.data),
  };
}

// ── Scoring ───────────────────────────────────────────────────────────────────

// Why the final destination could not be inspected, or null if it was
function unverifiedReason(hops) {
  const last = hops[hops.length - 1];
  if (!last) return 'no response';
  if (last.error) return `destination could not be checked. ${last.error}`;
  if (last.unreachable) return 'destination is unreachable';
  if (last.status >= 400) return `destination returned HTTP ${last.status}`;
  if (last.status >= 300 || last.metaRefresh) return 'the redirect chain did not reach a final page';
  return null;
}

function computeScore({
  inputScheme, inputIsIP, finalIsIP, hasPunycode: punycodeFlag, isShortener,
  hops, hasDowngrade, domainChanges, domainAge, daysUntilExpiry,
  rdapError, suspiciousTld, finalTld, hasMetaRefresh, hasJsRedirect, virustotal,
}) {
  const signals = [];
  let score = 100;

  const deduct = (n, level, reason) => {
    score = Math.max(0, score - n);
    signals.push({ level, reason, deduction: n });
  };
  const flag = reason => signals.push({ level: 'info', reason, deduction: 0 });

  const threat = virusTotalLevel(virustotal);
  const vendors = virustotal?.malicious;
  if (threat === 'malicious')       deduct(75, 'critical', `Destination flagged as malicious by ${vendors} security vendors (VirusTotal)`);
  else if (threat === 'flagged')    deduct(35, 'high', `Destination flagged as malicious by ${vendors} security vendor${vendors === 1 ? '' : 's'} (VirusTotal)`);
  else if (threat === 'suspicious') deduct(20, 'medium', `Destination marked suspicious by ${virustotal.suspicious} security vendors (VirusTotal)`);
  else if (threat === 'clean')      signals.push({ level: 'ok', reason: `Not flagged by any of ${virustotal.total} security vendors (VirusTotal)`, deduction: 0 });
  else if (virustotal?.ok)          flag('VirusTotal has no results for this destination');
  else                              flag(`Not checked against known threats (${virustotal?.error || 'VirusTotal is not available'})`);

  if (inputScheme === 'http:') deduct(20, 'high', 'Connection starts unencrypted (HTTP input URL)');

  const finalHop = hops[hops.length - 1];
  if (finalHop?.url) {
    try {
      if (new URL(finalHop.url).protocol === 'http:') {
        deduct(20, 'high', 'Final destination is unencrypted (HTTP)');
      }
    } catch { /* skip */ }
  }

  if (hasDowngrade) deduct(30, 'critical', 'Redirect chain contains an HTTPS → HTTP downgrade');
  if (inputIsIP)    deduct(25, 'high',     'URL uses a raw IP address instead of a domain name');
  if (finalIsIP && !inputIsIP) deduct(20, 'high', 'Domain redirects to a raw IP address');
  if (punycodeFlag) deduct(15, 'high',     'Domain uses Punycode encoding, a possible homograph attack');

  const redirectCount = hops.filter(h => h.status >= 300 && h.status < 400).length;
  if      (redirectCount >= MAX_HOPS) deduct(15, 'medium', `Redirect limit reached (${redirectCount}+ hops)`);
  else if (redirectCount >= 6)        deduct(10, 'medium', `Unusually long redirect chain (${redirectCount} hops)`);
  else if (redirectCount >= 4)        deduct(5,  'low',    `Multiple redirects (${redirectCount} hops)`);

  if (domainChanges > 0) {
    deduct(Math.min(domainChanges * 8, 20), 'medium',
      `${domainChanges} cross-domain redirect${domainChanges > 1 ? 's' : ''} in chain`);
  }

  if (domainAge !== null && domainAge !== undefined) {
    if      (domainAge < 30)  deduct(25, 'critical', `Domain registered only ${domainAge} day${domainAge !== 1 ? 's' : ''} ago`);
    else if (domainAge < 90)  deduct(15, 'high',     `Domain registered ${domainAge} days ago (recently created)`);
    else if (domainAge < 365) deduct(5,  'low',      `Domain is less than 1 year old (${domainAge} days)`);
  } else if (rdapError) {
    deduct(15, 'medium', 'Domain registration record not found or unavailable');
  }

  if (daysUntilExpiry !== null && daysUntilExpiry !== undefined && daysUntilExpiry < 30) {
    deduct(10, 'medium', `Domain expires in ${daysUntilExpiry} day${daysUntilExpiry !== 1 ? 's' : ''}`);
  }

  if (suspiciousTld && finalTld) {
    deduct(10, 'medium', `.${finalTld} is a TLD frequently abused in phishing campaigns`);
  }

  if (finalHop?.unreachable || (finalHop?.status != null && finalHop.status >= 400)) {
    deduct(10, 'low', `Final URL returned an error (${finalHop.unreachable ? 'unreachable' : finalHop.status})`);
  }

  if (hasMetaRefresh) deduct(10, 'medium', 'Redirect chain includes an HTML meta-refresh, commonly used to evade URL scanners');
  if (hasJsRedirect)  deduct(5,  'low',    'Final page contains a JavaScript redirect, so the destination could not be fully resolved');

  if (isShortener) flag('Input URL uses a known link shortener, so the final destination may differ');

  const unverified = unverifiedReason(hops);
  if (unverified) {
    if (finalHop?.error) signals.push({ level: 'high', reason: finalHop.error, deduction: 0 });
    return { verified: false, partial: false, score: null, grade: null, verdict: `${threat === 'malicious' ? 'Flagged as malicious. ' : ''}Unverified: ${unverified}`, signals };
  }

  score = Math.max(0, Math.min(100, score));
  let grade, verdict;
  if      (score >= 85) { grade = 'A'; verdict = threat ? 'Looks safe' : 'No warning signs, but known threats were not checked'; }
  else if (score >= 70) { grade = 'B'; verdict = threat ? 'Likely safe' : 'Few warning signs, but known threats were not checked'; }
  else if (score >= 50) { grade = 'C'; verdict = 'Exercise caution'; }
  else if (score >= 30) { grade = 'D'; verdict = 'Suspicious'; }
  else                  { grade = 'F'; verdict = 'High risk'; }

  // Without a VirusTotal answer a good grade is only half a check, not a pass.
  const partial = score >= 70 && !(virustotal?.ok && virustotal.found && virustotal.total);
  return { verified: true, partial, score, grade, verdict, signals };
}

// ── Handlers ──────────────────────────────────────────────────────────────────

export async function onRequestGet(context) {
  const ip = context.request.headers.get('CF-Connecting-IP') || 'unknown';
  const limited = await enforceRateLimit(context.env, 'link', ip);
  if (limited) return limited;

  const { searchParams } = new URL(context.request.url);
  const rawUrl = searchParams.get('url');

  if (!rawUrl) return cors({ error: 'Missing "url" parameter.' }, 400);

  const validErr = validateUrl(rawUrl);
  if (validErr) return cors({ error: validErr }, 400);

  const inputParsed   = new URL(rawUrl);
  const inputHostname = inputParsed.hostname;
  const inputScheme   = inputParsed.protocol;
  const inputIsIP     = isIPv4Host(inputHostname) || isIPv6Host(inputHostname);
  const punycodeFlag  = !inputIsIP && hasPunycode(inputHostname);
  const isShortener   = URL_SHORTENERS.has(normalizeHost(inputHostname));

  const { hops, hasDowngrade, domainChanges, hasMetaRefresh, hasJsRedirect } = await followRedirects(rawUrl);

  const finalHop = hops[hops.length - 1];
  const finalUrl = finalHop?.url || rawUrl;

  let finalHostname, finalTld, finalBaseDomain;
  try {
    const fp      = new URL(finalUrl);
    finalHostname = fp.hostname;
    finalTld      = getTld(finalHostname);
    finalBaseDomain = getBaseDomain(finalHostname);
  } catch {
    finalHostname   = inputHostname;
    finalTld        = getTld(inputHostname);
    finalBaseDomain = getBaseDomain(inputHostname);
  }

  const finalIsIP     = isIPv4Host(finalHostname) || isIPv6Host(finalHostname);
  const suspiciousTld = finalTld ? SUSPICIOUS_TLDS.has(finalTld) : false;

  let domain      = null;
  let dnsData     = null;
  let domainAge   = null;
  let daysUntilExpiry = null;
  let rdapError   = false;

  // Only the hostname is sent to VirusTotal, never the full URL, which may hold secrets.
  const threatHost = normalizeHost(finalHostname);
  const threatLookup = context.env?.VT_API_KEY && !finalHop?.error
    ? queryVirusTotal(finalIsIP ? 'ip' : 'domain', threatHost, context.env.VT_API_KEY, context.env)
    : null;

  if (!finalIsIP && finalHostname) {
    const [rdapData, dns] = await Promise.all([
      rdapLookup(finalBaseDomain),
      getDnsRecords(finalHostname),
    ]);
    dnsData = dns;

    if (rdapData.error) {
      rdapError = true;
    } else {
      const now = Date.now();
      if (rdapData.regDate) {
        const ms = new Date(rdapData.regDate).getTime();
        if (!isNaN(ms)) domainAge = Math.floor((now - ms) / 86400000);
      }
      if (rdapData.expDate) {
        const ms = new Date(rdapData.expDate).getTime();
        if (!isNaN(ms)) daysUntilExpiry = Math.floor((ms - now) / 86400000);
      }
      domain = {
        registrar:   rdapData.registrar,
        registered:  rdapData.regDate,
        expires:     rdapData.expDate,
        updated:     rdapData.updDate,
        status:      rdapData.status,
        nameservers: rdapData.nameservers,
        agedays:     domainAge,
        expiryDays:  daysUntilExpiry,
      };
    }
  }

  const virustotal = await threatLookup;

  const { verified, partial, score, grade, verdict, signals } = computeScore({
    inputScheme, inputIsIP, finalIsIP, hasPunycode: punycodeFlag, isShortener,
    hops, hasDowngrade, domainChanges, domainAge, daysUntilExpiry,
    rdapError, suspiciousTld, finalTld, hasMetaRefresh, hasJsRedirect, virustotal,
  });

  return cors({
    input: rawUrl,
    inputScheme,
    inputIsIP,
    hasPunycode: punycodeFlag,
    isShortener,
    hops,
    hasDowngrade,
    domainChanges,
    hasMetaRefresh,
    hasJsRedirect,
    finalUrl,
    finalHostname,
    finalBaseDomain,
    finalTld,
    suspiciousTld,
    domain,
    rdapError,
    dns: dnsData,
    ...(virustotal ? { intel: { virustotal } } : {}),
    verified,
    partial,
    score,
    grade,
    verdict,
    signals,
  });
}

export { corsOptions as onRequestOptions, getBaseDomain };
