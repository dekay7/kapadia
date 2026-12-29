/**
 * GET /api/scan
 * Domain & IP Security Scanner — kapadia.org
 *
 * Query params:
 *   target = public domain name, public IP address, or "self"
 *
 * Everything you need for an IP or domain in one passive scan:
 *   - IP: geolocation/ASN/reverse DNS, Shodan InternetDB (ports/CVEs/CPEs/tags),
 *     optional threat intel (VirusTotal, AbuseIPDB, GreyNoise)
 *   - Domain: Shodan InternetDB on resolved IPv4s, optional threat intel
 *     (VirusTotal, AbuseIPDB, GreyNoise, urlscan.io), HTTPS hardening &
 *     /.well-known/security.txt, DNSSEC/CAA/SPF/DMARC/MTA-STS/TLS-RPT,
 *     RDAP registration, and crt.sh certificate transparency subdomains
 */

import { isBlockedHost, isPrivateAddress, isPrivateIPv4, normalizeHost, parseIPv4, parseIPv6 } from '../lib/ip.js';
import { dohLookup, txtValue } from '../lib/doh.js';
import { BlockedError, safeFetch, ssrfCheck } from '../lib/safe-fetch.js';
import { cors, corsOptions } from '../lib/cors.js';
import { enforceRateLimit } from '../lib/rate-limit.js';
import { fetchRdapJson } from '../lib/rdap.js';
import { lookupIpIntel } from '../lib/ip-intel.js';
import { analyzeDMARC, analyzeSPF, countSPFLookups, getSpoofingVerdict } from '../lib/email-auth.js';

export const meta = {
  path: '/api/scan',
  tool: 'scan',
  mcpName: 'security_scan',
  summary: 'Run a full passive security and intelligence scan of a public domain or IP address (exposure/CVEs, optional threat intel, HTTPS hardening, security.txt, DNSSEC/CAA/SPF/DMARC/MTA-STS, RDAP, crt.sh, and IP geo/ASN/rDNS).',
  returns: 'security grade, findings, exposure, threat intel, web, DNS/mail, RDAP/certs, or IP network intel',
  rateLimit: '5/min',
  params: [
    { name: 'target', description: 'Public domain name, public IP address, or "self" for your connecting IP', required: true },
  ],
  responses: { 400: 'Invalid or private/reserved target', 429: 'Rate limit exceeded' },
};

const SERVICE_UA = 'kapadia.org-scan/1.0 (https://kapadia.org/scan/)';
const SERVICE_HEADERS = { 'User-Agent': SERVICE_UA };
const BROWSER_UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/136.0.0.0 Safari/537.36';

const INTERNETDB_TIMEOUT_MS = 5000;
const INTEL_TIMEOUT_MS = 6000;
const HTTP_TIMEOUT_MS = 7000;
const RDAP_TIMEOUT_MS = 5000;
const CERT_TIMEOUT_MS = 7000;
const SECURITY_TXT_MAX_BYTES = 8192;
const CRT_SH_MAX_BYTES = 2 * 1024 * 1024;
const MAX_IPS_TO_CHECK = 3;
const INTEL_CACHE_TTL_S = 21600; // 6 hours — protects free-tier daily API quotas

// Daily global budgets per keyed provider to protect free-tier quotas.
const INTEL_DAILY_BUDGETS = {
  virustotal: 100, // free tier: 500/day, 4/min
  abuseipdb: 150,  // free tier: 1,000/day
  greynoise: 6,    // free Community tier: 50/week (6/day <= 42/week)
  urlscan: 50,     // free tier: ~100/day
};
const VT_PER_MIN_BUDGET = 4;

const intelDailyMem = new Map();
const vtMinuteMem = new Map();

export function resetIntelBudgetState() {
  intelDailyMem.clear();
  vtMinuteMem.clear();
}

async function sha256Short(text) {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(String(text)));
  return Array.from(new Uint8Array(digest).slice(0, 16), b => b.toString(16).padStart(2, '0')).join('');
}

async function consumeProviderBudget(env, budgetProvider, nowMs = Date.now()) {
  const limit = INTEL_DAILY_BUDGETS[budgetProvider];
  if (!limit) return true;

  if (budgetProvider === 'virustotal') {
    const minKey = String(Math.floor(nowMs / 60000));
    const minCount = vtMinuteMem.get(minKey) || 0;
    if (minCount >= VT_PER_MIN_BUDGET) return false;
    vtMinuteMem.clear();
    vtMinuteMem.set(minKey, minCount + 1);
  }

  const day = new Date(nowMs).toISOString().slice(0, 10);
  const memKey = `${budgetProvider}:${day}`;
  let count = intelDailyMem.get(memKey) || 0;
  if (count >= limit) return false;

  const kvKey = `scan-budget:${budgetProvider}:${day}`;
  if (env?.RATE_LIMIT) {
    try {
      const stored = parseInt(await env.RATE_LIMIT.get(kvKey), 10) || 0;
      if (stored > count) count = stored;
    } catch { /* ignore KV read errors */ }
  }
  if (count >= limit) {
    intelDailyMem.set(memKey, count);
    return false;
  }

  const next = count + 1;
  if (intelDailyMem.size > 32) intelDailyMem.clear();
  intelDailyMem.set(memKey, next);

  if (env?.RATE_LIMIT) {
    try {
      await env.RATE_LIMIT.put(kvKey, String(next), { expirationTtl: 86400 });
    } catch { /* ignore KV write errors */ }
  }
  return true;
}

const DOMAIN_RE = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;

const CRITICAL_PORTS = new Map([
  [23, 'Telnet (unencrypted remote shell)'],
  [445, 'SMB (file sharing)'],
  [2375, 'Docker API (unencrypted)'],
  [6379, 'Redis'],
  [9200, 'Elasticsearch'],
  [11211, 'Memcached'],
  [27017, 'MongoDB'],
]);

const SENSITIVE_PORTS = new Map([
  [21, 'FTP (unencrypted file transfer)'],
  [1433, 'Microsoft SQL Server'],
  [3306, 'MySQL'],
  [3389, 'RDP (remote desktop)'],
  [5432, 'PostgreSQL'],
  [5900, 'VNC (remote desktop)'],
]);

const RISKY_TAGS = new Set([
  'compromised', 'malware', 'botnet', 'doublepulsar', 'eol-os', 'eol-product', 'self-signed',
]);

/** Parse and validate target input into { kind: 'ip' | 'domain', value, version?, self? } or { error }. */
export function parseTarget(raw, clientIp = '') {
  const trimmed = String(raw ?? '').trim();
  if (!trimmed) return { error: 'Enter a domain name or public IP address.' };

  if (trimmed.toLowerCase() === 'self') {
    const ip = String(clientIp || '').trim();
    const octets = parseIPv4(ip);
    if (octets) {
      if (isPrivateIPv4(octets)) return { error: 'Your connecting IP is private or reserved and cannot be scanned.' };
      return { kind: 'ip', version: 4, value: octets.join('.'), self: true };
    }
    if (parseIPv6(ip)) {
      if (isPrivateAddress(ip)) return { error: 'Your connecting IP is private or reserved and cannot be scanned.' };
      return { kind: 'ip', version: 6, value: normalizeHost(ip), self: true };
    }
    return { error: 'Could not determine your public IP address.' };
  }

  let candidate = trimmed;
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(candidate)) {
    try {
      const u = new URL(candidate);
      if (u.protocol !== 'http:' && u.protocol !== 'https:') {
        return { error: 'Only http(s) URLs, domain names, or public IP addresses are supported.' };
      }
      candidate = u.hostname;
    } catch {
      return { error: 'Invalid target format.' };
    }
  } else if (candidate.includes('/')) {
    candidate = candidate.split('/')[0];
  }

  if (!candidate.includes(']') && candidate.split(':').length === 2) {
    candidate = candidate.split(':')[0];
  }

  const host = normalizeHost(candidate);
  if (!host) return { error: 'Invalid target format.' };

  const octets = parseIPv4(host);
  if (octets) {
    if (isPrivateIPv4(octets)) return { error: 'Private and reserved IP addresses cannot be scanned.' };
    return { kind: 'ip', version: 4, value: octets.join('.') };
  }

  if (parseIPv6(host)) {
    if (isPrivateAddress(host)) return { error: 'Private and reserved IP addresses cannot be scanned.' };
    return { kind: 'ip', version: 6, value: host };
  }

  if (isBlockedHost(host)) return { error: 'Private, reserved, and internal hosts cannot be scanned.' };
  if (!DOMAIN_RE.test(host)) return { error: 'Invalid domain name or IP address.' };
  return { kind: 'domain', value: host };
}

/** Query Shodan InternetDB for one public IPv4 address. */
async function queryInternetDb(ip) {
  try {
    const res = await fetch(`https://internetdb.shodan.io/${encodeURIComponent(ip)}`, {
      headers: { Accept: 'application/json', 'User-Agent': SERVICE_UA },
      signal: AbortSignal.timeout(INTERNETDB_TIMEOUT_MS),
    });
    if (res.status === 404) {
      return { ip, ok: true, found: false, ports: [], cpes: [], vulns: [], hostnames: [], tags: [] };
    }
    if (!res.ok) {
      return { ip, ok: false, error: `internetdb returned ${res.status}` };
    }
    const data = await res.json();
    return {
      ip,
      ok: true,
      found: true,
      ports: Array.isArray(data.ports) ? data.ports.slice().sort((a, b) => a - b) : [],
      cpes: Array.isArray(data.cpes) ? data.cpes.slice(0, 20) : [],
      vulns: Array.isArray(data.vulns) ? data.vulns.slice(0, 50) : [],
      hostnames: Array.isArray(data.hostnames) ? data.hostnames.slice(0, 15) : [],
      tags: Array.isArray(data.tags) ? data.tags.slice(0, 15) : [],
    };
  } catch (err) {
    const timedOut = err?.name === 'TimeoutError' || err?.name === 'AbortError';
    return { ip, ok: false, timedOut, error: timedOut ? 'timed out' : 'lookup failed' };
  }
}

/** Read/write hashed JSON entries in RATE_LIMIT KV with daily provider budget caps. */
async function cachedIntel(env, cacheNamespace, budgetProvider, keyPart, fetcher, { skipCache = false, reattachIp = null } = {}) {
  let kvKey = null;
  if (!skipCache && env?.RATE_LIMIT) {
    kvKey = `scan-cache:${cacheNamespace}:${await sha256Short(keyPart)}`;
    try {
      const hit = await env.RATE_LIMIT.get(kvKey);
      if (hit) {
        const parsed = JSON.parse(hit);
        return { ...(reattachIp ? { ip: reattachIp } : {}), ...parsed, cached: true };
      }
    } catch { /* ignore cache read errors */ }
  }

  const allowed = await consumeProviderBudget(env, budgetProvider);
  if (!allowed) {
    return { ok: false, error: 'provider quota limit reached' };
  }

  const result = await fetcher();
  if (result?.ok && kvKey && env?.RATE_LIMIT) {
    try {
      const toStore = { ...result };
      if (reattachIp) delete toStore.ip;
      await env.RATE_LIMIT.put(kvKey, JSON.stringify(toStore), { expirationTtl: INTEL_CACHE_TTL_S });
    } catch { /* ignore cache write errors */ }
  }
  return result;
}

/** Query AbuseIPDB v2 check for a public IP address (requires ABUSEIPDB_API_KEY). */
async function queryAbuseIpDb(ip, apiKey, env, skipCache = false) {
  return cachedIntel(env, 'abuseipdb', 'abuseipdb', ip, async () => {
    try {
      const url = `https://api.abuseipdb.com/api/v2/check?ipAddress=${encodeURIComponent(ip)}&maxAgeInDays=90`;
      const res = await fetch(url, {
        headers: { Key: apiKey, Accept: 'application/json', 'User-Agent': SERVICE_UA },
        signal: AbortSignal.timeout(INTEL_TIMEOUT_MS),
      });
      if (!res.ok) return { ok: false, error: `abuseipdb returned ${res.status}` };
      const { data } = await res.json();
      if (!data) return { ok: false, error: 'unexpected response' };
      return {
        ok: true,
        ip,
        confidence: Number(data.abuseConfidenceScore ?? 0),
        totalReports: Number(data.totalReports ?? 0),
        distinctUsers: Number(data.numDistinctUsers ?? 0),
        isTor: Boolean(data.isTor),
        isWhitelisted: Boolean(data.isWhitelisted),
        usageType: data.usageType || null,
        isp: data.isp || null,
        lastReportedAt: data.lastReportedAt || null,
      };
    } catch (err) {
      const timedOut = err?.name === 'TimeoutError' || err?.name === 'AbortError';
      return { ok: false, timedOut, error: timedOut ? 'timed out' : 'lookup failed' };
    }
  }, { skipCache, reattachIp: ip });
}

/** Query GreyNoise Community API for a public IPv4 address (requires GREYNOISE_API_KEY). */
async function queryGreyNoise(ip, apiKey, env, skipCache = false) {
  return cachedIntel(env, 'greynoise', 'greynoise', ip, async () => {
    try {
      const res = await fetch(`https://api.greynoise.io/v3/community/${encodeURIComponent(ip)}`, {
        headers: { key: apiKey, Accept: 'application/json', 'User-Agent': SERVICE_UA },
        signal: AbortSignal.timeout(INTEL_TIMEOUT_MS),
      });
      if (res.status === 404) {
        return { ok: true, ip, observed: false, noise: false, riot: false, classification: 'not observed', name: null, link: null };
      }
      if (!res.ok) return { ok: false, error: `greynoise returned ${res.status}` };
      const data = await res.json();
      return {
        ok: true,
        ip,
        observed: true,
        noise: Boolean(data.noise),
        riot: Boolean(data.riot),
        classification: data.classification || 'unknown',
        name: data.name || null,
        lastSeen: data.last_seen || null,
        link: data.link || null,
      };
    } catch (err) {
      const timedOut = err?.name === 'TimeoutError' || err?.name === 'AbortError';
      return { ok: false, timedOut, error: timedOut ? 'timed out' : 'lookup failed' };
    }
  }, { skipCache, reattachIp: ip });
}

/** Query VirusTotal v3 reputation for an IP or domain (requires VT_API_KEY). */
async function queryVirusTotal(kind, target, apiKey, env, skipCache = false) {
  return cachedIntel(env, `vt-${kind}`, 'virustotal', target, async () => {
    try {
      const segment = kind === 'ip' ? 'ip_addresses' : 'domains';
      const res = await fetch(`https://www.virustotal.com/api/v3/${segment}/${encodeURIComponent(target)}`, {
        headers: { 'x-apikey': apiKey, Accept: 'application/json', 'User-Agent': SERVICE_UA },
        signal: AbortSignal.timeout(INTEL_TIMEOUT_MS),
      });
      if (res.status === 404) {
        return { ok: true, found: false, malicious: 0, suspicious: 0, harmless: 0, undetected: 0, total: 0 };
      }
      if (!res.ok) return { ok: false, error: `virustotal returned ${res.status}` };
      const json = await res.json();
      const stats = json?.data?.attributes?.last_analysis_stats;
      if (!stats) return { ok: false, error: 'unexpected response' };
      const malicious = Number(stats.malicious ?? 0);
      const suspicious = Number(stats.suspicious ?? 0);
      const harmless = Number(stats.harmless ?? 0);
      const undetected = Number(stats.undetected ?? 0);
      const total = malicious + suspicious + harmless + undetected;
      const guiKind = kind === 'ip' ? 'ip-address' : 'domain';
      return {
        ok: true,
        found: true,
        malicious,
        suspicious,
        harmless,
        undetected,
        total,
        reputation: json?.data?.attributes?.reputation ?? null,
        link: `https://www.virustotal.com/gui/${guiKind}/${encodeURIComponent(target)}`,
      };
    } catch (err) {
      const timedOut = err?.name === 'TimeoutError' || err?.name === 'AbortError';
      return { ok: false, timedOut, error: timedOut ? 'timed out' : 'lookup failed' };
    }
  }, { skipCache });
}

/** Query urlscan.io search API for recent public scans of a domain (requires URLSCAN_API_KEY). */
async function queryUrlscan(domain, apiKey, env) {
  return cachedIntel(env, 'urlscan', 'urlscan', domain, async () => {
    try {
      const q = encodeURIComponent(`domain:${domain}`);
      const res = await fetch(`https://urlscan.io/api/v1/search/?q=${q}&size=5`, {
        headers: { 'API-Key': apiKey, Accept: 'application/json', 'User-Agent': SERVICE_UA },
        signal: AbortSignal.timeout(INTEL_TIMEOUT_MS),
      });
      if (!res.ok) return { ok: false, error: `urlscan returned ${res.status}` };
      const json = await res.json();
      const results = Array.isArray(json.results) ? json.results : [];
      if (!results.length) return { ok: true, found: false, total: 0, malicious: false };
      const latest = results[0];
      const malicious = results.some(r => Boolean(r?.verdicts?.overall?.malicious));
      const score = Math.max(...results.map(r => Number(r?.verdicts?.overall?.score ?? 0)));
      const reportUrl = latest?._id ? `https://urlscan.io/result/${encodeURIComponent(latest._id)}/` : null;
      return {
        ok: true,
        found: true,
        total: Number(json.total ?? results.length),
        malicious,
        score,
        lastScanned: latest?.task?.time || null,
        reportUrl,
      };
    } catch (err) {
      const timedOut = err?.name === 'TimeoutError' || err?.name === 'AbortError';
      return { ok: false, timedOut, error: timedOut ? 'timed out' : 'lookup failed' };
    }
  });
}

/** Run whichever optional keyed threat-intel providers are configured in env. */
async function queryThreatIntel({ kind, target, primaryIp, ipv4OnlyIp, env, self = false }) {
  const jobs = [];
  if (env?.VT_API_KEY) {
    jobs.push(['virustotal', queryVirusTotal(kind, target, env.VT_API_KEY, env, self)]);
  }
  if (primaryIp && env?.ABUSEIPDB_API_KEY) {
    jobs.push(['abuseipdb', queryAbuseIpDb(primaryIp, env.ABUSEIPDB_API_KEY, env, self)]);
  }
  if (ipv4OnlyIp && env?.GREYNOISE_API_KEY) {
    jobs.push(['greynoise', queryGreyNoise(ipv4OnlyIp, env.GREYNOISE_API_KEY, env, self)]);
  }
  if (kind === 'domain' && env?.URLSCAN_API_KEY) {
    jobs.push(['urlscan', queryUrlscan(target, env.URLSCAN_API_KEY, env)]);
  }
  if (!jobs.length) return null;
  const entries = await Promise.all(jobs.map(async ([k, p]) => [k, await p]));
  return Object.fromEntries(entries);
}

/** Query RDAP registration metadata for a domain. */
async function queryRdap(domain) {
  try {
    const res = await fetchRdapJson(domain, SERVICE_HEADERS, RDAP_TIMEOUT_MS);
    if (!res.ok || !res.data) {
      return { ok: false, timedOut: Boolean(res.timedOut) };
    }
    const raw = res.data;
    const registrar = raw.entities
      ?.find(e => e.roles?.includes('registrar'))
      ?.vcardArray?.[1]
      ?.find(f => f[0] === 'fn')?.[3] || null;
    const registrant = raw.entities
      ?.find(e => e.roles?.includes('registrant'))
      ?.vcardArray?.[1]
      ?.find(f => f[0] === 'org')?.[3] || null;
    const events = (raw.events || []).reduce((acc, e) => {
      acc[e.eventAction] = e.eventDate;
      return acc;
    }, {});
    return {
      ok: true,
      registrar,
      registrant,
      status: raw.status || [],
      nameservers: (raw.nameservers || []).map(ns => ns.ldhName?.toLowerCase()).filter(Boolean),
      events,
    };
  } catch (err) {
    const timedOut = err?.name === 'TimeoutError' || err?.name === 'AbortError';
    return { ok: false, timedOut };
  }
}

/** Query crt.sh for certificate transparency subdomains (first 40). */
async function queryCrtSh(domain) {
  try {
    const res = await fetch(`https://crt.sh/?q=%.${encodeURIComponent(domain)}&output=json`, {
      headers: { ...SERVICE_HEADERS, Accept: 'application/json' },
      signal: AbortSignal.timeout(CERT_TIMEOUT_MS),
    });
    if (!res.ok) return { ok: false, subdomains: [], certCount: 0 };
    const len = Number(res.headers.get('content-length'));
    if (Number.isFinite(len) && len > CRT_SH_MAX_BYTES) {
      await res.body?.cancel().catch(() => {});
      return { ok: false, error: 'response too large', subdomains: [], certCount: 0 };
    }
    const { text, truncated } = await readCappedTextWithLimit(res, CRT_SH_MAX_BYTES);
    if (truncated) {
      return { ok: false, error: 'response too large', subdomains: [], certCount: 0 };
    }
    const raw = JSON.parse(text);
    if (!Array.isArray(raw)) return { ok: false, subdomains: [], certCount: 0 };
    const subSet = new Set();
    for (const entry of raw) {
      for (const name of String(entry.name_value || '').split('\n')) {
        const clean = name.trim().toLowerCase().replace(/^\*\./, '');
        if (clean && clean !== domain && clean.endsWith(`.${domain}`)) subSet.add(clean);
      }
    }
    return { ok: true, subdomains: [...subSet].sort().slice(0, 40), certCount: raw.length };
  } catch (err) {
    const timedOut = err?.name === 'TimeoutError' || err?.name === 'AbortError';
    return { ok: false, timedOut, subdomains: [], certCount: 0 };
  }
}

/** Inspect HTTP security headers from a final HTTPS response. */
export function analyzeHttpHeaders(headersMap) {
  const get = name => headersMap[name.toLowerCase()] ?? null;
  const hsts = get('strict-transport-security');
  const csp = get('content-security-policy');
  const xfo = get('x-frame-options');
  const xcto = get('x-content-type-options');
  const rp = get('referrer-policy');
  const pp = get('permissions-policy');
  const coop = get('cross-origin-opener-policy');
  const server = get('server');
  const poweredBy = get('x-powered-by');
  const aspNet = get('x-aspnet-version');

  const hstsMaxAge = hsts ? Number(hsts.match(/max-age\s*=\s*(\d+)/i)?.[1] ?? NaN) : null;
  const cspHasFrameAncestors = Boolean(csp && /(?:^|;)\s*frame-ancestors\b/i.test(csp));
  const cspUnsafeInline = Boolean(csp && /'unsafe-inline'/i.test(csp));
  const cspUnsafeEval = Boolean(csp && /'unsafe-eval'/i.test(csp));

  const leaks = [];
  if (server && /\d/.test(server)) leaks.push(`server: ${server}`);
  if (poweredBy) leaks.push(`x-powered-by: ${poweredBy}`);
  if (aspNet) leaks.push(`x-aspnet-version: ${aspNet}`);

  return {
    hsts: {
      present: Boolean(hsts),
      value: hsts,
      maxAge: Number.isFinite(hstsMaxAge) ? hstsMaxAge : null,
      strong: Boolean(hsts && Number.isFinite(hstsMaxAge) && hstsMaxAge >= 15552000),
    },
    csp: {
      present: Boolean(csp),
      value: csp,
      unsafeInline: cspUnsafeInline,
      unsafeEval: cspUnsafeEval,
      frameAncestors: cspHasFrameAncestors,
    },
    xFrameOptions: { present: Boolean(xfo), value: xfo },
    clickjackingProtected: Boolean(xfo || cspHasFrameAncestors),
    xContentTypeOptions: { present: Boolean(xcto), value: xcto, nosniff: Boolean(xcto && xcto.toLowerCase().includes('nosniff')) },
    referrerPolicy: { present: Boolean(rp), value: rp },
    permissionsPolicy: { present: Boolean(pp), value: pp },
    coop: { present: Boolean(coop), value: coop },
    leaks,
  };
}

/** Parse RFC 9116 security.txt body. */
export function analyzeSecurityTxt(text, now = new Date()) {
  const contacts = [];
  let expires = null;
  for (const rawLine of String(text || '').split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;
    const colon = line.indexOf(':');
    if (colon <= 0) continue;
    const key = line.slice(0, colon).trim().toLowerCase();
    const val = line.slice(colon + 1).trim();
    if (key === 'contact' && val) contacts.push(val);
    if (key === 'expires' && val && !expires) expires = val;
  }
  const expiresDate = expires ? new Date(expires) : null;
  const expired = Boolean(expiresDate && !Number.isNaN(expiresDate.getTime()) && expiresDate.getTime() < now.getTime());
  return {
    found: contacts.length > 0 || Boolean(expires),
    contacts: contacts.slice(0, 5),
    expires,
    expired,
  };
}

/** Read at most maxBytes of a Response body as UTF-8 text, reporting truncation. */
async function readCappedTextWithLimit(res, maxBytes) {
  const reader = res.body?.getReader();
  if (!reader) return { text: '', truncated: false };
  const chunks = [];
  let total = 0;
  let truncated = false;
  try {
    while (total <= maxBytes) {
      const { done, value } = await reader.read();
      if (done) break;
      if (total + value.byteLength > maxBytes) {
        const keep = maxBytes - total;
        if (keep > 0) chunks.push(value.subarray(0, keep));
        total = maxBytes;
        truncated = true;
        break;
      }
      chunks.push(value);
      total += value.byteLength;
    }
  } finally {
    await reader.cancel().catch(() => {});
  }
  const out = new Uint8Array(total);
  let offset = 0;
  for (const c of chunks) { out.set(c, offset); offset += c.byteLength; }
  return { text: new TextDecoder().decode(out), truncated };
}

/** Read at most maxBytes of a Response body as UTF-8 text. */
async function readCappedText(res, maxBytes) {
  return (await readCappedTextWithLimit(res, maxBytes)).text;
}

/** Probe HTTP -> HTTPS redirect, HTTPS headers, and /.well-known/security.txt. */
async function probeWeb(domain, checked) {
  const headersInit = { 'User-Agent': BROWSER_UA, Accept: 'text/html,*/*;q=0.8' };

  const httpRedirectPromise = (async () => {
    try {
      const httpUrl = `http://${domain}/`;
      const origin = `http://${domain}`;
      if (!checked.has(origin)) checked.set(origin, ssrfCheck(httpUrl));
      const blocked = await checked.get(origin);
      if (blocked) return { ok: false, blocked: true, redirectsToHttps: null, error: blocked };
      const res = await fetch(httpUrl, {
        method: 'GET',
        headers: headersInit,
        redirect: 'manual',
        signal: AbortSignal.timeout(HTTP_TIMEOUT_MS),
      });
      await res.body?.cancel().catch(() => {});
      const loc = res.headers.get('location') || '';
      const redirectsToHttps = [301, 302, 303, 307, 308].includes(res.status) && /^https:\/\//i.test(loc);
      return { ok: true, status: res.status, location: loc || null, redirectsToHttps };
    } catch {
      return { ok: false, redirectsToHttps: null };
    }
  })();

  const httpsPromise = (async () => {
    try {
      const { res, url } = await safeFetch(`https://${domain}/`, {
        method: 'GET',
        headers: headersInit,
        signal: AbortSignal.timeout(HTTP_TIMEOUT_MS),
      }, checked);
      await res.body?.cancel().catch(() => {});
      const map = {};
      for (const name of [
        'strict-transport-security', 'content-security-policy', 'x-frame-options',
        'x-content-type-options', 'referrer-policy', 'permissions-policy',
        'cross-origin-opener-policy', 'server', 'x-powered-by', 'x-aspnet-version',
      ]) {
        const val = res.headers.get(name);
        if (val !== null) map[name] = val;
      }
      return { ok: true, status: res.status, finalUrl: url, headers: analyzeHttpHeaders(map) };
    } catch (err) {
      if (err instanceof BlockedError) return { ok: false, blocked: true, error: err.message };
      const timedOut = err?.name === 'TimeoutError' || err?.name === 'AbortError';
      return { ok: false, timedOut, error: timedOut ? 'timed out' : 'unreachable' };
    }
  })();

  const secTxtPromise = (async () => {
    try {
      const { res } = await safeFetch(`https://${domain}/.well-known/security.txt`, {
        method: 'GET',
        headers: { 'User-Agent': SERVICE_UA, Accept: 'text/plain' },
        signal: AbortSignal.timeout(HTTP_TIMEOUT_MS),
      }, checked);
      if (!res.ok) {
        await res.body?.cancel().catch(() => {});
        return { ok: true, found: false, status: res.status };
      }
      const ctype = (res.headers.get('content-type') || '').toLowerCase();
      if (ctype.includes('text/html')) {
        await res.body?.cancel().catch(() => {});
        return { ok: true, found: false, status: res.status };
      }
      const body = await readCappedText(res, SECURITY_TXT_MAX_BYTES);
      return { ok: true, status: res.status, ...analyzeSecurityTxt(body) };
    } catch (err) {
      if (err instanceof BlockedError) return { ok: false, blocked: true, error: err.message };
      return { ok: false, found: false };
    }
  })();

  const [httpRedirect, https, securityTxt] = await Promise.all([httpRedirectPromise, httpsPromise, secTxtPromise]);
  return { httpRedirect, https, securityTxt };
}

/** Compute deterministic score (0-100), grade, verdict, and prioritized findings. */
export function scoreScan({ kind, exposure, intel, web, dns }) {
  const findings = [];
  let score = 100;
  let checkedCount = 0;

  const add = (level, text, detail, deduction = 0) => {
    findings.push({ level, text, ...(detail ? { detail } : {}), ...(deduction ? { deduction } : {}) });
    score -= deduction;
  };

  // 1. Exposure (Shodan InternetDB)
  const ipResults = exposure?.hosts ?? [];
  const okHosts = ipResults.filter(h => h.ok);
  const failedHosts = ipResults.filter(h => !h.ok);
  if (okHosts.length > 0) checkedCount++;

  if (failedHosts.length > 0) {
    add('info', `could not check exposure for ${failedHosts.map(h => h.ip).join(', ')}`,
      failedHosts.map(h => `${h.ip}: ${h.error}`).join('; '));
  }

  const allVulns = [...new Set(okHosts.flatMap(h => h.vulns || []))];
  if (allVulns.length > 0) {
    add('critical', `${allVulns.length} known CVE${allVulns.length === 1 ? '' : 's'} reported on exposed services`,
      allVulns.slice(0, 8).join(', ') + (allVulns.length > 8 ? ` (+${allVulns.length - 8} more)` : ''), 25);
  }

  const allPorts = [...new Set(okHosts.flatMap(h => h.ports || []))].sort((a, b) => a - b);
  const critPorts = allPorts.filter(p => CRITICAL_PORTS.has(p));
  const sensPorts = allPorts.filter(p => SENSITIVE_PORTS.has(p));

  if (critPorts.length > 0) {
    add('critical', `high-risk service ports exposed: ${critPorts.join(', ')}`,
      critPorts.map(p => `${p} ${CRITICAL_PORTS.get(p)}`).join('; '), 20);
  }
  if (sensPorts.length > 0) {
    add('high', `sensitive service ports exposed: ${sensPorts.join(', ')}`,
      sensPorts.map(p => `${p} ${SENSITIVE_PORTS.get(p)}`).join('; '), 12);
  }

  const riskyTags = [...new Set(okHosts.flatMap(h => (h.tags || []).filter(t => RISKY_TAGS.has(t))))];
  if (riskyTags.length > 0) {
    add('high', `risk tags reported: ${riskyTags.join(', ')}`, 'flagged in Shodan InternetDB', 12);
  }

  if (okHosts.length > 0 && allVulns.length === 0 && critPorts.length === 0 && sensPorts.length === 0 && riskyTags.length === 0) {
    const portMsg = allPorts.length ? `open ports: ${allPorts.join(', ')}` : 'no open ports indexed in InternetDB';
    add('ok', 'no known CVEs or high-risk exposed ports', portMsg);
  }

  // 1b. Optional Threat Intelligence (VirusTotal, AbuseIPDB, GreyNoise, urlscan.io)
  if (intel) {
    const vt = intel.virustotal;
    if (vt?.ok && vt.found) {
      checkedCount++;
      if (vt.malicious >= 3) {
        add('critical', `VirusTotal: ${vt.malicious}/${vt.total} security vendors flagged malicious`,
          vt.suspicious ? `${vt.suspicious} suspicious` : null, 25);
      } else if (vt.malicious >= 1) {
        add('high', `VirusTotal: ${vt.malicious}/${vt.total} security vendor${vt.malicious === 1 ? '' : 's'} flagged malicious`,
          vt.suspicious ? `${vt.suspicious} suspicious` : null, 15);
      } else if (vt.suspicious >= 2) {
        add('medium', `VirusTotal: ${vt.suspicious}/${vt.total} security vendors flagged suspicious`, null, 8);
      } else {
        add('ok', `VirusTotal: clean across ${vt.total} engines`);
      }
    } else if (vt && !vt.ok) {
      add('info', `VirusTotal check failed (${vt.error || 'lookup failed'})`);
    }

    const ab = intel.abuseipdb;
    if (ab?.ok) {
      checkedCount++;
      if (ab.confidence >= 50) {
        add('high', `AbuseIPDB: ${ab.confidence}% abuse confidence (${ab.totalReports} reports)`,
          ab.isp || null, 20);
      } else if (ab.confidence >= 20) {
        add('medium', `AbuseIPDB: ${ab.confidence}% abuse confidence (${ab.totalReports} reports)`,
          ab.isp || null, 10);
      } else {
        add('ok', `AbuseIPDB: ${ab.confidence}% abuse confidence`,
          ab.totalReports ? `${ab.totalReports} reports in last 90 days` : 'no recent abuse reports');
      }
      if (ab.isTor) add('info', 'IP is a known Tor exit node');
    } else if (ab && !ab.ok) {
      add('info', `AbuseIPDB check failed (${ab.error || 'lookup failed'})`);
    }

    const gn = intel.greynoise;
    if (gn?.ok) {
      checkedCount++;
      if (gn.classification === 'malicious') {
        add('high', 'GreyNoise: classified as malicious internet scanner', gn.name || null, 20);
      } else if (gn.noise && gn.classification !== 'benign') {
        add('medium', `GreyNoise: active internet scanner (${gn.classification})`, gn.name || null, 8);
      } else if (gn.riot) {
        add('ok', `GreyNoise: known benign service${gn.name ? ` (${gn.name})` : ''}`);
      } else {
        add('ok', 'GreyNoise: not observed in malicious scanning');
      }
    } else if (gn && !gn.ok) {
      add('info', `GreyNoise check failed (${gn.error || 'lookup failed'})`);
    }

    const us = intel.urlscan;
    if (us?.ok && us.found) {
      checkedCount++;
      if (us.malicious) {
        add('critical', 'urlscan.io: recent scan flagged malicious',
          us.lastScanned ? `last scanned ${us.lastScanned.slice(0, 10)}` : null, 25);
      } else {
        add('ok', 'urlscan.io: recent public scans clean',
          `${us.total} archived scan${us.total === 1 ? '' : 's'}`);
      }
    } else if (us && !us.ok) {
      add('info', `urlscan.io check failed (${us.error || 'lookup failed'})`);
    }
  }

  // 2. Web & HTTPS headers (domain mode)
  if (kind === 'domain' && web) {
    if (web.https?.ok) {
      checkedCount++;
      const h = web.https.headers;

      if (web.httpRedirect?.ok && !web.httpRedirect.redirectsToHttps) {
        add('medium', 'HTTP does not redirect to HTTPS', `http returned ${web.httpRedirect.status}`, 10);
      } else if (web.httpRedirect?.ok && web.httpRedirect.redirectsToHttps) {
        add('ok', 'HTTP redirects to HTTPS');
      }

      if (!h.hsts.present) {
        add('medium', 'HSTS header missing', 'browsers are not told to require HTTPS', 10);
      } else if (!h.hsts.strong) {
        add('low', 'HSTS max-age is under 6 months', h.hsts.value, 5);
      } else {
        add('ok', 'HSTS enabled', h.hsts.value);
      }

      if (!h.csp.present) {
        add('medium', 'Content-Security-Policy header missing', 'no browser script/resource restriction', 10);
      } else if (h.csp.unsafeInline || h.csp.unsafeEval) {
        const flags = [h.csp.unsafeInline && "'unsafe-inline'", h.csp.unsafeEval && "'unsafe-eval'"].filter(Boolean).join(', ');
        add('low', `CSP allows ${flags}`, 'weakens XSS protection', 5);
      } else {
        add('ok', 'Content-Security-Policy set');
      }

      if (!h.clickjackingProtected) {
        add('low', 'no clickjacking protection', 'set X-Frame-Options or CSP frame-ancestors', 5);
      }
      if (!h.xContentTypeOptions.nosniff) {
        add('low', 'X-Content-Type-Options: nosniff missing', 'allows MIME-type sniffing', 5);
      }
      if (!h.referrerPolicy.present) {
        add('low', 'Referrer-Policy header missing', null, 3);
      }
      if (!h.permissionsPolicy.present) {
        add('info', 'Permissions-Policy header missing', null, 2);
      }
      if (h.leaks.length > 0) {
        add('low', 'server software version exposed in headers', h.leaks.join(', '), 3);
      }
    } else if (web.https) {
      add('high', `HTTPS check failed (${web.https.error || 'unreachable'})`, 'could not inspect web security headers', 20);
    }

    if (web.securityTxt?.ok && web.securityTxt.found) {
      if (web.securityTxt.expired) {
        add('low', 'security.txt is expired', `expires: ${web.securityTxt.expires}`, 2);
      } else {
        add('ok', 'security.txt published', web.securityTxt.contacts[0] || null);
      }
    } else if (web.securityTxt?.ok) {
      add('info', 'no /.well-known/security.txt found', 'optional RFC 9116 vulnerability disclosure contact');
    }
  }

  // 3. DNS & Email security (domain mode)
  if (kind === 'domain' && dns) {
    if (dns.ok) checkedCount++;
    if (dns.dnssec === true) {
      add('ok', 'DNSSEC validated');
    } else if (dns.dnssec === false) {
      add('low', 'DNSSEC not enabled', 'DNS responses are not cryptographically signed', 5);
    }

    if (dns.caa?.ok) {
      if (dns.caa.records.length > 0) {
        add('ok', 'CAA records restrict certificate authorities', `${dns.caa.records.length} record${dns.caa.records.length === 1 ? '' : 's'}`);
      } else {
        add('info', 'no CAA records', 'any certificate authority may issue certs for this domain', 3);
      }
    }

    if (dns.spf) {
      if (!dns.spf.present) {
        add('medium', 'SPF record missing', 'no list of authorised mail senders', 8);
      } else if (dns.spf.detail.includes('+all')) {
        add('high', 'SPF allows all senders (+all)', dns.spf.record, 12);
      } else if (dns.spf.lookupWarning === 'exceeded') {
        add('medium', `SPF exceeds 10 DNS lookup limit (${dns.spf.lookups})`, 'receivers may ignore SPF', 6);
      } else if (!dns.spf.strong) {
        add('low', `SPF policy is weak (${dns.spf.detail})`, dns.spf.record, 4);
      } else {
        add('ok', `SPF configured (${dns.spf.detail})`, `${dns.spf.lookups}/10 DNS lookups`);
      }
    }

    if (dns.dmarc) {
      if (!dns.dmarc.present) {
        add('medium', 'DMARC record missing', 'domain is easier to spoof in email', 8);
      } else if (dns.dmarc.policy === 'none') {
        add('low', 'DMARC is monitor-only (p=none)', 'does not block spoofed email', 5);
      } else if (dns.dmarc.strong) {
        add('ok', `DMARC enforced (p=${dns.dmarc.policy})`);
      } else {
        add('low', `DMARC policy unclear (${dns.dmarc.policy})`, null, 4);
      }
    }

    if (dns.mtaSts?.present && dns.tlsRpt?.present) {
      add('ok', 'MTA-STS and TLS-RPT configured');
    } else if (dns.mtaSts?.present) {
      add('info', 'MTA-STS present, TLS-RPT missing');
    }
  }

  const rank = { critical: 0, high: 1, medium: 2, low: 3, info: 4, ok: 5 };
  findings.sort((a, b) => (rank[a.level] ?? 9) - (rank[b.level] ?? 9));

  if (checkedCount === 0) {
    return {
      verified: false,
      score: null,
      grade: null,
      verdict: 'could not complete security checks',
      findings,
    };
  }

  score = Math.max(0, Math.min(100, score));
  const grade = score >= 90 ? 'A' : score >= 80 ? 'B' : score >= 65 ? 'C' : score >= 50 ? 'D' : 'F';
  const verdict =
    grade === 'A' ? 'strong posture'
      : grade === 'B' ? 'good posture with minor gaps'
        : grade === 'C' ? 'moderate gaps found'
          : grade === 'D' ? 'notable security gaps'
            : 'significant exposure or gaps';

  return { verified: true, score, grade, verdict, findings };
}

export const onRequestOptions = corsOptions;

export async function onRequestGet({ request, env }) {
  const clientIp = request.headers.get('CF-Connecting-IP') || 'unknown';
  const limited = await enforceRateLimit(env, 'scan', clientIp);
  if (limited) return limited;

  const rawTarget = new URL(request.url).searchParams.get('target') || '';
  const parsed = parseTarget(rawTarget, clientIp);
  if (parsed.error) return cors({ error: parsed.error }, 400);

  if (parsed.kind === 'ip') {
    const isV4 = parsed.version === 4;
    const cfData = parsed.self ? request.cf || null : null;
    const [network, host, intel] = await Promise.all([
      lookupIpIntel(parsed.value, cfData, SERVICE_HEADERS),
      isV4 ? queryInternetDb(parsed.value) : Promise.resolve(null),
      queryThreatIntel({
        kind: 'ip',
        target: parsed.value,
        primaryIp: parsed.value,
        ipv4OnlyIp: isV4 ? parsed.value : null,
        env,
        self: Boolean(parsed.self),
      }),
    ]);
    const exposure = isV4 ? { hosts: [host] } : { hosts: [], ipv6Only: true };
    const summary = scoreScan({ kind: 'ip', exposure, intel });
    return cors({
      kind: 'ip',
      target: parsed.value,
      self: Boolean(parsed.self),
      ...summary,
      network,
      exposure,
      ...(intel ? { intel } : {}),
    });
  }

  // Domain mode: resolve A and AAAA first so we enforce SSRF before any HTTP or InternetDB calls.
  const domain = parsed.value;
  const [aRes, aaaaRes, caaRes, txtRes, dmarcRes, mtaStsRes, tlsRptRes] = await Promise.all([
    dohLookup(domain, 'A'),
    dohLookup(domain, 'AAAA'),
    dohLookup(domain, 'CAA'),
    dohLookup(domain, 'TXT'),
    dohLookup(`_dmarc.${domain}`, 'TXT'),
    dohLookup(`_mta-sts.${domain}`, 'TXT'),
    dohLookup(`_smtp._tls.${domain}`, 'TXT'),
  ]);

  const aIps = aRes.records.map(r => r.data);
  const aaaaIps = aaaaRes.records.map(r => r.data);
  const badIp = [...aIps, ...aaaaIps].find(ip => isPrivateAddress(ip));
  if (badIp) {
    return cors({ error: `Resolved address "${badIp}" is in a private or reserved range.` }, 400);
  }

  const publicIpv4s = aIps.filter(ip => {
    const o = parseIPv4(ip);
    return o && !isPrivateIPv4(o);
  }).slice(0, MAX_IPS_TO_CHECK);

  const checked = new Map();
  if (aRes.ok && aaaaRes.ok) {
    checked.set(`https://${domain}`, Promise.resolve(null));
    checked.set(`http://${domain}`, Promise.resolve(null));
  }

  const [hosts, web, intel, rdap, certs] = await Promise.all([
    Promise.all(publicIpv4s.map(ip => queryInternetDb(ip))),
    probeWeb(domain, checked),
    queryThreatIntel({
      kind: 'domain',
      target: domain,
      primaryIp: publicIpv4s[0] || aaaaIps[0] || null,
      ipv4OnlyIp: publicIpv4s[0] || null,
      env,
    }),
    queryRdap(domain),
    queryCrtSh(domain),
  ]);

  const txtValues = txtRes.ok ? txtRes.records.map(r => txtValue(r.data)) : null;
  const spfRaw = txtValues?.find(t => /^v=spf1(\s|$)/i.test(t)) ?? null;
  const dmarcRaw = dmarcRes.ok ? dmarcRes.records.map(r => txtValue(r.data)).find(t => /^v=dmarc1(\s|;|$)/i.test(t)) ?? null : null;
  const mtaStsRaw = mtaStsRes.ok ? mtaStsRes.records.map(r => txtValue(r.data)).find(t => /^v=STSv1/i.test(t)) ?? null : null;
  const tlsRptRaw = tlsRptRes.ok ? tlsRptRes.records.map(r => txtValue(r.data)).find(t => /^v=TLSRPTv1/i.test(t)) ?? null : null;

  const spfLookup = countSPFLookups(spfRaw);
  const spfInfo = txtRes.ok ? { ...analyzeSPF(spfRaw), record: spfRaw, lookups: spfLookup.count, lookupWarning: spfLookup.warning } : null;
  const dmarcInfo = dmarcRes.ok ? { ...analyzeDMARC(dmarcRaw), record: dmarcRaw } : null;
  const spoofing = (txtRes.ok && dmarcRes.ok) ? getSpoofingVerdict(spfRaw, dmarcRaw) : null;

  const dns = {
    ok: aRes.ok || aaaaRes.ok || txtRes.ok || caaRes.ok,
    a: aIps,
    aaaa: aaaaIps,
    dnssec: aRes.ok ? aRes.ad : (aaaaRes.ok ? aaaaRes.ad : null),
    caa: { ok: caaRes.ok, records: caaRes.records.map(r => r.data) },
    spf: spfInfo,
    dmarc: dmarcInfo,
    isSpoofable: spoofing ? spoofing.isSpoofable : null,
    mtaSts: mtaStsRes.ok ? { present: Boolean(mtaStsRaw), record: mtaStsRaw } : null,
    tlsRpt: tlsRptRes.ok ? { present: Boolean(tlsRptRaw), record: tlsRptRaw } : null,
  };

  const exposure = {
    hosts,
    ipv6Only: publicIpv4s.length === 0 && aaaaIps.length > 0,
  };

  const summary = scoreScan({ kind: 'domain', exposure, intel, web, dns });

  return cors({
    kind: 'domain',
    target: domain,
    ...summary,
    exposure,
    ...(intel ? { intel } : {}),
    web,
    dns,
    rdap,
    certs,
  });
}
