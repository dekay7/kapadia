/**
 * GET /api/osint
 * OSINT Digital Footprint Checker — kapadia.org
 *
 * Query params:
 *   mode   = ip | domain | username | email
 *   target = value to investigate (IP address, domain, username, or email)
 *
 * Special target for IP mode:
 *   target=self → automatically uses the connecting IP
 */

import { parseIPv4, parseIPv6, isPrivateIPv4, isPrivateIPv6 } from '../lib/ip.js';
import { dohLookup, txtValue } from '../lib/doh.js';
import { cors, corsOptions } from '../lib/cors.js';

export const meta = {
  path: '/api/osint',
  tool: 'osint',
  mcpName: 'osint_lookup',
  summary: 'Look up public intelligence for an IP (or "self"), domain (RDAP, DNS, SPF/DMARC, crt.sh), username, or email domain security.',
  returns: 'ip, domain, username, or email intel',
  rateLimit: '5/min',
  params: [
    { name: 'mode', description: 'Lookup type', required: true, enum: ['ip', 'domain', 'username', 'email'] },
    { name: 'target', description: 'IP address (or "self"), domain name, username, or email address', required: true },
  ],
  responses: { 400: 'Invalid mode or target', 429: 'Rate limit exceeded', 502: 'Essential upstream lookup failed' },
};
import { enforceRateLimit } from '../lib/rate-limit.js';
import { fetchRdapJson } from '../lib/rdap.js';

const DEFAULT_HEADERS = { 'User-Agent': 'kapadia.org-osint/1.0 (https://kapadia.org/tools/osint/)' };

const GEO_TIMEOUT_MS      = 5000;
const RDAP_TIMEOUT_MS     = 5000;
const CERT_TIMEOUT_MS     = 8000;
const PLATFORM_TIMEOUT_MS = 5000;

// ── Helpers ───────────────────────────────────────────────────────────────────

class DnsError extends Error {}

/**
 * Records of one type, TXT already unquoted. null if the lookup failed, so it
 * is never read as "no record". required: throw instead.
 */
async function dohQuery(name, type, required = false) {
  const { ok, records } = await dohLookup(name, type);
  if (!ok) {
    if (required) throw new DnsError('dns lookup failed. try again');
    return null;
  }
  return type === 'TXT' ? records.map(r => ({ ...r, data: txtValue(r.data) })) : records;
}

export function analyzeSPF(spf) {
  if (!spf) return { present: false, strong: false, detail: 'Missing' };
  const isPermissive = spf.includes('+all');     // explicitly allow-all
  const isNeutral    = spf.includes('?all');     // neutral — treated as no policy
  const isSoftfail   = spf.includes('~all');
  const isFail       = spf.includes('-all');

  let detail = 'Unknown';
  if (isPermissive)  detail = 'Permissive (+all)';
  else if (isNeutral)  detail = 'Neutral (?all)';
  else if (isSoftfail) detail = 'Softfail (~all)';
  else if (isFail)     detail = 'Hardfail (-all)';
  else                 detail = 'Present';

  return {
    present: true,
    strong: isFail || isSoftfail,
    detail
  };
}

function analyzeDMARC(dmarc) {
  if (!dmarc) return { present: false, strong: false, policy: 'none (missing)', detail: 'Missing' };

  const { policy } = parseDMARC(dmarc);
  const strong = policy === 'reject' || policy === 'quarantine';

  return {
    present: true,
    strong,
    policy,
    detail: `Policy: ${policy}`
  };
}

/**
 * Parse all DMARC tags from a DMARC TXT record string.
 * All values treated as untrusted text — never executed or fetched.
 */
export function parseDMARC(record) {
  if (!record) return null;

  const tag = (name) => {
    const m = record.match(new RegExp(`(?:^|;)\\s*${name}\\s*=([^;]+)`, 'i'));
    return m ? m[1].trim() : null;
  };

  const policy  = (tag('p') || 'none').toLowerCase();
  const sp      = tag('sp');
  const pct     = parseInt(tag('pct') || '100', 10);
  const aspf    = (tag('aspf') || 'r').toLowerCase();
  const adkim   = (tag('adkim') || 'r').toLowerCase();
  const ri      = parseInt(tag('ri') || '86400', 10);
  const fo      = tag('fo') || '0';

  // rua / ruf may contain multiple comma-separated mailto: URIs — return as array of text strings only
  const parseUris = (raw) => raw ? raw.split(',').map(u => u.trim()) : [];
  const rua = parseUris(tag('rua'));
  const ruf = parseUris(tag('ruf'));

  return {
    policy,
    subdomainPolicy: sp ? sp.toLowerCase() : null,
    pct: isNaN(pct) ? 100 : Math.min(100, Math.max(0, pct)),
    aspf,
    adkim,
    ri: isNaN(ri) ? 86400 : ri,
    fo,
    rua,
    ruf,
  };
}

export function getSpoofingVerdict(spf, dmarc) {
  const s = analyzeSPF(spf);
  const d = analyzeDMARC(dmarc);

  // A domain is spoofable if:
  // 1. No DMARC record exists
  // 2. DMARC policy is p=none
  // 3. SPF is dangerously permissive (+all)
  const isSpoofable = !d.strong || (s.present && s.detail.includes('+all'));

  return { isSpoofable, spf: s, dmarc: d };
}

/**
 * Count SPF mechanisms that consume a DNS lookup (RFC 7208 §4.6.4).
 * Only counts top-level — does not recursively follow includes (SSRF risk).
 * Returns { count, warning } where warning is null | 'approaching' | 'exceeded'.
 */
export function countSPFLookups(spf) {
  if (!spf) return { count: 0, warning: null };
  // include, a, mx, ptr, exists and redirect cost a lookup, with any qualifier
  const count = spf.split(/\s+/)
    .filter(term => /^[+?~-]?(include:|exists:|redirect=|(a|mx|ptr)([:/]|$))/i.test(term))
    .length;
  const warning = count > 10 ? 'exceeded' : count >= 8 ? 'approaching' : null;
  return { count, warning };
}

/**
 * Probe common DKIM selectors for a domain.
 * Selector names are hardcoded constants — no user input involved.
 * atob() is wrapped in try/catch to handle malformed base64 in p= values.
 */
async function probeDKIM(domain) {
  const SELECTORS = [
    'default', 'google', 'k1', 'selector1', 'selector2',
    'mail', 'dkim', 'mandrill', 'mailjet', 'pm', 'sendgrid', 'sparkpost',
  ];

  const results = await Promise.allSettled(
    SELECTORS.map(async (selector) => {
      const records = await dohQuery(`${selector}._domainkey.${domain}`, 'TXT');
      if (!records) return { selector, found: false, failed: true };
      const record = records.find(r => r.data && r.data.includes('v=DKIM1'));
      if (!record) return { selector, found: false };

      // Extract key length from p= value using SubtleCrypto to get the true modulus size,
      // bypassing the ~38-byte ASN.1 DER overhead that raw byte-counting includes.
      let keyBits = null;
      const pMatch = record.data.match(/(?:^|;)\s*p\s*=([A-Za-z0-9+/=\s]+)/i);
      if (pMatch) {
        const b64 = pMatch[1].replace(/\s/g, '');
        try {
          const keyData = Uint8Array.from(atob(b64), c => c.charCodeAt(0));
          const cryptoKey = await crypto.subtle.importKey(
            'spki',
            keyData,
            { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' },
            true,
            ['verify'],
          );
          keyBits = cryptoKey.algorithm.modulusLength ?? null;
        } catch {}
      }

      return { selector, found: true, keyBits };
    })
  );

  const found = [];
  let failedCount = 0;
  results.forEach((r) => {
    if (r.status !== 'fulfilled' || r.value.failed) failedCount++;
    else if (r.value.found) found.push(r.value);
  });

  return { found, checkedCount: SELECTORS.length, failedCount };
}

// ── Mode: IP Intelligence ─────────────────────────────────────────────────────

async function checkIP(ip, cfData = null) {
  // If we have Cloudflare edge data (for target=self), use it directly
  if (cfData) {
    return {
      ip,
      geo: {
        ip:           ip,
        city:         cfData.city || null,
        region:       cfData.region || null,
        regionCode:   cfData.regionCode || null,
        country:      cfData.countryName || cfData.country || null,
        countryCode:  cfData.country || null,
        postal:       cfData.postalCode || null,
        latitude:     cfData.latitude || null,
        longitude:    cfData.longitude || null,
        timezone:     cfData.timezone || null,
        utcOffset:    null, // Not available in request.cf
        org:          cfData.asOrganization || null,
        asn:          cfData.asn || null,
        languages:    null,
        currency:     null,
      },
      reverseDns:    null, // not looked up
      classification: classifyIP(ip)
    };
  }

  // Parallel: geolocation + reverse DNS
  const isV6 = ip.includes(':');
  const ptrDomain = isV6 ? formatIPv6Ptr(ip) : ip.split('.').reverse().join('.') + '.in-addr.arpa';

  const [geoResult, ptrResult] = await Promise.allSettled([
    // Primary: ipwho.is (more reliable for Cloudflare Workers)
    fetch(`https://ipwho.is/${encodeURIComponent(ip)}`, {
      headers: DEFAULT_HEADERS,
      signal: AbortSignal.timeout(GEO_TIMEOUT_MS),
    }),
    dohQuery(ptrDomain, 'PTR'),
  ]);

  const isTimedOut = (r) => r.name === 'TimeoutError' || r.name === 'AbortError';

  // Geolocation Mapping (ipwho.is)
  let geo = null;
  let geoTimedOut = geoResult.status === 'rejected' && isTimedOut(geoResult.reason);
  if (geoResult.status === 'fulfilled' && geoResult.value.ok) {
    try {
      const raw = await geoResult.value.json();
      if (raw.success) {
        geo = {
          ip:           raw.ip,
          city:         raw.city || null,
          region:       raw.region || null,
          regionCode:   raw.region_code || null,
          country:      raw.country || null,
          countryCode:  raw.country_code || null,
          postal:       raw.postal || null,
          latitude:     raw.latitude || null,
          longitude:    raw.longitude || null,
          timezone:     raw.timezone?.id || null,
          utcOffset:    raw.timezone?.utc || null,
          org:          raw.connection?.org || null,
          asn:          raw.connection?.asn || null,
          languages:    raw.languages || null,
          currency:     raw.currency || null,
        };
      }
    } catch { /* fallback to next service if we had one */ }
  }

  // Fallback to ipapi.co if primary failed
  if (!geo) {
    try {
      const res = await fetch(`https://ipapi.co/${encodeURIComponent(ip)}/json/`, {
        headers: DEFAULT_HEADERS,
        signal: AbortSignal.timeout(GEO_TIMEOUT_MS),
      });
      if (res.ok) {
        const raw = await res.json();
        if (!raw.error) {
          geoTimedOut = false;
          geo = {
            ip:           raw.ip,
            city:         raw.city || null,
            region:       raw.region || null,
            regionCode:   raw.region_code || null,
            country:      raw.country_name || null,
            countryCode:  raw.country_code || null,
            postal:       raw.postal || null,
            latitude:     raw.latitude || null,
            longitude:    raw.longitude || null,
            timezone:     raw.timezone || null,
            utcOffset:    raw.utc_offset || null,
            org:          raw.org || null,
            asn:          raw.asn || null,
            languages:    raw.languages || null,
            currency:     raw.currency || null,
          };
        }
      }
    } catch (err) {
      if (isTimedOut(err)) geoTimedOut = true;
    }
  }

  // Third fallback: GeoJS (works reliably from Cloudflare edge IPs)
  if (!geo) {
    try {
      const res = await fetch(`https://get.geojs.io/v1/ip/geo/${encodeURIComponent(ip)}.json`, {
        headers: DEFAULT_HEADERS,
        signal: AbortSignal.timeout(GEO_TIMEOUT_MS),
      });
      if (res.ok) {
        const raw = await res.json();
        if (raw.country || raw.organization_name || raw.asn) {
          geoTimedOut = false;
          geo = {
            ip:           raw.ip || ip,
            city:         raw.city || null,
            region:       raw.region || null,
            regionCode:   null,
            country:      raw.country || null,
            countryCode:  raw.country_code || null,
            postal:       null,
            latitude:     raw.latitude != null ? Number(raw.latitude) : null,
            longitude:    raw.longitude != null ? Number(raw.longitude) : null,
            timezone:     raw.timezone || null,
            utcOffset:    null,
            org:          raw.organization_name || raw.organization || null,
            asn:          raw.asn || null,
            languages:    null,
            currency:     null,
          };
        }
      }
    } catch (err) {
      if (isTimedOut(err)) geoTimedOut = true;
    }
  }

  // Reverse DNS (PTR)
  let reverseDns = null; // null: could not check. '': there is no name
  if (ptrResult.status === 'fulfilled' && ptrResult.value) {
    reverseDns = ptrResult.value[0]?.data.replace(/\.$/, '') ?? '';
  }

  return { ip, geo, geoTimedOut, reverseDns, classification: classifyIP(ip) };
}

/** Formats an IPv6 address for reverse DNS lookup (ip6.arpa). '' if it is not one. */
function formatIPv6Ptr(ip) {
  const words = parseIPv6(ip);
  if (!words) return '';
  const nibbles = words.map(w => w.toString(16).padStart(4, '0')).join('');
  return [...nibbles].reverse().join('.') + '.ip6.arpa';
}

function classifyIP(ip) {
  const o = parseIPv4(ip);
  if (o) {
    const [a, b] = o;
    if (a === 255) return 'broadcast';
    if (a === 169 && b === 254) return 'link-local';
    if (a === 100 && b >= 64 && b <= 127) return 'cgnat';
    if (a === 0) return 'unspecified';
    if (isPrivateIPv4(o)) return 'private';
    return 'public';
  }
  if (isPrivateIPv6(ip)) return 'private';
  return 'public';
}

// ── Mode: Domain Footprint ────────────────────────────────────────────────────

async function checkDomain(domain) {
  const dnsTypes = ['A', 'AAAA', 'MX', 'TXT', 'CNAME', 'NS', 'SOA'];

  const [dnsResult, rdapResult, certsResult, dmarcResult, txtResult] = await Promise.allSettled([
    // All DNS record types in parallel
    Promise.all(
      dnsTypes.map(async (type) => {
        const { ok, records } = await dohLookup(domain, type);
        return {
          type,
          records: ok ? records.map(r => ({ ttl: r.TTL, data: r.data, name: r.name })) : null,
        };
      })
    ),

    // RDAP (WHOIS replacement, direct to official registry with fallbacks)
    fetchRdapJson(domain, DEFAULT_HEADERS, RDAP_TIMEOUT_MS),

    // Certificate transparency (subdomains via crt.sh) — parse JSON inside timeout
    (async () => {
      const res = await fetch(
        `https://crt.sh/?q=%.${encodeURIComponent(domain)}&output=json`,
        { headers: { ...DEFAULT_HEADERS, Accept: 'application/json' }, signal: AbortSignal.timeout(CERT_TIMEOUT_MS) }
      );
      if (!res.ok) return null;
      return res.json();
    })(),

    // DMARC record (specifically)
    dohQuery(`_dmarc.${domain}`, 'TXT', true),

    // SPF: a failed lookup must not read as "no record"
    dohQuery(domain, 'TXT', true),
  ]);

  for (const r of [dmarcResult, txtResult]) {
    if (r.status === 'rejected') throw r.reason;
  }

  // ── DNS
  const dns = {};
  if (dnsResult.status === 'fulfilled') {
    dnsResult.value.forEach(({ type, records }) => {
      if (!records || records.length > 0) dns[type] = records; // null: lookup failed
    });
  }

  // Extract useful parsed values
  const spf = txtResult.value.find(r => r.data.includes('v=spf1'))?.data || null;

  // DMARC records must be at _dmarc.<domain> per RFC 7489 — do not check root TXT
  const dmarc = dmarcResult.value.find(r => r.data.includes('v=DMARC1'))?.data || null;

  const security = getSpoofingVerdict(spf, dmarc);

  // ── RDAP
  let rdap = null;
  if (rdapResult.status === 'fulfilled' && rdapResult.value.ok && rdapResult.value.data) {
    try {
      const raw = rdapResult.value.data;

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

      rdap = {
        registrar,
        registrant,
        status:      raw.status || [],
        nameservers: (raw.nameservers || []).map(ns => ns.ldhName?.toLowerCase()),
        events,
        handle:      raw.handle || null,
        port43:      raw.port43 || null,
      };
    } catch { /* swallow */ }
  }

  const isTimedOut = (r) => r?.name === 'TimeoutError' || r?.name === 'AbortError';
  const rdapTimedOut = rdapResult.status === 'rejected' && isTimedOut(rdapResult.reason);

  // ── Certificate transparency
  let subdomains = [];
  let certCount  = 0;
  const subdomainsTimedOut = certsResult.status === 'rejected' && isTimedOut(certsResult.reason);
  if (certsResult.status === 'fulfilled' && Array.isArray(certsResult.value)) {
    try {
      const certs = certsResult.value;
      certCount   = certs.length;

      const seen = new Set();
      certs.forEach(cert => {
        const names = (cert.name_value || '').split('\n');
        names.forEach(raw => {
          const name = raw.replace(/^\*\./, '').trim().toLowerCase();
          if (
            name.endsWith(`.${domain}`) ||
            name === domain
          ) {
            if (!seen.has(name)) {
              seen.add(name);
              subdomains.push({
                name,
                issuer:    cert.issuer_name,
                notBefore: cert.not_before,
                notAfter:  cert.not_after,
              });
            }
          }
        });
      });

      subdomains.sort((a, b) => a.name.localeCompare(b.name));
      subdomains = subdomains.slice(0, 40);
    } catch { /* swallow */ }
  }

  return {
    dns,
    rdap,
    rdapTimedOut,
    spf,
    dmarc,
    isSpoofable: security.isSpoofable,
    spfStatus:   security.spf.detail,
    dmarcStatus: security.dmarc.detail,
    subdomains,
    certCount,
    subdomainsTimedOut,
  };
}

// ── Mode: Username Lookup ─────────────────────────────────────────────────────

export async function checkUsername(username) {
  const platforms = [
    {
      id:         'github',
      label:      'GitHub',
      apiUrl:     `https://api.github.com/users/${encodeURIComponent(username)}`,
      profileUrl: `https://github.com/${username}`,
      fallbackUrl: `https://github.com/${encodeURIComponent(username)}`,
      parse(j) {
        return {
          found: true,
          data: {
            name:     j.name     || null,
            bio:      j.bio      || null,
            repos:    j.public_repos,
            gists:    j.public_gists,
            followers: j.followers,
            following: j.following,
            created:  j.created_at?.substring(0, 10),
            updated:  j.updated_at?.substring(0, 10),
            location: j.location || null,
            blog:     j.blog     || null,
            company:  j.company  || null,
            hireable: j.hireable || null,
            twitter:  j.twitter_username || null,
          },
        };
      },
    },
    {
      id:         'gitlab',
      label:      'GitLab',
      apiUrl:     `https://gitlab.com/api/v4/users?username=${encodeURIComponent(username)}&per_page=1`,
      profileUrl: `https://gitlab.com/${username}`,
      parse(j) {
        if (!Array.isArray(j)) throw new Error('unexpected reply');
        if (j.length === 0) return { found: false };
        return {
          found: true,
          data: {
            name:    j[0].name    || null,
            bio:     j[0].bio     || null,
            website: j[0].website_url || null,
            created: j[0].created_at?.substring(0, 10),
          },
        };
      },
    },
    {
      id:         'hackernews',
      label:      'Hacker News',
      apiUrl:     `https://hacker-news.firebaseio.com/v0/user/${encodeURIComponent(username)}.json`,
      profileUrl: `https://news.ycombinator.com/user?id=${username}`,
      parse(j) {
        if (j === null) return { found: false };
        return {
          found: true,
          data: {
            karma:   j.karma,
            created: j.created ? new Date(j.created * 1000).toISOString().substring(0, 10) : null,
            about:   j.about ? j.about.replace(/<[^>]*>/g, '').replace(/</g, '').substring(0, 200) : null,
          },
        };
      },
    },
    {
      id:         'dockerhub',
      label:      'Docker Hub',
      apiUrl:     `https://hub.docker.com/v2/users/${encodeURIComponent(username)}/`,
      profileUrl: `https://hub.docker.com/u/${username}`,
      fallbackUrl: `https://hub.docker.com/u/${encodeURIComponent(username)}`,
      async fallback() {
        const repoRes = await fetch(
          `https://registry.hub.docker.com/v2/repositories/${encodeURIComponent(username)}/?page_size=1`,
          { headers: DEFAULT_HEADERS, signal: AbortSignal.timeout(PLATFORM_TIMEOUT_MS) }
        );
        if (repoRes.status === 200) {
          const j = await repoRes.json().catch(() => null);
          return { found: true, data: j?.count != null ? { repositories: j.count } : { note: 'profile exists' } };
        }
        if (repoRes.status === 400 || repoRes.status === 404) return { found: false };
        return null;
      },
      parse(j) {
        return {
          found: true,
          data: {
            fullName: j.full_name || null,
            company:  j.company  || null,
            location: j.location || null,
            joined:   j.date_joined?.substring(0, 10),
          },
        };
      },
    },
    {
      id:         'npm',
      label:      'npm',
      // The user endpoint needs a login, so ask which packages the name maintains.
      apiUrl:     `https://registry.npmjs.org/-/v1/search?text=maintainer:${encodeURIComponent(username.toLowerCase())}&size=5`,
      profileUrl: `https://www.npmjs.com/~${encodeURIComponent(username)}`,
      parse(j) {
        if (!Number.isInteger(j?.total) || !Array.isArray(j.objects)) throw new Error('unexpected reply');
        if (j.total === 0) return { found: false, note: 'no public packages' };
        return {
          found: true,
          data: { packages: j.total, latest: j.objects.slice(0, 5).map(o => o.package?.name).filter(Boolean).join(', ') },
        };
      },
    },
  ];

  const results = await Promise.allSettled(
    platforms.map(async (p) => {
      const res = await fetch(p.apiUrl, { headers: DEFAULT_HEADERS, signal: AbortSignal.timeout(PLATFORM_TIMEOUT_MS) });
      // Only a 404 means "no such account". Anything else is a failed lookup.
      if (res.status === 404) return { found: false };
      if ((res.status === 403 || res.status === 429) && (p.fallback || p.fallbackUrl)) {
        if (p.fallback) {
          const alt = await p.fallback();
          if (alt) return alt;
        }
        if (p.fallbackUrl) {
          const fb = await fetch(p.fallbackUrl, {
            method: 'HEAD',
            headers: DEFAULT_HEADERS,
            redirect: 'manual',
            signal: AbortSignal.timeout(PLATFORM_TIMEOUT_MS),
          });
          if (fb.status === 404) return { found: false };
          if (fb.status === 200) return { found: true, data: { note: 'profile exists (api rate-limited)' } };
        }
      }
      if (!res.ok) return { found: false, error: `HTTP ${res.status}` };
      return p.parse(await res.json());
    })
  );

  const isTimedOut = (r) => r?.name === 'TimeoutError' || r?.name === 'AbortError';

  const output = {};
  results.forEach((r, i) => {
    const { id, label, profileUrl } = platforms[i];
    if (r.status === 'fulfilled') {
      const { found, data = null, error, note } = r.value;
      output[id] = { label, found, data, profileUrl, ...(error && { error }), ...(note && { note }) };
    } else {
      const timedOut = isTimedOut(r.reason);
      output[id] = { label, found: false, data: null, profileUrl, timedOut, error: timedOut ? 'timeout' : 'request failed' };
    }
  });

  return { username, platforms: output };
}

// ── Mode: Email Footprint ─────────────────────────────────────────────────────

export async function checkEmail(email) {
  const atIdx = email.indexOf('@');
  if (atIdx < 1) throw new Error('Invalid email format');

  const localPart = email.substring(0, atIdx);
  const domain    = email.substring(atIdx + 1).toLowerCase().trim();

  if (!domain || !domain.includes('.')) throw new Error('Invalid email domain');

  // All DNS lookups in parallel — DNS-only, no SSRF risk
  const [mxRecords, aRecords, txtRecords, dmarcRecords, mtaStsRecords, tlsRptRecords, bimiRecords, dkimResult] = await Promise.all([
    dohQuery(domain, 'MX', true),
    dohQuery(domain, 'A'),
    dohQuery(domain, 'TXT', true),
    dohQuery(`_dmarc.${domain}`, 'TXT', true),
    dohQuery(`_mta-sts.${domain}`, 'TXT'),
    dohQuery(`_smtp._tls.${domain}`, 'TXT'),
    dohQuery(`default._bimi.${domain}`, 'TXT'),
    probeDKIM(domain),
  ]);

  const mx = mxRecords.map(r => ({
    priority: parseInt(r.data.split(' ')[0], 10),
    exchange: r.data.split(' ')[1]?.replace(/\.$/, ''),
    ttl:      r.TTL,
  })).sort((a, b) => a.priority - b.priority);

  const spf   = txtRecords.find(r => r.data.includes('v=spf1'))?.data   || null;
  const dmarc = dmarcRecords.find(r => r.data.includes('v=DMARC1'))?.data || null;

  // MTA-STS: presence check only — do NOT fetch the policy file (SSRF risk)
  const mtaStsTxt = mtaStsRecords?.find(r => r.data.includes('v=STSv1'));
  const mtaSts = { present: mtaStsRecords && !!mtaStsTxt };

  // TLS-RPT
  const tlsRptTxt = tlsRptRecords?.find(r => r.data.includes('v=TLSRPTv1'));
  const tlsRpt = { present: tlsRptRecords && !!tlsRptTxt };

  // BIMI
  const bimiTxt = bimiRecords?.find(r => r.data.includes('v=BIMI1'));
  const bimi = { present: bimiRecords && !!bimiTxt, record: bimiTxt ? bimiTxt.data : null };

  // Infer mail provider from MX
  const mailProvider = inferMailProvider(mx);

  // SPF lookup count — regex-based count only, no recursive following
  const spfLookups = countSPFLookups(spf);

  // Full DMARC tag parsing
  const dmarcParsed = parseDMARC(dmarc);

  // Basic disposable domain check
  const disposableDomains = new Set([
    'mailinator.com', 'guerrillamail.com', 'temp-mail.org', 'throwam.com',
    'sharklasers.com', 'guerrillamailblock.com', 'grr.la', 'guerrillamail.info',
    'spam4.me', 'yopmail.com', 'fakeinbox.com', 'trashmail.com',
    'tempmail.com', 'dispostable.com', 'mailnull.com', '10minutemail.com',
    'maildrop.cc', 'mailnesia.com', 'spamgourmet.com', 'trashmail.at',
    'trashmail.io', 'trashmail.me', 'throwam.com', 'discard.email',
    'spamhereplease.com', 'emailondeck.com', 'spambox.us', 'getonemail.com',
    'mailexpire.com', 'spamfree24.org', 'mailnew.com', 'fakemail.net',
    'mailseal.de', 'spamgap.com', 'trashmail.net', 'trashmail.xyz',
    'mailzilla.org', 'throwam.net', 'spamex.com', 'spamhole.com',
    'wegwerfmail.de', 'wegwerfmail.net', 'wegwerfmail.org', 'filzmail.com',
    'throwmail.com', 'mintemail.com', 'spamgourmet.net', 'bugmenot.com',
    'spamcorptastic.com', 'spamoverlord.com', 'spamstack.net',
  ]);
  const isDisposable = disposableDomains.has(domain);

  // Detect if it's a free consumer email provider
  const freeProviders = new Set([
    'gmail.com', 'yahoo.com', 'hotmail.com', 'outlook.com', 'live.com',
    'msn.com', 'icloud.com', 'me.com', 'mac.com', 'aol.com',
    'protonmail.com', 'proton.me', 'pm.me',
  ]);
  const isFreeProvider = freeProviders.has(domain);

  // Detect spoofability with robust logic
  const security = getSpoofingVerdict(spf, dmarc);

  return {
    email,
    localPart,
    domain,
    mx,
    spf,
    dmarc,
    mailProvider,
    isDisposable,
    isFreeProvider,
    isSpoofable:       security.isSpoofable,
    spfStatus:         security.spf.detail,
    dmarcStatus:       security.dmarc.detail,
    hasMailRecords:    mx.length > 0,
    hasSPF:            spf !== null,
    hasDMARC:          dmarc !== null,
    domainHasWebsite:  aRecords && aRecords.length > 0,
    // New enhanced fields
    dkim:              dkimResult,
    spfLookupCount:    spfLookups.count,
    spfLookupWarning:  spfLookups.warning,
    dmarcParsed,
    mtaSts,
    tlsRpt,
    bimi,
  };
}

function inferMailProvider(mxRecords) {
  if (!mxRecords.length) return null;
  const hosts = mxRecords.map(r => (r.exchange || '').toLowerCase());
  const check = h => hosts.some(x => x.includes(h));

  if (check('google') || check('gmail'))     return 'Google Workspace / Gmail';
  if (check('outlook') || check('microsoft') || check('hotmail')) return 'Microsoft 365 / Outlook';
  if (check('yahoo'))                         return 'Yahoo Mail';
  if (check('protonmail') || check('proton')) return 'Proton Mail';
  if (check('zoho'))                          return 'Zoho Mail';
  if (check('mxroute'))                       return 'MXroute';
  if (check('fastmail'))                      return 'Fastmail';
  if (check('icloud') || check('apple'))      return 'Apple iCloud Mail';
  if (check('mailgun'))                       return 'Mailgun';
  if (check('sendgrid'))                      return 'SendGrid';
  if (check('amazonses') || check('aws'))     return 'Amazon SES';
  return null;
}

// ── Entry Point ───────────────────────────────────────────────────────────────

export async function onRequestGet(context) {
  const { request, env } = context;

  const ip = request.headers.get('CF-Connecting-IP') || 'unknown';
  const limited = await enforceRateLimit(env, 'osint', ip);
  if (limited) return limited;

  const url    = new URL(request.url);
  const mode   = url.searchParams.get('mode')   || '';
  const target = url.searchParams.get('target') || '';

  if (!mode || !target) {
    return cors({ error: 'Missing required parameters: mode and target' }, 400);
  }

  const validModes = ['ip', 'domain', 'username', 'email'];
  if (!validModes.includes(mode)) {
    return cors({ error: `Invalid mode. Must be one of: ${validModes.join(', ')}` }, 400);
  }

  try {
    let data;

    switch (mode) {
      case 'ip': {
        let resolvedIP = target;
        let cfData = null;

        if (target === 'self') {
          resolvedIP = request.headers.get('cf-connecting-ip');
          cfData = request.cf; // Use Cloudflare's native edge metadata
          if (!resolvedIP) {
            resolvedIP = '127.0.0.1';
          }
        }

        // IP format validation — parseIPv4 enforces 0-255 range per octet
        const ipv4 = parseIPv4(resolvedIP) !== null;
        // RFC 5952 / RFC 4291 — accepts full and compressed IPv6 (must contain at least one ':')
        const ipv6 = /^[0-9a-f:]{2,39}$/i.test(resolvedIP) && resolvedIP.includes(':');
        if (!ipv4 && !ipv6) {
          return cors({ error: `Invalid IP address format: "${resolvedIP}"` }, 400);
        }

        data = await checkIP(resolvedIP, cfData);
        break;
      }

      case 'domain': {
        const domainClean = target.replace(/^https?:\/\//, '').split('/')[0].toLowerCase();
        if (!/^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*\.[a-z]{2,}$/.test(domainClean)) {
          return cors({ error: 'Invalid domain format' }, 400);
        }
        data = await checkDomain(domainClean);
        break;
      }

      case 'username': {
        const clean = target.trim();
        if (!/^[a-zA-Z0-9_.-]{1,64}$/.test(clean) || /^\.+$/.test(clean)) {
          return cors({ error: 'Invalid username format (alphanumeric, hyphens, underscores, dots; max 64 chars)' }, 400);
        }
        data = await checkUsername(clean);
        break;
      }

      case 'email': {
        const emailClean = target.trim().toLowerCase();
        if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(emailClean)) {
          return cors({ error: 'Invalid email address format' }, 400);
        }
        data = await checkEmail(emailClean);
        break;
      }
    }

    return cors({ mode, target, timestamp: new Date().toISOString(), data });

  } catch (err) {
    if (err instanceof DnsError) return cors({ error: err.message }, 502);
    return cors({ error: 'Internal error during OSINT check.' }, 500);
  }
}

export { corsOptions as onRequestOptions };
