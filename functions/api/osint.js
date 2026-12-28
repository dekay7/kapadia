/**
 * GET /api/osint
 * People & Email OSINT Lookup — kapadia.org
 *
 * Query params:
 *   mode   = username | email
 *   target = username or email address to investigate
 */

import { dohLookup, txtValue } from '../lib/doh.js';
import { cors, corsOptions } from '../lib/cors.js';
import { enforceRateLimit } from '../lib/rate-limit.js';
import { analyzeDMARC, analyzeSPF, countSPFLookups, getSpoofingVerdict, parseDMARC } from '../lib/email-auth.js';

export { analyzeSPF, parseDMARC, getSpoofingVerdict, countSPFLookups };

export const meta = {
  path: '/api/osint',
  tool: 'osint',
  mcpName: 'osint_lookup',
  summary: 'Look up public intelligence for a username (GitHub, GitLab, Hacker News, Docker Hub, npm) or an email address (mail provider, SPF/DMARC/DKIM/MTA-STS/TLS-RPT/BIMI, disposable check).',
  returns: 'username or email intel',
  rateLimit: '5/min',
  params: [
    { name: 'mode', description: 'Lookup type', required: true, enum: ['username', 'email'] },
    { name: 'target', description: 'Username or email address', required: true },
  ],
  responses: { 400: 'Invalid mode or target', 429: 'Rate limit exceeded', 502: 'Essential upstream lookup failed' },
};

const DEFAULT_HEADERS = { 'User-Agent': 'kapadia.org-osint/1.0 (https://kapadia.org/osint/)' };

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

  const validModes = ['username', 'email'];
  if (!validModes.includes(mode)) {
    return cors({ error: `Invalid mode. Must be one of: ${validModes.join(', ')}` }, 400);
  }

  try {
    let data;

    switch (mode) {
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
