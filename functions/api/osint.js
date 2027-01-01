/**
 * GET /api/osint
 * Username and email lookup for kapadia.org
 * People-search links are built in the browser (public/js/tools/osint/people.js), so names never reach this endpoint.
 *
 * Query params:
 *   mode   = username | email
 *   target = username or email address to investigate
 */

import { dohLookup } from '../lib/doh.js';
import { cors, corsOptions } from '../lib/cors.js';
import { enforceRateLimit } from '../lib/rate-limit.js';
import { checkSocial } from '../lib/social-profiles.js';

export const meta = {
  path: '/api/osint',
  tool: 'osint',
  mcpName: 'osint_lookup',
  summary: 'Check a username on social and developer sites (Instagram, Facebook, TikTok, X, YouTube, Threads, Snapchat, Pinterest, Twitch, Telegram, Bluesky, Mastodon, GitHub, and others) or an email address (mail provider, accepts mail, free or disposable). Does not search by a person\'s name. For a domain\'s SPF, DKIM, and DMARC use security_scan.',
  returns: 'username or email intel',
  rateLimit: '5/min',
  params: [
    { name: 'mode', description: 'Lookup type', required: true, enum: ['username', 'email'] },
    { name: 'target', description: 'Email address, or a username of 1 to 64 letters, numbers, dots, hyphens, or underscores', required: true },
  ],
  responses: { 400: 'Invalid mode or target', 429: 'Rate limit exceeded', 500: 'The check failed', 502: 'Essential upstream lookup failed' },
};

const DEFAULT_HEADERS = { 'User-Agent': 'kapadia.org-osint/1.0 (https://kapadia.org/osint/)' };

const PLATFORM_TIMEOUT_MS = 9000;

// ── Helpers ───────────────────────────────────────────────────────────────────

class DnsError extends Error {}

/**
 * Records of one type. null if the lookup failed, so it is
 * never read as "no record". required: throw instead.
 */
async function dohQuery(name, type, required = false) {
  const { ok, records } = await dohLookup(name, type);
  if (!ok) {
    if (required) throw new DnsError('dns lookup failed. try again');
    return null;
  }
  return records;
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

  const social = checkSocial(username);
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

  const output = await social;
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

  // A failed lookup is "unknown", never "not_found".
  for (const p of Object.values(output)) {
    p.status = p.found ? 'found' : p.error || p.timedOut ? 'unknown' : 'not_found';
  }

  return { username, platforms: output };
}

// ── Mode: Email Footprint ─────────────────────────────────────────────────────

export async function checkEmail(email) {
  const atIdx = email.indexOf('@');
  if (atIdx < 1) throw new Error('Invalid email format');

  const localPart = email.substring(0, atIdx);
  const domain    = email.substring(atIdx + 1).toLowerCase().trim();

  if (!domain || !domain.includes('.')) throw new Error('Invalid email domain');

  const [mxRecords, aRecords] = await Promise.all([
    dohQuery(domain, 'MX', true),
    dohQuery(domain, 'A'),
  ]);

  const mx = mxRecords.map(r => ({
    priority: parseInt(r.data.split(' ')[0], 10),
    exchange: r.data.split(' ')[1]?.replace(/\.$/, ''),
    ttl:      r.TTL,
  })).sort((a, b) => a.priority - b.priority);

  // Infer mail provider from MX
  const mailProvider = inferMailProvider(mx);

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

  // "0 ." is a null MX: the domain says it takes no mail.
  let mailStatus = 'no_mx';
  if (mx.length) mailStatus = mx.some(r => r.exchange) ? 'active' : 'refuses_all';

  return {
    mailStatus,
    email,
    localPart,
    domain,
    mx,
    mailProvider,
    isDisposable,
    isFreeProvider,
    // "0 ." is a null MX: the domain says it takes no mail. Without any MX, mail goes to the A record (RFC 5321 5.1).
    acceptsMail:       mx.length ? mx.some(r => r.exchange) : aRecords && aRecords.length > 0,
    hasMailRecords:    mx.length > 0,
    domainHasWebsite:  aRecords && aRecords.length > 0,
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
