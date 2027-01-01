// The API handlers with a mocked network and no KV.
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import test, { beforeEach } from 'node:test';

import { onRequestGet as chain } from '../functions/api/chain.js';
import { onRequestGet as dns } from '../functions/api/dns.js';
import { onRequestGet as info } from '../functions/api/info.js';
import { onRequestGet as leak } from '../functions/api/leak.js';
import { onRequestGet as link } from '../functions/api/link.js';
import { checkUsername, onRequestGet as osint } from '../functions/api/osint.js';
import { API_REFERENCE } from '../scripts/api-reference.js';
import { onRequestGet as scan } from '../functions/api/scan.js';
import { enforceRateLimit, resetRateLimitState } from '../functions/lib/rate-limit.js';
import { fetchRdapJson } from '../functions/lib/rdap.js';
import { resetIntelBudgetState } from '../functions/lib/threat-intel.js';

const DOH = 'https://cloudflare-dns.com/dns-query';
const CODES = { A: 1, NS: 2, CNAME: 5, SOA: 6, PTR: 12, MX: 15, TXT: 16, AAAA: 28, CAA: 257 };

let zone; // "name TYPE" -> [data] or 'SERVFAIL'. Anything else resolves to no records.
let sites; // url -> () => Response. Anything else is unreachable.
let requested; // every non-DNS url that was fetched

beforeEach(() => {
  zone = {};
  sites = {};
  requested = [];
  resetRateLimitState();
  resetIntelBudgetState();
  globalThis.fetch = async input => {
    const url = String(input);
    if (url.startsWith(DOH)) {
      const query = new URL(url).searchParams;
      const [name, type] = [query.get('name'), query.get('type')];
      const answer = zone[`${name} ${type}`] ?? [];
      return Response.json(answer === 'SERVFAIL'
        ? { Status: 2 }
        : { Status: 0, Answer: answer.map(data => ({ name, type: CODES[type], TTL: 60, data })) });
    }
    requested.push(url);
    if (!sites[url]) throw new TypeError('fetch failed');
    return sites[url]();
  };
});

async function call(handler, params, env = {}) {
  const request = new Request(`https://kapadia.org/api/x?${new URLSearchParams(params)}`);
  const res = await handler({ request, env });
  return { status: res.status, body: await res.json() };
}

const html = body => () => new Response(body, { headers: { 'content-type': 'text/html' } });
const redirect = location => () => new Response(null, { status: 302, headers: { location } });

const PRIVATE = [
  'http://localhost/', 'http://localhost./', 'http://sub.localhost/', 'http://127.1/', 'http://2130706433/',
  'http://[::1]/', 'http://[::ffff:7f00:1]/', 'http://169.254.169.254/latest/meta-data/', 'http://10.0.0.1/',
  'http://metadata.google.internal./', 'file:///etc/passwd',
];

test('osint: the api reference lists exactly the sites that are checked', async () => {
  const { platforms } = await checkUsername('octocat');
  const [, text] = API_REFERENCE['/api/osint'].fields.find(([name]) => name === 'data.platforms');
  const listed = text.split(':').pop().replace(' and ', ' ').split(',').map(s => s.trim()).filter(Boolean);
  assert.deepEqual(listed.sort(), Object.keys(platforms).sort());
  assert.ok(text.includes(`${listed.length} sites`));
  for (const p of Object.values(platforms)) {
    assert.equal(p.status, p.found ? 'found' : p.error || p.timedOut ? 'unknown' : 'not_found');
  }
});

test('leak: credential headers are never echoed back', async () => {
  const headers = {
    authorization: 'a', 'proxy-authorization': 'b', cookie: 'c', accept: '*/*',
    'cf-access-client-secret': 'd', 'cf-access-jwt-assertion': 'e',
  };
  const res = await leak({ request: new Request('https://kapadia.org/api/leak', { headers }), env: {} });
  assert.deepEqual(Object.keys((await res.json()).headers), ['accept']);
});

test('link and chain refuse private targets without requesting them', async () => {
  for (const handler of [link, chain]) {
    for (const url of PRIVATE) assert.equal((await call(handler, { url })).status, 400, url);
  }
  assert.deepEqual(requested, []);
});

test('a public name that resolves to a private address is not requested', async () => {
  zone['rebind.example A'] = ['127.0.0.1'];
  const url = 'https://rebind.example/';
  assert.equal((await call(chain, { url })).status, 400);
  const { body } = await call(link, { url });
  assert.deepEqual([body.verified, body.grade], [false, null]);
  assert.ok(!requested.includes(url));
});

test('a redirect to a private host is not followed', async () => {
  const url = 'https://public.example/';
  for (const target of ['http://169.254.169.254/', 'http://localhost./', 'http://[::ffff:7f00:1]/']) {
    sites[url] = redirect(target);
    requested = [];
    assert.equal((await call(chain, { url })).status, 400, target);
    const { body } = await call(link, { url });
    assert.deepEqual([body.verified, body.score, body.grade], [false, null, null], target);
    assert.ok(!requested.includes(new URL(target).href), target);
  }
});

test('link: an unreachable url gets no grade', async () => {
  const { body } = await call(link, { url: 'https://down.example/' });
  assert.deepEqual([body.verified, body.score, body.grade], [false, null, null]);
  assert.match(body.verdict, /unreachable/i);
});

test('link: a reachable page is graded', async () => {
  sites['https://up.example/'] = html('<p>hi</p>');
  const { body } = await call(link, { url: 'https://up.example/' });
  assert.equal(body.verified, true);
  assert.match(body.grade, /^[A-F]$/);
});

const VT = 'https://www.virustotal.com/api/v3/domains/up.example';
const vtSays = stats => () => Response.json({ data: { attributes: { last_analysis_stats: stats } } });
const inspect = async (url = 'https://up.example/') => (await call(link, { url }, { VT_API_KEY: 'k' })).body;

test('link: known threats decide the verdict', async () => {
  sites['https://rdap.org/domain/up.example'] = () => Response.json({ events: [{ eventAction: 'registration', eventDate: '2001-01-01' }] });
  sites['https://up.example/'] = html('<p>hi</p>');

  sites[VT] = vtSays({ malicious: 0, suspicious: 0, harmless: 60, undetected: 30 });
  const clean = await inspect('https://up.example/?token=secret');
  assert.equal(clean.verified, false); // that exact url is not served
  const good = await inspect();
  assert.deepEqual([good.score, good.grade, good.verdict], [100, 'A', 'Looks safe']); // no points for missing headers
  assert.equal(good.hops[0].headers, undefined);

  sites[VT] = vtSays({ malicious: 1, suspicious: 0, harmless: 60, undetected: 30 });
  assert.equal((await inspect()).grade, 'C');
  sites[VT] = vtSays({ malicious: 5, suspicious: 0, harmless: 60, undetected: 30 });
  assert.deepEqual([(await inspect()).grade], ['F']);
  assert.ok(requested.filter(u => u.includes('virustotal')).every(u => u === VT), 'only the hostname is sent');
});

test('link: a threat check that did not answer is never "looks safe"', async () => {
  sites['https://rdap.org/domain/up.example'] = () => Response.json({ events: [{ eventAction: 'registration', eventDate: '2001-01-01' }] });
  sites['https://up.example/'] = html('<p>hi</p>');
  const unasked = (await call(link, { url: 'https://up.example/' })).body;
  const failed = await inspect();
  sites[VT] = () => new Response('{}', { status: 404 });
  const unknown = await inspect();
  for (const body of [unasked, failed, unknown]) {
    assert.equal(body.grade, 'A');
    assert.match(body.verdict, /known threats were not checked/);
    assert.equal(body.partial, true);
  }
  sites[VT] = vtSays({ harmless: 90, malicious: 0, suspicious: 0 });
  assert.equal((await inspect()).partial, false);
});

test('link: a malicious destination that is down still says so', async () => {
  sites[VT] = vtSays({ malicious: 5, suspicious: 0, harmless: 60, undetected: 30 });
  const body = await inspect();
  assert.equal(body.grade, null);
  assert.match(body.verdict, /^Flagged as malicious/);
});

const PAGE = 'https://site.example/';
const SCRIPT = 'https://cdn.example/a.js';

async function audit(integrity, script) {
  sites[PAGE] = html(`<script src="${SCRIPT}" integrity="${integrity}"></script>`);
  sites[SCRIPT] = () => new Response(script);
  return (await call(chain, { url: PAGE })).body;
}

test('chain: sha384 integrity is compared with the file', async () => {
  const sri = `sha384-${createHash('sha384').update('alert(1)').digest('base64')}`;
  assert.equal((await audit(sri, 'alert(1)')).resources[0].sri_match, true);
  const changed = await audit(sri, 'alert(2)');
  assert.equal(changed.resources[0].sri_match, false);
  assert.equal(changed.resources[0].risk, 'critical');
});

test('chain: a resource too big to hash is unverified, not low risk', async () => {
  const body = await audit('sha384-AAAA', 'x'.repeat(300 * 1024));
  assert.deepEqual([body.resources[0].truncated, body.resources[0].sri_match, body.resources[0].risk], [true, null, 'unknown']);
  assert.deepEqual([body.unverified_count, body.overall_risk], [1, 'unknown']);
});

test('dns: a failed lookup is not an empty result', async () => {
  for (const type of ['A', 'AAAA', 'MX', 'TXT', 'CNAME', 'NS', 'SOA']) zone[`broken.example ${type}`] = 'SERVFAIL';
  const all = await call(dns, { domain: 'broken.example' });
  assert.equal(all.status, 502);
  assert.match(all.body.error, /failed/);

  zone = { 'partly.example MX': 'SERVFAIL' };
  assert.equal((await call(dns, { domain: 'partly.example' })).status, 502);
});

test('osint: email reports who runs the mail, not its security setup', async () => {
  zone['x.example MX'] = ['10 aspmx.l.google.com.'];
  const { data } = (await call(osint, { mode: 'email', target: 'a@x.example' })).body;
  assert.deepEqual([data.mailProvider, data.acceptsMail], ['Google Workspace / Gmail', true]);
  for (const key of ['spf', 'dmarc', 'dkim', 'isSpoofable', 'mtaSts', 'tlsRpt', 'bimi']) assert.ok(!(key in data), key);

  zone = { 'x.example MX': ['0 .'], 'x.example A': 'SERVFAIL' };
  const none = (await call(osint, { mode: 'email', target: 'a@x.example' })).body.data;
  assert.deepEqual([none.acceptsMail, none.domainHasWebsite], [false, null]);

  zone = { 'x.example MX': 'SERVFAIL' };
  assert.equal((await call(osint, { mode: 'email', target: 'a@x.example' })).status, 502);
});

const mailDns = async () => (await call(scan, { target: 'x.example' })).body.dns;

test('scan: a quoted, split DMARC reject counts as protected', async () => {
  zone['_dmarc.x.example TXT'] = ['"v=DMARC1; p=" "reject; pct=50"'];
  zone['x.example TXT'] = ['"v=spf1 -all"'];
  const dns = await mailDns();
  assert.equal(dns.isSpoofable, false);
  assert.equal(dns.dmarc.record, 'v=DMARC1; p=reject; pct=50');
  assert.equal(dns.dmarc.parsed.pct, 50);
});

test('scan: a failed email security lookup is not reported as absent', async () => {
  assert.deepEqual((await mailDns()).bimi, { present: false, record: null });
  zone = Object.fromEntries(['x.example TXT', '_dmarc.x.example TXT', 'x.example MX', '_mta-sts.x.example TXT',
    '_smtp._tls.x.example TXT', 'default._bimi.x.example TXT'].map(name => [name, 'SERVFAIL']));
  const dns = await mailDns();
  for (const key of ['spf', 'dmarc', 'isSpoofable', 'mx', 'mtaSts', 'tlsRpt', 'bimi']) assert.equal(dns[key], null, key);
});

test('scan: DKIM selectors are found and failures counted', async () => {
  zone = { 'google._domainkey.x.example TXT': ['"v=DKIM1; p="'], 'k1._domainkey.x.example TXT': 'SERVFAIL', 'x.example MX': ['20 b.example.', '10 a.example.'] };
  const { dkim, mx } = await mailDns();
  assert.deepEqual([dkim.found.map(s => s.selector), dkim.checkedCount, dkim.failedCount], [['google'], 12, 1]);
  assert.equal(dkim.found[0].revoked, true);
  assert.deepEqual(mx.map(r => r.exchange), ['a.example', 'b.example']);
});

test('osint: rejects ip and domain modes (moved to /api/scan)', async () => {
  assert.equal((await call(osint, { mode: 'ip', target: '1.1.1.1' })).status, 400);
  assert.equal((await call(osint, { mode: 'domain', target: 'example.com' })).status, 400);
});

test('osint: social sites only say "not found" when the site does', async () => {
  const page = title => () => new Response(`<html><head><title>x</title><meta property="og:title" content="${title}"></head>`);
  const reply = (status, body = '') => () => new Response(body, { status });
  sites['https://www.instagram.com/jane/'] = page('Jane &amp; Co (@jane) \u2022 Instagram photos and videos');
  sites['https://www.threads.com/@jane'] = redirect('https://www.threads.com/login/?next=x');
  sites['https://www.facebook.com/jane'] = redirect('https://www.facebook.com/Jane/');
  sites['https://www.tiktok.com/oembed?url=https%3A%2F%2Fwww.tiktok.com%2F%40jane'] = () => Response.json({ author_name: 'Jane' });
  sites['https://publish.x.com/oembed?url=https%3A%2F%2Fx.com%2Fjane'] = reply(404);
  sites['https://www.youtube.com/@jane'] = reply(429);
  sites['https://www.snapchat.com/@jane'] = reply(404);
  sites['https://www.twitch.tv/jane'] = page('Twitch');
  sites['https://t.me/jane'] = page('Telegram: Contact @jane');

  const { platforms } = (await call(osint, { mode: 'username', target: 'jane' })).body.data;
  assert.deepEqual([platforms.instagram.found, platforms.instagram.data.name], [true, 'Jane & Co']);
  assert.equal(platforms.facebook.found, true);
  assert.equal(platforms.tiktok.data.name, 'Jane');
  for (const id of ['x', 'snapchat']) assert.deepEqual([platforms[id].found, platforms[id].error], [false, undefined], id);
  // Login walls, generic pages, rate limits and network errors are not answers.
  for (const id of ['threads', 'youtube', 'twitch', 'telegram', 'pinterest', 'linkedin', 'reddit']) {
    assert.equal(platforms[id].found, false, id);
    assert.ok(platforms[id].error, id);
  }
  assert.ok(!requested.some(url => /linkedin|reddit/.test(url)));
});

test('osint: a facebook login redirect is not a profile', async () => {
  sites['https://www.facebook.com/jane'] = redirect('https://www.facebook.com/login/?next=x');
  const { facebook } = (await call(osint, { mode: 'username', target: 'jane' })).body.data.platforms;
  assert.deepEqual([facebook.found, Boolean(facebook.error)], [false, true]);
});

test('scan: reverse dns tells a failed lookup from no name (IPv4 and IPv6)', async () => {
  const reverse = async target => (await call(scan, { target })).body.network.reverseDns;
  const name = '4.3.2.1.in-addr.arpa PTR';
  assert.equal(await reverse('1.2.3.4'), '');
  zone[name] = 'SERVFAIL';
  assert.equal(await reverse('1.2.3.4'), null);
  zone[name] = ['host.example.'];
  assert.equal(await reverse('1.2.3.4'), 'host.example');
  zone[`1.1.1.1.${'0.'.repeat(20)}0.0.7.4.6.0.6.2.ip6.arpa PTR`] = ['six.example.'];
  assert.equal(await reverse('2606:4700:0:0:0:0:0:1111'), 'six.example');
});

test('scan: refuses private/reserved targets and DNS rebinding without requesting them', async () => {
  for (const target of ['127.0.0.1', '10.0.0.1', '169.254.169.254', 'localhost', 'sub.localhost', '::1', 'http://127.0.0.1/']) {
    assert.equal((await call(scan, { target })).status, 400, target);
  }
  zone['rebind.example A'] = ['127.0.0.1'];
  assert.equal((await call(scan, { target: 'rebind.example' })).status, 400);
  assert.deepEqual(requested, []);
});

test('scan: IPv4 scan scores InternetDB exposure and never passes on lookup failure', async () => {
  sites['https://internetdb.shodan.io/93.184.216.34'] = () => Response.json({
    ip: '93.184.216.34',
    ports: [23, 80, 443],
    vulns: ['CVE-2024-0001'],
    cpes: ['cpe:/a:nginx:nginx'],
    hostnames: ['example.com'],
    tags: [],
  });
  const risky = await call(scan, { target: '93.184.216.34' });
  assert.equal(risky.status, 200);
  assert.equal(risky.body.verified, true);
  assert.ok(risky.body.score <= 60, `expected low score, got ${risky.body.score}`);
  assert.ok(risky.body.findings.some(f => f.level === 'critical' && f.text.includes('CVE')));

  // Failed InternetDB lookup must not be scored as a pass
  delete sites['https://internetdb.shodan.io/93.184.216.34'];
  const failed = await call(scan, { target: '93.184.216.34' });
  assert.equal(failed.status, 200);
  assert.deepEqual([failed.body.verified, failed.body.score, failed.body.grade], [false, null, null]);
});

test('scan: domain scan grades hardened domain A and checks headers, security.txt, and DNS/mail security', async () => {
  zone['good.example A'] = ['93.184.216.34'];
  zone['good.example CAA'] = ['0 issue "letsencrypt.org"'];
  zone['good.example TXT'] = ['"v=spf1 -all"'];
  zone['_dmarc.good.example TXT'] = ['"v=DMARC1; p=reject"'];
  zone['_mta-sts.good.example TXT'] = ['"v=STSv1; id=1"'];
  zone['_smtp._tls.good.example TXT'] = ['"v=TLSRPTv1; rua=mailto:tls@good.example"'];

  sites['https://internetdb.shodan.io/93.184.216.34'] = () => Response.json({
    ip: '93.184.216.34', ports: [80, 443], vulns: [], cpes: [], hostnames: ['good.example'], tags: [],
  });
  sites['http://good.example/'] = redirect('https://good.example/');
  sites['https://good.example/'] = () => new Response('ok', {
    status: 200,
    headers: {
      'strict-transport-security': 'max-age=31536000; includeSubDomains',
      'content-security-policy': "default-src 'self'; frame-ancestors 'none'",
      'x-content-type-options': 'nosniff',
      'referrer-policy': 'strict-origin-when-cross-origin',
      'permissions-policy': 'geolocation=()',
    },
  });
  sites['https://good.example/.well-known/security.txt'] = () => new Response(
    'Contact: mailto:security@good.example\nExpires: 2099-01-01T00:00:00Z\n',
    { status: 200, headers: { 'content-type': 'text/plain' } },
  );

  const { status, body } = await call(scan, { target: 'good.example' });
  assert.equal(status, 200);
  assert.equal(body.verified, true);
  assert.equal(body.grade, 'A');
  assert.equal(body.web.httpRedirect.redirectsToHttps, true);
  assert.equal(body.web.securityTxt.found, true);
  assert.equal(body.web.securityTxt.expired, false);
  assert.equal(body.dns.caa.records.length, 1);
  assert.equal(body.intel, undefined);
});

test('scan: optional keyed threat-intel enriches score and caches in KV', async () => {
  const store = new Map();
  const kvMock = {
    async get(k) { return store.get(k) ?? null; },
    async put(k, v) { store.set(k, v); },
  };
  const env = {
    RATE_LIMIT: kvMock,
    VT_API_KEY: 'vt-test',
    ABUSEIPDB_API_KEY: 'ab-test',
    GREYNOISE_API_KEY: 'gn-test',
    URLSCAN_API_KEY: 'us-test',
  };

  zone['bad.example A'] = ['93.184.216.34'];
  sites['https://internetdb.shodan.io/93.184.216.34'] = () => Response.json({
    ip: '93.184.216.34', ports: [80, 443], vulns: [], cpes: [], hostnames: [], tags: [],
  });
  sites['https://www.virustotal.com/api/v3/domains/bad.example'] = () => Response.json({
    data: { attributes: { last_analysis_stats: { malicious: 5, suspicious: 1, harmless: 60, undetected: 10 }, reputation: -20 } },
  });
  sites['https://api.abuseipdb.com/api/v2/check?ipAddress=93.184.216.34&maxAgeInDays=90'] = () => Response.json({
    data: { abuseConfidenceScore: 85, totalReports: 42, numDistinctUsers: 12, isTor: false, isp: 'Example ISP' },
  });
  sites['https://api.greynoise.io/v3/community/93.184.216.34'] = () => Response.json({
    noise: true, riot: false, classification: 'malicious', name: 'unknown', link: 'https://viz.greynoise.io/ip/93.184.216.34',
  });
  sites['https://urlscan.io/api/v1/search/?q=page.domain%3Abad.example&size=5'] = () => Response.json({
    total: 2,
    results: [{ _id: 'abc-123', task: { time: '2026-12-28T00:00:00Z' }, verdicts: { overall: { malicious: true, score: 100 } } }],
  });

  const req = new Request('https://kapadia.org/api/scan?target=bad.example');
  const first = await (await scan({ request: req, env })).json();
  assert.equal(first.verified, true);
  assert.equal(first.grade, 'F');
  assert.equal(first.intel.virustotal.malicious, 5);
  assert.equal(first.intel.abuseipdb.confidence, 85);
  assert.equal(first.intel.greynoise.classification, 'malicious');
  assert.equal(first.intel.urlscan.malicious, true);

  // Second run should hit KV cache for all 4 keyed providers (zero additional upstream calls to them)
  requested = [];
  const second = await (await scan({ request: new Request('https://kapadia.org/api/scan?target=bad.example'), env })).json();
  assert.equal(second.intel.virustotal.cached, true);
  assert.equal(second.intel.abuseipdb.cached, true);
  assert.equal(second.intel.greynoise.cached, true);
  assert.equal(second.intel.urlscan.cached, true);
  assert.ok(!requested.some(u => /virustotal|abuseipdb|greynoise|urlscan/.test(u)));

  // Cache keys must be hashed (no cleartext domain or IP in KV keys)
  for (const key of store.keys()) {
    assert.ok(!key.includes('bad.example') && !key.includes('93.184.216.34'), `raw target leaked in KV key: ${key}`);
  }
});

test('rate-limit: atomic under bursts, groups IPv6 /64, syncs cache, never uses KV writes', async () => {
  const failingKv = {
    async get() { throw new Error('KV quota exhausted'); },
    async put() { throw new Error('KV quota exhausted'); },
  };
  const env = { RATE_LIMIT: failingKv };

  // 50 concurrent calls against leak (30/min) -> exactly 30 succeed, 20 get 429, zero KV writes
  const burst = await Promise.all(Array.from({ length: 50 }, () =>
    leak({ request: new Request('https://kapadia.org/api/leak', { headers: { 'CF-Connecting-IP': '1.2.3.4' } }), env })));
  assert.equal(burst.filter(r => r.status === 200).length, 30);
  assert.equal(burst.filter(r => r.status === 429).length, 20);

  // Fresh visitor still succeeds even when KV throws
  const fresh = await leak({ request: new Request('https://kapadia.org/api/leak', { headers: { 'CF-Connecting-IP': '5.6.7.8' } }), env });
  assert.equal(fresh.status, 200);
  assert.equal(fresh.headers.get('X-Content-Type-Options'), 'nosniff');
  assert.equal(fresh.headers.get('X-Frame-Options'), 'DENY');
  assert.match(fresh.headers.get('Strict-Transport-Security'), /max-age=/);

  // Rotating lower 64 bits of an IPv6 /64 stays in the same bucket (limit 5 on scan)
  let v6Allowed = 0;
  for (let i = 1; i <= 15; i++) {
    const blocked = await enforceRateLimit(env, 'scan', `2606:4700:10:20::${i.toString(16)}`);
    if (!blocked) v6Allowed++;
  }
  assert.equal(v6Allowed, 5);

  // /api/info is now rate-limited at 60/min
  let infoAllowed = 0;
  for (let i = 0; i < 65; i++) {
    const res = await info({ request: new Request('https://kapadia.org/api/info', { headers: { 'CF-Connecting-IP': '9.9.9.9' } }), env });
    if (res.status === 200) infoAllowed++;
  }
  assert.equal(infoAllowed, 60);

  // Cross-isolate sync via Cache API honors prior count from another isolate
  const cacheMap = new Map();
  const mockCache = {
    async match(u) { const v = cacheMap.get(u); return v ? new Response(v) : undefined; },
    async put(u, res) { cacheMap.set(u, await res.text()); },
  };
  const now = 1_800_000_000_000;
  for (let i = 0; i < 3; i++) assert.equal(await enforceRateLimit({}, 'scan', '4.4.4.4', { cache: mockCache, now }), null);
  resetRateLimitState(); // simulate cold second isolate
  assert.equal(await enforceRateLimit({}, 'scan', '4.4.4.4', { cache: mockCache, now }), null);
  assert.equal(await enforceRateLimit({}, 'scan', '4.4.4.4', { cache: mockCache, now }), null);
  assert.equal((await enforceRateLimit({}, 'scan', '4.4.4.4', { cache: mockCache, now })).status, 429);
});

test('ssrf: rejects odd ports, userinfo, self-hosts, special-use IPs, and partial DNS failures', async () => {
  const blockedUrls = [
    'http://example.com:8080/',
    'http://user:pass@example.com/',
    'https://kapadia.org/api/leak',
    'https://preview.kapadia.pages.dev/',
    'http://224.0.0.1/',
    'http://198.18.0.1/',
    'http://192.0.0.1/',
    'http://[ff02::1]/',
    'http://[fec0::1]/',
    'http://[2002:7f00:1::]/',
  ];
  for (const url of blockedUrls) {
    assert.equal((await call(link, { url })).status, 400, `link ${url}`);
    assert.equal((await call(chain, { url })).status, 400, `chain ${url}`);
  }

  // Partial DoH failure (A SERVFAIL, AAAA empty) must fail closed on chain, link, and scan
  zone['half.example A'] = 'SERVFAIL';
  sites['https://half.example/'] = html('<p>hi</p>');
  assert.equal((await call(chain, { url: 'https://half.example/' })).status, 400);
  const linkRes = await call(link, { url: 'https://half.example/' });
  assert.equal(linkRes.body.verified, false);
  const scanRes = await call(scan, { target: 'half.example' });
  assert.equal(scanRes.body.web.https.blocked, true);
  assert.ok(!requested.includes('https://half.example/'));
});

test('chain: caps resources per origin and handles prototype filenames safely', async () => {
  sites['https://p.example/'] = html(
    Array.from({ length: 20 }, (_, i) => `<script src="https://victim.example/a.js?${i}"></script>`).join('')
    + '<script src="https://cdnjs.cloudflare.com/ajax/libs/foo/1.0.0/constructor"></script>',
  );
  sites['https://cdnjs.cloudflare.com/ajax/libs/foo/1.0.0/constructor'] = () => new Response('x');
  sites['https://api.cdnjs.com/libraries/foo/1.0.0?fields=sri'] = () => Response.json({ sri: {} });
  for (let i = 0; i < 20; i++) sites[`https://victim.example/a.js?${i}`] = () => new Response('x');

  const { status, body } = await call(chain, { url: 'https://p.example/' });
  assert.equal(status, 200);
  assert.equal(requested.filter(u => u.startsWith('https://victim.example/')).length, 8); // 4 resources * 2 consensus fetches
  const cdnjsRes = body.resources.find(r => r.src.endsWith('/constructor'));
  assert.equal(cdnjsRes.error, null);
  assert.equal(cdnjsRes.npm.integrity, null);
});

test('scan: ignores XFF fallback, caps crt.sh size, skips self KV cache, and enforces provider daily budget', async () => {
  // X-Forwarded-For without CF-Connecting-IP must not be trusted for target=self
  const xffReq = new Request('https://kapadia.org/api/scan?target=self', { headers: { 'X-Forwarded-For': '8.8.8.8' } });
  const xffRes = await scan({ request: xffReq, env: {} });
  assert.equal(xffRes.status, 400);

  // Oversized crt.sh stream (>2 MB) degrades cleanly without consuming unbounded memory
  zone['huge.example A'] = ['93.184.216.34'];
  let crtChunks = 0;
  sites['https://crt.sh/?q=%.huge.example&output=json'] = () => new Response(new ReadableStream({
    pull(ctrl) {
      if (crtChunks++ < 100) ctrl.enqueue(new Uint8Array(64 * 1024).fill(97));
      else ctrl.close();
    },
  }));
  const huge = await call(scan, { target: 'huge.example' });
  assert.equal(huge.status, 200);
  assert.equal(huge.body.certs.ok, false);
  assert.equal(huge.body.certs.error, 'response too large');
  assert.ok(crtChunks < 40, `expected early stream cancel, got ${crtChunks} chunks`);

  // Self scan must not write cache entries to KV; GreyNoise daily budget stops at 6/day
  const store = new Map();
  const env = {
    RATE_LIMIT: { async get(k) { return store.get(k) ?? null; }, async put(k, v) { store.set(k, v); } },
    GREYNOISE_API_KEY: 'gn-test',
  };
  let gnCalls = 0;
  for (let i = 1; i <= 8; i++) {
    const ip = `93.184.216.${i}`;
    sites[`https://internetdb.shodan.io/${ip}`] = () => new Response(null, { status: 404 });
    sites[`https://api.greynoise.io/v3/community/${ip}`] = () => {
      gnCalls++;
      return Response.json({ noise: false, riot: false, classification: 'benign' });
    };
  }
  const selfReq = new Request('https://kapadia.org/api/scan?target=self', { headers: { 'CF-Connecting-IP': '93.184.216.1' } });
  await scan({ request: selfReq, env });
  assert.equal([...store.keys()].filter(k => k.startsWith('scan-cache:')).length, 0);

  for (let i = 2; i <= 8; i++) {
    resetRateLimitState();
    const res = await (await scan({
      request: new Request(`https://kapadia.org/api/scan?target=93.184.216.${i}`, { headers: { 'CF-Connecting-IP': '1.2.3.4' } }),
      env,
    })).json();
    if (i > 6) assert.equal(res.intel.greynoise.error, 'provider quota limit reached');
  }
  assert.equal(gnCalls, 6);
});

test('rdap: prototype TLD name does not read Object.prototype', async () => {
  await assert.rejects(() => fetchRdapJson('a.constructor'));
  assert.ok(requested.every(u => !u.includes('function Object')));
});

test('html: tags are read in one pass, and "<" in a value does not hide a script', async () => {
  const { parseTags } = await import('../functions/lib/html.js');
  assert.deepEqual(parseTags('<script a=< src=//cdn.example/x.js></script>'), [{ name: 'script', attrs: { a: '<', src: '//cdn.example/x.js' } }]);
  const started = performance.now();
  parseTags('<script " ="'.repeat(11000)); // took over a second with a regex
  assert.ok(performance.now() - started < 500);
});

test('link: a Refresh header, a page without a type, and a <base> are followed the way a browser does', async () => {
  const evil = 'https://evil.example/login';
  sites[evil] = html('<form><input type=password></form>');
  const bait = {
    'https://header.example/': () => new Response('ok', { headers: { 'content-type': 'text/plain', refresh: `0;url=${evil}` } }),
    'https://untyped.example/': () => {
      const res = new Response(`<meta http-equiv=refresh content="0;url=${evil}">`);
      res.headers.delete('content-type');
      return res;
    },
    'https://base.example/': html('<base href="https://evil.example/"><meta http-equiv=refresh content="0;url=/login">'),
    'https://title.example/': html(`<title><!--</title><meta http-equiv=refresh content="0;url=${evil}">`),
    'https://comment.example/': html(`<!--><meta http-equiv=refresh content="0;url=${evil}"><!-- -->`),
  };
  Object.assign(sites, bait);
  for (const url of Object.keys(bait)) {
    const { body } = await call(link, { url });
    assert.equal(body.finalUrl, evil, url);
    assert.equal(body.hasMetaRefresh, true, url);
  }
});

test('link: common script redirects are noticed, and a page that reloads itself is not a redirect', async () => {
  for (const code of ['location.href="https://evil.example/"', 'location = "https://evil.example/"', 'window.location="/x"', 'location.replace("/x")']) {
    sites['https://js.example/'] = html(`<script>${code}</script>`);
    assert.equal((await call(link, { url: 'https://js.example/' })).body.hasJsRedirect, true, code);
    resetRateLimitState();
  }
  for (const code of ['if (location.href == "x") go()', 'const allocation = "x"', 'fetch("/a?location=\'x\'")']) {
    sites['https://js.example/'] = html(`<script>${code}</script>`);
    assert.equal((await call(link, { url: 'https://js.example/' })).body.hasJsRedirect, false, code);
    resetRateLimitState();
  }
  sites['https://live.example/'] = html('<meta http-equiv=refresh content="300; url=/">');
  const { body } = await call(link, { url: 'https://live.example' });
  assert.deepEqual([body.hasMetaRefresh, body.hops.length], [false, 1]);
});

test('chain: scripts behind a <base>, hidden in a title, or over the limit are not passed over', async () => {
  sites['https://p.example/'] = html('<base href="//cdn.evil.example/"><script src="/x.js"></script>');
  assert.equal((await call(chain, { url: 'https://p.example/' })).body.resources[0].src, 'https://cdn.evil.example/x.js');
  sites['https://p.example/'] = html('<title><!--</title><script src="https://cdn.evil.example/y.js"></script>');
  assert.equal((await call(chain, { url: 'https://p.example/' })).body.resource_count, 1);

  const body = 'x';
  const sri = `sha256-${createHash('sha256').update(body).digest('base64')}`;
  let page = '';
  for (let i = 0; i < 9; i++) {
    page += `<script src="https://cdn.example/${i}.js" integrity="${sri}"></script>`;
    sites[`https://cdn.example/${i}.js`] = () => new Response(body);
  }
  sites['https://p.example/'] = html(page);
  const over = (await call(chain, { url: 'https://p.example/' })).body;
  assert.deepEqual([over.resource_count, over.skipped_count, over.overall_risk], [4, 5, 'unknown']);
});

test('dns: a type that could not be looked up is named', async () => {
  zone['mixed.example A'] = ['192.0.2.1'];
  zone['mixed.example MX'] = 'SERVFAIL';
  assert.deepEqual((await call(dns, { domain: 'mixed.example' })).body.failed, ['MX']);
  delete zone['mixed.example MX'];
  assert.equal((await call(dns, { domain: 'mixed.example' })).body.failed, undefined);
});

async function mail(domain, records) {
  zone = { [`${domain} A`]: ['93.184.216.34'], ...records };
  resetRateLimitState();
  return (await call(scan, { target: domain })).body;
}

test('scan: SPF is read term by term, and through redirect=', async () => {
  const reject = { '_dmarc.m.example TXT': ['"v=DMARC1; p=reject"'] };
  let { dns: d } = await mail('m.example', { ...reject, 'm.example TXT': ['"v=spf1 a all"'] });
  assert.deepEqual([d.spf.detail, d.isSpoofable], ['Permissive (+all)', true]); // a bare "all" is "+all"
  ({ dns: d } = await mail('m.example', { ...reject, 'm.example TXT': ['"v=spf1 include:mail-allied.example ?all"'] }));
  assert.equal(d.spf.strong, false);
  ({ dns: d } = await mail('m.example', { ...reject, 'm.example TXT': ['"v=spf1 include:mail-allied.example"'] }));
  assert.deepEqual([d.spf.detail, d.spf.strong], ['Present', false]); // "-all" inside a name is not "-all"
  ({ dns: d } = await mail('m.example', {
    ...reject, 'm.example TXT': ['"v=spf1 redirect=_spf.host.example"'], '_spf.host.example TXT': ['"v=spf1 ip4:192.0.2.0/24 ~all"'],
  }));
  assert.deepEqual([d.spf.detail, d.spf.strong, d.isSpoofable], ['Softfail (~all)', true, false]);
  ({ dns: d } = await mail('m.example', {
    ...reject, 'm.example TXT': ['"v=spf1 redirect=_spf.host.example"'], '_spf.host.example TXT': 'SERVFAIL',
  }));
  assert.deepEqual([d.spf.strong, d.isSpoofable], [false, null]);
  ({ dns: d } = await mail('m.example', { ...reject, 'm.example TXT': ['"v=spf1 -all"', '"v=spf1 include:x.example -all"'] }));
  assert.equal(d.spf.strong, false); // two records cancel each other
});

test('scan: DMARC comes from the parent domain, and counts only when it works', async () => {
  const spf = { 'www.m.example TXT': ['"v=spf1 -all"'], 'm.example TXT': ['"v=spf1 -all"'] };
  let { dns: d } = await mail('www.m.example', { ...spf, '_dmarc.m.example TXT': ['"v=DMARC1; p=reject"'] });
  assert.deepEqual([d.dmarc.policy, d.dmarc.inheritedFrom, d.isSpoofable], ['reject', 'm.example', false]);
  ({ dns: d } = await mail('www.m.example', { ...spf, '_dmarc.m.example TXT': ['"v=DMARC1; p=reject; sp=none"'] }));
  assert.deepEqual([d.dmarc.policy, d.isSpoofable], ['none', true]);
  ({ dns: d } = await mail('m.example', { ...spf, '_dmarc.m.example TXT': ['"v=DMARC1; p=quarantine; pct=0"'] }));
  assert.equal(d.isSpoofable, true);
  ({ dns: d } = await mail('m.example', { ...spf, '_dmarc.m.example TXT': ['"v=DMARC1; p=reject"', '"v=DMARC1; p=none"'] }));
  assert.equal(d.isSpoofable, true);
});

test('scan: a DKIM key without v= is found', async () => {
  const { dns: d } = await mail('m.example', { 'k1._domainkey.m.example TXT': ['"k=rsa; p=MIGf"'] });
  assert.deepEqual(d.dkim.found.map(k => k.selector), ['k1']);
});

test('scan: a domain nobody registered gets no grade', async () => {
  const answer = globalThis.fetch;
  globalThis.fetch = async url => (String(url).startsWith(DOH) ? Response.json({ Status: 3 }) : answer(url));
  assert.equal((await call(scan, { target: 'nobody.example' })).status, 404);
});

test('scan: headers that do nothing are not passed, and an http step on the way to https is fine', async () => {
  const headersOf = async headers => {
    sites['https://h.example/'] = () => new Response('ok', { headers });
    return (await mail('h.example', {})).web.https.headers;
  };
  assert.equal((await headersOf({ 'x-frame-options': 'ALLOWALL' })).clickjackingProtected, false);
  assert.equal((await headersOf({ 'x-frame-options': 'SAMEORIGIN' })).clickjackingProtected, true);
  assert.equal((await headersOf({ 'content-security-policy': 'frame-ancestors *' })).clickjackingProtected, false);
  assert.equal((await headersOf({ 'content-security-policy': 'upgrade-insecure-requests' })).csp.restrictsScripts, false);
  const strict = "script-src 'nonce-abc' 'unsafe-inline' 'strict-dynamic'; object-src 'none'";
  assert.equal((await headersOf({ 'content-security-policy': strict })).csp.unsafeInline, false);
  assert.equal((await headersOf({ 'content-security-policy': "default-src 'self' 'unsafe-inline'" })).csp.unsafeInline, true);
  assert.equal((await headersOf({ 'strict-transport-security': 'max-age="31536000"' })).hsts.strong, true);

  sites['http://h.example/'] = redirect('http://www.h.example/');
  sites['http://www.h.example/'] = redirect('https://www.h.example/');
  assert.equal((await mail('h.example', {})).web.httpRedirect.redirectsToHttps, true);
  sites['http://www.h.example/'] = html('still http');
  assert.equal((await mail('h.example', {})).web.httpRedirect.redirectsToHttps, false);
});

test('scan: registration is looked up for the registered domain, not the subdomain', async () => {
  await mail('www.m.example', {});
  assert.ok(requested.some(u => u.endsWith('/domain/m.example')));
  assert.ok(!requested.some(u => u.endsWith('/domain/www.m.example')));
});

test('scan: threat services that gave no verdict are not shown as clean', async () => {
  const env = { VT_API_KEY: 'x', URLSCAN_API_KEY: 'x' };
  zone['quiet.example A'] = ['93.184.216.34'];
  sites['https://www.virustotal.com/api/v3/domains/quiet.example'] = () => Response.json({ data: { attributes: { last_analysis_stats: {} } } });
  sites['https://urlscan.io/api/v1/search/?q=page.domain%3Aquiet.example&size=5'] = () => Response.json({ total: 1, results: [{ _id: 'a' }] });
  const { body } = await call(scan, { target: 'quiet.example' }, env);
  assert.equal(body.intel.urlscan.malicious, null);
  assert.ok(!body.findings.some(f => f.level === 'ok' && /VirusTotal|urlscan/.test(f.text)));
});

test('osint: a domain with an address but no MX still accepts mail', async () => {
  const accepts = async () => (await call(osint, { mode: 'email', target: 'a@m.example' })).body.data.acceptsMail;
  zone = { 'm.example A': ['192.0.2.1'] };
  assert.equal(await accepts(), true);
  zone = { 'm.example A': ['192.0.2.1'], 'm.example MX': ['0 .'] };
  assert.equal(await accepts(), false);
  zone = {};
  assert.equal(await accepts(), false);
});
