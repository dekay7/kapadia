// The API handlers with a mocked network and no KV.
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import test, { beforeEach } from 'node:test';

import { onRequestGet as chain } from '../functions/api/chain.js';
import { onRequestGet as dns } from '../functions/api/dns.js';
import { onRequestGet as link } from '../functions/api/link.js';
import { onRequestGet as osint } from '../functions/api/osint.js';
import { onRequestGet as scan } from '../functions/api/scan.js';

const DOH = 'https://cloudflare-dns.com/dns-query';
const CODES = { A: 1, NS: 2, CNAME: 5, SOA: 6, PTR: 12, MX: 15, TXT: 16, AAAA: 28, CAA: 257 };

let zone; // "name TYPE" -> [data] or 'SERVFAIL'. Anything else resolves to no records.
let sites; // url -> () => Response. Anything else is unreachable.
let requested; // every non-DNS url that was fetched

beforeEach(() => {
  zone = {};
  sites = {};
  requested = [];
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

async function call(handler, params) {
  const request = new Request(`https://kapadia.org/api/x?${new URLSearchParams(params)}`);
  const res = await handler({ request, env: {} });
  return { status: res.status, body: await res.json() };
}

const html = body => () => new Response(body, { headers: { 'content-type': 'text/html' } });
const redirect = location => () => new Response(null, { status: 302, headers: { location } });

const PRIVATE = [
  'http://localhost/', 'http://localhost./', 'http://sub.localhost/', 'http://127.1/', 'http://2130706433/',
  'http://[::1]/', 'http://[::ffff:7f00:1]/', 'http://169.254.169.254/latest/meta-data/', 'http://10.0.0.1/',
  'http://metadata.google.internal./', 'file:///etc/passwd',
];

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

test('osint: a quoted, split DMARC reject counts as protected', async () => {
  zone['_dmarc.safe.example TXT'] = ['"v=DMARC1; p=" "reject"'];
  zone['safe.example TXT'] = ['"v=spf1 -all"'];
  const { body } = await call(osint, { mode: 'email', target: 'a@safe.example' });
  assert.equal(body.data.isSpoofable, false);
  assert.equal(body.data.dmarc, 'v=DMARC1; p=reject');
});

test('osint: SERVFAIL on a record that decides the verdict is an error', async () => {
  for (const record of ['x.example TXT', '_dmarc.x.example TXT', 'x.example MX']) {
    zone = { [record]: 'SERVFAIL' };
    assert.equal((await call(osint, { mode: 'email', target: 'a@x.example' })).status, 502, record);
  }
});

const email = async () => (await call(osint, { mode: 'email', target: 'a@x.example' })).body.data;

test('osint: SERVFAIL on A or MTA-STS is not reported as absent', async () => {
  zone = { 'x.example A': 'SERVFAIL', '_mta-sts.x.example TXT': 'SERVFAIL' };
  const data = await email();
  assert.equal(data.domainHasWebsite, null);
  assert.equal(data.mtaSts.present, null);
  assert.deepEqual([data.tlsRpt.present, data.bimi.present], [false, false]);
});

test('osint: SERVFAIL on TLS-RPT or BIMI is not reported as absent', async () => {
  zone = { '_smtp._tls.x.example TXT': 'SERVFAIL', 'default._bimi.x.example TXT': 'SERVFAIL' };
  const data = await email();
  assert.deepEqual(data.tlsRpt, { present: null });
  assert.deepEqual(data.bimi, { present: null, record: null });
  assert.deepEqual([data.domainHasWebsite, data.mtaSts.present], [false, false]);
});

test('osint: failed DKIM selectors are counted', async () => {
  assert.equal((await email()).dkim.failedCount, 0);
  zone = { 'google._domainkey.x.example TXT': ['"v=DKIM1; p="'], 'k1._domainkey.x.example TXT': 'SERVFAIL' };
  const { dkim } = await email();
  assert.deepEqual([dkim.found.map(s => s.selector), dkim.checkedCount, dkim.failedCount], [['google'], 12, 1]);
});

test('osint: rejects ip and domain modes (moved to /api/scan)', async () => {
  assert.equal((await call(osint, { mode: 'ip', target: '1.1.1.1' })).status, 400);
  assert.equal((await call(osint, { mode: 'domain', target: 'example.com' })).status, 400);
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
  sites['https://urlscan.io/api/v1/search/?q=domain%3Abad.example&size=5'] = () => Response.json({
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
});
