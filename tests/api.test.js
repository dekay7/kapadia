// The API handlers with a mocked network and no KV.
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import test, { beforeEach } from 'node:test';

import { onRequestGet as chain } from '../functions/api/chain.js';
import { onRequestGet as dns } from '../functions/api/dns.js';
import { onRequestGet as link } from '../functions/api/link.js';
import { onRequestGet as osint } from '../functions/api/osint.js';

const DOH = 'https://cloudflare-dns.com/dns-query';
const CODES = { A: 1, NS: 2, CNAME: 5, SOA: 6, PTR: 12, MX: 15, TXT: 16, AAAA: 28 };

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
  for (const [mode, target] of [['email', 'a@safe.example'], ['domain', 'safe.example']]) {
    const { body } = await call(osint, { mode, target });
    assert.equal(body.data.isSpoofable, false, mode);
    assert.equal(body.data.dmarc, 'v=DMARC1; p=reject', mode);
  }
});

test('osint: SERVFAIL on a record that decides the verdict is an error', async () => {
  for (const record of ['x.example TXT', '_dmarc.x.example TXT']) {
    zone = { [record]: 'SERVFAIL' };
    for (const [mode, target] of [['email', 'a@x.example'], ['domain', 'x.example']]) {
      assert.equal((await call(osint, { mode, target })).status, 502, `${mode} ${record}`);
    }
  }
  zone = { 'x.example MX': 'SERVFAIL' };
  assert.equal((await call(osint, { mode: 'email', target: 'a@x.example' })).status, 502);
});

// These lookups drop the failure, so the page says "no a record" or "not configured"
// when the lookup never worked. TLS-RPT, BIMI and the DKIM probe do the same.
test('osint: SERVFAIL on A or MTA-STS is not reported as absent', { todo: true }, async () => {
  zone = { 'x.example A': 'SERVFAIL', '_mta-sts.x.example TXT': 'SERVFAIL' };
  const { body } = await call(osint, { mode: 'email', target: 'a@x.example' });
  assert.notEqual(body.data?.domainHasWebsite, false);
  assert.notEqual(body.data?.mtaSts.present, false);
});
