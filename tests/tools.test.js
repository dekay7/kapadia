import assert from 'node:assert/strict';
import test from 'node:test';

import * as chain from '../public/js/tools/chain.js';
import { analyze, extractDomain, parseAuthResults, parseHeaders } from '../public/js/tools/email.js';
import { decodeHtml, operations } from '../public/js/tools/encode.js';
import * as meta from '../public/js/tools/meta.js';
import { decode, pretty, times } from '../public/js/tools/jwt.js';
import * as link from '../public/js/tools/link.js';
import { details, detect, sortPlatforms } from '../public/js/tools/osint.js';
import { BROKERS, brokerLinks, parsePerson, socialLinks } from '../public/js/tools/osint/people.js';
import { dkimRow } from '../public/js/tools/scan.js';
import { barParts, hasConverged, measureDownload, measureUpload, nextChunkSize, pingStats, rateClass, rateTag, serverTimeMs, steadyRate, uploadRate } from '../public/js/tools/speed.js';
import { subnet } from '../public/js/tools/subnet.js';

test('subnet: ordinary, /0, /31, /32 and masks', () => {
  const home = subnet('192.168.1.10/24');
  assert.equal(home.network, '192.168.1.0/24');
  assert.equal(home.hosts, '192.168.1.1 - 192.168.1.254');
  assert.equal(home.broadcast, '192.168.1.255');
  assert.equal(home.usable, 254);
  assert.deepEqual(subnet('192.168.1.10 255.255.255.0'), home);

  const all = subnet('10.1.2.3/0');
  assert.deepEqual([all.network, all.mask, all.total], ['0.0.0.0/0', '0.0.0.0', 2 ** 32]);
  assert.equal(subnet('10.1.2.3 0.0.0.0').network, '0.0.0.0/0');

  const pair = subnet('10.0.0.1/31');
  assert.deepEqual([pair.hosts, pair.usable, pair.broadcast], ['10.0.0.0 - 10.0.0.1', 2, 'none']);
  const host = subnet('255.255.255.255');
  assert.deepEqual([host.network, host.hosts, host.usable], ['255.255.255.255/32', '255.255.255.255', 1]);
});

test('subnet: bad input is refused', () => {
  assert.throws(() => subnet('10.0.0.1/33'), /prefix/);
  assert.throws(() => subnet('10.0.0.1 255.0.255.0'), /mask/);
  assert.throws(() => subnet('10.0.0.1 255.255'), /mask/);
  for (const input of ['010.0.0.1/8', '10.0.0.256', '10.0.0', 'example.com', '']) {
    assert.throws(() => subnet(input), /ipv4/, input);
  }
});

test('encode: unicode round trips and bad input is named', () => {
  const text = 'héllo ✓ <a href="x">&amp;</a>';
  for (const name of ['b64', 'url', 'hex', 'html']) {
    assert.equal(operations[`${name}-decode`](operations[`${name}-encode`](text)), text, name);
  }
  assert.equal(operations['b64-decode']('aMOp\nbGxv'), 'héllo'); // wrapped lines
  assert.equal(operations['b64-decode']('Pz8_Pg'), '???>'); // url-safe, no padding
  assert.equal(operations['hex-decode']('0x48, 0x69'), 'Hi');
  assert.equal(operations['html-decode']('&#38;lt; &#x110000; &constructor;'), '&lt; \ufffd &constructor;');
  const named = { '&eacute;': 'é', '&rarr;': '→', '&middot;': '·', '&sect;': '§' };
  const seen = [];
  assert.equal(decodeHtml('<b>&eacute; &rarr; &middot; &sect; &unknown;</b>', e => { seen.push(e); return named[e] ?? e; }), '<b>é → · § &unknown;</b>');
  assert.deepEqual(seen, ['&eacute;', '&rarr;', '&middot;', '&sect;', '&unknown;']);
  assert.throws(() => operations['b64-decode']('a'), /base64/);
  assert.throws(() => operations['hex-decode']('abc'), /odd/);
  assert.throws(() => operations['hex-decode']('zz'), /not hex/);
  assert.throws(() => operations['url-decode']('%E0%A4%A'), /url/);
});

const part = value => Buffer.from(typeof value === 'string' ? value : JSON.stringify(value)).toString('base64url');

test('jwt: long numbers keep every digit and deep nesting is bounded', () => {
  assert.match(pretty('{"id":12345678901234567890}'), /12345678901234567890/);
  const nested = '['.repeat(8000) + ']'.repeat(8000);
  const out = pretty(nested);
  assert.ok(out.length < 1_200_000, `expected bounded output, got ${out.length}`);
});

test('jwt: an unterminated string does not backtrack exponentially', () => {
  const start = performance.now();
  try { pretty(`"${'!'.repeat(28)}`); } catch {}
  assert.ok(performance.now() - start < 200, 'regex backtracked');
});

test('jwt: broken tokens are reported, not accepted', () => {
  const good = decode(`${part({ alg: 'HS256' })}.${part({ name: 'é' })}.c2ln`);
  assert.equal(good.problem, '');
  assert.equal(good.payload.value.name, 'é');
  assert.match(decode('abc.def').problem, /3 parts/);
  assert.match(decode('a.b.c.d.e').problem, /encrypted/);
  assert.match(decode(`${part({})}.${part('not json')}.`).payload.error, /json/);
  assert.match(decode(`${part({})}.${part({})}.`).signature.error, /unsigned/);
  assert.match(decode(`${part({})}.${part({})}.!!!`).signature.error, /invalid/);
});

test('jwt: exp, nbf and missing expiry', () => {
  const now = Date.UTC(2030, 0, 1);
  const claim = (payload, name) => times(payload, now).find(row => row[0] === name);
  assert.match(claim({ exp: now / 1000 }, 'exp')[1], /\(expired\)/);
  assert.match(claim({ exp: 0 }, 'exp')[1], /\(expired\)/);
  assert.match(claim({ exp: now / 1000 + 60 }, 'exp')[1], /not expired/);
  assert.match(claim({ exp: 'tomorrow' }, 'exp')[1], /invalid/);
  assert.match(claim({ nbf: now / 1000 + 60 }, 'nbf')[1], /not valid yet/);
  assert.match(claim({}, 'exp')[1], /not set/);
});

const mail = lines => analyze(parseHeaders(lines.join('\r\n')));
const passing = 'Authentication-Results: mx.example; spf=pass smtp.mailfrom=a@bank.example; dkim=pass header.d=bank.example; dmarc=pass';

test('email: a display name or comment cannot choose the domain', () => {
  assert.equal(extractDomain('"ceo@bank.example" <x@evil.example>'), 'evil.example');
  assert.equal(extractDomain('x@evil.example (<a@bank.example>)'), 'evil.example');
});

test('email: results written inside comments or by the sender are ignored', () => {
  assert.equal(parseAuthResults('mx; spf=fail (spf=pass) reason="; dkim=pass"').spf, 'fail');
  assert.equal(parseAuthResults('mx; spf=fail (spf=pass) reason="; dkim=pass"').dkim, null);
  const forged = mail(['Authentication-Results: mx.example; spf=fail; dkim=fail; dmarc=fail', passing, 'From: a@bank.example']);
  assert.equal(forged.auth.dmarc, 'fail');
  assert.equal(forged.grade, 'D');
});

test('email: only a fully checked message looks genuine, and the body is not read', () => {
  assert.match(mail([passing, 'From: a@bank.example']).verdict, /looks genuine/);
  assert.match(mail(['From: a@bank.example', '', passing]).verdict, /unverified/);
  assert.match(mail([passing.replace('spf=pass', 'spf=temperror'), 'From: a@bank.example']).verdict, /not every/);
  assert.throws(() => parseHeaders('hello there'), /no email headers/);
});

test('meta: score reflects what is in the file', () => {
  assert.deepEqual([meta.scoreMetadata({}).score, meta.scoreMetadata({}).grade], [100, 'A']);
  assert.equal(meta.scoreMetadata({ latitude: 1, longitude: 2 }).score, 60);
  assert.equal(meta.scoreMetadata({ GPSLatitude: 1, SerialNumber: 'x', Artist: 'y', Make: 'z' }).grade, 'F');
  assert.equal(meta.scoreMetadata({ Author: 'Alice', Producer: 'Word', CreationDate: '2026-01-01' }).score, 70);
});

test('meta: coordinates keep their hemisphere and nonsense is rejected', () => {
  assert.deepEqual(meta.gpsCoords({ GPSLatitude: [51, 30, 0], GPSLatitudeRef: 'S', GPSLongitude: '0,7.5W' }),
    { lat: -51.5, lon: -0.125 });
  assert.deepEqual(meta.gpsCoords({ LocationISO6709: '+37.3318-122.0312+042.5/' }),
    { lat: 37.3318, lon: -122.0312 });
  assert.equal(meta.gpsCoords({ latitude: 91, longitude: 0 }), null);
  assert.equal(meta.gpsCoords({}), null);
});

test('meta: type comes from the bytes and parser errors are not a clean result', async () => {
  assert.equal(meta.detectType(Uint8Array.from([0xff, 0xd8, 0xff, 0xe0])), 'image/jpeg');
  assert.equal(meta.detectType(new TextEncoder().encode('<svg></svg>')), 'image/svg+xml');
  assert.equal(meta.detectType(new TextEncoder().encode('<html></html>')), null);
  const broken = { parse: async () => { throw new Error('bad'); } };
  assert.equal((await meta.readMeta(new Uint8Array(4), 'image/jpeg', broken)).failed, true);
  const partial = { parse: async () => ({ Make: 'x', errors: ['segment'] }) };
  assert.equal((await meta.readMeta(new Uint8Array(4), 'image/jpeg', partial)).failed, true);
  assert.equal(meta.outputName('a/b<c>.heic', 'image/jpeg'), 'stripped_a_b_c_.jpg');
  assert.equal(meta.outputName('report.pdf', 'application/pdf'), 'stripped_report.pdf');
});

test('meta: the file limit holds across batches and clear drops pending reads', async () => {
  const added = [];
  const rejected = [];
  const queue = meta.fileQueue(async () => ({}), { add: f => added.push(f), reject: f => rejected.push(f), idle() {} });
  const files = n => Array.from({ length: n }, () => ({ size: 1 }));
  queue.push(files(6));
  await queue.push(files(6));
  assert.deepEqual([added.length, rejected.length], [meta.MAX_FILES, 2]);

  added.length = 0;
  const stale = queue.push(files(1));
  queue.clear();
  await stale;
  assert.equal(added.length, 0);
});

test('osint: input type is detected', () => {
  const cases = {
    'a@b.example': ['email', 'a@b.example'],
    'mailto:a@b.example': ['email', 'a@b.example'],
    '@someone': ['username', 'someone'],
    'octocat': ['username', 'octocat'],
    'Jane Doe': ['name', 'Jane Doe'],
    'jane doe, chicago, il': ['name', 'jane doe, chicago, il'],
  };
  for (const [input, [mode, target]] of Object.entries(cases)) assert.deepEqual(detect(input), { mode, target }, input);
});

test('osint: names and places are parsed', () => {
  const read = text => { const p = parsePerson(text); return [p.first, p.last, p.city, p.code]; };
  assert.deepEqual(read('Jane Doe'), ['Jane', 'Doe', '', '']);
  assert.deepEqual(read('jane q doe jr, St. Louis, Missouri'), ['jane', 'doe', 'St Louis', 'MO']);
  assert.deepEqual(read('jane doe, chicago il'), ['jane', 'doe', 'chicago', 'IL']);
  assert.deepEqual(read('jane doe, west virginia'), ['jane', 'doe', '', 'WV']);
  assert.deepEqual(read('jane doe, new york, ny'), ['jane', 'doe', 'new york', 'NY']);
  for (const bad of ['jane', '', 'jane doe, chicago', 'jane !!!']) assert.throws(() => parsePerson(bad), bad);
});

test('osint: people-search links stay on the site they name', () => {
  const byName = person => Object.fromEntries(brokerLinks(person).map(b => [b.name, b]));
  const chicago = byName(parsePerson('john smith, chicago, il'));
  assert.equal(chicago.USPhoneBook.url, 'https://www.usphonebook.com/john-smith/illinois/chicago');
  assert.equal(chicago.Spokeo.url, 'https://www.spokeo.com/John-Smith/Illinois/Chicago');
  assert.equal(chicago.TruePeopleSearch.url, 'https://www.truepeoplesearch.com/results?name=john%20smith&citystatezip=chicago%2C%20IL');
  for (const [name, url] of Object.entries({
    'USA People Search': 'https://www.usa-people-search.com/name/john-smith/chicago-il',
    'PeopleFinders': 'https://www.peoplefinders.com/name/john-smith/il',
    'FamilyTreeNow': 'https://www.familytreenow.com/search/people/results?first=john&last=smith&citystatezip=chicago%2C%20IL',
    'Cyber Background Checks': 'https://www.cyberbackgroundchecks.com/people/john-smith/il/chicago',
    'Smart Background Checks': 'https://www.smartbackgroundchecks.com/people/john-smith/chicago/il',
    'SearchPeopleFree': 'https://www.searchpeoplefree.com/find/john-smith/il/chicago',
    'PeopleSearchNow': 'https://www.peoplesearchnow.com/person/john-smith_chicago_il',
    'CheckPeople': 'https://checkpeople.com/name/John-Smith',
    'UnMask': 'https://unmask.com/John-Smith/IL-Chicago/',
  })) assert.equal(chicago[name].url, url);
  assert.equal(byName(parsePerson('john smith, silver spring, md')).UnMask.url, 'https://unmask.com/John-Smith/MD-Silver_Spring/');
  assert.deepEqual(Object.values(chicago).filter(b => !b.filled).map(b => b.name), ['Social Catfish']);
  assert.equal(chicago.Radaris.url, 'https://radaris.com/p/John/Smith/');
  assert.equal(details({ fullName: 'Jane', bio: null, followers: 0 }), 'full name: Jane, followers: 0');
  // BeenVerified needs a state, so it falls back to its search page.
  assert.equal(byName(parsePerson('John Smith')).BeenVerified.filled, false);

  for (const input of ["José O'Neil-Ruiz, Winston-Salem, NC", '../../evil ?x=1#y&z, a/b, il', 'John Smith, IL', 'John Smith']) {
    const person = parsePerson(input);
    brokerLinks(person).forEach((b, i) => {
      assert.equal(new URL(b.url).origin, new URL(BROKERS[i].home).origin, b.name);
      assert.equal(new URL(b.optOut).protocol, 'https:', b.name);
      assert.doesNotMatch(new URL(b.url).pathname, /undefined|null|\/\/|\.\./, `${b.name}: ${b.url}`);
    });
    for (const [name, url] of socialLinks(person)) assert.equal(new URL(url).protocol, 'https:', name);
  }
});

test('osint: a failed lookup is never "not found"', () => {
  const { missing, failed } = sortPlatforms({
    a: { found: false }, b: { found: false, error: 'HTTP 403' }, c: { found: false, timedOut: true },
  });
  assert.deepEqual([missing.length, failed.length], [1, 2]);
});

test('link and chain: only http urls are sent', () => {
  for (const toUrl of [link.toUrl, chain.toUrl]) {
    assert.equal(toUrl(' example.com/a '), 'https://example.com/a');
    assert.equal(toUrl('example.com:8080'), 'https://example.com:8080');
    for (const bad of ['javascript:alert(1)', 'file:///etc/passwd', 'ftp://x.example', '']) assert.throws(() => toUrl(bad), bad);
  }
});

test('link: domain age reads naturally', () => {
  assert.equal(link.days(400), '1yr 35d');
});

test('scan: no DKIM key found is not a pass or a failure', () => {
  assert.equal(dkimRow({ found: [], checkedCount: 12, failedCount: 12 })[1], 'could not check');
  assert.deepEqual(dkimRow({ found: [], checkedCount: 12, failedCount: 2 }).slice(1), ['no key at 10 common selectors, 2 could not be checked. others may exist', 'dim']);
  assert.equal(dkimRow({ found: [{ selector: 'k1', keyBits: 1024 }], checkedCount: 12, failedCount: 0 })[2], 'warn');
  assert.match(dkimRow({ found: [{ selector: 'k1', revoked: true }], checkedCount: 12, failedCount: 0 })[1], /only revoked/);
});

test('chain: an unchecked resource is never low risk', () => {
  assert.equal(chain.riskOf({ risk: 'low', truncated: true }), 'unknown');
  assert.equal(chain.riskOf({ risk: 'low', error: 'fetch_failed' }), 'unknown');
  const counts = chain.tally({
    resources: [{ risk: 'low', sri_present: true, sri_match: true }, { risk: 'low', sri_present: true, truncated: true }],
    resource_count: 2, unprotected_count: 0, overall_risk: 'low',
  });
  assert.deepEqual([counts.protected, counts.unverified, counts.risk], [1, 1, 'unknown']);
});

test('email: duplicate From headers are flagged and deeply nested comments stay linear', () => {
  const dup = analyze(parseHeaders([
    'From: x@evil.com',
    'From: ceo@bank.com',
    'To: victim@example.com',
    'Return-Path: <x@evil.com>',
    'Message-ID: <1@evil.com>',
    'Authentication-Results: mx.google.com; dkim=pass header.d=evil.com header.s=s; spf=pass smtp.mailfrom=x@evil.com; dmarc=pass (p=REJECT) header.from=evil.com',
    'Received: from evil.com by mx.google.com with ESMTPS id 1; Mon, 28 Dec 2026 10:00:00 +0000',
  ].join('\n')));
  assert.ok(dup.problems.some(p => p.level === 'critical' && /multiple From/i.test(p.text)));
  assert.match(dup.verdict, /impersonation/i);
  assert.ok(dup.score <= 70);

  const deep = `${'('.repeat(16000)}${')'.repeat(16000)}user@example.com`;
  const start = performance.now();
  assert.equal(extractDomain(deep), 'example.com');
  assert.ok(performance.now() - start < 200, 'nested comments should parse in linear time');
  assert.equal(extractDomain('a (outer (inner) unclosed <real@example.com>'), 'example.com');
});

test('speed: steady-state download and upload math handle fast and slow links', () => {
  // Hyper-fast 10 Gbps link with slow-start in first 2s: steady-state ignores ramp-up.
  const fastSamples = [
    { t: 500, bytes: 20_000_000 },
    { t: 2000, bytes: 200_000_000 },
    { t: 10000, bytes: 10_200_000_000 }, // 10 GB in 8s = 10,000 Mbps
  ];
  assert.equal(Math.round(steadyRate(fastSamples)), 10000);

  // Slow 0.5 Mbps link with sparse samples falls back cleanly without returning 0.
  const slowSamples = [{ t: 4000, bytes: 250_000 }]; // 250 KB in 4s = 0.5 Mbps
  assert.equal(steadyRate(slowSamples), 0.5);

  // Upload: 2 overlapping streams at 500 Mbps each after 2s warmup = 1000 Mbps total.
  const uploads = [
    { start: 0, end: 500, bytes: 32_768 }, // tiny warmup probe
    { start: 2000, end: 10000, bytes: 500_000_000 },
    { start: 2000, end: 10000, bytes: 500_000_000 },
  ];
  assert.equal(Math.round(uploadRate(uploads)), 1000);

  // Slow upload with only a single completed 32 KB chunk in 5s = ~0.052 Mbps.
  assert.ok(Math.abs(uploadRate([{ start: 0, end: 5000, bytes: 32_768 }]) - 0.0524288) < 0.001);

  // Adaptive chunk sizing ramps up on fast transfers and shrinks only when genuinely slow.
  assert.equal(nextChunkSize(32 * 1024, 50), 128 * 1024);
  assert.equal(nextChunkSize(128 * 1024, 900), 128 * 1024);
  assert.equal(nextChunkSize(128 * 1024, 3000), 64 * 1024);

  // Shell progress bars clamp to 0..100% and keep exact width.
  assert.deepEqual(barParts(0, 10), { filled: '', empty: '░░░░░░░░░░', pct: 0 });
  assert.deepEqual(barParts(0.5, 10), { filled: '█████', empty: '░░░░░', pct: 50 });
  assert.deepEqual(barParts(1.5, 10), { filled: '██████████', empty: '', pct: 100 });

  // Server-Timing parsing and median ping / consecutive jitter.
  assert.equal(serverTimeMs('cfSpeedEdge;dur=4, cfSpeedWorker;dur=28'), 32);
  assert.equal(serverTimeMs('cfRequestDuration;dur=19.5'), 19.5);
  assert.equal(serverTimeMs(null), 0);
  const p = pingStats([100, 90, 80, 6, 8, 7, 200, 7], 0);
  assert.equal(p.ping, 7);

  // Speed quality color thresholds.
  assert.deepEqual([rateClass('download', 200), rateClass('download', 50), rateClass('download', 10)], ['good', 'mid', 'bad']);
  assert.deepEqual([rateClass('upload', 80), rateClass('upload', 20), rateClass('upload', 5)], ['good', 'mid', 'bad']);
  assert.deepEqual([rateClass('ping', 15), rateClass('ping', 50), rateClass('ping', 120)], ['good', 'mid', 'bad']);
  assert.deepEqual([rateClass('jitter', 2), rateClass('jitter', 20), rateClass('jitter', 45)], ['good', 'mid', 'bad']);
  assert.deepEqual([rateClass('loss', 0), rateClass('loss', 1), rateClass('loss', 5)], ['good', 'mid', 'bad']);
  assert.deepEqual([rateTag('download', 800), rateTag('download', 200), rateTag('download', 50), rateTag('download', 5)], ['BLAZING', 'FAST', 'FAIR', 'SLOW']);
  assert.deepEqual([rateTag('ping', 8), rateTag('ping', 25), rateTag('ping', 60), rateTag('ping', 150)], ['BLAZING', 'FAST', 'FAIR', 'SLOW']);
});

test('speed: hasConverged checks sample count, positive rates, and spread', () => {
  assert.equal(hasConverged([]), false);
  assert.equal(hasConverged([100, 100, 100]), false);
  assert.equal(hasConverged([100, 100, 0, 100]), false);
  assert.equal(hasConverged([100, -5, 100, 100]), false);
  assert.equal(hasConverged([100, 100, 100, 106]), false);
  assert.equal(hasConverged([100, 101, 99, 100]), true);
  assert.equal(hasConverged([50, 100, 101, 99, 100]), true);
});

test('speed: measureDownload and measureUpload fail fast on HTTP errors', async () => {
  const originalFetch = globalThis.fetch;
  globalThis.fetch = async () => new Response(null, { status: 403 });
  try {
    const downStart = performance.now();
    await assert.rejects(
      () => measureDownload(new AbortController().signal, () => {}),
      err => err.status === 403,
    );
    assert.ok(performance.now() - downStart < 1000, 'measureDownload should fail fast without retrying for 10s');

    const upStart = performance.now();
    await assert.rejects(
      () => measureUpload(new AbortController().signal, () => {}),
      err => err.status === 403,
    );
    assert.ok(performance.now() - upStart < 1000, 'measureUpload should fail fast without retrying for 10s');
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test('encode: numeric entities 128 to 159 read the way browsers read them', () => {
  assert.equal(decodeHtml('a&#150;b &#x80;5 &#8364;', m => m), 'a\u2013b \u20ac5 \u20ac');
});

test('email: one passing signature is enough, and the sender\'s own is the one shown', () => {
  const signed = results => analyze(parseHeaders(`Authentication-Results: mx.example; ${results}; spf=pass smtp.mailfrom=a@bank.example; dmarc=pass\nFrom: a@bank.example\n\n`));
  const mixed = signed('dkim=neutral header.i=@list.example; dkim=pass header.i=@service.example; dkim=pass header.i=@bank.example');
  assert.equal(mixed.auth.dkim, 'pass');
  assert.equal(mixed.auth.dkimDomain, 'bank.example');
  assert.deepEqual(mixed.problems, []);
  // A stranger's signature does not hide that the sender's own one failed to match.
  const other = signed('dkim=fail header.d=bank.example; dkim=pass header.d=evil.example');
  assert.ok(other.problems.some(p => /sender mismatch/.test(p.text)));
});
