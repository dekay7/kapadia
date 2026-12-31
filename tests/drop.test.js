import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import test from 'node:test';

import worker from '../drop-signaling.js';
import {
  CODE_JOIN_LIMIT_PER_MIN,
  CODE_JOIN_LIMIT_PER_SITE,
  DropRoom,
  generateHandle,
  hashLanKey,
  isAllowedOrigin,
  isValidSignalData,
  MAX_SIGNAL_BYTES,
  MSG_WINDOW_LIMIT,
  normalizeCode,
  sanitizeDevice,
} from '../functions/lib/drop-signaling-core.js';
import { resetRateLimitState } from '../functions/lib/rate-limit.js';
import {
  base64ToBytes,
  bytesToBase64,
  chainHash,
  commitPublicKey,
  decryptFrame,
  deriveSession,
  encryptFrame,
  extractDtlsFingerprint,
  FRAMES_PER_KEY,
  generateKeyPair,
  randomPrefix,
  sha256Hex,
  verifyCommitment,
} from '../public/js/tools/drop/crypto.js';
import {
  barParts,
  createSerialQueue,
  detectDevice,
  formatBytes,
  formatPairingCode,
  formatRate,
  FRAME,
  MEMORY_LIMIT,
  generatePairingCode,
  generatePairSecret,
  pairLink,
  parsePairFragment,
  parsePairingCode,
  needsShareSheet,
  sanitizeFilename,
  SMALL_FILE,
  wsUrlFor,
} from '../public/js/tools/drop/proto.js';
import { chooseStore } from '../public/js/tools/drop/store.js';

// ── E2EE Crypto ────────────────────────────────────────────────────────────

test('drop crypto: commit-before-reveal, directional keys, DTLS-bound 40-bit SAS, and anti-reflection', async () => {
  const alice = await generateKeyPair();
  const bob = await generateKeyPair();
  const eve = await generateKeyPair();

  // Commit-before-reveal verifies authentic key and rejects a swapped key.
  const commit = await commitPublicKey(alice.pubRaw);
  assert.equal(await verifyCommitment(alice.pubRaw, commit), true);
  assert.equal(await verifyCommitment(eve.pubRaw, commit), false);
  assert.equal(await verifyCommitment(alice.pubRaw, 'not-a-hash'), false);

  const fpA = extractDtlsFingerprint('v=0\na=fingerprint:sha-256 AA:BB:CC:DD\n');
  const fpB = extractDtlsFingerprint('v=0\na=fingerprint:sha-256 11:22:33:44\n');
  assert.equal(fpA, 'AA:BB:CC:DD');

  const aSess = await deriveSession(alice.privateKey, alice.pubRaw, bob.pubRaw, 'send', [fpA, fpB]);
  const bSess = await deriveSession(bob.privateKey, bob.pubRaw, alice.pubRaw, 'recv', [fpB, fpA]);

  assert.equal(aSess.sas, bSess.sas);
  assert.match(aSess.sas, /^[A-Z2-7]{4}-[A-Z2-7]{4}$/);

  // Changing DTLS fingerprint must change the SAS.
  const tamperedDtls = await deriveSession(bob.privateKey, bob.pubRaw, alice.pubRaw, 'recv', [fpB, 'FF:FF:FF:FF']);
  assert.notEqual(aSess.sas, tamperedDtls.sas);

  // Alice -> Bob works under (aSess.sendKey -> bSess.recvKey).
  const prefix = randomPrefix();
  const payload = new TextEncoder().encode('hello private file transfer');
  const frame = await encryptFrame(aSess.sendKey, prefix, 0, FRAME.CHUNK, payload);
  const decrypted = await decryptFrame(bSess.recvKey, frame, 0);
  assert.equal(decrypted.kind, FRAME.CHUNK);
  assert.equal(decrypted.seq, 0);
  assert.deepEqual(decrypted.payload, payload);

  // Reflection attack: Alice's own frame MUST NOT decrypt under Alice's recvKey.
  await assert.rejects(() => decryptFrame(aSess.recvKey, frame, 0));

  // Bob -> Alice works under (bSess.sendKey -> aSess.recvKey).
  const ack = await encryptFrame(bSess.sendKey, randomPrefix(), 0, FRAME.ACK, new TextEncoder().encode('{"ok":true}'));
  const ackDec = await decryptFrame(aSess.recvKey, ack, 0);
  assert.equal(ackDec.kind, FRAME.ACK);
});

test('drop crypto: tampered header, ciphertext, or out-of-order seq is rejected', async () => {
  const alice = await generateKeyPair();
  const bob = await generateKeyPair();
  const aSess = await deriveSession(alice.privateKey, alice.pubRaw, bob.pubRaw, 'send');
  const bSess = await deriveSession(bob.privateKey, bob.pubRaw, alice.pubRaw, 'recv');

  const frame = await encryptFrame(aSess.sendKey, randomPrefix(), 5, FRAME.CHUNK, new Uint8Array([1, 2, 3, 4]));

  // Wrong expected sequence number (replay / reorder protection).
  await assert.rejects(() => decryptFrame(bSess.recvKey, frame, 4), /sequence/);

  // Tampered header kind byte (authenticated via AAD).
  const badKind = new Uint8Array(frame);
  badKind[0] = FRAME.DONE;
  await assert.rejects(() => decryptFrame(bSess.recvKey, badKind, 5));

  // Tampered ciphertext byte.
  const badBody = new Uint8Array(frame);
  badBody[badBody.length - 1] ^= 0xff;
  await assert.rejects(() => decryptFrame(bSess.recvKey, badBody, 5));
});

test('drop crypto: frame numbers never wrap, and the key changes on schedule', async () => {
  const alice = await generateKeyPair();
  const bob = await generateKeyPair();
  const a = await deriveSession(alice.privateKey, alice.pubRaw, bob.pubRaw, 'send');
  const b = await deriveSession(bob.privateKey, bob.pubRaw, alice.pubRaw, 'recv');
  const prefix = randomPrefix();
  const data = new Uint8Array(32);
  const seqs = [0, FRAMES_PER_KEY - 1, FRAMES_PER_KEY, 2 ** 32 - 1, 2 ** 32, 2 ** 32 + 1, Number.MAX_SAFE_INTEGER];
  const seen = new Set();
  for (const seq of seqs) {
    const frame = await encryptFrame(a.sendKey, prefix, seq, FRAME.CHUNK, data);
    assert.deepEqual((await decryptFrame(b.recvKey, frame, seq)).payload, data);
    seen.add(bytesToBase64(frame.subarray(13)));
  }
  assert.equal(seen.size, seqs.length, 'the same bytes never encrypt the same way twice');

  // Same IV, different key: a frame moved across the boundary cannot be read with the other key.
  const early = await encryptFrame(a.sendKey, prefix, 5, FRAME.CHUNK, data);
  const late = { ...b.recvKey, epoch: 0, key: b.recvKey.key };
  await decryptFrame(b.recvKey, await encryptFrame(a.sendKey, prefix, FRAMES_PER_KEY, FRAME.CHUNK, data));
  late.key = b.recvKey.key;
  await assert.rejects(() => decryptFrame(late, early, 5));

  for (const seq of [-1, 1.5, 2 ** 53, NaN]) await assert.rejects(() => encryptFrame(a.sendKey, prefix, seq, FRAME.CHUNK, data), /sequence/);
});

test('drop crypto: the block fingerprint depends on every block and their order', async () => {
  const run = async blocks => {
    let chain = new Uint8Array(32);
    for (const b of blocks) chain = await chainHash(chain, new Uint8Array([b]));
    return bytesToBase64(chain);
  };
  assert.equal(await run([1, 2, 3]), await run([1, 2, 3]));
  for (const other of [[1, 3, 2], [1, 2], [1, 2, 4]]) assert.notEqual(await run([1, 2, 3]), await run(other));
});

test('drop proto: needsShareSheet picks iphone and ipad browsers other than safari and chrome', () => {
  const ios = 'Mozilla/5.0 (iPhone; CPU iPhone OS 26_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko)';
  const mac = 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko)';
  for (const [userAgent, maxTouchPoints, expected] of [
    [`${ios} FxiOS/147.0 Mobile/15E148 Safari/604.1`, 5, true],
    [`${ios} EdgiOS/147.0 Mobile/15E148 Safari/604.1`, 5, true],
    [`${ios} CriOS/147.0 Mobile/15E148 Safari/604.1`, 5, false],
    [`${mac} CriOS/147.0 Safari/605.1.15`, 5, false],
    [`${ios} Version/26.2 Mobile/15E148 Safari/604.1`, 5, false],
    [`${mac} FxiOS/147.0 Safari/605.1.15`, 5, true],
    [`${mac} Version/26.2 Safari/605.1.15`, 5, false],
    [`${mac} Chrome/147.0 Safari/537.36`, 0, false],
    ['Mozilla/5.0 (Android 16; Mobile; rv:147.0) Gecko/147.0 Firefox/147.0', 5, false],
  ]) assert.equal(needsShareSheet({ userAgent, maxTouchPoints }), expected, userAgent);
  assert.equal(needsShareSheet(undefined), false);
});

test('drop store: on iphone, chrome takes files of any size and firefox stops at the memory limit', async () => {
  const phone = name => ({ Worker: class {}, navigator: {
    userAgent: `Mozilla/5.0 (iPhone; CPU iPhone OS 26_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) ${name}/147.0 Mobile/15E148 Safari/604.1`,
    maxTouchPoints: 5, locks: {}, storage: { getDirectory: async () => ({}) },
  } });
  assert.equal(await chooseStore(2 ** 32, phone('CriOS')), 'private');
  assert.equal(await chooseStore(2 ** 32, phone('FxiOS')), null);
  assert.equal(await chooseStore(MEMORY_LIMIT, phone('FxiOS')), 'private');
});

test('drop store: small files stay in memory, larger ones need somewhere on disk', async () => {
  const picker = { showSaveFilePicker() {} };
  const disk = { Worker: class {}, navigator: { locks: {}, storage: { getDirectory: async () => ({}) } } };
  const refusing = { ...disk, navigator: { locks: {}, storage: { getDirectory: async () => { throw new Error('private window'); } } } };
  for (const scope of [picker, disk, refusing, {}]) assert.equal(await chooseStore(SMALL_FILE, scope), 'memory');
  for (const scope of [picker, refusing, {}]) assert.equal(await chooseStore(MEMORY_LIMIT, scope), 'memory');
  assert.equal(await chooseStore(SMALL_FILE + 1, disk), 'private', 'phones reload a page that holds much more');
  assert.equal(await chooseStore(MEMORY_LIMIT + 1, { ...disk, ...picker }), 'picker');
  assert.equal(await chooseStore(MEMORY_LIMIT + 1, disk), 'private');
  assert.equal(await chooseStore(MEMORY_LIMIT + 1, refusing), null);
  assert.equal(await chooseStore(MEMORY_LIMIT + 1, {}), null);
});

test('drop proto: createSerialQueue prevents async chunk/DONE races', async () => {
  const alice = await generateKeyPair();
  const bob = await generateKeyPair();
  const aSess = await deriveSession(alice.privateKey, alice.pubRaw, bob.pubRaw, 'send');
  const bSess = await deriveSession(bob.privateKey, bob.pubRaw, alice.pubRaw, 'recv');

  const prefix = randomPrefix();
  const bigChunk = new Uint8Array(16 * 1024).fill(0x41);
  const donePayload = new TextEncoder().encode(JSON.stringify({ bytes: bigChunk.length }));
  const f1 = await encryptFrame(aSess.sendKey, prefix, 1, FRAME.CHUNK, bigChunk);
  const f2 = await encryptFrame(aSess.sendKey, prefix, 2, FRAME.DONE, donePayload);

  for (let trial = 0; trial < 30; trial++) {
    const enqueue = createSerialQueue();
    let recvSeq = 1;
    let receivedBytes = 0;
    let err = null;
    const push = data => enqueue(async () => {
      const frame = await decryptFrame(bSess.recvKey, data, recvSeq++);
      if (frame.kind === FRAME.CHUNK) receivedBytes += frame.payload.byteLength;
      else if (frame.kind === FRAME.DONE) assert.equal(receivedBytes, bigChunk.length);
    }, e => { err = e; });
    push(f1);
    await push(f2);
    assert.equal(err, null);
  }
});

test('drop crypto: sha256Hex and base64 helpers match Node crypto', async () => {
  const data = new TextEncoder().encode('kapadia.org/drop integrity check');
  const expected = createHash('sha256').update(data).digest('hex');
  assert.equal(await sha256Hex(data), expected);
  assert.deepEqual(base64ToBytes(bytesToBase64(data)), data);
});

// ── Protocol & Sanitization ────────────────────────────────────────────────

test('drop proto: pairing codes generate, format, and parse cleanly', () => {
  for (let i = 0; i < 10; i++) {
    const code = generatePairingCode();
    assert.match(code, /^\d{6}$/);
    const formatted = formatPairingCode(code);
    assert.match(formatted, /^\d{3}-\d{3}$/);
    assert.equal(parsePairingCode(formatted), code);
  }
  assert.equal(parsePairingCode(' 482 - 917 '), '482917');
  assert.equal(parsePairingCode('12345'), null);
  assert.equal(parsePairingCode('1234567'), null);
  assert.equal(parsePairingCode('abcdef'), null);
});

test('drop proto: qr links round-trip, keep the secret in the fragment and reject anything malformed', () => {
  const secret = generatePairSecret();
  assert.equal(secret.length, 16);
  for (const bytes of [secret, new Uint8Array(16), new Uint8Array(16).fill(255)]) {
    const url = new URL(pairLink('https://kapadia.org', '048291', bytes));
    assert.equal(url.origin + url.pathname + url.search, 'https://kapadia.org/drop/');
    assert.deepEqual(parsePairFragment(url.hash.slice(1)), { code: '048291', secret: bytes });
  }
  for (const raw of ['', null, '482917', '482917.', '482917.short', `48291.${'A'.repeat(22)}`, `482917.${'A'.repeat(23)}`, `482917.${'!'.repeat(22)}`]) {
    assert.equal(parsePairFragment(raw), null, String(raw));
  }
});

test('drop proto: sanitizeFilename blocks traversal, bidi overrides, and unsafe chars', () => {
  assert.equal(sanitizeFilename('../../etc/passwd'), 'passwd');
  assert.equal(sanitizeFilename('C:\\Users\\darsh\\secret.pdf'), 'secret.pdf');
  assert.equal(sanitizeFilename('invoice\u202egnp.exe'), 'invoicegnp.exe');
  assert.equal(sanitizeFilename('in\u061cvo\u200bice\ufeff.pdf'), 'invoice.pdf');
  assert.equal(sanitizeFilename('...hidden\x00name?.txt'), 'hiddenname_.txt');
  assert.equal(sanitizeFilename('   '), 'file');
  assert.equal(sanitizeFilename('..'), 'file');
  // A line break before the slash must not hide the path from the check.
  for (const br of ['\n', '\r', '\u2028', '\u2029']) {
    assert.equal(sanitizeFilename(`x${br}/../../evil.sh`), 'evil.sh');
    assert.equal(sanitizeFilename(`x${br}..\\..\\evil.exe`), 'evil.exe');
  }

  const longName = `${'a'.repeat(250)}.tar.gz`;
  const clean = sanitizeFilename(longName);
  assert.ok(clean.length <= 180);
  assert.ok(clean.endsWith('.gz'));
});

test('drop proto: device, byte/rate formatting, progress bar, and wsUrl', () => {
  assert.equal(detectDevice('Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X)'), 'iphone');
  assert.equal(detectDevice('Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)'), 'mac');
  assert.equal(detectDevice('Mozilla/5.0 (Linux; Android 15)'), 'android');
  assert.equal(formatBytes(512), '512 B');
  assert.equal(formatBytes(1024 * 1024 * 12.5), '12.5 MB');
  assert.equal(formatBytes(5 * 2 ** 40), '5.0 TB');
  assert.equal(formatRate(1024 * 1024 * 5), '5.0 MB/s');
  assert.deepEqual(barParts(0.5, 10), { filled: '█████', empty: '░░░░░', pct: 50 });
  assert.equal(
    wsUrlFor({ protocol: 'https:', host: 'kapadia.org' }, { mode: 'code', code: '482917', device: 'mac' }),
    'wss://kapadia.org/ws/drop?mode=code&device=mac&code=482917',
  );
  assert.equal(
    wsUrlFor({ protocol: 'http:', host: 'localhost:8788' }, { mode: 'lan', device: 'linux' }),
    'ws://localhost:8788/ws/drop?mode=lan&device=linux',
  );
});

// ── Signaling Worker & Durable Object ──────────────────────────────────────

class MockSocket {
  constructor() {
    this.sent = [];
    this.closed = null;
    this._attachment = null;
  }
  send(data) { this.sent.push(JSON.parse(data)); }
  close(code, reason) { this.closed = { code, reason }; }
  serializeAttachment(val) { this._attachment = structuredClone(val); }
  deserializeAttachment() { return this._attachment; }
}

class MockWebSocketPair {
  constructor() {
    this[0] = new MockSocket();
    this[1] = new MockSocket();
  }
}

function makeRoom() {
  const sockets = new Set();
  const ctx = {
    acceptWebSocket(ws) { sockets.add(ws); },
    getWebSockets() { return [...sockets].filter(s => !s.closed); },
  };
  const room = new DropRoom(ctx, {
    WebSocketPair: MockWebSocketPair,
    makeWsResponse: client => ({ status: 101, webSocket: client }),
  });
  return { room, sockets };
}

test('signaling: origin allowlist, code normalization, device allowlist, and salted IP hash', async () => {
  assert.equal(isAllowedOrigin('https://kapadia.org'), true);
  assert.equal(isAllowedOrigin('https://feat-drop.kapadia.pages.dev'), true);
  assert.equal(isAllowedOrigin('http://localhost:8788'), true);
  assert.equal(isAllowedOrigin('https://evil.example'), false);
  assert.equal(isAllowedOrigin('https://kapadia.org.evil.example'), false);
  assert.equal(isAllowedOrigin(''), false);

  assert.equal(normalizeCode('482-917'), '482917');
  assert.equal(normalizeCode('nope'), null);
  assert.equal(sanitizeDevice('iPhone'), 'iphone');
  assert.equal(sanitizeDevice('<script>'), 'browser');
  assert.match(generateHandle(), /^[a-z]+-[a-z]+$/);

  const h1 = await hashLanKey('203.0.113.10', 'salt-1', '2026-12-29');
  const h2 = await hashLanKey('203.0.113.10', 'salt-1', '2026-12-29');
  const h3 = await hashLanKey('203.0.113.10', 'salt-1', '2026-12-30');
  assert.equal(h1, h2);
  assert.notEqual(h1, h3);
  assert.ok(!h1.includes('203.0.113.10'));
});

test('signaling DropRoom: LAN discovery, anti-spoofing relay, size cap, and leave notice', async () => {
  const { room, sockets } = makeRoom();

  const req = (url) => new Request(url, { headers: { Upgrade: 'websocket' } });
  await room.fetch(req('https://kapadia.org/ws/drop?mode=lan&device=mac'));
  const [ws1] = [...sockets];
  const w1 = ws1.sent[0];
  assert.equal(w1.type, 'welcome');
  assert.equal(w1.peers.length, 0);
  assert.equal(w1.self.device, 'mac');

  await room.fetch(req('https://kapadia.org/ws/drop?mode=lan&device=iphone'));
  const [, ws2] = [...sockets];
  const w2 = ws2.sent[0];
  assert.equal(w2.type, 'welcome');
  assert.equal(w2.peers.length, 1);
  assert.equal(w2.peers[0].id, w1.self.id);
  assert.equal(ws1.sent[1].type, 'peer-joined');
  assert.equal(ws1.sent[1].peer.id, w2.self.id);

  // Relay must overwrite any spoofed `from` with the real sender ID.
  room.webSocketMessage(ws1, JSON.stringify({
    type: 'signal',
    from: 'spoofed-id',
    to: w2.self.id,
    kind: 'offer',
    data: { type: 'offer', sdp: 'v=0' },
  }));
  const relayed = ws2.sent[1];
  assert.equal(relayed.type, 'signal');
  assert.equal(relayed.from, w1.self.id);
  assert.equal(relayed.kind, 'offer');

  // Malformed offer payload must be rejected and NOT relayed to the victim.
  const beforeMalformed = ws2.sent.length;
  room.webSocketMessage(ws1, JSON.stringify({
    type: 'signal',
    to: w2.self.id,
    kind: 'offer',
    data: null,
  }));
  assert.equal(ws1.sent.at(-1).code, 'invalid_signal');
  assert.equal(ws2.sent.length, beforeMalformed);
  assert.equal(isValidSignalData('offer', { type: 'answer', sdp: 'v=0' }), false);
  assert.equal(isValidSignalData('ice', { candidate: 'candidate:1' }), true);

  // Oversized message is rejected.
  room.webSocketMessage(ws1, 'x'.repeat(MAX_SIGNAL_BYTES + 1));
  assert.equal(ws1.sent.at(-1).code, 'message_too_large');

  // Closing ws2 notifies ws1.
  ws2.close(1000, 'bye');
  room.webSocketClose(ws2);
  assert.deepEqual(ws1.sent.at(-1), { type: 'peer-left', id: w2.self.id });
});

test('signaling DropRoom: code rooms enforce maximum of 2 peers', async () => {
  const { room, sockets } = makeRoom();
  const req = () => new Request('https://kapadia.org/ws/drop?mode=code&code=482917&device=mac', {
    headers: { Upgrade: 'websocket' },
  });

  await room.fetch(req());
  await room.fetch(req());
  await room.fetch(req());

  const [ws1, ws2, ws3] = [...sockets];
  assert.equal(ws1.closed, null);
  assert.equal(ws2.closed, null);
  assert.equal(ws3.closed?.code, 4003);
  assert.equal(ws3.sent[0].code, 'room_full');
});

test('signaling worker: health check, origin enforcement, and code validation', async () => {
  const health = await worker.fetch(new Request('https://kapadia.org/ws/drop/health'), {});
  assert.equal(health.status, 200);
  assert.deepEqual(await health.json(), { ok: true });

  const badOrigin = await worker.fetch(new Request('https://kapadia.org/ws/drop?mode=lan', {
    headers: { Upgrade: 'websocket', Origin: 'https://evil.example' },
  }), {});
  assert.equal(badOrigin.status, 403);

  const badCode = await worker.fetch(new Request('https://kapadia.org/ws/drop?mode=code&code=abc', {
    headers: { Upgrade: 'websocket', Origin: 'https://kapadia.org' },
  }), {});
  assert.equal(badCode.status, 400);
});

/** Routes stubs to real DropRoom objects, as the platform does. RATE_LIMIT throws if touched. */
function makeEnv() {
  const objects = new Map();
  const names = [];
  const boom = async () => { throw new Error('KV must not be used'); };
  const env = {
    RATE_LIMIT: { get: boom, put: boom },
    DROP_ROOM: {
      idFromName: name => name,
      get(name) {
        names.push(name);
        if (!objects.has(name)) objects.set(name, name.startsWith('limit:') ? makeRoom().room : { fetch: async () => new Response('ok') });
        return objects.get(name);
      },
    },
  };
  return { env, names, rooms: prefix => new Set(names.filter(n => n.startsWith(prefix))) };
}

const join = (env, ip, query) => worker.fetch(new Request(`https://kapadia.org/ws/drop?${query}`, {
  headers: { Upgrade: 'websocket', Origin: 'https://kapadia.org', 'CF-Connecting-IP': ip },
}), env);

test('signaling: parallel code guesses share one strict limit with no KV and no raw IP', async () => {
  const { env, names, rooms } = makeEnv();
  const statuses = [];
  // Clearing the edge counter each time stands in for guesses spread over many isolates.
  await Promise.all(Array.from({ length: 200 }, async (_, i) => {
    resetRateLimitState();
    statuses.push((await join(env, '198.51.100.5', `mode=code&code=${100000 + i}`)).status);
  }));
  assert.equal(statuses.filter(s => s === 200).length, CODE_JOIN_LIMIT_PER_MIN);
  assert.equal(statuses.filter(s => s === 429).length, 200 - CODE_JOIN_LIMIT_PER_MIN);
  assert.equal(rooms('code:').size, CODE_JOIN_LIMIT_PER_MIN);
  assert.ok(names.every(n => !n.includes('198.51.100.5')));

  // Someone else is unaffected.
  assert.equal((await join(env, '198.51.100.6', 'mode=code&code=123456')).status, 200);
});

test('signaling: changing address inside one IPv6 /64 does not reset the guess limit', async () => {
  resetRateLimitState();
  const { env } = makeEnv();
  let allowed = 0;
  for (let i = 1; i <= 60; i++) {
    if ((await join(env, `2606:4700:10:20::${i.toString(16)}`, 'mode=code&code=123456')).status === 200) allowed++;
  }
  assert.equal(allowed, CODE_JOIN_LIMIT_PER_MIN);
});

test('signaling: a whole IPv6 /48 has a limit too', async () => {
  const { env } = makeEnv();
  let allowed = 0;
  // 2606:4700:10::/48 holds 65,536 networks, each with its own counter.
  for (let i = 0; i < 400; i++) {
    resetRateLimitState();
    if ((await join(env, `2606:4700:10:${i.toString(16)}::1`, 'mode=code&code=123456')).status === 200) allowed++;
  }
  assert.equal(allowed, CODE_JOIN_LIMIT_PER_SITE);
  resetRateLimitState();
  assert.equal((await join(env, '2606:4700:11::1', 'mode=code&code=123456')).status, 200, 'the next /48 is unaffected');
});

test('signaling: the guess limit clears after its window', () => {
  const { room } = makeRoom();
  const start = 1_800_000_000_000;
  for (let i = 0; i < CODE_JOIN_LIMIT_PER_MIN; i++) assert.equal(room._countJoin(start + i), true);
  assert.equal(room._countJoin(start + 59_000), false);
  assert.equal(room._countJoin(start + 60_000), true);
});

test('signaling: devices on one IPv6 network meet, other networks do not', async () => {
  resetRateLimitState();
  const { env, rooms } = makeEnv();
  await join(env, '2606:4700:1:2::aaaa', 'mode=lan');
  await join(env, '2606:4700:1:2::bbbb', 'mode=lan');
  assert.equal(rooms('lan:').size, 1);
  await join(env, '2606:4700:1:3::aaaa', 'mode=lan');
  assert.equal(rooms('lan:').size, 2);
});

test('signaling: a forwarded-for header cannot choose the nearby room', async () => {
  resetRateLimitState();
  const { env, rooms } = makeEnv();
  for (const spoof of ['8.8.8.8', '9.9.9.9']) {
    await worker.fetch(new Request('https://kapadia.org/ws/drop?mode=lan', {
      headers: { Upgrade: 'websocket', Origin: 'https://kapadia.org', 'X-Forwarded-For': spoof },
    }), env);
  }
  assert.equal(rooms('lan:').size, 1);
});

test('signaling: floods end the connection, oversized messages included', async () => {
  for (const message of ['{}', 'x'.repeat(MAX_SIGNAL_BYTES + 1)]) {
    const { room, sockets } = makeRoom();
    await room.fetch(new Request('https://kapadia.org/ws/drop?mode=lan', { headers: { Upgrade: 'websocket' } }));
    const [ws] = [...sockets];
    for (let i = 0; i < MSG_WINDOW_LIMIT; i++) room.webSocketMessage(ws, message);
    assert.equal(ws.closed, null);
    for (let i = 0; i < 500; i++) room.webSocketMessage(ws, message);
    assert.equal(ws.closed?.code, 4008);
    assert.equal(ws.sent.filter(m => m.code === 'rate_limited').length, 1);
  }
});

test('drop config: the signaling worker has no KV to exhaust', () => {
  const config = readFileSync(new URL('../workers/drop/cloudflare.config.ts', import.meta.url), 'utf8');
  assert.match(config, /bindings\.durableObject/);
  assert.doesNotMatch(config, /bindings\.kv/);
});
