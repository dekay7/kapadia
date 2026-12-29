import assert from 'node:assert/strict';
import test from 'node:test';
import { readFileSync } from 'node:fs';
import worker from '../drop-signaling.js';
import { DropRoom, MAX_STREAM_PEERS } from '../functions/lib/drop-signaling-core.js';
import { generatePairSecret } from '../public/js/tools/drop/proto.js';
import { deriveStream, parseStreamFragment, retryDelay, signSdp, streamLink, streamWsUrl, verifySdp } from '../public/js/tools/webcam/proto.js';

test('stream links: round-trip, keep the secret in the fragment, reject anything malformed', () => {
  const secret = generatePairSecret();
  for (const role of ['camera', 'view']) {
    const url = new URL(streamLink('https://kapadia.org', role, secret));
    assert.equal(url.origin + url.pathname + url.search, 'https://kapadia.org/webcam/');
    assert.deepEqual(parseStreamFragment(url.hash.slice(1)), { role, secret });
  }
  for (const bad of ['', 'view', 'view.', 'view.short', `admin.${'A'.repeat(22)}`, `view.${'A'.repeat(23)}`, null]) {
    assert.equal(parseStreamFragment(bad), null);
  }
});

test('stream keys: both links meet in one room, and the server learns only the room', async () => {
  const secret = generatePairSecret();
  const [a, b, other] = await Promise.all([secret, secret, generatePairSecret()].map(deriveStream));
  assert.equal(a.room, b.room);
  assert.match(a.room, /^[0-9a-f]{32}$/);
  assert.notEqual(a.room, other.room);
  assert.notEqual(a.room, Buffer.from(secret).toString('hex'));
  const url = streamWsUrl({ protocol: 'https:', host: 'kapadia.org' }, { room: a.room, role: 'view', device: 'linux' });
  assert.equal(url, `wss://kapadia.org/ws/drop?mode=stream&room=${a.room}&role=view&device=linux`);
});

test('stream handshake: refuses strangers, changed or replayed messages, and answers to another offer', async () => {
  const { key } = await deriveStream(generatePairSecret());
  const stranger = await deriveStream(generatePairSecret());
  const offer = await signSdp(key, { type: 'offer', sdp: 'v=0 offer' });
  const answer = await signSdp(key, { type: 'answer', sdp: 'v=0 answer' }, offer.sdp);

  assert.equal(await verifySdp(key, 'offer', offer), true);
  assert.equal(await verifySdp(key, 'answer', answer, offer.sdp), true);

  assert.equal(await verifySdp(stranger.key, 'offer', offer), false);
  assert.equal(await verifySdp(key, 'offer', { ...offer, sdp: 'v=0 other' }), false);
  assert.equal(await verifySdp(key, 'offer', { type: 'offer', sdp: offer.sdp }), false);
  assert.equal(await verifySdp(key, 'offer', { ...offer, mac: '%%%' }), false);
  assert.equal(await verifySdp(key, 'offer', null), false);
  assert.equal(await verifySdp(key, 'answer', { ...offer, type: 'answer' }, ''), false);
  assert.equal(await verifySdp(key, 'answer', answer, 'v=0 newer offer'), false);
});

test('stream retries slow down and level off', () => {
  assert.deepEqual([0, 1, 4, 5, 500].map(retryDelay), [1000, 2000, 16000, 30000, 30000]);
});

const ROOM = 'ab'.repeat(16);

test('signaling: a stream needs a full room id and a role, and gets its own room', async () => {
  const names = [];
  const env = { DROP_ROOM: { idFromName: n => n, get(n) { names.push(n); return { fetch: async () => new Response('ok') }; } } };
  const join = async query => (await worker.fetch(new Request(`https://kapadia.org/ws/drop?mode=stream&${query}`, {
    headers: { Upgrade: 'websocket', Origin: 'https://kapadia.org', 'CF-Connecting-IP': '198.51.100.9' },
  }), env)).status;
  assert.equal(await join(`room=${ROOM}&role=view`), 200);
  assert.deepEqual(names, [`stream:${ROOM}`]);
  for (const bad of ['role=view', 'room=482917&role=view', `room=${ROOM}`, `room=${ROOM}&role=admin`]) assert.equal(await join(bad), 400);
  assert.equal(names.length, 1);
});

test('signaling: stream peers see each other\'s role, and the room has a cap', async () => {
  const sockets = [];
  class Pair {
    constructor() {
      this[0] = {};
      this[1] = {
        sent: [],
        send(m) { this.sent.push(JSON.parse(m)); },
        close(code) { this.closed = code; },
        serializeAttachment(v) { this.meta = v; },
        deserializeAttachment() { return this.meta; },
      };
    }
  }
  const room = new DropRoom(
    { acceptWebSocket: ws => sockets.push(ws), getWebSockets: () => sockets.filter(s => !s.closed) },
    { WebSocketPair: Pair, makeWsResponse: () => ({}) },
  );
  const join = role => room.fetch(new Request(`https://kapadia.org/ws/drop?mode=stream&room=${ROOM}&role=${role}`, { headers: { Upgrade: 'websocket' } }));
  await join('view');
  await join('camera');
  assert.equal(sockets[0].sent[0].mode, 'stream');
  assert.equal(sockets[0].sent[1].peer.role, 'camera');
  assert.equal(sockets[1].sent[0].peers[0].role, 'view');
  for (let i = 2; i <= MAX_STREAM_PEERS; i++) await join('view');
  assert.equal(sockets.at(-1).closed, 4003);
  assert.equal(sockets.at(-1).sent[0].code, 'room_full');
});

test('only the webcam page may use the camera, and nothing may use the microphone', () => {
  const headers = readFileSync(new URL('../public/_headers', import.meta.url), 'utf8');
  const blocks = headers.split(/\n(?=\/)/).filter(b => b.includes('camera=(self)'));
  assert.equal(blocks.length, 1);
  assert.match(blocks[0], /^\/webcam\/\*\n {2}! Permissions-Policy\n/);
  assert.equal(headers.match(/microphone=\(\)/g).length, headers.match(/ {2}Permissions-Policy:/g).length);
});

test('the camera page warns, before the start button, that the link maker can watch', () => {
  const html = readFileSync(new URL('../src/tools/webcam.html', import.meta.url), 'utf8');
  const camera = html.slice(html.indexOf('id="camera"'));
  const warning = camera.indexOf('whoever made this link can watch your camera');
  assert.ok(warning > 0 && warning < camera.indexOf('id="start"'));
  assert.match(html, /id="qr-toggle"[^>]*aria-pressed="false"/);
});
