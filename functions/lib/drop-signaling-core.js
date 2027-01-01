// Ephemeral WebRTC signaling logic + Durable Object class for kapadia.org/drop and /webcam.
// Imported by drop-signaling.js (Worker entrypoint) and tests/drop.test.js.
// No files, metadata, or signaling payloads are ever stored or logged.

import { rateLimitClientKey, rateLimitSiteKey } from './ip.js';
import { enforceRateLimit, LIMITS } from './rate-limit.js';

export const MAX_LAN_PEERS = 32;
export const MAX_CODE_PEERS = 2;
export const MAX_STREAM_PEERS = 8; // a phone, a few obs scenes, and sockets that died without closing
export const MAX_SIGNAL_BYTES = 32 * 1024;
export const MAX_SDP_BYTES = 24 * 1024;
export const MAX_CANDIDATE_BYTES = 2 * 1024;
export const MSG_WINDOW_MS = 10_000;
export const MSG_WINDOW_LIMIT = 80;
export const CODE_JOIN_LIMIT_PER_MIN = LIMITS['drop-code'][0];
// One customer can hold a whole IPv6 /48, which is 65,536 of the /64 networks the first limit counts.
export const CODE_JOIN_LIMIT_PER_SITE = CODE_JOIN_LIMIT_PER_MIN * 10;
export const LAN_JOIN_LIMIT_PER_MIN = LIMITS['drop-lan'][0];
export const DEFAULT_LAN_SALT = 'kapadia-drop-lan-v1';

// Internal address for the join counter. Visitors can only ever reach /ws/drop.
const LIMIT_URL = 'https://drop.internal/limit';

const ALLOWED_DEVICES = new Set(['mac', 'iphone', 'ipad', 'android', 'windows', 'linux', 'browser']);
const STREAM_ROLES = new Set(['camera', 'view']);
const ALLOWED_SIGNAL_KINDS = new Set(['offer', 'answer', 'ice', 'bye']);

const ADJECTIVES = [
  'amber', 'ashen', 'birch', 'brisk', 'cedar', 'clear', 'cobalt', 'coral',
  'crisp', 'dusk', 'fern', 'flint', 'frost', 'gold', 'hazel', 'ivory',
  'jade', 'larch', 'linen', 'maple', 'misty', 'moss', 'ochre', 'olive',
  'opal', 'pine', 'quiet', 'river', 'ruby', 'sage', 'slate', 'solar',
  'spruce', 'steel', 'stone', 'swift', 'teal', 'umber', 'velvet', 'warm',
];

const NOUNS = [
  'badger', 'beaver', 'bison', 'bobcat', 'condor', 'crane', 'crow', 'deer',
  'dove', 'eagle', 'elk', 'falcon', 'ferret', 'finch', 'fox', 'gecko',
  'gull', 'hare', 'hawk', 'heron', 'ibis', 'jay', 'koala', 'lark',
  'lemur', 'lynx', 'marten', 'mink', 'moose', 'newt', 'osprey', 'otter',
  'owl', 'panda', 'plover', 'puffin', 'quail', 'raven', 'robin', 'seal',
  'shrike', 'stork', 'swift', 'tern', 'tiger', 'trout', 'vole', 'wren',
];

// Deterministic default salt keeps LAN discovery consistent across Worker isolates
// when ROOM_SALT is unset. Set ROOM_SALT as a Worker secret for keyed hashing.
function getLanSalt(env) {
  return env?.ROOM_SALT || DEFAULT_LAN_SALT;
}

function modeOf(url) {
  const mode = url.searchParams.get('mode');
  return mode === 'code' || mode === 'stream' ? mode : 'lan';
}

function randomHex(bytes) {
  const buf = new Uint8Array(bytes);
  crypto.getRandomValues(buf);
  return Array.from(buf, b => b.toString(16).padStart(2, '0')).join('');
}

function randomInt(max) {
  const buf = new Uint32Array(1);
  crypto.getRandomValues(buf);
  return buf[0] % max;
}

export function generateHandle(taken = new Set()) {
  for (let i = 0; i < 32; i++) {
    const name = `${ADJECTIVES[randomInt(ADJECTIVES.length)]}-${NOUNS[randomInt(NOUNS.length)]}`;
    if (!taken.has(name)) return name;
  }
  return `${ADJECTIVES[randomInt(ADJECTIVES.length)]}-${NOUNS[randomInt(NOUNS.length)]}-${randomHex(2)}`;
}

export function isAllowedOrigin(origin) {
  if (!origin || typeof origin !== 'string') return false;
  let url;
  try { url = new URL(origin); } catch { return false; }
  if (url.protocol === 'https:' && (url.hostname === 'kapadia.org' || /^[a-z0-9-]+\.kapadia\.pages\.dev$/.test(url.hostname))) {
    return url.port === '';
  }
  if (url.protocol === 'http:' && (url.hostname === 'localhost' || url.hostname === '127.0.0.1')) {
    return true;
  }
  return false;
}

export function normalizeCode(raw) {
  const digits = String(raw ?? '').replace(/[\s-]+/g, '');
  return /^\d{6}$/.test(digits) ? digits : null;
}

export function sanitizeDevice(raw) {
  const val = String(raw ?? '').toLowerCase().trim();
  return ALLOWED_DEVICES.has(val) ? val : 'browser';
}

export async function hashLanKey(ip, salt = DEFAULT_LAN_SALT, day = new Date().toISOString().slice(0, 10)) {
  const data = new TextEncoder().encode(`kapadia-drop:v1:${salt}:${day}:${ip}`);
  const digest = await crypto.subtle.digest('SHA-256', data);
  return Array.from(new Uint8Array(digest).slice(0, 16), b => b.toString(16).padStart(2, '0')).join('');
}

export function isValidSignalData(kind, data) {
  if (kind === 'offer' || kind === 'answer') {
    return Boolean(
      data && typeof data === 'object'
      && data.type === kind
      && typeof data.sdp === 'string'
      && data.sdp.length > 0
      && data.sdp.length <= MAX_SDP_BYTES,
    );
  }
  if (kind === 'ice') {
    return Boolean(
      data && typeof data === 'object'
      && typeof data.candidate === 'string'
      && data.candidate.length <= MAX_CANDIDATE_BYTES,
    );
  }
  if (kind === 'bye') {
    return data === null || data === undefined || (typeof data === 'object' && !Array.isArray(data));
  }
  return false;
}

/**
 * Count one join in the client's own Durable Object. A Durable Object handles one
 * request at a time, so parallel guesses from any location share a single counter.
 * Held in memory only: no KV writes that could run out and switch the limit off.
 */
async function strictJoinAllowed(env, clientKey, max = CODE_JOIN_LIMIT_PER_MIN) {
  const stub = env.DROP_ROOM.get(env.DROP_ROOM.idFromName(`limit:${await hashLanKey(clientKey, getLanSalt(env))}`));
  return (await stub.fetch(new Request(`${LIMIT_URL}?max=${max}`))).ok;
}

function sendJson(ws, payload) {
  try {
    ws.send(JSON.stringify(payload));
  } catch {
    // Socket may already be closing.
  }
}

export class DropRoom {
  constructor(ctx, env) {
    this.ctx = ctx;
    this.env = env;
    this.msgRates = new Map(); // peerId -> { windowStart, count }
    this.joins = { windowStart: 0, count: 0 };
    // Answer keepalives without waking the object, so a source left open all day costs almost nothing.
    if (globalThis.WebSocketRequestResponsePair) {
      ctx.setWebSocketAutoResponse(new WebSocketRequestResponsePair('{"type":"ping"}', '{"type":"pong"}'));
    }
  }

  _allSockets() {
    return this.ctx.getWebSockets();
  }

  _peerOf(ws) {
    try { return ws.deserializeAttachment() || null; } catch { return null; }
  }

  _publicPeer(peer) {
    return { id: peer.id, name: peer.name, device: peer.device, role: peer.role };
  }

  _countJoin(now = Date.now(), max = CODE_JOIN_LIMIT_PER_MIN) {
    if (now - this.joins.windowStart >= 60_000) this.joins = { windowStart: now, count: 0 };
    return ++this.joins.count <= max;
  }

  async fetch(request) {
    if (request.url.startsWith(`${LIMIT_URL}?max=`)) {
      return new Response(null, { status: this._countJoin(Date.now(), Number(request.url.split('=')[1])) ? 204 : 429 });
    }

    if ((request.headers.get('Upgrade') || '').toLowerCase() !== 'websocket') {
      return new Response('expected websocket upgrade', { status: 426 });
    }

    const url = new URL(request.url);
    const mode = modeOf(url);
    const device = sanitizeDevice(url.searchParams.get('device'));
    const maxPeers = { code: MAX_CODE_PEERS, stream: MAX_STREAM_PEERS, lan: MAX_LAN_PEERS }[mode];

    const existing = [];
    const takenNames = new Set();
    for (const sock of this._allSockets()) {
      const meta = this._peerOf(sock);
      if (meta) {
        existing.push({ sock, meta });
        takenNames.add(meta.name);
      }
    }

    const Pair = this.env?.WebSocketPair || globalThis.WebSocketPair;
    const makeWsResponse = this.env?.makeWsResponse
      || (ws => new Response(null, { status: 101, webSocket: ws }));
    const pair = new Pair();
    const [client, server] = Object.values(pair);

    this.ctx.acceptWebSocket(server);

    if (existing.length >= maxPeers) {
      sendJson(server, {
        type: 'error',
        code: 'room_full',
        error: {
          code: 'that pairing code is already in use by two devices',
          stream: 'too many devices are using this stream link',
          lan: 'too many devices on this network right now',
        }[mode],
      });
      server.close(4003, 'room full');
      return makeWsResponse(client);
    }

    const peer = {
      id: randomHex(6),
      name: generateHandle(takenNames),
      device,
      mode,
      role: mode === 'stream' ? url.searchParams.get('role') : undefined,
    };
    server.serializeAttachment(peer);

    sendJson(server, {
      type: 'welcome',
      mode,
      self: this._publicPeer(peer),
      peers: existing.map(e => this._publicPeer(e.meta)),
    });

    for (const { sock } of existing) {
      sendJson(sock, { type: 'peer-joined', peer: this._publicPeer(peer) });
    }

    return makeWsResponse(client);
  }

  webSocketMessage(ws, raw) {
    const sender = this._peerOf(ws);
    if (!sender) {
      ws.close(4000, 'unknown peer');
      return;
    }

    // Every message counts, including oversized ones, and going over ends the connection.
    const now = Date.now();
    let bucket = this.msgRates.get(sender.id);
    if (!bucket || now - bucket.windowStart > MSG_WINDOW_MS) {
      bucket = { windowStart: now, count: 0 };
      this.msgRates.set(sender.id, bucket);
    }
    bucket.count++;
    if (bucket.count > MSG_WINDOW_LIMIT) {
      if (bucket.count === MSG_WINDOW_LIMIT + 1) {
        sendJson(ws, { type: 'error', code: 'rate_limited', error: 'too many signaling messages' });
        ws.close(4008, 'rate limited');
      }
      return;
    }

    const size = typeof raw === 'string'
      ? new TextEncoder().encode(raw).byteLength
      : (raw?.byteLength ?? 0);
    if (size === 0 || size > MAX_SIGNAL_BYTES) {
      sendJson(ws, { type: 'error', code: 'message_too_large', error: 'signaling message too large' });
      return;
    }

    if (typeof raw !== 'string') return;
    let msg;
    try { msg = JSON.parse(raw); } catch { return; }
    if (!msg || typeof msg !== 'object') return;

    if (msg.type === 'ping') {
      sendJson(ws, { type: 'pong' });
      return;
    }

    if (msg.type === 'signal') {
      const { to, kind, data } = msg;
      if (typeof to !== 'string' || to === sender.id || !ALLOWED_SIGNAL_KINDS.has(kind)) return;
      if (!isValidSignalData(kind, data)) {
        sendJson(ws, { type: 'error', code: 'invalid_signal', error: 'invalid signaling payload' });
        return;
      }

      for (const sock of this._allSockets()) {
        const target = this._peerOf(sock);
        if (target && target.id === to) {
          sendJson(sock, {
            type: 'signal',
            from: sender.id,
            kind,
            data: data ?? null,
          });
          return;
        }
      }
      sendJson(ws, { type: 'error', code: 'peer_not_found', error: 'that device is no longer connected' });
    }
  }

  _removePeer(ws) {
    const peer = this._peerOf(ws);
    if (!peer) return;
    this.msgRates.delete(peer.id);
    for (const sock of this._allSockets()) {
      if (sock === ws) continue;
      const other = this._peerOf(sock);
      if (other) sendJson(sock, { type: 'peer-left', id: peer.id });
    }
  }

  webSocketClose(ws) {
    this._removePeer(ws);
  }

  webSocketError(ws) {
    this._removePeer(ws);
  }
}

export async function handleSignalingRequest(request, env) {
  const url = new URL(request.url);

  if (url.pathname === '/ws/drop/health') {
    return Response.json({ ok: true }, {
      headers: {
        'Cache-Control': 'no-store',
        'Access-Control-Allow-Origin': 'https://kapadia.org',
      },
    });
  }

  if (url.pathname !== '/ws/drop') {
    return new Response('not found', { status: 404 });
  }

  if (request.method !== 'GET' || (request.headers.get('Upgrade') || '').toLowerCase() !== 'websocket') {
    return new Response('expected websocket upgrade', { status: 426 });
  }

  const origin = request.headers.get('Origin');
  if (!isAllowedOrigin(origin)) {
    return new Response('forbidden origin', { status: 403 });
  }

  // Devices on one IPv6 network each have their own address but share a /64.
  const ip = request.headers.get('CF-Connecting-IP') || '127.0.0.1';
  const clientKey = rateLimitClientKey(ip);

  const mode = modeOf(url);
  let roomName;

  if (mode === 'code') {
    const code = normalizeCode(url.searchParams.get('code'));
    if (!code) {
      return new Response('pairing code must be 6 digits', { status: 400 });
    }
    // The edge counter stops floods cheaply. The strict one keeps parallel guesses honest.
    const siteKey = rateLimitSiteKey(ip);
    if (await enforceRateLimit(env, 'drop-code', ip) || !(await strictJoinAllowed(env, clientKey)) ||
      (siteKey && !(await strictJoinAllowed(env, siteKey, CODE_JOIN_LIMIT_PER_SITE)))) {
      return new Response('too many pairing attempts, wait a minute', { status: 429 });
    }
    roomName = `code:${code}`;
  } else if (mode === 'stream') {
    // The room is 128 bits derived from the link's secret, so it cannot be guessed.
    const room = url.searchParams.get('room') ?? '';
    if (!/^[0-9a-f]{32}$/.test(room) || !STREAM_ROLES.has(url.searchParams.get('role'))) {
      return new Response('invalid stream link', { status: 400 });
    }
    if (await enforceRateLimit(env, 'stream', ip)) {
      return new Response('too many connection attempts, wait a minute', { status: 429 });
    }
    roomName = `stream:${room}`;
  } else {
    if (await enforceRateLimit(env, 'drop-lan', ip)) {
      return new Response('too many connection attempts, wait a minute', { status: 429 });
    }
    const lanHash = await hashLanKey(clientKey, getLanSalt(env));
    roomName = `lan:${lanHash}`;
  }

  const stub = env.DROP_ROOM.get(env.DROP_ROOM.idFromName(roomName));
  return stub.fetch(request);
}
