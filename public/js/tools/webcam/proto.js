// Links, keys and signed handshakes for kapadia.org/webcam. No page wiring, so node can test it.
import { base64ToBytes, bytesToBase64 } from '../drop/crypto.js';
import { secretToText, textToSecret } from '../drop/proto.js';

const encoder = new TextEncoder();

/** The secret sits in the fragment, which browsers never send to a server. role: camera | view */
export function streamLink(origin, role, secret) {
  return `${origin}/webcam/#${role}.${secretToText(secret)}`;
}

/** Read "view.<secret>" from a link. Returns { role, secret } or null. */
export function parseStreamFragment(raw) {
  const m = /^(camera|view)\.([A-Za-z0-9_-]{22})$/.exec(String(raw ?? ''));
  return m ? { role: m[1], secret: textToSecret(m[2]) } : null;
}

/** The room both ends meet in, and a key the server never sees. Neither reveals the secret. */
export async function deriveStream(secret) {
  const base = await crypto.subtle.importKey('raw', secret, 'HKDF', false, ['deriveBits', 'deriveKey']);
  const params = info => ({ name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(0), info: encoder.encode(info) });
  const room = new Uint8Array(await crypto.subtle.deriveBits(params('kapadia-stream-room-v1'), base, 128));
  const key = await crypto.subtle.deriveKey(
    params('kapadia-stream-handshake-v1'), base, { name: 'HMAC', hash: 'SHA-256', length: 256 }, false, ['sign', 'verify'],
  );
  return { room: Array.from(room, b => b.toString(16).padStart(2, '0')).join(''), key };
}

/**
 * Sign a handshake message. The SDP holds the fingerprint of the video encryption key, so a
 * stranger, or the server passing it on, cannot swap in their own. An answer also covers the offer.
 */
const signedBytes = (type, sdp, offerSdp) => encoder.encode(JSON.stringify([type, sdp, offerSdp]));

export async function signSdp(key, { type, sdp }, offerSdp = '') {
  const mac = await crypto.subtle.sign('HMAC', key, signedBytes(type, sdp, offerSdp));
  return { type, sdp, mac: bytesToBase64(new Uint8Array(mac)) };
}

export async function verifySdp(key, type, data, offerSdp = '') {
  if (data?.type !== type || typeof data.sdp !== 'string' || typeof data.mac !== 'string') return false;
  let mac;
  try { mac = base64ToBytes(data.mac); } catch { return false; }
  return crypto.subtle.verify('HMAC', key, mac, signedBytes(type, data.sdp, offerSdp));
}

export function streamWsUrl(loc, { room, role, device }) {
  const params = new URLSearchParams({ mode: 'stream', room, role, device });
  return `${loc.protocol === 'http:' ? 'ws:' : 'wss:'}//${loc.host}/ws/drop?${params}`;
}

/** 1s, 2s, 4s ... 30s between reconnection attempts. */
export const retryDelay = attempt => Math.min(30_000, 1000 * 2 ** Math.min(attempt, 5));
