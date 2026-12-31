// Pure protocol constants and helpers for kapadia.org/drop.
// Exported for both the browser UI and Node unit tests.

export const CHUNK_SIZE = 16 * 1024; // 16 KB: universally safe WebRTC DataChannel chunk size
export const BLOCK_SIZE = 1024 * 1024; // files are read, hashed and stored 1 MB at a time
export const MEMORY_LIMIT = 512 * 1024 * 1024; // the most any browser is asked to hold in memory
export const SMALL_FILE = 64 * 1024 * 1024; // phones reload a page that uses much more than this
export const KEEP_UNSAVED_MS = 60 * 60 * 1000; // how long a finished file outlives a closed or reloaded page
export const WINDOW_SIZE = 8 * BLOCK_SIZE; // how far the sender may run ahead of the receiver's disk
export const MAX_FRAME_BYTES = CHUNK_SIZE + 64; // a full chunk plus header and GCM tag
export const MAX_PENDING_FRAMES = WINDOW_SIZE / CHUNK_SIZE + 16; // a full window plus control frames
export const PROTOCOL_VERSION = 3; // both devices must run the same one
export const HIGH_WATER_MARK = 1024 * 1024; // 1 MB DataChannel backpressure threshold
export const HANDSHAKE_TIMEOUT_MS = 15_000; // Auto-clear stalled pre-consent offers after 15s
export const CONFIRM_TIMEOUT_MS = 120_000; // Time for the sender to compare codes and confirm
export const STALL_TIMEOUT_MS = 120_000; // Give up when nothing moves for this long
export const HEARTBEAT_MS = 10_000; // The receiver says it is alive while its disk is busy

export const FRAME = {
  META: 1,
  ACCEPT: 2,
  DECLINE: 3,
  CHUNK: 4,
  DONE: 5,
  CANCEL: 6,
  ACK: 7,
  PROOF: 8,
  CREDIT: 9,
};

/** Serialize async tasks in strict FIFO order so out-of-order WebCrypto completions cannot race. */
export function createSerialQueue() {
  let tail = Promise.resolve();
  return (fn, onError) => {
    tail = tail.then(fn).catch(err => { if (onError) onError(err); });
    return tail;
  };
}

export const ICE_SERVERS = [
  { urls: 'stun:stun.cloudflare.com:3478' },
];

/** Generate a cryptographically random 6-digit pairing code. */
export function generatePairingCode() {
  const buf = new Uint32Array(1);
  // Rejection-sample to avoid modulo bias on 1,000,000.
  const limit = Math.floor(0x100000000 / 1_000_000) * 1_000_000;
  let n;
  do {
    crypto.getRandomValues(buf);
    n = buf[0];
  } while (n >= limit);
  return String(n % 1_000_000).padStart(6, '0');
}

export function formatPairingCode(code) {
  const clean = parsePairingCode(code);
  return clean ? `${clean.slice(0, 3)}-${clean.slice(3, 6)}` : '';
}

export function parsePairingCode(raw) {
  const digits = String(raw ?? '').replace(/[\s-]+/g, '');
  return /^\d{6}$/.test(digits) ? digits : null;
}

/** 128-bit secret that only travels inside the QR code, from one screen to the other camera. */
export function generatePairSecret() {
  return crypto.getRandomValues(new Uint8Array(16));
}

/** 16 secret bytes as 22 URL-safe characters, and back. */
export function secretToText(secret) {
  return btoa(String.fromCharCode(...secret)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function textToSecret(text) {
  if (!/^[A-Za-z0-9_-]{22}$/.test(text)) return null;
  return Uint8Array.from(atob(text.replace(/-/g, '+').replace(/_/g, '/')), c => c.charCodeAt(0));
}

/** The link a QR code holds. The code and secret sit in the fragment, which browsers never send to a server. */
export function pairLink(origin, code, secret) {
  return `${origin}/drop/#${code}.${secretToText(secret)}`;
}

/** Read "482917.<secret>" from a scanned link. Returns { code, secret } or null. */
export function parsePairFragment(raw) {
  const m = /^(\d{6})\.([A-Za-z0-9_-]{22})$/.exec(String(raw ?? ''));
  if (!m) return null;
  return { code: m[1], secret: textToSecret(m[2]) };
}

/**
 * Strip path traversal, control/bidi characters, and OS-unsafe characters from a received filename.
 */
export function sanitizeFilename(raw) {
  // Keep only what follows the last slash. Not a regex with ".", which stops at a line break.
  let name = String(raw ?? '').split(/[/\\]/).pop()
    // Strip ASCII control chars, DEL, and Unicode bidi/formatting overrides (Trojan Source).
    .replace(/[\u0000-\u001f\u007f-\u009f\u061c\u200b\u200e\u200f\u202a-\u202e\u2060-\u206f\ufeff]/g, '')
    // Replace OS-reserved filename characters.
    .replace(/[<>:"|?*]/g, '_')
    // Strip leading dots/spaces to prevent hidden files or traversal remnants.
    .replace(/^[.\s]+/, '')
    .trim();

  if (!name || name === '.' || name === '..') return 'file';
  if (name.length > 180) {
    const dot = name.lastIndexOf('.');
    if (dot > 0 && name.length - dot <= 16) {
      const ext = name.slice(dot);
      name = name.slice(0, 180 - ext.length) + ext;
    } else {
      name = name.slice(0, 180);
    }
  }
  return name;
}

/**
 * True for iPhone and iPad browsers that may not save a normal download. Firefox reads the whole
 * file into memory as text, drops its name, and says nothing when that fails, so it saves through
 * the share sheet, as do browsers nobody has checked. Safari ("Version/") and Chrome ("CriOS/")
 * write downloads straight to disk.
 */
export function needsShareSheet({ userAgent = '', maxTouchPoints = 0 } = {}) {
  const ios = /iPhone|iPad|iPod/.test(userAgent) || (/Macintosh/.test(userAgent) && maxTouchPoints > 1);
  return ios && !/Version\/|CriOS\//.test(userAgent);
}

export function detectDevice(ua = '') {
  const s = String(ua);
  if (/iPhone/i.test(s)) return 'iphone';
  if (/iPad/i.test(s) || (/Macintosh/i.test(s) && /Mobile/i.test(s))) return 'ipad';
  if (/Android/i.test(s)) return 'android';
  if (/Macintosh|Mac OS X/i.test(s)) return 'mac';
  if (/Windows/i.test(s)) return 'windows';
  if (/Linux/i.test(s)) return 'linux';
  return 'browser';
}

export function formatBytes(n) {
  const num = Number(n) || 0;
  if (num < 1024) return `${num} B`;
  const units = ['KB', 'MB', 'GB', 'TB', 'PB'];
  let val = num / 1024;
  let i = 0;
  while (val >= 1024 && i < units.length - 1) {
    val /= 1024;
    i++;
  }
  return `${val >= 100 ? val.toFixed(0) : val.toFixed(1)} ${units[i]}`;
}

export function formatRate(bytesPerSec) {
  if (!Number.isFinite(bytesPerSec) || bytesPerSec <= 0) return '0 B/s';
  return `${formatBytes(bytesPerSec)}/s`;
}

export function barParts(fraction, width = 20) {
  const clamped = Math.max(0, Math.min(1, Number(fraction) || 0));
  const fill = Math.round(clamped * width);
  return {
    filled: '█'.repeat(fill),
    empty: '░'.repeat(width - fill),
    pct: Math.round(clamped * 100),
  };
}

export function wsUrlFor(loc, { mode = 'lan', code = null, device = 'browser' } = {}) {
  const proto = loc.protocol === 'http:' ? 'ws:' : 'wss:';
  const params = new URLSearchParams({ mode: mode === 'code' ? 'code' : 'lan', device });
  if (mode === 'code' && code) params.set('code', code);
  return `${proto}//${loc.host}/ws/drop?${params}`;
}
