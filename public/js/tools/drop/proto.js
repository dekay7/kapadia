// Pure protocol constants and helpers for kapadia.org/drop.
// Exported for both the browser UI and Node unit tests.

export const CHUNK_SIZE = 16 * 1024; // 16 KB: universally safe WebRTC DataChannel chunk size
export const MAX_FILE_SIZE = 512 * 1024 * 1024; // 512 MB browser memory safety cap
export const HIGH_WATER_MARK = 1024 * 1024; // 1 MB DataChannel backpressure threshold
export const HANDSHAKE_TIMEOUT_MS = 15_000; // Auto-clear stalled pre-consent offers after 15s
export const CONFIRM_TIMEOUT_MS = 120_000; // Time for the sender to compare codes and confirm
export const ACK_TIMEOUT_MS = 15_000; // Wait up to 15s for receiver SHA-256 ACK

export const FRAME = {
  META: 1,
  ACCEPT: 2,
  DECLINE: 3,
  CHUNK: 4,
  DONE: 5,
  CANCEL: 6,
  ACK: 7,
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

/**
 * Strip path traversal, control/bidi characters, and OS-unsafe characters from a received filename.
 */
export function sanitizeFilename(raw) {
  let name = String(raw ?? '')
    // Remove path components first.
    .replace(/^.*[/\\]/, '')
    // Strip ASCII control chars, DEL, and Unicode bidi/formatting overrides (Trojan Source).
    .replace(/[\u0000-\u001f\u007f-\u009f\u200e\u200f\u202a-\u202e\u2066-\u2069]/g, '')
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
  const units = ['KB', 'MB', 'GB'];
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
