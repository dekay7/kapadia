// End-to-end encryption for kapadia.org/drop using Web Crypto.
// Ephemeral ECDH P-256 (commit-before-reveal) -> HKDF-SHA-256 -> directional AES-256-GCM keys
// + unbiased 40-bit Short Authentication String (SAS) bound to keys and DTLS fingerprints.

// RFC 4648 Base32 alphabet (32 chars = 5 bits/char, power of 2 -> zero modulo bias).
const SAS_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
const HEADER_BYTES = 13; // 1B kind + 4B sender nonce prefix + 8B frame sequence
export const FRAMES_PER_KEY = 2 ** 22; // a fresh AES key every 64 GB of 16 KB chunks

function compareBytes(a, b) {
  const len = Math.min(a.length, b.length);
  for (let i = 0; i < len; i++) {
    if (a[i] !== b[i]) return a[i] - b[i];
  }
  return a.length - b.length;
}

function concatBytes(...parts) {
  const total = parts.reduce((sum, p) => sum + p.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const p of parts) {
    out.set(p, offset);
    offset += p.length;
  }
  return out;
}

export function randomPrefix() {
  const buf = new Uint8Array(4);
  crypto.getRandomValues(buf);
  return buf;
}

export async function generateKeyPair() {
  const pair = await crypto.subtle.generateKey(
    { name: 'ECDH', namedCurve: 'P-256' },
    true,
    ['deriveBits'],
  );
  const pubRaw = new Uint8Array(await crypto.subtle.exportKey('raw', pair.publicKey));
  return { publicKey: pair.publicKey, privateKey: pair.privateKey, pubRaw };
}

/** Commit to a public key before revealing it (blocks SAS birthday MITM attacks). */
export async function commitPublicKey(pubRaw) {
  if (!(pubRaw instanceof Uint8Array) || pubRaw.length !== 65) {
    throw new Error('invalid public key');
  }
  return sha256Hex(pubRaw);
}

export async function verifyCommitment(pubRaw, expectedHex) {
  if (typeof expectedHex !== 'string' || !/^[0-9a-f]{64}$/.test(expectedHex)) return false;
  const actual = await commitPublicKey(pubRaw);
  let diff = 0;
  for (let i = 0; i < 64; i++) diff |= actual.charCodeAt(i) ^ expectedHex.charCodeAt(i);
  return diff === 0;
}

/** Extract the normalized SHA-256 DTLS fingerprint from an SDP string, if present. */
export function extractDtlsFingerprint(sdp = '') {
  const m = String(sdp).match(/^a=fingerprint:sha-256\s+([0-9a-fA-F:]+)\s*$/m);
  return m ? m[1].toUpperCase() : '';
}

/**
 * Derive directional AES-256-GCM keys (sendKey / recvKey) and an identical 8-char
 * unbiased verification code (SAS, 40 bits) on both peers.
 *
 * @param {CryptoKey} myPrivateKey
 * @param {Uint8Array} myPubRaw
 * @param {Uint8Array} peerPubRaw
 * @param {'send'|'recv'} role - 'send' for initiator, 'recv' for responder
 * @param {string[]} [dtlsFingerprints] - optional [localFp, remoteFp] to bind transport DTLS
 */
export async function deriveSession(myPrivateKey, myPubRaw, peerPubRaw, role, dtlsFingerprints = []) {
  if (!(myPubRaw instanceof Uint8Array) || myPubRaw.length !== 65) {
    throw new Error('invalid local public key');
  }
  if (!(peerPubRaw instanceof Uint8Array) || peerPubRaw.length !== 65) {
    throw new Error('invalid peer public key');
  }
  if (role !== 'send' && role !== 'recv') {
    throw new Error('role must be send or recv');
  }

  const peerKey = await crypto.subtle.importKey(
    'raw',
    peerPubRaw,
    { name: 'ECDH', namedCurve: 'P-256' },
    false,
    [],
  );

  const sharedBits = await crypto.subtle.deriveBits(
    { name: 'ECDH', public: peerKey },
    myPrivateKey,
    256,
  );

  // Canonical transcript: sorted ECDH public keys + sorted DTLS fingerprints (if provided).
  const orderedKeys = compareBytes(myPubRaw, peerPubRaw) <= 0
    ? concatBytes(myPubRaw, peerPubRaw)
    : concatBytes(peerPubRaw, myPubRaw);

  const fps = dtlsFingerprints.filter(Boolean).map(s => String(s).toUpperCase()).sort();
  const fpBytes = new TextEncoder().encode(fps.join('|'));
  const transcriptHash = new Uint8Array(await crypto.subtle.digest('SHA-256', concatBytes(orderedKeys, fpBytes)));

  const hkdfBase = await crypto.subtle.importKey(
    'raw',
    sharedBits,
    'HKDF',
    false,
    ['deriveKey', 'deriveBits'],
  );

  const enc = new TextEncoder();
  const sendToRecvKey = { base: hkdfBase, salt: transcriptHash, info: 'kapadia-drop-send-to-recv-v3', epoch: -1, key: null };
  const recvToSendKey = { base: hkdfBase, salt: transcriptHash, info: 'kapadia-drop-recv-to-send-v3', epoch: -1, key: null };
  const sasBits = await crypto.subtle.deriveBits(
    { name: 'HKDF', hash: 'SHA-256', salt: transcriptHash, info: enc.encode('kapadia-drop-sas-v3') },
    hkdfBase,
    40, // 8 * 5 bits = 40 bits exact (zero modulo bias)
  );

  // Convert 40 bits (5 bytes) into 8 base32 characters formatted as XXXX-XXXX.
  const b = new Uint8Array(sasBits);
  const idx = [
    (b[0] >> 3) & 31,
    ((b[0] & 7) << 2) | (b[1] >> 6),
    (b[1] >> 1) & 31,
    ((b[1] & 1) << 4) | (b[2] >> 4),
    ((b[2] & 15) << 1) | (b[3] >> 7),
    (b[3] >> 2) & 31,
    ((b[3] & 3) << 3) | (b[4] >> 5),
    b[4] & 31,
  ];
  const chars = idx.map(i => SAS_ALPHABET[i]).join('');
  const sas = `${chars.slice(0, 4)}-${chars.slice(4, 8)}`;

  return {
    sendKey: role === 'send' ? sendToRecvKey : recvToSendKey,
    recvKey: role === 'send' ? recvToSendKey : sendToRecvKey,
    sas,
    transcriptHash,
  };
}

/** HMAC key and message for one side of the QR proof. The role stops a proof being echoed back. */
async function pairProofParts(secret, role, transcriptHash) {
  if (!(secret instanceof Uint8Array) || secret.length !== 16) throw new Error('invalid pairing secret');
  if (role !== 'send' && role !== 'recv') throw new Error('role must be send or recv');
  const key = await crypto.subtle.importKey('raw', secret, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign', 'verify']);
  return [key, concatBytes(new TextEncoder().encode(`kapadia-drop-qr-v1|${role}|`), transcriptHash)];
}

/** Prove knowledge of the QR secret, bound to this session's keys and DTLS fingerprints. */
export async function makePairProof(secret, role, transcriptHash) {
  const [key, message] = await pairProofParts(secret, role, transcriptHash);
  return new Uint8Array(await crypto.subtle.sign('HMAC', key, message));
}

/** Check the other side's proof. `role` is the role of the device that made it. */
export async function verifyPairProof(secret, role, transcriptHash, proof) {
  const [key, message] = await pairProofParts(secret, role, transcriptHash);
  return crypto.subtle.verify('HMAC', key, proof, message);
}

/** The AES key for a frame. Both sides move to the next key at the same frame number. */
function keyForSeq(chain, seq) {
  const epoch = Math.floor(seq / FRAMES_PER_KEY);
  if (chain.epoch !== epoch) {
    chain.epoch = epoch;
    chain.key = crypto.subtle.deriveKey(
      { name: 'HKDF', hash: 'SHA-256', salt: chain.salt, info: new TextEncoder().encode(`${chain.info}|${epoch}`) },
      chain.base,
      { name: 'AES-GCM', length: 256 },
      false,
      ['encrypt', 'decrypt'],
    );
  }
  return chain.key;
}

/** Refuse a number that would round, since a repeated IV breaks AES-GCM. */
function checkSeq(seq) {
  if (!Number.isSafeInteger(seq) || seq < 0) throw new Error('invalid frame sequence');
}

function makeIv(prefix, seq) {
  const iv = new Uint8Array(12);
  iv.set(prefix, 0);
  new DataView(iv.buffer).setBigUint64(4, BigInt(seq), false);
  return iv;
}

/**
 * Encrypt a typed frame with AES-256-GCM.
 * Layout: [1B kind][4B prefix][8B seq][ciphertext + 16B GCM tag].
 * The 13-byte header is authenticated as AAD so kind/prefix/seq cannot be tampered with.
 */
export async function encryptFrame(key, prefix, seq, kind, payload) {
  checkSeq(seq);
  const header = new Uint8Array(HEADER_BYTES);
  header[0] = kind & 0xff;
  header.set(prefix, 1);
  new DataView(header.buffer).setBigUint64(5, BigInt(seq), false);

  const iv = makeIv(prefix, seq);
  const body = payload instanceof Uint8Array ? payload : new Uint8Array(payload);
  const cipher = new Uint8Array(await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData: header },
    await keyForSeq(key, seq),
    body,
  ));

  const out = new Uint8Array(HEADER_BYTES + cipher.length);
  out.set(header, 0);
  out.set(cipher, HEADER_BYTES);
  return out;
}

/**
 * Decrypt and authenticate a frame. If expectedSeq is provided, rejects out-of-order/replayed frames.
 */
export async function decryptFrame(key, frameBytes, expectedSeq = null) {
  const bytes = frameBytes instanceof Uint8Array ? frameBytes : new Uint8Array(frameBytes);
  if (bytes.length < HEADER_BYTES + 16) {
    throw new Error('corrupted frame');
  }
  const header = bytes.subarray(0, HEADER_BYTES);
  const kind = header[0];
  const prefix = header.subarray(1, 5);
  const seq = Number(new DataView(header.buffer, header.byteOffset, header.byteLength).getBigUint64(5, false));
  checkSeq(seq);

  if (expectedSeq !== null && seq !== expectedSeq) {
    throw new Error(`unexpected frame sequence: got ${seq}, expected ${expectedSeq}`);
  }

  const iv = makeIv(prefix, seq);
  const cipher = bytes.subarray(HEADER_BYTES);
  const plain = new Uint8Array(await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv, additionalData: header },
    await keyForSeq(key, seq),
    cipher,
  ));

  return { kind, seq, payload: plain };
}

export const toHex = bytes => Array.from(bytes, b => b.toString(16).padStart(2, '0')).join('');

export async function sha256Hex(data) {
  const buf = data instanceof Uint8Array ? data : new Uint8Array(data);
  return toHex(new Uint8Array(await crypto.subtle.digest('SHA-256', buf)));
}

/** Fingerprint of a file read in blocks: each step hashes the last result with the next block. Start with 32 zero bytes. */
export async function chainHash(previous, block) {
  return new Uint8Array(await crypto.subtle.digest('SHA-256', concatBytes(previous, block)));
}

export function bytesToBase64(bytes) {
  let bin = '';
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin);
}

export function base64ToBytes(b64) {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}
