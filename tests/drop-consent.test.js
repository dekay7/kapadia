// Runs the real sending page against a scripted receiver, using just enough fake browser
// to drive it. Guards the rule that nothing leaves before the sender confirms the code.
import assert from 'node:assert/strict';
import test from 'node:test';

import {
  base64ToBytes, bytesToBase64, chainHash, commitPublicKey, decryptFrame, deriveSession, encryptFrame, generateKeyPair, makePairProof, randomPrefix, toHex,
} from '../public/js/tools/drop/crypto.js';
import { CHUNK_SIZE, FRAME, generatePairSecret, MAX_PENDING_FRAMES, pairLink, PROTOCOL_VERSION, WINDOW_SIZE } from '../public/js/tools/drop/proto.js';

class Emitter {
  listeners = {};
  addEventListener(type, fn) { (this.listeners[type] ??= []).push(fn); }
  removeEventListener(type, fn) { this.listeners[type] = (this.listeners[type] ?? []).filter(f => f !== fn); }
  emit(type, event = {}) { for (const fn of [...(this.listeners[type] ?? [])]) fn(event); }
}

class FakeNode extends Emitter {
  kids = [];
  dataset = {};
  classList = { toggle() {} };
  append(...kids) { this.kids.push(...kids); }
  replaceChildren(...kids) { this.kids = kids; }
  setAttribute() {}
  focus() {}
  showModal() { this.open = true; }
  close() { this.open = false; this.emit('close'); }
  querySelector() { return this.input; }
  set textContent(text) { this.kids = [text]; }
  get textContent() { return this.kids.map(k => (k instanceof FakeNode ? k.textContent : String(k))).join(' '); }
  find(test) { return test(this) ? this : this.kids.filter(k => k instanceof FakeNode).map(k => k.find(test)).find(Boolean); }
  button(label) { return this.find(n => n.tagName === 'button' && n.textContent.includes(label)); }
}

const nodes = {};
const byId = id => (nodes[id] ??= new FakeNode());
byId('drop-zone').input = byId('file-input');
const modeRadio = Object.assign(new FakeNode(), { value: 'lan', checked: true });
let socket;
let channel;
let peerConn;
let openHash;
const pageEvents = {};

Object.assign(globalThis, {
  Node: FakeNode,
  document: {
    getElementById: byId,
    createElement: tagName => Object.assign(new FakeNode(), { tagName }),
    createElementNS: (ns, tagName) => Object.assign(new FakeNode(), { tagName }),
    querySelectorAll: () => [modeRadio],
  },
  location: { hash: '', pathname: '/drop/', protocol: 'https:', host: 'kapadia.org', origin: 'https://kapadia.org' },
  history: { replaceState(state, title, url) { if (!url.includes('#')) location.hash = ''; } },
  addEventListener(type, fn) { pageEvents[type] = fn; if (type === 'hashchange') openHash = fn; },
  WebSocket: class extends Emitter {
    static OPEN = 1;
    readyState = 1;
    sent = [];
    constructor() { super(); socket = this; }
    send(d) { this.sent.push(d); }
    close() {}
  },
  RTCPeerConnection: class extends Emitter {
    remoteDescription = null;
    addedIce = [];
    connectionState = 'new';
    iceConnectionState = 'new';
    constructor() { super(); peerConn = this; }
    createDataChannel() {
      channel = Object.assign(new Emitter(), { readyState: 'open', bufferedAmount: 0, sent: [], send(d) { this.sent.push(d); }, close() { this.readyState = 'closed'; } });
      return channel;
    }
    async createOffer() { return { type: 'offer', sdp: 'v=0' }; }
    async createAnswer() { return { type: 'answer', sdp: 'v=0' }; }
    async setLocalDescription(d) {
      this.localDescription = { ...d, toJSON: () => d };
      if (this.onSetLocal) this.onSetLocal(d);
    }
    async setRemoteDescription(d) {
      if (this.onSetRemote) await this.onSetRemote(d);
      this.remoteDescription = { ...d, toJSON: () => d };
    }
    async addIceCandidate(c) {
      if (!this.remoteDescription) throw new DOMException('remote description is null', 'InvalidStateError');
      this.addedIce.push(c);
    }
    close() {}
  },
});

await import('../public/js/tools/drop.js');

async function until(check, what) {
  for (let i = 0; i < 400; i++) {
    const value = check();
    if (value) return value;
    await new Promise(r => setTimeout(r, 5));
  }
  throw new Error(`timed out waiting for ${what}`);
}

const incoming = byId('incoming');
incoming.append(byId('incoming-title'), byId('incoming-body'));
const frames = () => channel.sent.filter(d => typeof d !== 'string');

/** Pick a file with one other device present, then complete the key exchange as that device. */
async function connectReceiver({ qr, proof, v = PROTOCOL_VERSION, file = new File(['TOP SECRET'], 'layoffs.txt') } = {}) {
  channel = null;
  socket.emit('message', { data: JSON.stringify({
    type: 'welcome', self: { id: 'me', name: 'red-fox', device: 'mac' }, peers: [{ id: 'other', name: 'blue-owl', device: 'linux' }],
  }) });
  byId('file-input').files = [file];
  byId('file-input').emit('change');
  await until(() => channel?.listeners.message, 'data channel');
  channel.emit('open');
  await until(() => channel.sent.length === 1, 'commitment');
  const kp = await generateKeyPair();
  channel.emit('message', { data: JSON.stringify({ type: 'ecdh-pub', pub: bytesToBase64(kp.pubRaw), qr, v }) });
  const reveal = await until(() => channel.sent[1], 'key reveal');
  const session = await deriveSession(kp.privateKey, kp.pubRaw, base64ToBytes(JSON.parse(reveal).pub), 'recv');
  const prefix = randomPrefix();
  let sendSeq = 0;
  if (proof) {
    const payload = await proof(session.transcriptHash);
    channel.emit('message', { data: await encryptFrame(session.sendKey, prefix, sendSeq++, FRAME.PROOF, payload) });
  } else {
    await until(() => incoming.textContent.includes(session.sas), 'the verification code');
  }
  return {
    send: async (kind, body = { upTo: WINDOW_SIZE }) => channel.emit('message', { data: await encryptFrame(session.sendKey, prefix, sendSeq++, kind, new TextEncoder().encode(JSON.stringify(body))) }),
    read: () => Promise.all(frames().map(async (f, i) => {
      const { kind, payload } = await decryptFrame(session.recvKey, f, i);
      return { kind, text: new TextDecoder().decode(payload) };
    })),
  };
}

test('drop: a receiver that accepts before the sender confirms gets nothing', async () => {
  const receiver = await connectReceiver();
  assert.equal(frames().length, 0, 'not even the file name is sent before confirmation');

  await receiver.send(FRAME.ACCEPT);
  await until(() => channel.readyState === 'closed', 'the sender to hang up');
  const got = await receiver.read();
  assert.ok(got.every(f => f.kind === FRAME.CANCEL));
  assert.ok(!JSON.stringify(got).includes('SECRET') && !JSON.stringify(got).includes('layoffs'));
});

test('drop: cancelling at the code check sends nothing about the file', async () => {
  const receiver = await connectReceiver();
  incoming.button('cancel').emit('click');
  await until(() => channel.readyState === 'closed', 'the channel to close');
  assert.ok((await receiver.read()).every(f => f.kind === FRAME.CANCEL));
});

test('drop: the file is sent once, after the sender confirms and the receiver accepts', async () => {
  const receiver = await connectReceiver();
  incoming.button('codes match').emit('click');
  await until(() => frames().length === 1, 'file details');
  assert.equal((await receiver.read())[0].kind, FRAME.META);

  await receiver.send(FRAME.ACCEPT);
  await until(() => frames().length === 3, 'the file');
  assert.deepEqual((await receiver.read()).slice(1).map(f => f.kind), [FRAME.CHUNK, FRAME.DONE]);
  assert.equal((await receiver.read())[1].text, 'TOP SECRET');

  // A second accept must not make the sender upload it again.
  await receiver.send(FRAME.ACCEPT);
  await until(() => channel.readyState === 'closed', 'the sender to hang up');
  assert.equal((await receiver.read()).filter(f => f.kind === FRAME.CHUNK).length, 1);
});

/** Open the page the way a phone does after scanning a QR code. */
function scan(secret) {
  location.hash = `#${pairLink('', '482917', secret).split('#')[1]}`;
  openHash();
}

const nothingSent = async receiver => {
  await until(() => channel.readyState === 'closed', 'the sender to hang up');
  assert.ok((await receiver.read()).every(f => f.kind === FRAME.PROOF || f.kind === FRAME.CANCEL));
};

test('drop qr: a proven device skips comparing codes, and the secret leaves the address bar', async () => {
  const secret = generatePairSecret();
  scan(secret);
  assert.equal(location.hash, '');
  const receiver = await connectReceiver({ qr: true, proof: hash => makePairProof(secret, 'recv', hash) });
  const send = await until(() => incoming.button('send'), 'the send button');
  assert.match(incoming.textContent, /VERIFIED/);
  assert.equal(incoming.button('codes match'), undefined);
  assert.deepEqual((await receiver.read()).map(f => f.kind), [FRAME.PROOF], 'still waits for the sender');
  send.emit('click');
  await until(() => frames().length === 2, 'file details');
  assert.equal((await receiver.read())[1].kind, FRAME.META);
  incoming.button('cancel').emit('click');
  await until(() => channel.readyState === 'closed', 'the channel to close');
});

test('drop qr: a wrong secret, an echoed role or another session is refused', async () => {
  const secret = generatePairSecret();
  const bad = [
    hash => makePairProof(generatePairSecret(), 'recv', hash),
    hash => makePairProof(secret, 'send', hash),
    () => makePairProof(secret, 'recv', new Uint8Array(32)),
    () => new Uint8Array(0),
  ];
  for (const proof of bad) {
    scan(secret);
    await nothingSent(await connectReceiver({ qr: true, proof }));
    assert.match(byId('status').textContent, /qr code check failed/);
  }
});

test('drop qr: a device that scanned refuses to fall back to comparing codes', async () => {
  scan(generatePairSecret());
  await assert.rejects(connectReceiver({ qr: false }));
  assert.equal(channel.readyState, 'closed');
  assert.match(byId('status').textContent, /did not prove/);
});

test('drop qr: the device showing the code still checks a typed-code device by eye', async () => {
  byId('create-code').emit('click');
  const receiver = await connectReceiver({ qr: false });
  assert.ok(incoming.button('codes match'));
  assert.doesNotMatch(incoming.textContent, /VERIFIED/);
  incoming.button('cancel').emit('click');
  await nothingSent(receiver);
});

test('drop signaling: early ICE candidates are buffered until remote description is set', async () => {
  byId('create-code').emit('click');
  socket.emit('message', { data: JSON.stringify({
    type: 'welcome', self: { id: 'me', name: 'red-fox', device: 'mac' }, peers: [{ id: 'other', name: 'blue-owl', device: 'iphone' }],
  }) });
  byId('file-input').files = [new File(['abc'], 'a.txt')];
  byId('file-input').emit('change');
  await until(() => socket.sent.some(m => JSON.parse(m).kind === 'offer'), 'offer signal');

  // An ICE candidate arrives before the answer (and another while setRemoteDescription is still pending).
  let releaseSrd;
  peerConn.onSetRemote = () => new Promise(r => { releaseSrd = r; });
  const c1 = { candidate: 'candidate:1 1 udp 1677729535 198.51.100.2 50000 typ srflx', sdpMid: '0', sdpMLineIndex: 0 };
  const c2 = { candidate: 'candidate:2 1 udp 1677729535 198.51.100.2 50001 typ srflx', sdpMid: '0', sdpMLineIndex: 0 };
  socket.emit('message', { data: JSON.stringify({ type: 'signal', from: 'other', kind: 'ice', data: c1 }) });
  socket.emit('message', { data: JSON.stringify({ type: 'signal', from: 'other', kind: 'answer', data: { type: 'answer', sdp: 'v=0' } }) });
  socket.emit('message', { data: JSON.stringify({ type: 'signal', from: 'other', kind: 'ice', data: c2 }) });
  await until(() => typeof releaseSrd === 'function', 'setRemoteDescription started');
  releaseSrd();
  await until(() => peerConn.addedIce.length === 2, 'both buffered ICE candidates applied');
  assert.deepEqual(peerConn.addedIce, [c1, c2]);

  // Clean up active transfer for subsequent tests.
  peerConn.iceConnectionState = 'failed';
  peerConn.emit('iceconnectionstatechange');
  assert.match(byId('status').textContent, /error:/);
});

test('drop signaling: offer is always sent before local ICE candidates gathered during setLocalDescription', async () => {
  const OrigPC = globalThis.RTCPeerConnection;
  globalThis.RTCPeerConnection = class extends OrigPC {
    async setLocalDescription(d) {
      await super.setLocalDescription(d);
      const cand = { candidate: 'candidate:early 1 udp 1 198.51.100.1 1234 typ srflx', toJSON() { return { candidate: this.candidate }; } };
      this.emit('icecandidate', { candidate: cand });
    }
  };
  try {
    byId('create-code').emit('click');
    socket.emit('message', { data: JSON.stringify({
      type: 'welcome', self: { id: 'me', name: 'red-fox', device: 'mac' }, peers: [{ id: 'other', name: 'blue-owl', device: 'iphone' }],
    }) });
    byId('file-input').files = [new File(['abc'], 'a.txt')];
    byId('file-input').emit('change');
    await until(() => socket.sent.filter(m => JSON.parse(m).type === 'signal').length >= 2, 'offer and ice signals');
    const kinds = socket.sent.map(m => JSON.parse(m)).filter(m => m.type === 'signal').map(m => m.kind);
    assert.deepEqual(kinds.slice(0, 2), ['offer', 'ice']);
    peerConn.iceConnectionState = 'failed';
    peerConn.emit('iceconnectionstatechange');
  } finally {
    globalThis.RTCPeerConnection = OrigPC;
  }
});

test('drop signaling: a failed answer does not leave the UI stuck on connecting', async () => {
  byId('create-code').emit('click');
  socket.emit('message', { data: JSON.stringify({
    type: 'welcome', self: { id: 'me', name: 'red-fox', device: 'mac' }, peers: [{ id: 'other', name: 'blue-owl', device: 'iphone' }],
  }) });
  byId('file-input').files = [new File(['abc'], 'a.txt')];
  byId('file-input').emit('change');
  await until(() => socket.sent.some(m => JSON.parse(m).kind === 'offer'), 'offer signal');
  peerConn.onSetRemote = async () => { throw new Error('invalid SDP'); };
  socket.emit('message', { data: JSON.stringify({ type: 'signal', from: 'other', kind: 'answer', data: { type: 'answer', sdp: 'bad' } }) });
  await until(() => byId('status').textContent.startsWith('error:'), 'error status shown');
});

test('drop signaling: receiver queues ICE arriving right behind offer while keygen and SDP setup run', async () => {
  byId('create-code').emit('click');
  socket.emit('message', { data: JSON.stringify({
    type: 'welcome', self: { id: 'me', name: 'red-fox', device: 'mac' }, peers: [{ id: 'other', name: 'blue-owl', device: 'iphone' }],
  }) });
  const c1 = { candidate: 'candidate:rx1 1 udp 1677729535 198.51.100.3 51000 typ srflx', sdpMid: '0', sdpMLineIndex: 0 };
  socket.emit('message', { data: JSON.stringify({ type: 'signal', from: 'other', kind: 'offer', data: { type: 'offer', sdp: 'v=0' } }) });
  socket.emit('message', { data: JSON.stringify({ type: 'signal', from: 'other', kind: 'ice', data: c1 }) });
  await until(() => peerConn.addedIce.length === 1, 'receiver applied ICE candidate');
  assert.deepEqual(peerConn.addedIce, [c1]);
  assert.ok(socket.sent.some(m => JSON.parse(m).kind === 'answer'));
  peerConn.iceConnectionState = 'failed';
  peerConn.emit('iceconnectionstatechange');
});

test('drop: an offer that arrives while a send is starting does not start a second transfer', async () => {
  byId('create-code').emit('click');
  socket.emit('message', { data: JSON.stringify({
    type: 'welcome', self: { id: 'me', name: 'red-fox', device: 'mac' }, peers: [{ id: 'other', name: 'blue-owl', device: 'iphone' }],
  }) });
  const opened = [];
  const OrigPC = globalThis.RTCPeerConnection;
  globalThis.RTCPeerConnection = class extends OrigPC { constructor() { super(); opened.push(this); } };
  try {
    byId('file-input').files = [new File(['abc'], 'a.txt')];
    byId('file-input').emit('change');
    socket.emit('message', { data: JSON.stringify({ type: 'signal', from: 'other', kind: 'offer', data: { type: 'offer', sdp: 'v=0' } }) });
    await until(() => socket.sent.some(m => ['offer', 'answer'].includes(JSON.parse(m).kind)), 'one side to start');
    await new Promise(r => setTimeout(r, 50));
    assert.equal(opened.length, 1);
    peerConn.iceConnectionState = 'failed';
    peerConn.emit('iceconnectionstatechange');
  } finally {
    globalThis.RTCPeerConnection = OrigPC;
  }
});

test('drop: a file that waited for a device is offered once, not to every device picked later', async () => {
  const peers = [{ id: 'a', name: 'red-elk', device: 'mac' }, { id: 'b', name: 'blue-elk', device: 'mac' }];
  location.hash = '';
  modeRadio.emit('change');
  socket.emit('message', { data: JSON.stringify({ type: 'welcome', self: { id: 'me', name: 'red-fox', device: 'mac' }, peers }) });
  byId('file-input').files = [new File(['abc'], 'a.txt')];
  byId('file-input').emit('change');
  const offers = () => socket.sent.map(m => JSON.parse(m)).filter(m => m.kind === 'offer').map(m => m.to);
  assert.deepEqual(offers(), []);
  byId('peer-list').button('red-elk').emit('click');
  await until(() => offers().length === 1, 'the offer');
  peerConn.iceConnectionState = 'failed';
  peerConn.emit('iceconnectionstatechange');
  byId('peer-list').button('blue-elk').emit('click');
  await new Promise(r => setTimeout(r, 50));
  assert.deepEqual(offers(), ['a']);
});

// ── Files of any size ──────────────────────────────────────────────────────

const chunksSent = async receiver => (await receiver.read()).filter(f => f.kind === FRAME.CHUNK).length;

async function startBigSend(file) {
  const receiver = await connectReceiver({ file });
  incoming.button('codes match').emit('click');
  await until(() => frames().length === 1, 'file details');
  return receiver;
}

test('drop: the sender never goes past the space the receiver granted', async () => {
  const receiver = await startBigSend(new File([new Uint8Array(CHUNK_SIZE * 10)], 'big.bin'));
  await receiver.send(FRAME.ACCEPT, { upTo: CHUNK_SIZE * 3 });
  await until(() => frames().length === 4, 'three chunks');
  await new Promise(r => setTimeout(r, 50));
  assert.equal(await chunksSent(receiver), 3);
  await receiver.send(FRAME.CREDIT, { upTo: CHUNK_SIZE * 10 });
  await until(() => frames().length === 12, 'the rest and the end marker');

  const done = (await receiver.read()).at(-1);
  const expected = toHex(await chainHash(new Uint8Array(32), new Uint8Array(CHUNK_SIZE * 10)));
  assert.deepEqual(JSON.parse(done.text), { chain: expected, bytes: CHUNK_SIZE * 10 });
  await receiver.send(FRAME.ACK, { ok: true, chain: expected });
  await until(() => byId('status').textContent === 'file sent and verified', 'success');
});

test('drop: a cancel or an early success claim is handled while the file is still going out', async () => {
  for (const [kind, body, status] of [
    [FRAME.CANCEL, { reason: 'storage' }, /out of space/],
    [FRAME.CANCEL, { reason: '<b>x</b>' }, /^transfer cancelled by the other device$/],
    [FRAME.ACK, { ok: true, chain: null }, /integrity mismatch/],
    [FRAME.CREDIT, { upTo: 1 }, /unexpected reply/],
    [FRAME.CREDIT, { upTo: 1e300 }, /unexpected reply/],
  ]) {
    const receiver = await startBigSend(new File([new Uint8Array(CHUNK_SIZE * 10)], 'big.bin'));
    await receiver.send(FRAME.ACCEPT, { upTo: CHUNK_SIZE });
    await until(() => frames().length === 2, 'one chunk');
    await receiver.send(kind, body);
    await until(() => channel.readyState === 'closed', 'the sender to stop');
    assert.match(byId('status').textContent, status);
    assert.equal(await chunksSent(receiver), 1);
  }
});

test('drop: a file that changes while it is being sent stops the transfer', async () => {
  const file = new File([new Uint8Array(CHUNK_SIZE)], 'log.txt');
  file.slice = () => ({ arrayBuffer: async () => new ArrayBuffer(10) });
  const receiver = await startBigSend(file);
  await receiver.send(FRAME.ACCEPT);
  await until(() => channel.readyState === 'closed', 'the sender to stop');
  assert.match(byId('status').textContent, /changed or could not be read/);
  assert.equal(await chunksSent(receiver), 0);
});

test('drop: losing the server does not stop a transfer that is already connected', async () => {
  const receiver = await startBigSend(new File([new Uint8Array(CHUNK_SIZE * 2)], 'big.bin'));
  await receiver.send(FRAME.ACCEPT, { upTo: CHUNK_SIZE });
  await until(() => frames().length === 2, 'one chunk');
  socket.emit('message', { data: JSON.stringify({ type: 'peer-left', id: 'other' }) });
  assert.equal(channel.readyState, 'open');
  await receiver.send(FRAME.CREDIT, { upTo: CHUNK_SIZE * 2 });
  await until(() => frames().length === 4, 'the rest');
  await receiver.send(FRAME.CANCEL, {});
  await until(() => channel.readyState === 'closed', 'the end');
});

test('drop: a device with another version of the page is told to refresh', async () => {
  await assert.rejects(connectReceiver({ v: 2 }));
  assert.match(byId('status').textContent, /refresh both/);
  assert.equal(channel.readyState, 'closed');
});

/** Offer this page a file, as another device would. Returns the sending side after the details are shown. */
async function offerFile(size, name = 'in.bin') {
  modeRadio.emit('change');
  socket.emit('message', { data: JSON.stringify({
    type: 'welcome', self: { id: 'me', name: 'red-fox', device: 'mac' }, peers: [{ id: 'other', name: 'blue-owl', device: 'linux' }],
  }) });
  const before = peerConn;
  socket.emit('message', { data: JSON.stringify({ type: 'signal', from: 'other', kind: 'offer', data: { type: 'offer', sdp: 'v=0' } }) });
  await until(() => peerConn !== before && socket.sent.some(m => JSON.parse(m).kind === 'answer'), 'the answer');
  const dc = channel = Object.assign(new Emitter(), { readyState: 'open', bufferedAmount: 0, sent: [], send(d) { this.sent.push(d); }, close() { this.readyState = 'closed'; } });
  peerConn.emit('datachannel', { channel: dc });
  const kp = await generateKeyPair();
  dc.emit('message', { data: JSON.stringify({ type: 'ecdh-commit', hash: await commitPublicKey(kp.pubRaw), qr: false, v: PROTOCOL_VERSION }) });
  const reply = JSON.parse(await until(() => dc.sent[0], 'the public key'));
  dc.emit('message', { data: JSON.stringify({ type: 'ecdh-reveal', pub: bytesToBase64(kp.pubRaw) }) });
  const session = await deriveSession(kp.privateKey, kp.pubRaw, base64ToBytes(reply.pub), 'send');
  await until(() => incoming.textContent.includes(session.sas), 'the verification code');
  const prefix = randomPrefix();
  let seq = 0;
  const sender = {
    dc,
    raw: async (kind, payload) => dc.emit('message', { data: await encryptFrame(session.sendKey, prefix, seq++, kind, payload) }),
    send: (kind, body) => sender.raw(kind, new TextEncoder().encode(JSON.stringify(body))),
    replies: () => Promise.all(dc.sent.filter(d => typeof d !== 'string').map(async (f, i) => {
      const { kind, payload } = await decryptFrame(session.recvKey, f, i);
      return { kind, body: JSON.parse(new TextDecoder().decode(payload)) };
    })),
  };
  await sender.send(FRAME.META, { name, size, mime: 'text/html' });
  return sender;
}

async function acceptFile(size) {
  const sender = await offerFile(size);
  (await until(() => incoming.button('accept'), 'the accept button')).emit('click');
  await until(() => frames().length === 1, 'the go-ahead');
  return sender;
}

const refused = async (sender, reason) => {
  await until(() => sender.dc.readyState === 'closed', 'the receiver to hang up');
  assert.match(byId('status').textContent, reason);
  assert.ok(incoming.open, 'the popup says what happened');
  assert.doesNotMatch(incoming.textContent, /save file/, 'nothing is offered to save');
  incoming.button('close').emit('click');
  assert.equal(incoming.open, false);
};

test('drop: a received file is released once, as a plain download, after its fingerprint matches', async () => {
  const blobs = [];
  const { createObjectURL } = URL;
  URL.createObjectURL = blob => { blobs.push(blob); return 'blob:x'; };
  FakeNode.prototype.click = () => { throw new Error('saved without a tap'); };
  try {
    const data = new Uint8Array(CHUNK_SIZE + 5).fill(7);
    const sender = await acceptFile(data.length);
    await sender.raw(FRAME.CHUNK, data.subarray(0, CHUNK_SIZE));
    await sender.raw(FRAME.CHUNK, data.subarray(CHUNK_SIZE));
    const done = { chain: toHex(await chainHash(new Uint8Array(32), data)), bytes: data.length };
    await sender.send(FRAME.DONE, done);
    await sender.send(FRAME.DONE, done);
    await until(() => byId('status').textContent === 'file received and verified', 'the file');
    assert.equal(blobs.length, 1);
    assert.equal(blobs[0].type, 'application/octet-stream');
    assert.deepEqual(new Uint8Array(await blobs[0].arrayBuffer()), data);
    const replies = await sender.replies();
    assert.deepEqual(replies.map(r => r.kind), [FRAME.ACCEPT, FRAME.CREDIT, FRAME.ACK]);
    assert.equal(replies[0].body.upTo, WINDOW_SIZE);
    await until(() => sender.dc.readyState === 'closed', 'the end');

    // Until it is saved, neither leaving the page nor another sender can take it away.
    const offer = () => socket.emit('message', { data: JSON.stringify({ type: 'signal', from: 'other', kind: 'offer', data: { type: 'offer', sdp: 'v=0' } }) });
    pageEvents.pagehide({});
    assert.match(incoming.textContent, /file ready to save/);
    let blocked = false;
    pageEvents.beforeunload({ preventDefault() { blocked = true; } });
    assert.ok(blocked);
    pageEvents.pageshow({ persisted: true });
    offer();
    await until(() => socket.sent.some(m => JSON.parse(m).data?.reason === 'busy'), 'the busy reply');
    incoming.find(n => n.tagName === 'a').emit('click');
    assert.ok(incoming.button('done'));
    incoming.button('done').emit('click');
    assert.equal(incoming.open, false);
  } finally {
    URL.createObjectURL = createObjectURL;
  }
});

test('drop: a sender that breaks the size, the order or the fingerprint gets nothing saved', async () => {
  const chunk = new Uint8Array(CHUNK_SIZE);
  let sender = await offerFile(CHUNK_SIZE);
  await sender.raw(FRAME.CHUNK, chunk);
  await refused(sender, /before consent/);

  sender = await acceptFile(CHUNK_SIZE);
  await sender.raw(FRAME.CHUNK, chunk);
  await sender.raw(FRAME.CHUNK, chunk);
  await refused(sender, /declared file size/);

  sender = await acceptFile(CHUNK_SIZE * 2);
  await sender.raw(FRAME.CHUNK, chunk.subarray(0, 1)); // tiny chunks would cost far more memory than they carry
  await refused(sender, /declared file size/);

  sender = await acceptFile(CHUNK_SIZE * 2);
  await sender.raw(FRAME.CHUNK, chunk);
  await sender.send(FRAME.DONE, { chain: '0'.repeat(64), bytes: CHUNK_SIZE * 2 });
  await refused(sender, /incomplete/);

  sender = await acceptFile(CHUNK_SIZE);
  await sender.raw(FRAME.CHUNK, chunk);
  await sender.send(FRAME.DONE, { chain: '0'.repeat(64), bytes: CHUNK_SIZE });
  await refused(sender, /integrity check failed/);

  const huge = await offerFile(2 ** 53);
  await refused(huge, /invalid file size/);
});

test('drop: a flood that ignores the granted space, or one huge message, ends the transfer', async () => {
  let sender = await acceptFile(WINDOW_SIZE * 4);
  for (let i = 0; i <= MAX_PENDING_FRAMES; i++) sender.dc.emit('message', { data: new ArrayBuffer(CHUNK_SIZE) });
  await refused(sender, /too much data/);
  sender = await acceptFile(WINDOW_SIZE * 4);
  sender.dc.emit('message', { data: new ArrayBuffer(CHUNK_SIZE * 4) });
  await refused(sender, /too much data/);
});

test('drop: a large file goes where the user chose, and a full disk or a cancel leaves nothing behind', async () => {
  const size = 2 ** 40; // 1 TB
  const log = [];
  let failWrites = false;
  const handle = {
    name: 'in.bin',
    createWritable: async () => ({
      write: async () => { if (failWrites) throw new DOMException('full', 'QuotaExceededError'); log.push('write'); },
      abort: async () => { log.push('abort'); },
      close: async () => { log.push('close'); },
    }),
    getFile: async () => ({ size: 0 }),
    remove: async () => { log.push('remove'); },
  };
  let answer = async () => { throw new DOMException('closed', 'AbortError'); };
  globalThis.showSaveFilePicker = () => answer();
  try {
    let sender = await offerFile(size);
    const button = await until(() => incoming.button('choose where'), 'the accept button');
    assert.match(incoming.textContent, /1\.0 TB/);
    button.emit('click');
    await until(() => /choose where to save the file/.test(incoming.textContent), 'the reminder');
    assert.equal(frames().length, 0, 'closing the dialog accepts nothing');
    answer = async () => handle;
    button.emit('click');
    await until(() => frames().length === 1, 'the go-ahead');
    await sender.send(FRAME.CANCEL, {});
    await until(() => log.length === 2, 'the clean up');
    assert.deepEqual(log, ['abort', 'remove']);

    log.length = 0;
    failWrites = true;
    sender = await offerFile(size);
    (await until(() => incoming.button('choose where'), 'the accept button')).emit('click');
    await until(() => frames().length === 1, 'the go-ahead');
    for (let i = 0; i < 64; i++) await sender.raw(FRAME.CHUNK, new Uint8Array(CHUNK_SIZE));
    await refused(sender, /out of space/);
    assert.deepEqual((await sender.replies()).at(-1), { kind: FRAME.CANCEL, body: { reason: 'storage' } });
    assert.deepEqual(log, ['abort', 'remove']);
  } finally {
    delete globalThis.showSaveFilePicker;
  }
});

test('drop: a browser with nowhere to put a large file says so and cannot accept it', async () => {
  const sender = await offerFile(2 ** 40);
  await until(() => incoming.button('decline') && /only save files up to/.test(incoming.textContent), 'the explanation');
  assert.equal(incoming.button('accept'), undefined);
  incoming.button('decline').emit('click');
  await until(() => sender.dc.readyState === 'closed', 'the end');
});

test('drop: both sides show the code, who is sending and who is receiving in the popup', async () => {
  const code = () => incoming.find(n => n.className === 'verify-code')?.textContent;
  const receiver = await connectReceiver();
  assert.ok(incoming.open);
  const first = code();
  assert.match(incoming.textContent, /from red-fox, this device to blue-owl \(linux\) file layoffs\.txt/);
  incoming.button('codes match').emit('click');
  await until(() => frames().length === 1, 'file details');
  assert.match(incoming.textContent, /sending file/);
  assert.equal(code(), first, 'the code stays while the file is sent');
  await receiver.send(FRAME.DECLINE, {});
  await until(() => /declined the file/.test(incoming.textContent), 'the answer');
  incoming.button('close').emit('click');
  assert.equal(incoming.open, false);

  const sender = await acceptFile(CHUNK_SIZE);
  assert.match(incoming.textContent, /receiving file/);
  assert.match(code(), /[0-9A-Z]{4}-[0-9A-Z]{4}/);
  assert.match(incoming.textContent, /from blue-owl \(linux\) to red-fox, this device/);
  await sender.send(FRAME.CANCEL, {});
  await until(() => incoming.button('close'), 'the end');
  incoming.button('close').emit('click');
});

test('drop: iphone browsers other than safari save through the share sheet, and a closed sheet loses nothing', async () => {
  const shared = [];
  let answer = async () => { throw new DOMException('closed', 'AbortError'); };
  const phone = { userAgent: 'Mozilla/5.0 (iPhone; CPU iPhone OS 26_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) FxiOS/147.0 Mobile/15E148 Safari/604.1', canShare: () => true, share: data => { shared.push(data); return answer(); } };
  const real = Object.getOwnPropertyDescriptor(globalThis, 'navigator');
  Object.defineProperty(globalThis, 'navigator', { configurable: true, value: phone });
  try {
    const big = await offerFile(2 ** 30);
    await until(() => /open this page in safari/.test(incoming.textContent), 'the size warning');
    assert.equal(incoming.button('accept'), undefined);
    incoming.button('decline').emit('click');
    await until(() => big.dc.readyState === 'closed', 'the end');

    const data = new Uint8Array(CHUNK_SIZE).fill(3);
    const sender = await acceptFile(data.length);
    await sender.raw(FRAME.CHUNK, data);
    await sender.send(FRAME.DONE, { chain: toHex(await chainHash(new Uint8Array(32), data)), bytes: data.length });
    const save = await until(() => incoming.button('save file'), 'the save button');
    assert.equal(shared.length, 0, 'nothing happens without a tap');
    save.emit('click');
    await until(() => /not saved yet/.test(incoming.textContent), 'the reminder');
    assert.ok(incoming.button('delete'), 'still counts as unsaved');
    answer = async () => {};
    save.emit('click');
    await until(() => incoming.button('done'), 'the save');
    assert.equal(shared[1].files[0].name, 'in.bin');
    assert.deepEqual(new Uint8Array(await shared[1].files[0].arrayBuffer()), data);
    incoming.button('done').emit('click');
    assert.equal(incoming.open, false);
  } finally {
    Object.defineProperty(globalThis, 'navigator', real);
  }
});
