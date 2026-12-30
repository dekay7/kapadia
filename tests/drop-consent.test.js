// Runs the real sending page against a scripted receiver, using just enough fake browser
// to drive it. Guards the rule that nothing leaves before the sender confirms the code.
import assert from 'node:assert/strict';
import test from 'node:test';

import {
  base64ToBytes, bytesToBase64, decryptFrame, deriveSession, encryptFrame, generateKeyPair, makePairProof, randomPrefix,
} from '../public/js/tools/drop/crypto.js';
import { FRAME, generatePairSecret, pairLink } from '../public/js/tools/drop/proto.js';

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
  addEventListener(type, fn) { if (type === 'hashchange') openHash = fn; },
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

const out = byId('out');
const frames = () => channel.sent.filter(d => typeof d !== 'string');

/** Pick a file with one other device present, then complete the key exchange as that device. */
async function connectReceiver({ qr, proof } = {}) {
  channel = null;
  socket.emit('message', { data: JSON.stringify({
    type: 'welcome', self: { id: 'me', name: 'red-fox', device: 'mac' }, peers: [{ id: 'other', name: 'blue-owl', device: 'linux' }],
  }) });
  byId('file-input').files = [new File(['TOP SECRET'], 'layoffs.txt')];
  byId('file-input').emit('change');
  await until(() => channel?.listeners.message, 'data channel');
  channel.emit('open');
  await until(() => channel.sent.length === 1, 'commitment');
  const kp = await generateKeyPair();
  channel.emit('message', { data: JSON.stringify({ type: 'ecdh-pub', pub: bytesToBase64(kp.pubRaw), qr }) });
  const reveal = await until(() => channel.sent[1], 'key reveal');
  const session = await deriveSession(kp.privateKey, kp.pubRaw, base64ToBytes(JSON.parse(reveal).pub), 'recv');
  const prefix = randomPrefix();
  let sendSeq = 0;
  if (proof) {
    const payload = await proof(session.transcriptHash);
    channel.emit('message', { data: await encryptFrame(session.sendKey, prefix, sendSeq++, FRAME.PROOF, payload) });
  } else {
    await until(() => out.textContent.includes(session.sas), 'the verification code');
  }
  return {
    send: async kind => channel.emit('message', { data: await encryptFrame(session.sendKey, prefix, sendSeq++, kind, new TextEncoder().encode('{"ok":true}')) }),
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
  out.button('cancel').emit('click');
  await until(() => channel.readyState === 'closed', 'the channel to close');
  assert.ok((await receiver.read()).every(f => f.kind === FRAME.CANCEL));
});

test('drop: the file is sent once, after the sender confirms and the receiver accepts', async () => {
  const receiver = await connectReceiver();
  out.button('codes match').emit('click');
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
  const send = await until(() => out.button('send'), 'the send button');
  assert.match(out.textContent, /VERIFIED/);
  assert.equal(out.button('codes match'), undefined);
  assert.deepEqual((await receiver.read()).map(f => f.kind), [FRAME.PROOF], 'still waits for the sender');
  send.emit('click');
  await until(() => frames().length === 2, 'file details');
  assert.equal((await receiver.read())[1].kind, FRAME.META);
  out.button('cancel').emit('click');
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
  assert.ok(out.button('codes match'));
  assert.doesNotMatch(out.textContent, /VERIFIED/);
  out.button('cancel').emit('click');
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
