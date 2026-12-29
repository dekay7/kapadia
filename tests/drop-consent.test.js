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
let socket;
let channel;
let openHash;

Object.assign(globalThis, {
  Node: FakeNode,
  document: {
    getElementById: byId,
    createElement: tagName => Object.assign(new FakeNode(), { tagName }),
    createElementNS: (ns, tagName) => Object.assign(new FakeNode(), { tagName }),
    querySelectorAll: () => [],
  },
  location: { hash: '', pathname: '/drop/', protocol: 'https:', host: 'kapadia.org', origin: 'https://kapadia.org' },
  history: { replaceState(state, title, url) { if (!url.includes('#')) location.hash = ''; } },
  addEventListener(type, fn) { if (type === 'hashchange') openHash = fn; },
  WebSocket: class extends Emitter {
    static OPEN = 1;
    readyState = 1;
    constructor() { super(); socket = this; }
    send() {}
    close() {}
  },
  RTCPeerConnection: class extends Emitter {
    createDataChannel() {
      channel = Object.assign(new Emitter(), { readyState: 'open', bufferedAmount: 0, sent: [], send(d) { this.sent.push(d); }, close() { this.readyState = 'closed'; } });
      return channel;
    }
    async createOffer() { return { type: 'offer', sdp: 'v=0' }; }
    async setLocalDescription(d) { this.localDescription = { ...d, toJSON: () => d }; }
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
