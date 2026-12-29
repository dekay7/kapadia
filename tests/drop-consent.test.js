// Runs the real sending page against a scripted receiver, using just enough fake browser
// to drive it. Guards the rule that nothing leaves before the sender confirms the code.
import assert from 'node:assert/strict';
import test from 'node:test';

import {
  base64ToBytes, bytesToBase64, decryptFrame, deriveSession, encryptFrame, generateKeyPair, randomPrefix,
} from '../public/js/tools/drop/crypto.js';
import { FRAME } from '../public/js/tools/drop/proto.js';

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

Object.assign(globalThis, {
  Node: FakeNode,
  document: {
    getElementById: byId,
    createElement: tagName => Object.assign(new FakeNode(), { tagName }),
    querySelectorAll: () => [],
  },
  location: { hash: '', protocol: 'https:', host: 'kapadia.org' },
  addEventListener() {},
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
async function connectReceiver() {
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
  channel.emit('message', { data: JSON.stringify({ type: 'ecdh-pub', pub: bytesToBase64(kp.pubRaw) }) });
  const reveal = await until(() => channel.sent[1], 'key reveal');
  const session = await deriveSession(kp.privateKey, kp.pubRaw, base64ToBytes(JSON.parse(reveal).pub), 'recv');
  await until(() => out.textContent.includes(session.sas), 'the verification code');
  const prefix = randomPrefix();
  let sendSeq = 0;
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
