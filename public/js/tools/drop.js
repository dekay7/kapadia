// Browser WebRTC P2P file drop with ephemeral ECDH P-256 (commit-before-reveal)
// and directional AES-256-GCM encryption. Files stream directly between devices;
// kapadia.org only relays signaling.

import { $, el, kv, onArg, onFiles, tag } from '../lib.js';
import {
  base64ToBytes,
  bytesToBase64,
  chainHash,
  commitPublicKey,
  decryptFrame,
  deriveSession,
  encryptFrame,
  extractDtlsFingerprint,
  generateKeyPair,
  makePairProof,
  randomPrefix,
  toHex,
  verifyCommitment,
  verifyPairProof,
} from './drop/crypto.js';
import { qrSvg } from './drop/qr.js';
import {
  barParts,
  BLOCK_SIZE,
  CHUNK_SIZE,
  CONFIRM_TIMEOUT_MS,
  createSerialQueue,
  detectDevice,
  formatBytes,
  formatPairingCode,
  formatRate,
  FRAME,
  generatePairingCode,
  generatePairSecret,
  HANDSHAKE_TIMEOUT_MS,
  HEARTBEAT_MS,
  HIGH_WATER_MARK,
  ICE_SERVERS,
  MAX_FRAME_BYTES,
  MAX_PENDING_FRAMES,
  MEMORY_LIMIT,
  needsShareSheet,
  pairLink,
  parsePairFragment,
  parsePairingCode,
  PROTOCOL_VERSION,
  sanitizeFilename,
  STALL_TIMEOUT_MS,
  WINDOW_SIZE,
  wsUrlFor,
} from './drop/proto.js';
import { chooseStore, memoryStore, pickerStore, privateStore, recoverPrivateFile } from './drop/store.js';

export {
  barParts,
  CHUNK_SIZE,
  createSerialQueue,
  detectDevice,
  formatBytes,
  formatPairingCode,
  formatRate,
  FRAME,
  generatePairingCode,
  parsePairingCode,
  sanitizeFilename,
  wsUrlFor,
};

const encoder = new TextEncoder();
const decoder = new TextDecoder();

function waitForBufferDrain(dc) {
  return new Promise((resolve, reject) => {
    if (dc.readyState !== 'open') { reject(new Error('connection closed')); return; }
    if (dc.bufferedAmount <= HIGH_WATER_MARK / 2) { resolve(); return; }
    const onLow = () => { cleanup(); resolve(); };
    const onClose = () => { cleanup(); reject(new Error('connection closed')); };
    const cleanup = () => {
      dc.removeEventListener('bufferedamountlow', onLow);
      dc.removeEventListener('close', onClose);
    };
    dc.bufferedAmountLowThreshold = HIGH_WATER_MARK / 2;
    dc.addEventListener('bufferedamountlow', onLow);
    dc.addEventListener('close', onClose);
  });
}

const ARM_DELAY_MS = 600;
const json = value => encoder.encode(JSON.stringify(value));

/** Encrypt and send one frame. Frames leave in number order even when a cancel overlaps a chunk. */
function sendFrame(t, kind, payload) {
  const job = t.outbox.then(async () => {
    const frame = await encryptFrame(t.sendKey, t.prefix, t.sendSeq++, kind, payload);
    if (t.dc.readyState !== 'open') throw new Error('connection closed');
    t.dc.send(frame);
  });
  t.outbox = job.catch(() => {});
  return job;
}

/** Fields both roles need to send frames and notice a dead connection. */
const linkState = () => ({ outbox: Promise.resolve(), sendSeq: 0, recvSeq: 0, movedAt: 0, watch: null, wakeSender: null });

class PeerError extends Error {
  constructor(message, reason) { super(message); this.reason = reason; }
}

function checkVersion(msg) {
  if (msg.v !== PROTOCOL_VERSION) throw new PeerError('the two devices have different versions of this page. refresh both and try again', 'version');
}

// Shown when the other device ends the transfer. Its text is never displayed, only these.
const REASONS = {
  busy: 'that device is still busy with another file',
  declined: 'the other device declined the file',
  'sender cancelled': 'the sender cancelled the transfer',
  'receiver cancelled': 'the other device cancelled the transfer',
  storage: 'the other device could not save the file. it may be out of space',
  source: 'the other device could not read the file',
  stalled: 'the transfer stopped moving',
  version: 'the two devices have different versions of this page. refresh both and try again',
};
const reasonText = (reason, fallback) => (typeof reason === 'string' && Object.hasOwn(REASONS, reason) ? REASONS[reason] : fallback);

function dtlsFingerprintsOf(pc) {
  return [
    extractDtlsFingerprint(pc?.localDescription?.sdp),
    extractDtlsFingerprint(pc?.remoteDescription?.sdp),
  ].filter(Boolean);
}

/**
 * Whether this transfer must be proven with the QR secret. A device that scanned a code never
 * settles for less. The one showing it also accepts a typed code, checked by eye as before.
 */
function needsProof(pair, peerHasSecret) {
  if (!pair) return false;
  if (peerHasSecret === true) return true;
  if (pair.scanned) throw new Error('the other device did not prove it showed the qr code. scan it again');
  return false;
}

async function checkProof(t, frame) {
  const peerRole = t.role === 'send' ? 'recv' : 'send';
  if (frame.kind !== FRAME.PROOF || !(await verifyPairProof(t.pair.secret, peerRole, t.transcriptHash, frame.payload))) {
    throw new Error('the qr code check failed (possible tampering)');
  }
  t.verified = true;
}

async function sendProof(t) {
  await sendFrame(t, FRAME.PROOF, await makePairProof(t.pair.secret, t.role, t.transcriptHash));
}

function initPage() {
  const selfInfo = $('self-info');
  const lanPanel = $('lan-panel');
  const codePanel = $('code-panel');
  const peerList = $('peer-list');
  const lanHint = $('lan-hint');
  const createCodeBtn = $('create-code');
  const myCodeBox = $('my-code-box');
  const myCodeBtn = $('my-code');
  const qrBox = $('qr');
  const joinForm = $('join-form');
  const codeInput = $('code-input');
  const codePeerEl = $('code-peer');
  const dropZone = $('drop-zone');
  const statusEl = $('status');
  const popupEl = $('incoming');
  const popupTitle = $('incoming-title');
  const popupBody = $('incoming-body');
  const modeRadios = [...document.querySelectorAll('input[name="drop-mode"]')];

  const device = detectDevice(navigator.userAgent);

  const SVG_NS = 'http://www.w3.org/2000/svg';
  const DEVICE_ICONS = {
    phone: [
      ['rect', { x: '6', y: '2', width: '12', height: '20', rx: '2' }],
      ['line', { x1: '12', y1: '18', x2: '12.01', y2: '18' }],
    ],
    tablet: [
      ['rect', { x: '4', y: '2', width: '16', height: '20', rx: '2' }],
      ['line', { x1: '12', y1: '18', x2: '12.01', y2: '18' }],
    ],
    laptop: [
      ['rect', { x: '3', y: '4', width: '18', height: '12', rx: '2' }],
      ['path', { d: 'M2 20h20' }],
    ],
    browser: [
      ['rect', { x: '3', y: '4', width: '18', height: '16', rx: '2' }],
      ['line', { x1: '3', y1: '9', x2: '21', y2: '9' }],
    ],
  };

  function deviceKind(dev) {
    const s = String(dev || '').toLowerCase();
    if (s === 'iphone' || s === 'android') return 'phone';
    if (s === 'ipad') return 'tablet';
    if (s === 'mac' || s === 'windows' || s === 'linux') return 'laptop';
    return 'browser';
  }

  function deviceIconSvg(dev) {
    const svg = document.createElementNS(SVG_NS, 'svg');
    svg.setAttribute('viewBox', '0 0 24 24');
    svg.setAttribute('aria-hidden', 'true');
    for (const [name, attrs] of DEVICE_ICONS[deviceKind(dev)]) {
      const node = document.createElementNS(SVG_NS, name);
      for (const [k, v] of Object.entries(attrs)) node.setAttribute(k, v);
      svg.append(node);
    }
    return svg;
  }

  const selfIconEl = $('self-icon');
  if (selfIconEl) selfIconEl.replaceChildren(deviceIconSvg(device));
  let mode = 'lan';
  let activeCode = null;
  let pair = null; // { secret, scanned } when a QR code is shown or was scanned
  let ws = null;
  let pingTimer = null;
  let selfPeer = null;
  const peers = new Map(); // id -> { id, name, device }
  let selectedPeerId = null;
  let pendingFile = null;
  let activeTransfer = null;
  let activeBlobUrl = null;
  let savedStore = null; // private storage behind that file
  let wakeLock = null;
  let savedView = null; // [title, ...nodes] for a received file, until it is closed or replaced
  let unsaved = false; // that file is still waiting for its save button
  let popupOpen = false;
  let connectSeq = 0;

  function setStatus(msg, cls = 'dim') {
    statusEl.className = cls;
    statusEl.textContent = msg;
  }

  function popup(title, ...nodes) {
    popupTitle.textContent = title;
    popupBody.replaceChildren(...nodes.filter(Boolean));
    popupOpen = true;
    if (!popupEl.open) popupEl.showModal();
    popupTitle.focus(); // read out first, and a stray Enter or Space cannot press a button
  }

  /** Close the popup, or go back to a received file that is still there. */
  function closePopup() {
    if (savedView) { popup(...savedView); return; }
    popupOpen = false;
    popupBody.replaceChildren();
    if (popupEl.open) popupEl.close();
  }

  function button(label, onClick) {
    const btn = el('button', '', label);
    btn.type = 'button';
    btn.addEventListener('click', onClick);
    return btn;
  }

  /** A button that sends or accepts. The popup can open under a finger, so a stray tap must not press it. */
  function armedButton(label, onClick) {
    const btn = button(label, onClick);
    btn.disabled = true;
    setTimeout(() => { btn.disabled = false; }, ARM_DELAY_MS);
    return btn;
  }

  /** Say how a transfer ended, in the popup if that is where this person was looking. */
  function ended(t, msg, cls) {
    setStatus(msg, cls);
    if (t.asked) popup('transfer stopped', el('p', cls, msg), el('div', 'row', button('close', closePopup)));
  }

  /** Offer a received file. It is never saved without a tap: on phones that can replace this page. */
  function offerSave({ from, name, size, check, blob, store }) {
    unsaved = Boolean(blob);
    let saveBtn = null;
    const note = el('p', 'dim');
    note.setAttribute('role', 'status');
    const doneBtn = button(blob ? 'delete' : 'done', () => {
      revokeBlob();
      closePopup();
      setStatus('');
      sendPending();
    });
    const saved = () => {
      unsaved = false;
      doneBtn.textContent = 'done';
    };
    const files = blob ? [new File([blob], name, { type: blob.type })] : [];
    if (blob) savedStore = store;
    if (blob && needsShareSheet(navigator) && navigator.canShare?.({ files })) {
      note.textContent = 'press save file, then choose "save to files".';
      saveBtn = button('save file', async () => {
        saveBtn.disabled = doneBtn.disabled = true;
        note.textContent = 'preparing the file...';
        try {
          await navigator.share({ files });
          saved();
          note.textContent = 'check that the file is where you saved it, then press done.';
        } catch {
          note.textContent = 'the file was not saved yet. press save file to try again.';
        }
        saveBtn.disabled = doneBtn.disabled = false;
      });
    } else if (blob) {
      note.textContent = 'keep this page open until the save finishes, then press done.';
      activeBlobUrl = URL.createObjectURL(blob);
      saveBtn = el('a', 'button', 'save file');
      saveBtn.href = activeBlobUrl;
      saveBtn.download = name;
      saveBtn.addEventListener('click', saved);
    }
    savedView = [
      blob ? 'file ready to save' : 'file saved',
      kv([
        ['from', from],
        ['file', name],
        ['size', formatBytes(size)],
        ['integrity', el('span', '', tag('VERIFIED', 'ok'), ` check ${check.slice(0, 12)}...`)],
      ]),
      note,
      el('div', 'row', saveBtn, doneBtn),
    ];
    popup(...savedView);
  }

  function revokeBlob() {
    savedView = null;
    unsaved = false;
    if (activeBlobUrl) {
      URL.revokeObjectURL(activeBlobUrl);
      activeBlobUrl = null;
    }
    const old = savedStore;
    savedStore = null;
    return old?.discard();
  }

  /** A sleeping phone drops the connection, so keep the screen on while a file moves. */
  async function keepAwake() {
    if (!activeTransfer?.watch || wakeLock || document.visibilityState !== 'visible') return;
    try {
      const lock = await navigator.wakeLock.request('screen');
      if (!activeTransfer?.watch || wakeLock) { lock.release(); return; }
      wakeLock = lock;
      lock.addEventListener('release', () => { if (wakeLock === lock) wakeLock = null; });
    } catch { /* unsupported or low battery */ }
  }

  /** Give up on a transfer that stops moving. `waiting` says whether the other side is the one to wait for. */
  function startWatch(t, waiting = () => true, beat = null) {
    t.movedAt = performance.now();
    let beatAt = t.movedAt;
    t.watch = setInterval(() => {
      const now = performance.now();
      if (beat && now - beatAt >= HEARTBEAT_MS) { beatAt = now; beat(); }
      if (!waiting()) { t.movedAt = now; return; }
      if (now - t.movedAt < STALL_TIMEOUT_MS) return;
      cleanupTransfer(true, 'stalled');
      ended(t, 'error: the transfer stopped moving. check both devices and try again', 'err');
    }, HEARTBEAT_MS / 2);
    keepAwake();
  }

  function fail(t, err) {
    if (t.cancelled) return;
    cleanupTransfer(true, err.reason ?? 'error');
    ended(t, `error: ${err.message}`, 'err');
  }

  /** The direct link is gone. A file that already arrived and was checked is still saved. */
  function linkLost(t, message, quiet = false) {
    if (t.cancelled || t.complete) return;
    if (t.done) { if (activeTransfer === t) cleanupTransfer(false); return; }
    cleanupTransfer(false);
    if (!quiet) ended(t, message, 'err');
  }

  function renderSelf(state, detail = '') {
    selfInfo.replaceChildren();
    const head = el('span', 'self-head',
      el('span', 'self-kicker', 'this device'),
      tag(state, state === 'ONLINE' ? 'ok' : state === 'OFFLINE' ? 'err' : 'warn'),
    );
    selfInfo.append(head);
    if (selfPeer) {
      selfInfo.append(
        el('span', 'peer-name', selfPeer.name),
        el('span', 'peer-type', selfPeer.device),
      );
    } else if (detail) {
      selfInfo.append(el('span', 'peer-type', detail));
    }
    if (selfPeer && detail) {
      selfInfo.append(el('span', 'self-detail', detail));
    }
    if (state === 'OFFLINE') {
      const btn = el('button', 'inline-btn', 'reconnect');
      btn.type = 'button';
      btn.addEventListener('click', () => {
        if (activeTransfer) setStatus('a transfer is running and does not need this. reconnect when it ends.', 'warn');
        else connect(mode, activeCode, pair);
      });
      selfInfo.append(btn);
    }
  }

  function renderPeers() {
    const radarLink = $('radar-link');
    if (mode === 'lan') {
      peerList.replaceChildren();
      codePeerEl.replaceChildren();
      codePeerEl.hidden = true;
      const list = [...peers.values()];
      if (selectedPeerId && !peers.has(selectedPeerId)) selectedPeerId = null;
      if (!selectedPeerId && list.length === 1) selectedPeerId = list[0].id;

      peerList.hidden = list.length === 0;
      if (radarLink) radarLink.hidden = list.length === 0;

      if (!list.length) {
        lanHint.hidden = false;
        lanHint.textContent = 'open kapadia.org/drop on another device on the same network, or switch to qr or code.';
        return;
      }
      lanHint.hidden = false;
      lanHint.textContent = list.length === 1
        ? '1 nearby device selected. drop or choose a file below to send.'
        : 'select a device, then drop or choose a file below to send.';

      for (const peer of list) {
        const btn = el('button', 'peer-btn',
          el('span', 'peer-icon', deviceIconSvg(peer.device)),
          el('span', 'peer-meta',
            el('span', 'peer-name', peer.name),
            el('span', 'peer-type', peer.device),
          ),
        );
        btn.type = 'button';
        btn.setAttribute('aria-pressed', String(peer.id === selectedPeerId));
        btn.addEventListener('click', () => {
          selectedPeerId = peer.id;
          renderPeers();
          sendPending();
        });
        peerList.append(btn);
      }
    } else {
      peerList.replaceChildren();
      peerList.hidden = true;
      codePeerEl.replaceChildren();
      const list = [...peers.values()];
      // The code holds a secret, so it is on screen only while it is needed.
      myCodeBox.hidden = !activeCode || !pair || pair.scanned || list.length > 0;
      if (radarLink) radarLink.hidden = list.length === 0;
      if (list.length) {
        selectedPeerId = list[0].id;
        codePeerEl.hidden = false;
        codePeerEl.append(
          el('div', 'paired-card',
            el('span', 'peer-icon', deviceIconSvg(list[0].device)),
            el('span', 'peer-meta',
              el('span', 'peer-name', list[0].name),
              el('span', 'peer-type', list[0].device),
            ),
            tag('PAIRED', 'ok'),
          ),
        );
        sendPending();
      } else if (activeCode) {
        selectedPeerId = null;
        codePeerEl.hidden = false;
        codePeerEl.append(el('p', 'dim', 'waiting for the other device to join...'));
      } else {
        codePeerEl.hidden = true;
      }
    }
  }

  /** Send the file that was waiting for a device, once. */
  function sendPending() {
    if (!pendingFile || !selectedPeerId || activeTransfer || unsaved) return;
    const file = pendingFile;
    pendingFile = null;
    startSend(selectedPeerId, file);
  }

  function sendSignal(to, kind, data) {
    if (!ws || ws.readyState !== WebSocket.OPEN) return;
    ws.send(JSON.stringify({ type: 'signal', to, kind, data }));
  }

  function clearTimers(t) {
    if (t.handshakeTimer) { clearTimeout(t.handshakeTimer); t.handshakeTimer = null; }
  }

  function cleanupTransfer(notifyPeer = false, reason = 'cancelled') {
    if (!activeTransfer) return;
    const t = activeTransfer;
    activeTransfer = null;
    t.cancelled = true;
    clearTimers(t);
    if (t.watch) { clearInterval(t.watch); t.watch = null; }
    wakeLock?.release().catch(() => {});
    wakeLock = null;
    t.wakeSender?.();
    if (!t.done) t.store?.discard();
    if (t.sas && !t.done) closePopup(); // its prompt or progress must not outlive it

    const closeAll = () => {
      try { t.dc?.close(); } catch { /* ignore */ }
      try { t.pc?.close(); } catch { /* ignore */ }
    };

    if (notifyPeer && t.peerId) {
      sendSignal(t.peerId, 'bye', { reason });
      if (t.dc && t.dc.readyState === 'open' && t.sendKey && t.prefix) {
        sendFrame(t, FRAME.CANCEL, json({ reason }))
          .catch(() => {})
          .finally(() => setTimeout(closeAll, 250));
        return;
      }
    }
    closeAll();
  }

  function disconnect() {
    cleanupTransfer(true, 'disconnected');
    if (pingTimer) { clearInterval(pingTimer); pingTimer = null; }
    if (ws) {
      const old = ws;
      ws = null;
      try { old.close(1000, 'switch'); } catch { /* ignore */ }
    }
    peers.clear();
    selectedPeerId = null;
    selfPeer = null;
  }

  function connect(nextMode, code = null, nextPair = null) {
    disconnect();
    mode = nextMode;
    activeCode = code;
    pair = nextPair;
    const mine = ++connectSeq;

    if (mode === 'code' && !code) {
      renderSelf('READY', 'create a code or enter one from another device');
      renderPeers();
      return;
    }

    renderSelf('CONNECTING');
    renderPeers();
    const signalQueue = createSerialQueue();
    let socket;
    try {
      socket = new WebSocket(wsUrlFor(location, { mode, code, device }));
    } catch {
      renderSelf('OFFLINE', 'could not open signaling connection');
      return;
    }
    ws = socket;

    socket.addEventListener('open', () => {
      if (mine !== connectSeq) { socket.close(); return; }
      pingTimer = setInterval(() => {
        if (socket.readyState === WebSocket.OPEN) socket.send('{"type":"ping"}');
      }, 25_000);
    });

    socket.addEventListener('message', async ev => {
      if (mine !== connectSeq || typeof ev.data !== 'string') return;
      let msg;
      try { msg = JSON.parse(ev.data); } catch { return; }

      if (msg.type === 'welcome') {
        selfPeer = msg.self;
        peers.clear();
        for (const p of msg.peers || []) peers.set(p.id, p);
        renderSelf('ONLINE');
        renderPeers();
        return;
      }

      if (msg.type === 'peer-joined' && msg.peer) {
        peers.set(msg.peer.id, msg.peer);
        renderPeers();
        return;
      }

      if (msg.type === 'peer-left' && msg.id) {
        peers.delete(msg.id);
        // Once connected, the two devices no longer need the server, so losing it is harmless.
        if (activeTransfer?.peerId === msg.id && activeTransfer.dc?.readyState !== 'open') {
          cleanupTransfer(false);
          setStatus('the other device disconnected', 'err');
        }
        renderPeers();
        return;
      }

      if (msg.type === 'error') {
        setStatus(`error: ${msg.error || 'signaling error'}`, 'err');
        if (msg.code === 'room_full') {
          activeCode = null;
          renderPeers();
        }
        return;
      }

      if (msg.type === 'signal') {
        signalQueue(
          () => {
            if (mine !== connectSeq) return;
            return handleSignal(msg);
          },
          () => {
            if (mine !== connectSeq) return;
            const wasSending = activeTransfer?.role === 'send';
            cleanupTransfer(false);
            if (wasSending) setStatus('error: could not negotiate direct connection', 'err');
          },
        );
      }
    });

    socket.addEventListener('close', ev => {
      if (mine !== connectSeq) return;
      if (pingTimer) { clearInterval(pingTimer); pingTimer = null; }
      ws = null;
      peers.clear();
      renderPeers();
      const reason = ev.code === 4003 ? 'pairing code is already in use' : 'signaling server unreachable';
      renderSelf('OFFLINE', ev.wasClean && ev.code === 1000 ? '' : reason);
    });
  }

  /** Taken when a transfer starts, because the list empties if signaling drops. */
  function peerLabel(id) {
    const p = peers.get(id);
    return p ? `${p.name} (${p.device})` : id;
  }

  /** The code both screens must share. It stays the largest thing in the popup from first check to last byte. */
  function codeBlock(t) {
    return el('div', 'verify-code',
      el('span', 'verify-label', 'verify code'),
      el('strong', '', t.sas),
      t.verified
        ? el('span', 'verify-label', tag('VERIFIED', 'ok'), ' by qr code')
        : el('span', 'verify-label', 'must be the same on both devices'),
    );
  }

  /** Who is sending what to whom, worded the same on both screens. */
  function detailRows(t, name, size) {
    const me = t.selfName && `${t.selfName}, this device`;
    const sending = t.role === 'send';
    return kv([
      ['from', sending ? me : t.peerName],
      ['to', sending ? t.peerName : me],
      ['file', name],
      ['size', size === undefined ? '' : formatBytes(size)],
    ]);
  }

  function makeProgressView(title, fileName, fileSize, t, onCancel) {
    let drawnAt = 0;
    const barEl = el('span', 'bar');
    const detailEl = el('p', 'dim', 'waiting for connection...');
    const cancelBtn = el('button', '', 'cancel');
    cancelBtn.type = 'button';
    cancelBtn.addEventListener('click', onCancel);

    popup(title, codeBlock(t), barEl, detailEl, detailRows(t, fileName, fileSize), el('div', 'row', cancelBtn));

    return {
      update(done, total, startedAt) {
        const now = performance.now();
        if (done < total && now - drawnAt < 100) return;
        drawnAt = now;
        const frac = total > 0 ? done / total : 1;
        const { filled, empty, pct } = barParts(frac, 24);
        barEl.replaceChildren(
          el('span', 'p-down', filled),
          el('span', 'dim', empty),
          ` ${pct}%`,
        );
        const elapsedSec = Math.max(0.05, (now - startedAt) / 1000);
        detailEl.textContent = `${formatBytes(done)} / ${formatBytes(total)} at ${formatRate(done / elapsedSec)}`;
      },
      setDetail(text, cls = 'dim') {
        detailEl.className = cls;
        detailEl.textContent = text;
      },
      hideCancel() {
        cancelBtn.hidden = true;
      },
    };
  }

  /** The sender's half of the check: compare codes unless the QR code already proved it, then send or cancel. */
  function askSender(t, onConfirm) {
    const cancelBtn = button('cancel', () => {
      cleanupTransfer(true, 'sender cancelled');
      setStatus('transfer cancelled, nothing was sent', 'dim');
    });
    setStatus(t.verified ? 'ready to send' : 'check the code before sending', t.verified ? 'dim' : 'warn');
    popup(
      'confirm the device',
      codeBlock(t),
      t.verified
        ? el('p', 'dim', t.pair.scanned
          ? 'this is the device whose qr code you opened. cancel if you did not scan it yourself.'
          : 'this device scanned your qr code. cancel if it is not yours.')
        : el('p', 'warn', 'send only if your other device shows this same code. if it shows a different code or none, cancel: a stranger may have connected.'),
      detailRows(t, sanitizeFilename(t.file.name), t.file.size),
      el('div', 'row', armedButton(t.verified ? 'send' : 'codes match, send', onConfirm), cancelBtn),
    );
  }

  async function startSend(peerId, file) {
    // Made before the check, so an offer that arrives meanwhile cannot start a second transfer.
    const seq = connectSeq;
    const kp = await generateKeyPair();
    if (seq !== connectSeq) return;
    if (activeTransfer) {
      setStatus('a transfer is already in progress. cancel it first.', 'warn');
      return;
    }

    if (unsaved) return; // the popup is asking about a received file
    revokeBlob();
    setStatus('connecting directly to device...', 'dim');

    const pc = new RTCPeerConnection({ iceServers: ICE_SERVERS });
    const dc = pc.createDataChannel('kapadia-drop', { ordered: true });
    dc.binaryType = 'arraybuffer';

    const prefix = randomPrefix();
    const t = {
      ...linkState(),
      role: 'send',
      peerId,
      peerName: peerLabel(peerId),
      selfName: selfPeer?.name,
      pair,
      verified: false, // set only by a valid QR proof
      asked: false,
      pc,
      dc,
      kp,
      prefix,
      sendKey: null,
      recvKey: null,
      sas: null,
      cancelled: false,
      file,
      expectedHash: null, // set only once the whole file has been sent
      credit: 0, // how many bytes the receiver has room for so far
      confirmed: false, // set only by the person sending
      sending: false,
      handshakeTimer: null,
      sdpSent: false,
      outboundIce: [],
      remoteReady: false,
      pendingIce: [],
    };
    activeTransfer = t;

    t.handshakeTimer = setTimeout(() => {
      if (activeTransfer === t && !t.asked) {
        cleanupTransfer(true, 'handshake timeout');
        setStatus('error: connection timed out before handshake completed', 'err');
      }
    }, HANDSHAKE_TIMEOUT_MS);

    pc.addEventListener('icecandidate', ev => {
      if (!ev.candidate || t.cancelled) return;
      const cand = ev.candidate.toJSON();
      if (t.sdpSent) sendSignal(peerId, 'ice', cand);
      else t.outboundIce.push(cand);
    });

    const onSendConnChange = () => {
      if (t.cancelled) return;
      if (pc.connectionState === 'failed' || pc.iceConnectionState === 'failed') {
        linkLost(t, t.sending
          ? 'error: the connection to the other device was lost'
          : 'error: direct peer-to-peer connection failed (network firewall or strict NAT blocked WebRTC)');
      }
    };
    pc.addEventListener('connectionstatechange', onSendConnChange);
    pc.addEventListener('iceconnectionstatechange', onSendConnChange);

    let view = null;
    const enqueue = createSerialQueue();

    async function sendMeta() {
      if (t.cancelled || t.confirmed) return;
      t.confirmed = true;
      clearTimers(t);
      const meta = {
        name: sanitizeFilename(file.name),
        size: file.size,
        mime: file.type || 'application/octet-stream',
      };
      view = makeProgressView('sending file', meta.name, meta.size, t, () => {
        cleanupTransfer(true, 'sender cancelled');
        setStatus('transfer cancelled', 'dim');
      });
      view.setDetail('waiting for recipient to accept...');
      setStatus('waiting for the other device to accept...', 'dim');
      try {
        await sendFrame(t, FRAME.META, json(meta));
      } catch (err) {
        fail(t, err);
      }
    }

    /** Runs beside the message queue, so a cancel or a credit is handled while the file is going out. */
    async function sendFile() {
      const startedAt = performance.now();
      let chain = new Uint8Array(32);
      for (let start = 0; start < file.size; start += BLOCK_SIZE) {
        const length = Math.min(BLOCK_SIZE, file.size - start);
        let block;
        try {
          block = new Uint8Array(await file.slice(start, start + length).arrayBuffer());
        } catch { /* reported below */ }
        if (t.cancelled) return;
        if (block?.length !== length) throw new PeerError('the file changed or could not be read. choose it again', 'source');
        chain = await chainHash(chain, block);

        for (let at = 0; at < length; at += CHUNK_SIZE) {
          const chunk = block.subarray(at, at + CHUNK_SIZE);
          const end = start + at + chunk.length;
          while (!t.cancelled && end > t.credit) await new Promise(resolve => { t.wakeSender = resolve; });
          if (!t.cancelled && dc.bufferedAmount > HIGH_WATER_MARK) await waitForBufferDrain(dc);
          if (t.cancelled) return;
          await sendFrame(t, FRAME.CHUNK, chunk);
          if (t.cancelled) return;
          t.movedAt = performance.now();
          view.update(end, file.size, startedAt);
        }
      }
      t.expectedHash = toHex(chain);
      await sendFrame(t, FRAME.DONE, json({ chain: t.expectedHash, bytes: file.size }));
      if (t.cancelled || t.done) return;
      view.update(file.size, file.size, startedAt);
      view.setDetail('waiting for the other device to check and save the file...', 'dim');
      setStatus('finishing transfer...', 'dim');
    }

    // Nothing about the file, not even its name, leaves until the sender confirms.
    // The other end could be a stranger who guessed the pairing code or shares this network.
    function ask() {
      t.asked = true;
      clearTimers(t);
      t.handshakeTimer = setTimeout(() => {
        if (activeTransfer !== t || t.confirmed) return;
        cleanupTransfer(true, 'not confirmed');
        ended(t, 'nothing was sent: the transfer was not confirmed in time', 'warn');
      }, CONFIRM_TIMEOUT_MS);
      askSender(t, sendMeta);
    }

    // Commit-before-reveal step 1: send SHA-256(pubA) before seeing pubB.
    dc.addEventListener('open', async () => {
      if (t.cancelled) return;
      try {
        const hash = await commitPublicKey(kp.pubRaw);
        if (!t.cancelled && dc.readyState === 'open') {
          dc.send(JSON.stringify({ type: 'ecdh-commit', hash, qr: Boolean(t.pair), v: PROTOCOL_VERSION }));
        }
      } catch (err) {
        fail(t, err);
      }
    });
    dc.addEventListener('close', () => enqueue(() => linkLost(t, 'error: the connection to the other device was lost')));

    let pending = 0;
    dc.addEventListener('message', ev => {
      if (t.cancelled) return;
      if (++pending > MAX_PENDING_FRAMES || (ev.data.length ?? ev.data.byteLength) > MAX_FRAME_BYTES) {
        fail(t, new Error('the other device sent too much data'));
        return;
      }
      enqueue(async () => {
        pending--;
        if (t.cancelled) return;
        t.movedAt = performance.now();
        // Commit-before-reveal step 3: receive pubB, reveal pubA, derive directional keys.
        if (!t.sendKey) {
          if (typeof ev.data !== 'string') throw new Error('expected key exchange');
          const msg = JSON.parse(ev.data);
          if (msg.type !== 'ecdh-pub' || typeof msg.pub !== 'string') throw new Error('invalid key exchange');
          checkVersion(msg);
          const proving = needsProof(t.pair, msg.qr);
          const peerPub = base64ToBytes(msg.pub);
          dc.send(JSON.stringify({ type: 'ecdh-reveal', pub: bytesToBase64(kp.pubRaw) }));

          const session = await deriveSession(kp.privateKey, kp.pubRaw, peerPub, 'send', dtlsFingerprintsOf(pc));
          t.sendKey = session.sendKey;
          t.recvKey = session.recvKey;
          t.sas = session.sas;
          t.transcriptHash = session.transcriptHash;
          if (proving) await sendProof(t);
          else ask();
          return;
        }

        if (typeof ev.data === 'string') throw new Error('unexpected plaintext frame');
        const frame = await decryptFrame(t.recvKey, new Uint8Array(ev.data), t.recvSeq++);

        if (frame.kind === FRAME.DECLINE) {
          cleanupTransfer(false);
          ended(t, 'the other device declined the file', 'warn');
          return;
        }
        if (frame.kind === FRAME.CANCEL) {
          const { reason } = JSON.parse(decoder.decode(frame.payload));
          cleanupTransfer(false);
          ended(t, reasonText(reason, 'transfer cancelled by the other device'), 'warn');
          return;
        }
        if (!t.asked) {
          await checkProof(t, frame);
          if (!t.cancelled) ask();
          return;
        }
        if (frame.kind === FRAME.ACK) {
          const ack = JSON.parse(decoder.decode(frame.payload));
          if (ack.ok && t.expectedHash && ack.chain === t.expectedHash) {
            clearTimers(t);
            setStatus('file sent and verified', 'ok');
            t.done = true;
            cleanupTransfer(false);
            popup(
              'file sent',
              el('p', '', tag('VERIFIED', 'ok'), ` the other device has the whole file (check ${t.expectedHash.slice(0, 12)}...)`),
              detailRows(t, sanitizeFilename(file.name), file.size),
              el('div', 'row', button('done', () => { closePopup(); setStatus(''); })),
            );
          } else {
            throw new Error('recipient reported integrity mismatch');
          }
          return;
        }
        if (frame.kind === FRAME.ACCEPT || frame.kind === FRAME.CREDIT) {
          const first = frame.kind === FRAME.ACCEPT;
          if (!t.confirmed || t.sending === first) throw new Error('unexpected reply from the other device');
          const { upTo } = JSON.parse(decoder.decode(frame.payload));
          if (!Number.isSafeInteger(upTo) || upTo < t.credit) throw new Error('unexpected reply from the other device');
          t.credit = upTo;
          t.wakeSender?.();
          if (first) {
            t.sending = true;
            setStatus('encrypting and sending...', 'dim');
            startWatch(t);
            sendFile().catch(err => fail(t, err));
          }
        }
      }, err => fail(t, err));
    });

    try {
      const offer = await pc.createOffer();
      await pc.setLocalDescription(offer);
      if (t.cancelled) return;
      sendSignal(peerId, 'offer', pc.localDescription.toJSON());
      t.sdpSent = true;
      for (const cand of t.outboundIce) {
        if (!t.cancelled) sendSignal(peerId, 'ice', cand);
      }
      t.outboundIce = [];
    } catch (err) {
      cleanupTransfer(false);
      setStatus(`error: ${err.message}`, 'err');
    }
  }

  async function flushPendingIce(t) {
    t.remoteReady = true;
    const queued = t.pendingIce;
    t.pendingIce = [];
    for (const cand of queued) {
      if (t.cancelled) return;
      try { await t.pc.addIceCandidate(cand); } catch { /* ignore stale candidate */ }
    }
  }

  async function handleIncomingOffer(peerId, offerData) {
    const seq = connectSeq;
    const kp = await generateKeyPair();
    if (seq !== connectSeq) return;
    if (activeTransfer || unsaved) { // never replace a file that has not been saved yet
      sendSignal(peerId, 'bye', { reason: 'busy' });
      return;
    }
    if (!offerData || offerData.type !== 'offer' || typeof offerData.sdp !== 'string') {
      return;
    }

    const pc = new RTCPeerConnection({ iceServers: ICE_SERVERS });
    const prefix = randomPrefix();
    const t = {
      ...linkState(),
      role: 'recv',
      peerId,
      peerName: peerLabel(peerId),
      selfName: selfPeer?.name,
      pair,
      verified: false, // set only by a valid QR proof
      asked: false,
      pc,
      dc: null,
      kp,
      prefix,
      peerCommit: null,
      sendKey: null,
      recvKey: null,
      sas: null,
      cancelled: false,
      complete: false, // everything arrived and matches, only saving is left
      meta: null,
      accepted: false,
      ready: false, // the sender has been told to start
      store: null,
      block: null, // the 1 MB being filled
      blockUsed: 0,
      chain: new Uint8Array(32),
      receivedBytes: 0,
      startedAt: 0,
      view: null,
      handshakeTimer: null,
      sdpSent: false,
      outboundIce: [],
      remoteReady: false,
      pendingIce: [],
    };
    activeTransfer = t;

    // Auto-clear stalled or malicious pre-consent offers so the tab can never be wedged.
    t.handshakeTimer = setTimeout(() => {
      if (activeTransfer === t && !t.meta) {
        cleanupTransfer(false);
      }
    }, HANDSHAKE_TIMEOUT_MS);

    pc.addEventListener('icecandidate', ev => {
      if (!ev.candidate || t.cancelled) return;
      const cand = ev.candidate.toJSON();
      if (t.sdpSent) sendSignal(peerId, 'ice', cand);
      else t.outboundIce.push(cand);
    });

    const onRecvConnChange = () => {
      if (t.cancelled) return;
      if (pc.connectionState === 'failed' || pc.iceConnectionState === 'failed') {
        linkLost(t, 'error: the connection to the other device was lost', !t.meta && !t.asked);
      }
    };
    pc.addEventListener('connectionstatechange', onRecvConnChange);
    pc.addEventListener('iceconnectionstatechange', onRecvConnChange);

    const enqueue = createSerialQueue();

    pc.addEventListener('datachannel', ev => {
      const dc = ev.channel;
      dc.binaryType = 'arraybuffer';
      if (t.dc) { dc.close(); return; } // one channel per transfer
      t.dc = dc;

      const makeDeclineBtn = () => {
        const btn = el('button', '', 'decline');
        btn.type = 'button';
        btn.addEventListener('click', async () => {
          if (t.cancelled) return;
          try {
            await sendFrame(t, FRAME.DECLINE, json({ reason: 'declined' }));
          } catch { /* the channel is already closing */ }
          cleanupTransfer(true, 'declined');
          setStatus('transfer declined', 'dim');
        });
        return btn;
      };

      const announce = () => {
        t.asked = true;
        clearTimers(t);
        t.handshakeTimer = setTimeout(() => {
          if (activeTransfer !== t || t.meta) return;
          cleanupTransfer(true, 'not confirmed');
          ended(t, 'the other device did not confirm in time', 'warn');
        }, CONFIRM_TIMEOUT_MS);
        setStatus(`${t.peerName} wants to send a file`, 'warn');
        popup(
          'incoming connection',
          codeBlock(t),
          el('p', 'dim', t.verified
            ? 'confirm on the sending device to continue.'
            : 'check that the sending device shows this same code, then confirm there.'),
          detailRows(t),
          el('div', 'row', makeDeclineBtn()),
        );
      };

      dc.addEventListener('close', () => enqueue(() => linkLost(t, 'error: the connection to the other device was lost', !t.meta && !t.asked)));

      const grant = kind => sendFrame(t, kind, json({ upTo: t.receivedBytes - t.blockUsed + WINDOW_SIZE }));

      /** Check and store the current block, then let the sender go further. */
      async function storeBlock() {
        const block = t.block.subarray(0, t.blockUsed);
        t.chain = await chainHash(t.chain, block);
        // A short last block is copied, so the store never holds on to the unused part.
        await t.store.write(block.length === BLOCK_SIZE ? block : block.slice())
          .catch(() => { throw new PeerError('could not save the file. this device may be out of space', 'storage'); });
        t.block = null;
        t.blockUsed = 0;
        if (!t.cancelled) await grant(FRAME.CREDIT);
      }

      async function accept(kind) {
        if (t.cancelled || t.accepted) return;
        t.accepted = true;
        let store;
        try {
          if (kind === 'picker') store = await pickerStore(t.meta.name); // first, while the click still counts
          await revokeBlob(); // only an accepted file may replace the last one
          store ??= kind === 'private' ? await privateStore(t.meta.size) : memoryStore();
        } catch (err) {
          if (t.cancelled) return;
          t.accepted = false;
          if (err.name === 'AbortError') t.note('choose where to save the file to accept it', 'warn');
          else t.note(`error: could not make room for the file. ${err.message}`, 'err');
          return;
        }
        if (t.cancelled) { store.discard(); return; }
        t.store = store;
        t.startedAt = performance.now();
        setStatus('receiving encrypted file...', 'dim');
        t.view = makeProgressView('receiving file', t.meta.name, t.meta.size, t, () => {
          cleanupTransfer(true, 'receiver cancelled');
          setStatus('transfer cancelled', 'dim');
        });
        t.ready = true;
        // A busy disk is not a stalled sender, and the sender hears a heartbeat meanwhile.
        startWatch(t, () => pending === 0 && !t.complete, () => { grant(FRAME.CREDIT).catch(() => {}); });
        await grant(FRAME.ACCEPT).catch(err => fail(t, err));
      }

      let pending = 0;
      dc.addEventListener('message', msgEv => {
        if (t.cancelled) return;
        // Counted before the queue, so a sender that ignores its credit cannot fill this device's memory.
        if (++pending > MAX_PENDING_FRAMES || (msgEv.data.length ?? msgEv.data.byteLength) > MAX_FRAME_BYTES) {
          fail(t, new Error('the other device sent too much data'));
          return;
        }
        enqueue(async () => {
          try { await receive(msgEv.data); } finally { pending--; }
        }, err => fail(t, err));
      });

      async function receive(data) {
        if (t.cancelled || t.done) return;
        t.movedAt = performance.now();

        // Commit-before-reveal steps 2 & 4.
        if (!t.recvKey) {
          if (typeof data !== 'string') throw new Error('expected key exchange');
          const msg = JSON.parse(data);
          if (!t.peerCommit) {
            if (msg.type !== 'ecdh-commit' || typeof msg.hash !== 'string') throw new Error('expected key commitment');
            checkVersion(msg);
            t.proving = needsProof(t.pair, msg.qr);
            t.peerCommit = msg.hash;
            dc.send(JSON.stringify({ type: 'ecdh-pub', pub: bytesToBase64(kp.pubRaw), qr: Boolean(t.pair), v: PROTOCOL_VERSION }));
            return;
          }
          if (msg.type !== 'ecdh-reveal' || typeof msg.pub !== 'string') throw new Error('expected key reveal');
          const peerPub = base64ToBytes(msg.pub);
          if (!(await verifyCommitment(peerPub, t.peerCommit))) {
            throw new Error('key commitment mismatch (possible tampering)');
          }
          const session = await deriveSession(kp.privateKey, kp.pubRaw, peerPub, 'recv', dtlsFingerprintsOf(pc));
          t.sendKey = session.sendKey;
          t.recvKey = session.recvKey;
          t.sas = session.sas;
          t.transcriptHash = session.transcriptHash;
          if (t.proving) await sendProof(t);
          else announce();
          return;
        }

        if (typeof data === 'string') throw new Error('unexpected plaintext frame');
        const frame = await decryptFrame(t.recvKey, new Uint8Array(data), t.recvSeq++);

        if (frame.kind === FRAME.CANCEL) {
          const { reason } = JSON.parse(decoder.decode(frame.payload));
          cleanupTransfer(false);
          ended(t, reasonText(reason, 'sender cancelled the transfer'), 'warn');
          return;
        }

        if (!t.asked) {
          await checkProof(t, frame);
          if (!t.cancelled) announce();
          return;
        }

        if (frame.kind === FRAME.META && !t.meta) {
          clearTimers(t);
          const rawMeta = JSON.parse(decoder.decode(frame.payload));
          const size = rawMeta.size;
          if (!Number.isSafeInteger(size) || size < 0) {
            throw new Error('invalid file size');
          }
          t.meta = {
            name: sanitizeFilename(rawMeta.name),
            size,
            mime: typeof rawMeta.mime === 'string' ? rawMeta.mime : 'application/octet-stream',
          };

          const kind = await chooseStore(size);
          if (t.cancelled) return;
          const acceptBtn = armedButton(kind === 'picker' ? 'accept and choose where to save' : 'accept', () => accept(kind));
          const noteEl = el('p');
          noteEl.setAttribute('role', 'status');
          t.note = (text, cls) => { noteEl.className = cls; noteEl.textContent = text; };
          const note = kind === 'private'
            ? el('p', 'dim', 'this browser stores the file privately first and then saves it, so it can need twice the space.')
            : kind === null
              ? el('p', 'warn', `this browser can only save files up to ${formatBytes(MEMORY_LIMIT)}. ${needsShareSheet(navigator) ? 'open this page in safari to receive this file.' : 'leave private browsing or use another browser.'}`)
              : null;

          setStatus(`incoming file from ${t.peerName}`, 'warn');
          popup(
            'incoming file',
            codeBlock(t),
            detailRows(t, t.meta.name, t.meta.size),
            note,
            noteEl,
            el('div', 'row', kind === null ? null : acceptBtn, makeDeclineBtn()),
          );
          return;
        }

        if (frame.kind === FRAME.CHUNK) {
          if (!t.ready) throw new Error('received data before consent');
          const { length } = frame.payload;
          // Full chunks only, except the last one, and never more than the size that was accepted.
          if (!length || length !== Math.min(CHUNK_SIZE, t.meta.size - t.receivedBytes)) {
            throw new Error('sender did not follow the declared file size');
          }
          t.block ??= new Uint8Array(BLOCK_SIZE);
          t.block.set(frame.payload, t.blockUsed);
          t.blockUsed += length;
          t.receivedBytes += length;
          if (t.blockUsed === BLOCK_SIZE || t.receivedBytes === t.meta.size) await storeBlock();
          if (t.cancelled) return;
          t.view.update(t.receivedBytes, t.meta.size, t.startedAt);
          return;
        }

        if (frame.kind === FRAME.DONE) {
          if (!t.ready || t.complete) throw new Error('unexpected end of transfer');
          const done = JSON.parse(decoder.decode(frame.payload));
          if (t.receivedBytes !== t.meta.size || done.bytes !== t.meta.size) {
            throw new Error('incomplete file received');
          }
          // Nothing is released to the user before this matches.
          const check = toHex(t.chain);
          if (done.chain !== check) throw new Error('file integrity check failed');

          t.complete = true;
          t.view.hideCancel();
          t.view.setDetail('saving...');
          let blob;
          try {
            blob = await t.store.finish({ from: t.peerName, name: t.meta.name, check });
          } catch {
            throw new PeerError('could not save the file. this device may be out of space', 'storage');
          }
          if (t.cancelled) { t.store.discard(); return; }
          t.done = true;
          t.complete = false;
          clearInterval(t.watch);
          t.watch = null;
          // Only now does the sender hear that it worked. The file is safe even if that message is lost.
          sendFrame(t, FRAME.ACK, json({ ok: true, chain: check })).catch(() => {});
          setTimeout(() => { if (activeTransfer === t) cleanupTransfer(false); }, 2000);

          setStatus(blob ? 'file received and verified' : 'file received, verified and saved', 'ok');
          offerSave({ from: t.peerName, name: t.store.name ?? t.meta.name, size: t.meta.size, check, blob, store: t.store });
        }
      }
    });

    try {
      await pc.setRemoteDescription(offerData);
      if (t.cancelled) return;
      await flushPendingIce(t);
      const answer = await pc.createAnswer();
      await pc.setLocalDescription(answer);
      if (t.cancelled) return;
      sendSignal(peerId, 'answer', pc.localDescription.toJSON());
      t.sdpSent = true;
      for (const cand of t.outboundIce) {
        if (!t.cancelled) sendSignal(peerId, 'ice', cand);
      }
      t.outboundIce = [];
    } catch {
      cleanupTransfer(false);
    }
  }

  async function handleSignal(msg) {
    const { from, kind, data } = msg;
    if (kind === 'offer') {
      await handleIncomingOffer(from, data);
      return;
    }
    if (kind === 'answer' && activeTransfer?.role === 'send' && activeTransfer.peerId === from) {
      const t = activeTransfer;
      await t.pc.setRemoteDescription(data);
      if (activeTransfer === t && !t.cancelled) await flushPendingIce(t);
      return;
    }
    if (kind === 'ice' && activeTransfer?.peerId === from && data) {
      const t = activeTransfer;
      if (!t.remoteReady) {
        if (t.pendingIce.length < 64) t.pendingIce.push(data);
        return;
      }
      try { await t.pc.addIceCandidate(data); } catch { /* ignore stale candidate */ }
      return;
    }
    if (kind === 'bye' && activeTransfer?.peerId === from) {
      const t = activeTransfer;
      if (t.complete || t.done) return;
      cleanupTransfer(false);
      ended(t, reasonText(data?.reason, 'transfer closed by the other device'), 'warn');
    }
  }

  // Mode switching.
  for (const radio of modeRadios) {
    radio.addEventListener('change', () => {
      if (!radio.checked) return;
      const next = radio.value;
      lanPanel.hidden = next !== 'lan';
      codePanel.hidden = next !== 'code';
      setStatus('');
      revokeBlob();
      if (next === 'code') showNewCode();
      else connect('lan');
    });
  }

  function showNewCode() {
    const secret = generatePairSecret();
    const code = generatePairingCode();
    const formatted = formatPairingCode(code);
    myCodeBtn.textContent = formatted;
    myCodeBtn.dataset.copy = formatted;
    qrBox.replaceChildren(qrSvg(pairLink(location.origin, code, secret), 'qr code that pairs another device with this one'));
    codeInput.value = '';
    setStatus('');
    connect('code', code, { secret, scanned: false });
  }

  createCodeBtn.addEventListener('click', showNewCode);

  joinForm.addEventListener('submit', e => {
    e.preventDefault();
    const parsed = parsePairingCode(codeInput.value);
    if (!parsed) {
      setStatus('error: enter a 6-digit pairing code', 'err');
      return;
    }
    setStatus('');
    connect('code', parsed);
  });

  // File drop / picker.
  onFiles(dropZone, files => {
    const file = files[0];
    if (!file) return;
    if (!selectedPeerId || !peers.has(selectedPeerId)) {
      pendingFile = file;
      setStatus(
        mode === 'lan'
          ? `ready to send ${file.name} (${formatBytes(file.size)}). select a nearby device`
          : `ready to send ${file.name} (${formatBytes(file.size)}). pair with a code to start`,
        'dim',
      );
      return;
    }
    pendingFile = null;
    startSend(selectedPeerId, file);
  });

  // Esc / Ctrl+C cancels an active transfer.
  addEventListener('kapadia:cancel', e => {
    if (!activeTransfer) return;
    e.preventDefault();
    // Once a file is moving, Esc is too easy to press at a popup. The cancel button is right there.
    if (activeTransfer.ready || activeTransfer.sending) return;
    cleanupTransfer(true, 'cancelled');
    setStatus('transfer cancelled', 'dim');
  });

  // The browser may still close a dialog by itself, for example with a second back gesture.
  popupEl.addEventListener('cancel', e => {
    e.preventDefault();
    if (!activeTransfer && !savedView) closePopup(); // only a message is left to read
  });
  popupEl.addEventListener('close', () => { if (popupOpen) popupEl.showModal(); });

  addEventListener('beforeunload', e => { if (activeTransfer?.watch || unsaved) e.preventDefault(); });
  // Saving can hide or replace this page on phones, so a received file stays until it is closed.
  addEventListener('pagehide', disconnect);
  addEventListener('pageshow', e => { if (e.persisted) connect(mode, activeCode, pair); });
  document.addEventListener?.('visibilitychange', keepAwake);
  recoverPrivateFile().then(old => {
    if (!old) return;
    if (activeTransfer || savedView) { old.release(); return; } // offered on the next visit instead
    offerSave({
      from: String(old.info.from), name: sanitizeFilename(old.info.name), size: old.blob.size, check: String(old.info.check), blob: old.blob, store: old,
    });
  });

  // Support "drop 482917" from the terminal prompt, and links opened by scanning a QR code.
  let startedFromArg = false;
  onArg(arg => {
    const scanned = parsePairFragment(arg);
    // Keep the secret out of the address bar, history, and anything shared from them.
    if (arg.includes('.')) history.replaceState(null, '', location.pathname);
    const parsed = scanned?.code ?? parsePairingCode(arg);
    if (!parsed) {
      if (arg.includes('.')) setStatus('error: that qr code link is incomplete. scan it again', 'err');
      return;
    }
    startedFromArg = true;
    const codeRadio = modeRadios.find(r => r.value === 'code');
    if (codeRadio) codeRadio.checked = true;
    lanPanel.hidden = true;
    codePanel.hidden = false;
    codeInput.value = formatPairingCode(parsed);
    setStatus('');
    connect('code', parsed, scanned && { secret: scanned.secret, scanned: true });
  });

  if (!startedFromArg) connect('lan', null);
}

if (typeof document !== 'undefined') initPage();
