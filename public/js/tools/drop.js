// Browser WebRTC P2P file drop with ephemeral ECDH P-256 (commit-before-reveal)
// and directional AES-256-GCM encryption. Files stream directly between devices;
// kapadia.org only relays signaling.

import { $, el, kv, onArg, onFiles, sec, tag } from '../lib.js';
import {
  base64ToBytes,
  bytesToBase64,
  commitPublicKey,
  decryptFrame,
  deriveSession,
  encryptFrame,
  extractDtlsFingerprint,
  generateKeyPair,
  makePairProof,
  randomPrefix,
  sha256Hex,
  verifyCommitment,
  verifyPairProof,
} from './drop/crypto.js';
import { qrSvg } from './drop/qr.js';
import {
  ACK_TIMEOUT_MS,
  barParts,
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
  HIGH_WATER_MARK,
  ICE_SERVERS,
  MAX_FILE_SIZE,
  pairLink,
  parsePairFragment,
  parsePairingCode,
  sanitizeFilename,
  wsUrlFor,
} from './drop/proto.js';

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
  MAX_FILE_SIZE,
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

async function proofFrame(t) {
  const proof = await makePairProof(t.pair.secret, t.role, t.transcriptHash);
  return encryptFrame(t.sendKey, t.prefix, t.sendSeq++, FRAME.PROOF, proof);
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
  const outEl = $('out');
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
  let savedCard = null; // the received file on screen, until it is cleared or replaced
  let connectSeq = 0;

  function setStatus(msg, cls = 'dim') {
    statusEl.className = cls;
    statusEl.textContent = msg;
  }

  /** Replace the output, keeping a received file that has not been cleared. */
  function show(...nodes) {
    outEl.replaceChildren(...(savedCard ? [savedCard] : []), ...nodes);
  }

  function revokeBlob() {
    savedCard = null;
    if (activeBlobUrl) {
      URL.revokeObjectURL(activeBlobUrl);
      activeBlobUrl = null;
    }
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
      btn.addEventListener('click', () => connect(mode, activeCode, pair));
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
    if (!pendingFile || !selectedPeerId || activeTransfer) return;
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
    if (t.ackTimer) { clearTimeout(t.ackTimer); t.ackTimer = null; }
  }

  function cleanupTransfer(notifyPeer = false, reason = 'cancelled') {
    if (!activeTransfer) return;
    const t = activeTransfer;
    activeTransfer = null;
    t.cancelled = true;
    clearTimers(t);
    if (t.sas && !t.done) show(); // its prompt or progress must not outlive it

    const closeAll = () => {
      try { t.dc?.close(); } catch { /* ignore */ }
      try { t.pc?.close(); } catch { /* ignore */ }
    };

    if (notifyPeer && t.peerId) {
      sendSignal(t.peerId, 'bye', { reason });
      if (t.dc && t.dc.readyState === 'open' && t.sendKey && t.prefix) {
        encryptFrame(t.sendKey, t.prefix, t.sendSeq++, FRAME.CANCEL, encoder.encode(JSON.stringify({ reason })))
          .then(frame => { try { t.dc.send(frame); } catch { /* closing */ } })
          .catch(() => {})
          .finally(() => setTimeout(closeAll, 50));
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
        if (activeTransfer?.peerId === msg.id) {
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

  function peerLabel(id) {
    const p = peers.get(id);
    return p ? `${p.name} (${p.device})` : id;
  }

  /** How the other device was checked: by the scanned QR code, or by comparing codes. */
  function checkRow(t, hint = '') {
    return t.verified
      ? ['identity', el('span', '', tag('VERIFIED', 'ok'), ' by qr code')]
      : ['verify code', `${t.sas}${hint}`, 'big'];
  }

  function makeProgressView(title, peerName, fileName, fileSize, t, onCancel) {
    const barEl = el('span', 'bar');
    const detailEl = el('p', 'dim', 'waiting for connection...');
    const cancelBtn = el('button', '', 'cancel');
    cancelBtn.type = 'button';
    cancelBtn.addEventListener('click', onCancel);

    const card = sec(
      title,
      kv([
        ['device', peerName],
        ['file', fileName],
        ['size', formatBytes(fileSize)],
        checkRow(t, '  (confirm this matches the other device)'),
      ]),
      barEl,
      detailEl,
      el('div', 'row', cancelBtn),
    );
    show(card);

    return {
      update(done, total, startedAt) {
        const frac = total > 0 ? done / total : 1;
        const { filled, empty, pct } = barParts(frac, 24);
        barEl.replaceChildren(
          el('span', 'p-down', filled),
          el('span', 'dim', empty),
          ` ${pct}%`,
        );
        const elapsedSec = Math.max(0.05, (performance.now() - startedAt) / 1000);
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
    const sendBtn = el('button', '', t.verified ? 'send' : 'codes match, send');
    sendBtn.type = 'button';
    sendBtn.addEventListener('click', onConfirm, { once: true });
    const cancelBtn = el('button', '', 'cancel');
    cancelBtn.type = 'button';
    cancelBtn.addEventListener('click', () => {
      cleanupTransfer(true, 'sender cancelled');
      setStatus('transfer cancelled, nothing was sent', 'dim');
      show();
    });
    setStatus(t.verified ? 'ready to send' : 'check the code before sending', t.verified ? 'dim' : 'warn');
    show(sec(
      'confirm the device',
      kv([
        ['device', peerLabel(t.peerId)],
        ['file', sanitizeFilename(t.file.name)],
        ['size', formatBytes(t.file.size)],
        checkRow(t),
      ]),
      t.verified
        ? el('p', 'dim', t.pair.scanned
          ? 'this is the device whose qr code you opened. cancel if you did not scan it yourself.'
          : 'this device scanned your qr code. cancel if it is not yours.')
        : el('p', 'warn', 'send only if your other device shows this same code. if it shows a different code or none, cancel: a stranger may have connected.'),
      el('div', 'row', sendBtn, cancelBtn),
    ));
  }

  async function startSend(peerId, file) {
    if (file.size > MAX_FILE_SIZE) {
      setStatus(`error: file is larger than ${formatBytes(MAX_FILE_SIZE)} limit`, 'err');
      return;
    }
    // Made before the check, so an offer that arrives meanwhile cannot start a second transfer.
    const seq = connectSeq;
    const kp = await generateKeyPair();
    if (seq !== connectSeq) return;
    if (activeTransfer) {
      setStatus('a transfer is already in progress. cancel it first.', 'warn');
      return;
    }

    revokeBlob();
    setStatus('connecting directly to device...', 'dim');

    const pc = new RTCPeerConnection({ iceServers: ICE_SERVERS });
    const dc = pc.createDataChannel('kapadia-drop', { ordered: true });
    dc.binaryType = 'arraybuffer';

    const prefix = randomPrefix();
    const t = {
      role: 'send',
      peerId,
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
      sendSeq: 0,
      recvSeq: 0,
      cancelled: false,
      file,
      expectedHash: null,
      confirmed: false, // set only by the person sending
      sending: false,
      handshakeTimer: null,
      ackTimer: null,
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
        cleanupTransfer(false);
        setStatus('error: direct peer-to-peer connection failed (network firewall or strict NAT blocked WebRTC)', 'err');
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
      view = makeProgressView('sending file', peerLabel(peerId), meta.name, meta.size, t, () => {
        cleanupTransfer(true, 'sender cancelled');
        setStatus('transfer cancelled', 'dim');
        show();
      });
      view.setDetail('waiting for recipient to accept...');
      setStatus('waiting for the other device to accept...', 'dim');
      try {
        const frame = await encryptFrame(t.sendKey, t.prefix, t.sendSeq++, FRAME.META, encoder.encode(JSON.stringify(meta)));
        if (!t.cancelled) dc.send(frame);
      } catch (err) {
        if (t.cancelled) return;
        cleanupTransfer(true, 'error');
        setStatus(`error: ${err.message}`, 'err');
      }
    }

    // Nothing about the file, not even its name, leaves until the sender confirms.
    // The other end could be a stranger who guessed the pairing code or shares this network.
    function ask() {
      t.asked = true;
      clearTimers(t);
      t.handshakeTimer = setTimeout(() => {
        if (activeTransfer !== t || t.confirmed) return;
        cleanupTransfer(true, 'not confirmed');
        setStatus('nothing was sent: the transfer was not confirmed in time', 'warn');
        show();
      }, CONFIRM_TIMEOUT_MS);
      askSender(t, sendMeta);
    }

    // Commit-before-reveal step 1: send SHA-256(pubA) before seeing pubB.
    dc.addEventListener('open', async () => {
      if (t.cancelled) return;
      try {
        const hash = await commitPublicKey(kp.pubRaw);
        if (!t.cancelled && dc.readyState === 'open') {
          dc.send(JSON.stringify({ type: 'ecdh-commit', hash, qr: Boolean(t.pair) }));
        }
      } catch (err) {
        cleanupTransfer(true, 'error');
        setStatus(`error: ${err.message}`, 'err');
      }
    });

    dc.addEventListener('message', ev => {
      enqueue(async () => {
        if (t.cancelled) return;
        // Commit-before-reveal step 3: receive pubB, reveal pubA, derive directional keys.
        if (!t.sendKey) {
          if (typeof ev.data !== 'string') throw new Error('expected key exchange');
          const msg = JSON.parse(ev.data);
          if (msg.type !== 'ecdh-pub' || typeof msg.pub !== 'string') throw new Error('invalid key exchange');
          const proving = needsProof(t.pair, msg.qr);
          const peerPub = base64ToBytes(msg.pub);
          dc.send(JSON.stringify({ type: 'ecdh-reveal', pub: bytesToBase64(kp.pubRaw) }));

          const session = await deriveSession(kp.privateKey, kp.pubRaw, peerPub, 'send', dtlsFingerprintsOf(pc));
          t.sendKey = session.sendKey;
          t.recvKey = session.recvKey;
          t.sas = session.sas;
          t.transcriptHash = session.transcriptHash;
          if (proving) dc.send(await proofFrame(t));
          else ask();
          return;
        }

        if (typeof ev.data === 'string') throw new Error('unexpected plaintext frame');
        const frame = await decryptFrame(t.recvKey, new Uint8Array(ev.data), t.recvSeq++);

        if (frame.kind === FRAME.DECLINE) {
          cleanupTransfer(false);
          setStatus('the other device declined the file', 'warn');
          show();
          return;
        }
        if (frame.kind === FRAME.CANCEL) {
          cleanupTransfer(false);
          setStatus('transfer cancelled by the other device', 'warn');
          show();
          return;
        }
        if (!t.asked) {
          await checkProof(t, frame);
          if (!t.cancelled) ask();
          return;
        }
        if (frame.kind === FRAME.ACK) {
          const ack = JSON.parse(decoder.decode(frame.payload));
          if (ack.ok && ack.sha256 === t.expectedHash) {
            clearTimers(t);
            view?.setDetail(`sent and verified by recipient (sha-256 ${t.expectedHash.slice(0, 12)}...)`, 'ok');
            view?.hideCancel();
            setStatus('file sent and verified', 'ok');
            t.done = true;
            cleanupTransfer(false);
          } else {
            throw new Error('recipient reported integrity mismatch');
          }
          return;
        }
        if (frame.kind === FRAME.ACCEPT) {
          if (!t.confirmed || t.sending) throw new Error('unexpected accept from the other device');
          t.sending = true;
          setStatus('encrypting and sending...', 'dim');
          const bytes = new Uint8Array(await file.arrayBuffer());
          const startedAt = performance.now();
          let offset = 0;

          while (offset < bytes.length) {
            if (t.cancelled) return;
            if (dc.bufferedAmount > HIGH_WATER_MARK) await waitForBufferDrain(dc);
            if (t.cancelled) return;
            const end = Math.min(offset + CHUNK_SIZE, bytes.length);
            const chunk = bytes.subarray(offset, end);
            const encrypted = await encryptFrame(t.sendKey, t.prefix, t.sendSeq++, FRAME.CHUNK, chunk);
            dc.send(encrypted);
            offset = end;
            view.update(offset, bytes.length, startedAt);
          }

          if (t.cancelled) return;
          const hash = await sha256Hex(bytes);
          t.expectedHash = hash;
          const doneFrame = await encryptFrame(
            t.sendKey,
            t.prefix,
            t.sendSeq++,
            FRAME.DONE,
            encoder.encode(JSON.stringify({ sha256: hash, bytes: bytes.length })),
          );
          dc.send(doneFrame);

          view.update(bytes.length, bytes.length, startedAt);
          view.setDetail('waiting for recipient to verify sha-256...', 'dim');
          setStatus('finishing transfer...', 'dim');

          // Wait for recipient's encrypted FRAME.ACK instead of closing blindly.
          t.ackTimer = setTimeout(() => {
            if (activeTransfer === t) {
              cleanupTransfer(false);
              setStatus('error: timed out waiting for recipient confirmation', 'err');
            }
          }, ACK_TIMEOUT_MS);
        }
      }, err => {
        if (t.cancelled) return;
        cleanupTransfer(true, 'error');
        setStatus(`error: ${err.message}`, 'err');
      });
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
    if (activeTransfer) {
      sendSignal(peerId, 'bye', { reason: 'busy' });
      return;
    }
    if (!offerData || offerData.type !== 'offer' || typeof offerData.sdp !== 'string') {
      return;
    }

    const pc = new RTCPeerConnection({ iceServers: ICE_SERVERS });
    const prefix = randomPrefix();
    const t = {
      role: 'recv',
      peerId,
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
      sendSeq: 0,
      recvSeq: 0,
      cancelled: false,
      meta: null,
      accepted: false,
      chunks: [],
      receivedBytes: 0,
      startedAt: 0,
      view: null,
      handshakeTimer: null,
      ackTimer: null,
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
        cleanupTransfer(false);
        if (t.meta || t.asked) setStatus('error: direct peer-to-peer connection failed', 'err');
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
            dc.send(await encryptFrame(t.sendKey, t.prefix, t.sendSeq++, FRAME.DECLINE, encoder.encode('{"reason":"declined"}')));
          } catch { /* the channel is already closing */ }
          cleanupTransfer(true, 'declined');
          setStatus('transfer declined', 'dim');
          show();
        });
        return btn;
      };

      const announce = () => {
        t.asked = true;
        clearTimers(t);
        t.handshakeTimer = setTimeout(() => {
          if (activeTransfer !== t || t.meta) return;
          cleanupTransfer(true, 'not confirmed');
          setStatus('the other device did not confirm in time', 'warn');
          show();
        }, CONFIRM_TIMEOUT_MS);
        setStatus(`${peerLabel(peerId)} wants to send a file`, 'warn');
        show(sec(
          'incoming connection',
          kv([
            ['from', peerLabel(peerId)],
            checkRow(t),
          ]),
          el('p', 'dim', t.verified
            ? 'confirm on the sending device to continue.'
            : 'check that the sending device shows this same code, then confirm there.'),
          el('div', 'row', makeDeclineBtn()),
        ));
      };

      dc.addEventListener('message', msgEv => {
        enqueue(async () => {
          if (t.cancelled) return;

          // Commit-before-reveal steps 2 & 4.
          if (!t.recvKey) {
            if (typeof msgEv.data !== 'string') throw new Error('expected key exchange');
            const msg = JSON.parse(msgEv.data);
            if (!t.peerCommit) {
              if (msg.type !== 'ecdh-commit' || typeof msg.hash !== 'string') throw new Error('expected key commitment');
              t.proving = needsProof(t.pair, msg.qr);
              t.peerCommit = msg.hash;
              dc.send(JSON.stringify({ type: 'ecdh-pub', pub: bytesToBase64(kp.pubRaw), qr: Boolean(t.pair) }));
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
            if (t.proving) dc.send(await proofFrame(t));
            else announce();
            return;
          }

          if (typeof msgEv.data === 'string') throw new Error('unexpected plaintext frame');
          const frame = await decryptFrame(t.recvKey, new Uint8Array(msgEv.data), t.recvSeq++);

          if (frame.kind === FRAME.CANCEL) {
            cleanupTransfer(false);
            setStatus('sender cancelled the transfer', 'warn');
            show();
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
            if (!Number.isSafeInteger(size) || size < 0 || size > MAX_FILE_SIZE) {
              throw new Error('file size exceeds safety limit');
            }
            t.meta = {
              name: sanitizeFilename(rawMeta.name),
              size,
              mime: typeof rawMeta.mime === 'string' ? rawMeta.mime : 'application/octet-stream',
            };

            const acceptBtn = el('button', '', 'accept');
            acceptBtn.type = 'button';

            acceptBtn.addEventListener('click', async () => {
              if (t.cancelled || t.accepted) return;
              t.accepted = true;
              revokeBlob(); // only an accepted file may replace the last one
              t.startedAt = performance.now();
              setStatus('receiving encrypted file...', 'dim');
              t.view = makeProgressView('receiving file', peerLabel(peerId), t.meta.name, t.meta.size, t, () => {
                cleanupTransfer(true, 'receiver cancelled');
                setStatus('transfer cancelled', 'dim');
                show();
              });
              const acc = await encryptFrame(t.sendKey, t.prefix, t.sendSeq++, FRAME.ACCEPT, encoder.encode('{"ok":true}'));
              dc.send(acc);
            });

            setStatus(`incoming file from ${peerLabel(peerId)}`, 'warn');
            show(sec(
              'incoming file',
              kv([
                ['from', peerLabel(peerId)],
                ['file', t.meta.name],
                ['size', formatBytes(t.meta.size)],
                checkRow(t, '  (match this on the sending device)'),
              ]),
              el('div', 'row', acceptBtn, makeDeclineBtn()),
            ));
            return;
          }

          if (frame.kind === FRAME.CHUNK) {
            if (!t.accepted || !t.meta) throw new Error('received data before consent');
            if (!frame.payload.byteLength) throw new Error('empty chunk');
            t.receivedBytes += frame.payload.byteLength;
            if (t.receivedBytes > t.meta.size) {
              throw new Error('sender exceeded declared file size');
            }
            t.chunks.push(frame.payload);
            t.view?.update(t.receivedBytes, t.meta.size, t.startedAt);
            return;
          }

          if (frame.kind === FRAME.DONE) {
            if (!t.accepted || !t.meta) throw new Error('unexpected end of transfer');
            const done = JSON.parse(decoder.decode(frame.payload));
            if (t.receivedBytes !== t.meta.size || done.bytes !== t.meta.size) {
              throw new Error('incomplete file received');
            }

            // Reassemble and verify SHA-256 before exposing the download.
            const assembled = new Uint8Array(t.receivedBytes);
            let offset = 0;
            for (const c of t.chunks) {
              assembled.set(c, offset);
              offset += c.byteLength;
            }
            t.chunks = [];

            const actualHash = await sha256Hex(assembled);
            if (actualHash !== done.sha256) {
              throw new Error('file integrity check failed (sha-256 mismatch)');
            }

            // Confirm verified receipt to the sender before closing.
            const ack = await encryptFrame(
              t.sendKey,
              t.prefix,
              t.sendSeq++,
              FRAME.ACK,
              encoder.encode(JSON.stringify({ ok: true, sha256: actualHash })),
            );
            dc.send(ack);

            const blob = new Blob([assembled], { type: 'application/octet-stream' });
            revokeBlob();
            activeBlobUrl = URL.createObjectURL(blob);

            const saveLink = el('a', 'button', `save ${t.meta.name}`);
            saveLink.href = activeBlobUrl;
            saveLink.download = t.meta.name;

            const clearBtn = el('button', '', 'clear');
            clearBtn.type = 'button';
            clearBtn.addEventListener('click', () => {
              revokeBlob();
              show();
              setStatus('');
            });

            t.done = true;
            savedCard = sec(
              'received file',
              kv([
                ['from', peerLabel(peerId)],
                ['file', t.meta.name],
                ['size', formatBytes(t.meta.size)],
                ['integrity', el('span', '', tag('VERIFIED', 'ok'), ` sha-256 ${actualHash.slice(0, 12)}...`)],
              ]),
              el('div', 'row', saveLink, clearBtn),
            );
            show();
            setStatus('file received and verified', 'ok');
            setTimeout(() => { if (activeTransfer === t) cleanupTransfer(false); }, 100);
            // Trigger automatic save; the save button remains visible if the browser blocks it.
            saveLink.click();
          }
        }, err => {
          t.chunks = [];
          if (t.cancelled) return;
          cleanupTransfer(true, 'error');
          setStatus(`error: ${err.message}`, 'err');
        });
      });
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
      cleanupTransfer(false);
      const reasons = { busy: 'that device is busy with another transfer', declined: 'the other device declined the file' };
      setStatus(Object.hasOwn(reasons, data?.reason) ? reasons[data.reason] : 'transfer closed by the other device', 'warn');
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
      show();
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
    if (file.size > MAX_FILE_SIZE) {
      setStatus(`error: file exceeds ${formatBytes(MAX_FILE_SIZE)} limit`, 'err');
      return;
    }
    if (!selectedPeerId || !peers.has(selectedPeerId)) {
      pendingFile = file;
      setStatus(
        mode === 'lan'
          ? `ready to send ${file.name} (${formatBytes(file.size)}) - select a nearby device`
          : `ready to send ${file.name} (${formatBytes(file.size)}) - pair with a code to start`,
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
    cleanupTransfer(true, 'cancelled');
    setStatus('transfer cancelled', 'dim');
    show();
  });

  addEventListener('beforeunload', () => {
    revokeBlob();
    disconnect();
  });

  // Support "drop 482917" from the terminal prompt, and links opened by scanning a QR code.
  let startedFromArg = false;
  onArg(arg => {
    const scanned = parsePairFragment(arg);
    // Keep the secret out of the address bar, history and anything shared from them.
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
