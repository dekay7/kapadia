// Phone camera to OBS over WebRTC. The phone sends video straight to the browser source;
// kapadia.org only relays the handshake. One page, three uses, chosen by the link's fragment:
// no fragment sets up a pair of links, #camera is the phone, #view is the OBS browser source.

import { $, el, onArg, setRevealed, tag } from '../lib.js';
import { createSerialQueue, detectDevice, generatePairSecret, ICE_SERVERS } from './drop/proto.js';
import { qrSvg } from './drop/qr.js';
import { deriveStream, parseStreamFragment, retryDelay, signSdp, streamLink, streamWsUrl, verifySdp } from './webcam/proto.js';

const PING_MS = 25_000;
const LEAVE_GRACE_MS = 10_000; // a viewer whose signaling blips keeps its video this long
const RETRY_LINK_MS = 2000;
const CONNECT_TIMEOUT_MS = 20_000;
const MAX_BITRATE = 8_000_000; // the browser default is too low for clean 1080p

/** A signaling connection that reopens itself, since OBS sources stay open for days. */
function joinRoom({ room, role, onPeers, onJoin, onLeave, onSignal, onState }) {
  let ws = null;
  let attempt = 0;
  let retry = null;
  let ping = null;
  let closed = false;

  function drop() {
    clearInterval(ping);
    clearTimeout(retry);
    const old = ws;
    ws = null;
    try { old?.close(1000); } catch { /* already closed */ }
  }

  function again(message) {
    drop();
    if (closed) return;
    onState(message);
    retry = setTimeout(open, retryDelay(attempt++));
  }

  function open() {
    clearTimeout(retry);
    const socket = new WebSocket(streamWsUrl(location, { room, role, device: detectDevice(navigator.userAgent) }));
    ws = socket;
    let heard = true;
    let refused = '';
    // A socket can die without a close event, for example after the computer sleeps.
    ping = setInterval(() => {
      if (!heard) { again('reconnecting...'); return; }
      heard = false;
      if (socket.readyState === WebSocket.OPEN) socket.send('{"type":"ping"}');
    }, PING_MS);

    socket.addEventListener('message', ev => {
      if (ws !== socket) return;
      heard = true;
      let msg;
      try { msg = JSON.parse(ev.data); } catch { return; }
      if (msg.type === 'welcome') {
        // An older signaling worker does not know streams and would list us as a nearby device.
        if (msg.mode !== 'stream') {
          closed = true;
          drop();
          onState('streaming is not available on the server yet');
          return;
        }
        attempt = 0;
        onState('');
        onPeers(msg.peers);
      } else if (msg.type === 'peer-joined') onJoin(msg.peer);
      else if (msg.type === 'peer-left') onLeave(msg.id);
      else if (msg.type === 'signal') onSignal(msg);
      else if (msg.type === 'error' && msg.code === 'room_full') refused = msg.error;
    });
    socket.addEventListener('close', () => { if (ws === socket) again(refused || 'reconnecting...'); });
  }

  open();
  return {
    send(to, kind, data = null) {
      if (ws?.readyState === WebSocket.OPEN) ws.send(JSON.stringify({ type: 'signal', to, kind, data }));
    },
    close() { closed = true; drop(); },
  };
}

const shareIce = (pc, send) => pc.addEventListener('icecandidate', ev => { if (ev.candidate) send('ice', ev.candidate.toJSON()); });

/** Late or stale candidates are harmless. */
const addIce = (pc, data) => pc.addIceCandidate(data).catch(() => {});

// ── Setup: the computer ───────────────────────────────────────────────────

function showSetup() {
  const toggle = $('qr-toggle');
  const obsNode = $('flow-obs');
  const obsState = $('flow-obs-state');
  const phoneNode = $('flow-phone');
  const phoneState = $('flow-phone-state');
  const setStep = (node, label, done, text) => {
    if (node) node.dataset.done = String(done);
    if (label) label.textContent = text;
  };
  const fresh = () => {
    const secret = generatePairSecret();
    $('obs-link').dataset.copy = streamLink(location.origin, 'view', secret);
    $('qr').replaceChildren(qrSvg(streamLink(location.origin, 'camera', secret), 'qr code that opens the camera page on your phone'));
    setRevealed(toggle, false);
    setStep(obsNode, obsState, false, 'copy link');
    setStep(phoneNode, phoneState, false, 'scan qr');
  };
  $('obs-link').addEventListener('click', () => setStep(obsNode, obsState, true, 'link copied'));
  toggle.addEventListener('kapadia:reveal', e => {
    if (e.detail.revealed) setStep(phoneNode, phoneState, true, 'ready to scan');
  });
  $('new-link').addEventListener('click', fresh);
  fresh();
  $('setup').hidden = false;
}

// ── Camera: the phone ─────────────────────────────────────────────────────

function showCamera({ room, key }) {
  const startBtn = $('start');
  const flipBtn = $('flip');
  const stopBtn = $('stop');
  const preview = $('preview');
  const viewers = new Set(); // ids in the room
  const links = new Map(); // viewer id -> { pc, prev, offerSdp }
  let signaling = null;
  let stream = null;
  let facing = 'environment';
  let wakeLock = null;
  let session = 0; // goes up on every start, flip and stop, so late results are dropped
  let trouble = '';
  let blocked = false;
  let replaced = false;

  function status(text, cls = 'dim') {
    $('status').className = cls;
    $('status').replaceChildren(text);
  }

  function paint() {
    const on = Boolean(stream);
    startBtn.hidden = on;
    flipBtn.hidden = stopBtn.hidden = preview.hidden = !on;
    if (!on) return;
    const live = [...links.values()].filter(l => [l.pc, l.prev].some(pc => pc?.connectionState === 'connected')).length;
    if (live) status(el('span', '', tag('LIVE', 'ok'), live === 1 ? ' sending to obs' : ` sending to ${live} viewers`), '');
    else if (trouble) status(trouble, 'warn');
    else if (replaced) status('another phone is using this link now. stop and start to take over', 'warn');
    else if (blocked) status('no direct connection yet, still trying. put both devices on the same wi-fi', 'warn');
    else if (viewers.size) status('connecting to obs...');
    else status('camera is on. waiting for obs to open the browser source...');
  }

  function closeLink(id) {
    const link = links.get(id);
    if (!link) return;
    links.delete(id);
    clearTimeout(link.timer);
    link.pc.close();
    link.prev?.close();
  }

  async function connectTo(id) {
    const old = links.get(id);
    if (old) {
      clearTimeout(old.timer);
      if (old.prev) old.pc.close();
    }
    const pc = new RTCPeerConnection({ iceServers: ICE_SERVERS });
    // The previous connection keeps sending until this one works, so the picture does not blink.
    const link = { pc, prev: old?.prev ?? old?.pc ?? null, offerSdp: '', timer: null };
    links.set(id, link);

    const fail = () => {
      if (links.get(id) !== link) return;
      closeLink(id);
      blocked = true;
      paint();
      setTimeout(() => { if (stream && viewers.has(id) && !links.has(id)) connectTo(id); }, RETRY_LINK_MS);
    };
    link.timer = setTimeout(fail, CONNECT_TIMEOUT_MS);

    shareIce(pc, (kind, data) => signaling?.send(id, kind, data));
    pc.addEventListener('connectionstatechange', () => {
      if (links.get(id) !== link) return;
      if (pc.connectionState === 'failed') { fail(); return; }
      if (pc.connectionState === 'connected') {
        clearTimeout(link.timer);
        link.prev?.close();
        link.prev = null;
        blocked = replaced = false;
      }
      paint();
    });

    try {
      const sender = pc.addTrack(stream.getVideoTracks()[0], stream);
      await pc.setLocalDescription(await pc.createOffer());
      const params = sender.getParameters();
      if (params.encodings?.[0]) {
        params.encodings[0].maxBitrate = MAX_BITRATE;
        await sender.setParameters(params).catch(() => {}); // only a quality hint
      }
      link.offerSdp = pc.localDescription.sdp;
      const offer = await signSdp(key, pc.localDescription);
      if (links.get(id) === link) signaling?.send(id, 'offer', offer);
    } catch {
      fail();
    }
  }

  async function onSignal({ from, kind, data }) {
    const link = links.get(from);
    if (!link) return;
    if (kind === 'answer') {
      // Covers our latest offer, so an answer to an earlier one fails here too.
      if (link.pc.signalingState !== 'have-local-offer' || !(await verifySdp(key, 'answer', data, link.offerSdp))) return;
      if (links.get(from) === link) await link.pc.setRemoteDescription({ type: 'answer', sdp: data.sdp });
    } else if (kind === 'ice') await addIce(link.pc, data);
    else if (kind === 'bye') {
      closeLink(from);
      replaced = data?.reason === 'replaced';
      paint();
    }
  }

  function openRoom() {
    const enqueue = createSerialQueue();
    signaling = joinRoom({
      room,
      role: 'camera',
      onState(message) { trouble = message; paint(); },
      onPeers(peers) {
        viewers.clear();
        for (const p of peers) if (p.role === 'view') viewers.add(p.id);
        for (const id of links.keys()) if (!viewers.has(id)) closeLink(id);
        for (const id of viewers) connectTo(id);
        paint();
      },
      onJoin(peer) {
        if (peer.role !== 'view') return;
        viewers.add(peer.id);
        connectTo(peer.id);
        paint();
      },
      onLeave(id) {
        if (!viewers.delete(id)) return;
        setTimeout(() => { if (!viewers.has(id)) { closeLink(id); paint(); } }, LEAVE_GRACE_MS);
        paint();
      },
      onSignal: msg => enqueue(() => onSignal(msg)),
    });
  }

  async function keepAwake() {
    if (!stream || document.visibilityState !== 'visible' || (wakeLock && !wakeLock.released)) return;
    try {
      const lock = await navigator.wakeLock.request('screen');
      if (stream) wakeLock = lock;
      else lock.release();
    } catch { /* unsupported or low battery: the page says to keep the screen on */ }
  }

  const release = media => { for (const track of media?.getTracks() ?? []) track.stop(); };

  function stop(message = 'camera is off') {
    session++;
    for (const id of links.keys()) signaling?.send(id, 'bye', { reason: 'stopped' });
    for (const id of [...links.keys()]) closeLink(id);
    signaling?.close();
    signaling = null;
    viewers.clear();
    release(stream);
    stream = null;
    preview.srcObject = null;
    wakeLock?.release().catch(() => {});
    wakeLock = null;
    trouble = '';
    blocked = replaced = false;
    startBtn.disabled = flipBtn.disabled = false;
    paint();
    status(message, message === 'camera is off' ? 'dim' : 'err');
  }

  async function useCamera() {
    const mine = ++session;
    startBtn.disabled = flipBtn.disabled = true;
    release(stream); // phones allow one open camera at a time
    if (!stream) status('allow camera access to start');
    let media;
    try {
      media = await navigator.mediaDevices.getUserMedia({
        audio: false,
        video: { facingMode: { ideal: facing }, width: { ideal: 1920 }, height: { ideal: 1080 }, frameRate: { ideal: 30 } },
      });
    } catch (err) {
      if (mine !== session) return;
      stop({
        NotAllowedError: 'error: camera access was refused. allow it in your browser settings, then try again',
        NotFoundError: 'error: this device has no camera',
        NotReadableError: 'error: another app is using the camera',
      }[err.name] ?? 'error: this browser could not open the camera');
      return;
    }
    if (mine !== session) { release(media); return; }
    stream = media;
    const [track] = media.getVideoTracks();
    track.addEventListener('ended', () => { if (stream === media) stop('error: the phone turned the camera off. start it again'); });
    preview.srcObject = media;
    startBtn.disabled = flipBtn.disabled = false;
    if (signaling) {
      for (const { pc, prev } of links.values()) {
        for (const conn of [pc, prev]) conn?.getSenders()[0]?.replaceTrack(track).catch(() => {});
      }
    } else openRoom();
    keepAwake();
    paint();
  }

  startBtn.addEventListener('click', useCamera);
  flipBtn.addEventListener('click', () => {
    facing = facing === 'user' ? 'environment' : 'user';
    useCamera();
  });
  stopBtn.addEventListener('click', () => stop());
  document.addEventListener('visibilitychange', keepAwake);
  addEventListener('pagehide', () => { if (stream) stop(); });
  addEventListener('kapadia:cancel', e => {
    if (!stream) return;
    e.preventDefault();
    stop();
  });
  $('camera').hidden = false;
}

// ── View: the OBS browser source ──────────────────────────────────────────

function showView({ room, key }) {
  const video = el('video');
  video.muted = video.autoplay = video.playsInline = true;
  // Anything drawn here can end up on a live broadcast, so OBS only ever gets the picture.
  const hint = window.obsstudio ? null : el('p', 'dim', 'waiting for the phone...');
  document.documentElement.classList.add('feed');
  document.body.replaceChildren(...[video, hint].filter(Boolean));

  let live = null; // { from, pc } on screen
  let next = null; // connecting, replaces live once it works

  function clear() {
    live?.pc.close();
    live = null;
    video.srcObject = null;
    if (hint) hint.hidden = false;
  }

  function dropNext() {
    next?.pc.close();
    next = null;
  }

  async function onOffer(from, data) {
    // Only someone with the link can sign an offer, so strangers never reach the screen.
    if (!(await verifySdp(key, 'offer', data))) return;
    dropNext();
    const pc = new RTCPeerConnection({ iceServers: ICE_SERVERS });
    const link = { from, pc };
    next = link;
    let media = null;
    shareIce(pc, (kind, ice) => signaling.send(from, kind, ice));
    pc.addEventListener('track', ev => { media = new MediaStream([ev.track]); });
    pc.addEventListener('connectionstatechange', () => {
      if (pc.connectionState === 'connected' && next === link) {
        if (live && live.from !== from) signaling.send(live.from, 'bye', { reason: 'replaced' });
        live?.pc.close();
        live = link;
        next = null;
        video.srcObject = media;
        video.play().catch(() => {});
        if (hint) hint.hidden = true;
      } else if (pc.connectionState === 'failed') {
        if (live === link) clear();
        else if (next === link) dropNext();
      }
    });
    try {
      await pc.setRemoteDescription({ type: 'offer', sdp: data.sdp });
      await pc.setLocalDescription(await pc.createAnswer());
      signaling.send(from, 'answer', await signSdp(key, pc.localDescription, data.sdp));
    } catch {
      if (next === link) dropNext();
    }
  }

  const enqueue = createSerialQueue();
  const signaling = joinRoom({
    room,
    role: 'view',
    onState(message) { if (hint) hint.textContent = message || 'waiting for the phone...'; },
    // The phone starts every connection. The picture outlives a signaling drop.
    onPeers() {},
    onJoin() {},
    onLeave() {},
    onSignal: ({ from, kind, data }) => enqueue(async () => {
      if (kind === 'offer') await onOffer(from, data);
      else if (kind === 'ice') for (const link of [next, live]) { if (link?.from === from) { await addIce(link.pc, data); break; } }
      else if (kind === 'bye') {
        if (next?.from === from) dropNext();
        if (live?.from === from) clear();
      }
    }),
  });
}

function initPage() {
  let shown = false;
  onArg(async arg => {
    if (shown) { location.reload(); return; } // a different link in the same tab
    shown = true;
    const link = parseStreamFragment(arg);
    if (!link) {
      $('status').className = 'err';
      $('status').textContent = 'error: that link is incomplete. copy it or scan the qr code again';
      showSetup();
      return;
    }
    const keys = await deriveStream(link.secret);
    if (link.role === 'view') showView(keys);
    else showCamera(keys);
  });
  if (!shown) { shown = true; showSetup(); }
}

if (typeof document !== 'undefined') initPage();
