import { $, api, copyValue, el, kv, metricGrid, sec, tag } from '../lib.js';

const HOST = 'https://speed.cloudflare.com';
const PINGS = 20;
const SLOW_PINGS = 10; // fewer pings on high-latency links so ping stays quick
const WARMUP = 3; // the first pings include connection setup
const STREAMS = 6;
const PHASE_MS = 10000;
const MIN_PHASE_MS = 4500; // minimum throughput duration before early stop can trigger
const CONVERGE_STEP_MS = 500; // interval between stability checks
const CONVERGE_WINDOW = 4; // consecutive stable readings (~2s) needed to finish early
const CONVERGE_TOLERANCE = 0.04; // max relative spread ((max - min) / mean) for early stop
const GRACE_MS = 10000; // extra wait on very slow links until at least one upload completes
const DOWN_BYTES = 100 * 1024 * 1024; // refused without a Referer header, so Referrer-Policy must send the origin
const MIN_CHUNK = 32 * 1024;
const MAX_CHUNK = 25 * 1024 * 1024;
const TARGET_CHUNK_MS = 600;

/** Server-side processing time reported by Cloudflare's Server-Timing header, in ms. */
export function serverTimeMs(header) {
  if (!header) return 0;
  const req = Number(header.match(/cfRequestDuration;dur=([\d.]+)/)?.[1]);
  if (Number.isFinite(req)) return req;
  const edge = Number(header.match(/cfSpeedEdge;dur=([\d.]+)/)?.[1]) || 0;
  const worker = Number(header.match(/cfSpeedWorker;dur=([\d.]+)/)?.[1]) || 0;
  return edge + worker;
}

export function pingStats(rtts, lost) {
  const used = rtts.length > WARMUP ? rtts.slice(WARMUP) : rtts;
  const sorted = [...used].sort((a, b) => a - b);
  const mid = Math.floor(sorted.length / 2);
  const ping = sorted.length % 2 ? sorted[mid] : (sorted[mid - 1] + sorted[mid]) / 2;
  let diffSum = 0;
  for (let i = 1; i < used.length; i++) diffSum += Math.abs(used[i] - used[i - 1]);
  const jitter = used.length > 1 ? diffSum / (used.length - 1) : 0;
  return { ping, jitter, loss: (lost / (rtts.length + lost)) * 100 };
}

export const mbps = (bytes, ms) => (ms > 0 ? (bytes * 8) / ms / 1000 : 0);

/**
 * Steady-state download speed from cumulative { t, bytes } samples.
 * Drops the initial ramp-up window once enough time has elapsed so TCP
 * slow-start does not drag down fast links, while falling back to the full
 * span on slow links where few chunks arrive.
 */
export function steadyRate(samples, warmupRatio = 0.25, maxWarmupMs = 2000) {
  if (!samples.length) return 0;
  const last = samples[samples.length - 1];
  if (last.t <= 0 || last.bytes <= 0) return 0;
  if (last.t >= 3000) {
    const cutoff = Math.min(last.t * warmupRatio, maxWarmupMs);
    const base = samples.find(s => s.t >= cutoff);
    if (base && last.t - base.t >= 500 && last.bytes > base.bytes) {
      return mbps(last.bytes - base.bytes, last.t - base.t);
    }
  }
  return mbps(last.bytes, last.t);
}

/**
 * Aggregate upload speed from completed { start, end, bytes } transfers.
 * Measures exact bytes transferred across the steady-state wall-clock window
 * so overlapping streams sum accurately without inflating slow or partial runs.
 */
export function uploadRate(completed, warmupRatio = 0.25, maxWarmupMs = 2000) {
  if (!completed.length) return 0;
  let first = Infinity;
  let last = 0;
  for (const u of completed) {
    if (u.start < first) first = u.start;
    if (u.end > last) last = u.end;
  }
  const span = last - first;
  if (span <= 0) return 0;

  const rateOver = (from, to) => {
    let total = 0;
    for (const u of completed) {
      const dur = u.end - u.start;
      if (dur <= 0) continue;
      const overlap = Math.min(u.end, to) - Math.max(u.start, from);
      if (overlap > 0) total += u.bytes * (overlap / dur);
    }
    return mbps(total, to - from);
  };

  if (span >= 3000) {
    const from = first + Math.min(span * warmupRatio, maxWarmupMs);
    if (last - from >= 500) {
      const steady = rateOver(from, last);
      if (steady > 0) return steady;
    }
  }
  return rateOver(first, last);
}

/**
 * True once the last `window` throughput readings are all positive and stay
 * within `tolerance` relative spread ((max - min) / mean), letting stable
 * links stop early while variable or slow links keep the full phase window.
 */
export function hasConverged(rates, window = CONVERGE_WINDOW, tolerance = CONVERGE_TOLERANCE) {
  if (rates.length < window) return false;
  const recent = rates.slice(-window);
  let min = Infinity;
  let max = 0;
  let sum = 0;
  for (const r of recent) {
    if (!(r > 0)) return false;
    if (r < min) min = r;
    if (r > max) max = r;
    sum += r;
  }
  return (max - min) / (sum / window) <= tolerance;
}

/** Adapt upload chunk size: ramp quickly on fast links, only shrink if genuinely slow (>2.5s). */
export function nextChunkSize(current, tookMs) {
  if (tookMs < TARGET_CHUNK_MS) {
    const scale = Math.min(4, Math.max(2, TARGET_CHUNK_MS / Math.max(tookMs, 1)));
    return Math.min(MAX_CHUNK, Math.round(current * scale));
  }
  if (tookMs > 2500) return Math.max(MIN_CHUNK, Math.round(current / 2));
  return current;
}

/** fetch that treats an HTTP error status as a failure, never as test data. */
async function request(url, options) {
  const res = await fetch(url, { cache: 'no-store', ...options });
  if (!res.ok) throw Object.assign(new Error(`speed.cloudflare.com returned ${res.status}`), { status: res.status });
  return res;
}

/** An abort controller for one phase. It also aborts when the whole run is stopped. */
function child(signal, ms) {
  signal.throwIfAborted();
  const phase = new AbortController();
  const abort = () => phase.abort();
  signal.addEventListener('abort', abort);
  const timer = ms ? setTimeout(abort, ms) : null;
  const done = () => {
    if (timer) clearTimeout(timer);
    signal.removeEventListener('abort', abort);
    abort();
  };
  return { phase, done };
}

const pause = ms => new Promise(resolve => setTimeout(resolve, ms));

export async function measurePing(signal, update) {
  const rtts = [];
  let lost = 0;
  let edge = null;
  let limit = PINGS;
  for (let i = 0; i < limit; i++) {
    const { phase, done } = child(signal, 5000);
    const url = `${HOST}/__down?bytes=0&r=${i}`;
    const start = performance.now();
    try {
      const res = await request(url, { signal: phase.signal });
      const wall = performance.now() - start;
      await res.arrayBuffer();
      const entry = performance.getEntriesByName(url).at(-1);
      const raw = entry && entry.requestStart > 0 ? entry.responseStart - entry.requestStart : wall;
      const net = Math.max(0.5, raw - serverTimeMs(res.headers.get('server-timing')));
      rtts.push(net);
      edge ||= res.headers.get('cf-ray')?.split('-')[1]?.toUpperCase() || null;
      // On high-latency connections, finish ping sooner so the test stays responsive.
      if (i === WARMUP && pingStats(rtts, lost).ping > 400) limit = SLOW_PINGS;
    } catch (err) {
      signal.throwIfAborted();
      if (err.status) throw err;
      lost++;
    } finally {
      done();
    }
    if (rtts.length) update({ ...pingStats(rtts, lost), loss: null, edge, pingProgress: (i + 1) / limit });
    else update({ pingProgress: (i + 1) / limit });
  }
  if (!rtts.length) throw new Error('could not reach speed.cloudflare.com');
  update({ ...pingStats(rtts, lost), edge, pingProgress: 1 });
}

export async function measureDownload(signal, update, duration = PHASE_MS) {
  const { phase, done } = child(signal, duration);
  const start = performance.now();
  const samples = [];
  const rateHistory = [];
  let bytes = 0;
  let lastSample = 0;
  let lastCheck = 0;
  let lastCheckedBytes = 0;
  let failure = null;
  const pct = () => Math.min(1, (performance.now() - start) / duration);
  const tick = setInterval(() => update({ downProgress: pct() }), 100);

  const record = now => {
    const t = now - start;
    if (t > 0 && (t - lastSample >= 50 || samples.length === 0)) {
      lastSample = t;
      samples.push({ t, bytes });
    }
    if (t >= 3000 && t - lastCheck >= CONVERGE_STEP_MS && bytes > lastCheckedBytes) {
      lastCheck = t;
      lastCheckedBytes = bytes;
      rateHistory.push(steadyRate(samples));
      if (t >= MIN_PHASE_MS && hasConverged(rateHistory)) phase.abort();
    }
  };

  async function worker(id) {
    for (let n = 0; !phase.signal.aborted; n++) {
      try {
        const res = await request(`${HOST}/__down?bytes=${DOWN_BYTES}&w=${id}&r=${n}`, { signal: phase.signal });
        const reader = res.body.getReader();
        for (;;) {
          const chunk = await reader.read();
          if (chunk.done) break;
          bytes += chunk.value.length;
          const now = performance.now();
          record(now);
          if (now - start > 100) update({ download: steadyRate(samples), downProgress: pct() });
        }
      } catch (err) {
        if (phase.signal.aborted) break;
        failure = err;
        if (err.status) { phase.abort(); break; }
        await pause(300);
      }
    }
  }

  try {
    await Promise.all(Array.from({ length: STREAMS }, (_, i) => worker(i)));
    signal.throwIfAborted();
    if (failure?.status) throw failure;
    if (!bytes) throw failure || new Error('no data received');
    samples.push({ t: performance.now() - start, bytes });
    update({ download: steadyRate(samples), downProgress: 1 });
  } finally {
    clearInterval(tick);
    done();
  }
}

export async function measureUpload(signal, update, duration = PHASE_MS) {
  // Managed timer so very slow links get a grace window until the first upload finishes.
  const { phase, done } = child(signal, 0);
  const phaseStart = performance.now();
  const completed = [];
  const rateHistory = [];
  let lastCheck = 0;
  let lastCheckedCount = 0;
  let failure = null;
  let expired = false;
  const pct = () => Math.min(1, (performance.now() - phaseStart) / duration);
  const tick = setInterval(() => update({ upProgress: pct() }), 100);
  // Blob.slice is zero-copy and avoids Chromium's slow ArrayBufferView fetch path.
  let pool = new Blob([new Uint8Array(MIN_CHUNK)]);
  const payload = size => {
    if (size > pool.size) pool = new Blob([new Uint8Array(size)]);
    return pool.slice(0, size);
  };

  let graceTimer = null;
  const mainTimer = setTimeout(() => {
    expired = true;
    if (completed.length) {
      phase.abort();
    } else {
      graceTimer = setTimeout(() => phase.abort(), GRACE_MS);
    }
  }, duration);

  async function worker(id) {
    let size = MIN_CHUNK;
    for (let n = 0; !phase.signal.aborted; n++) {
      const reqStart = performance.now();
      try {
        const res = await request(`${HOST}/__up?w=${id}&r=${n}`, {
          method: 'POST', body: payload(size), signal: phase.signal,
        });
        await res.arrayBuffer();
        const reqEnd = performance.now();
        const elapsed = reqEnd - phaseStart;
        completed.push({ start: reqStart - phaseStart, end: elapsed, bytes: size });
        const rate = uploadRate(completed);
        update({ upload: rate, upProgress: pct() });
        if (expired) { phase.abort(); break; }
        if (
          elapsed >= 3000 &&
          elapsed - lastCheck >= CONVERGE_STEP_MS &&
          completed.length >= STREAMS &&
          completed.length > lastCheckedCount
        ) {
          lastCheck = elapsed;
          lastCheckedCount = completed.length;
          rateHistory.push(rate);
          if (elapsed >= MIN_PHASE_MS && hasConverged(rateHistory)) { phase.abort(); break; }
        }
        size = nextChunkSize(size, reqEnd - reqStart);
      } catch (err) {
        if (phase.signal.aborted) break;
        failure = err;
        if (err.status) { phase.abort(); break; }
        await pause(500);
      }
    }
  }

  try {
    await Promise.all(Array.from({ length: STREAMS }, (_, i) => worker(i)));
    signal.throwIfAborted();
    if (failure?.status) throw failure;
    if (!completed.length) throw failure || new Error('no upload finished in time');
    update({ upload: uploadRate(completed), upProgress: 1 });
  } finally {
    clearInterval(tick);
    clearTimeout(mainTimer);
    if (graceTimer) clearTimeout(graceTimer);
    done();
  }
}

/** Split a 0..1 progress value into filled/empty terminal blocks and integer percent. */
export function barParts(progress, width = 20) {
  const ratio = Math.min(1, Math.max(0, Number(progress) || 0));
  const filled = Math.round(ratio * width);
  return {
    filled: '\u2588'.repeat(filled),
    empty: '\u2591'.repeat(width - filled),
    pct: Math.round(ratio * 100),
  };
}

/** Quality class for a live speed metric: good (green), mid (orange), bad (red). */
export function rateClass(kind, value) {
  if (value == null) return '';
  if (kind === 'download') return value >= 100 ? 'good' : value >= 25 ? 'mid' : 'bad';
  if (kind === 'upload') return value >= 50 ? 'good' : value >= 10 ? 'mid' : 'bad';
  if (kind === 'ping') return value <= 30 ? 'good' : value <= 80 ? 'mid' : 'bad';
  if (kind === 'jitter') return value <= 10 ? 'good' : value <= 30 ? 'mid' : 'bad';
  if (kind === 'loss') return value === 0 ? 'good' : value <= 2 ? 'mid' : 'bad';
  return '';
}

/** CLI status label matching a speed metric's quality tier. */
export function rateTag(kind, value) {
  if (value == null) return '';
  if (kind === 'download') return value >= 500 ? 'BLAZING' : value >= 100 ? 'FAST' : value >= 25 ? 'FAIR' : 'SLOW';
  if (kind === 'upload') return value >= 250 ? 'BLAZING' : value >= 50 ? 'FAST' : value >= 10 ? 'FAIR' : 'SLOW';
  if (kind === 'ping') return value <= 15 ? 'BLAZING' : value <= 30 ? 'FAST' : value <= 80 ? 'FAIR' : 'SLOW';
  if (kind === 'jitter') return value <= 10 ? 'GOOD' : value <= 30 ? 'FAIR' : 'POOR';
  if (kind === 'loss') return value === 0 ? 'GOOD' : value <= 2 ? 'FAIR' : 'POOR';
  return '';
}

/** Times in ms from resource timing entries. Null when the browser does not say. */
export function timings(first, download) {
  const span = (from, to) => (from > 0 && to > from ? to - from : null);
  return {
    ttfb: span(download?.requestStart, download?.responseStart),
    dns: span(first?.domainLookupStart, first?.domainLookupEnd),
    tls: span(first?.secureConnectionStart, first?.connectEnd),
  };
}

const ms = value => (value == null ? null : value < 1 ? '<1 ms' : `${Math.round(value)} ms`);
const unit = (value, digits, name) => (value == null ? null : `${value.toFixed(digits)} ${name}`);
const speedText = value => (value == null ? null : `${value.toFixed(value < 1 ? 2 : 1)} Mbps`);

function start() {
  const button = $('run');
  const status = $('status');
  let info = {};
  let result = {};
  let run = null;
  let drawn = 0;
  let asked = 0;

  function meter(label, text, progress, barCls, valueCls, badge) {
    if (text == null && progress == null) return null;
    const width = matchMedia('(max-width: 40rem)').matches ? 10 : 20;
    const { filled, empty, pct } = barParts(progress, width);
    const bar = el('span', 'bar',
      el('span', 'dim', '['),
      el('span', barCls, filled),
      el('span', 'dim', `${empty}] ${pct}%`),
    );
    bar.setAttribute('role', 'progressbar');
    bar.setAttribute('aria-label', `${label} progress`);
    bar.setAttribute('aria-valuemin', '0');
    bar.setAttribute('aria-valuemax', '100');
    bar.setAttribute('aria-valuenow', String(pct));
    const head = text == null
      ? el('span', 'dim', 'waiting...')
      : el('span', '', el('span', `big ${valueCls}`.trim(), text), badge ? ' ' : null, badge ? tag(badge, valueCls) : null);
    return [label, el('div', '', head, bar)];
  }

  const GAUGE_ARC = 270.18;
  const gaugeArc = $('gauge-arc');
  const gaugeNumber = $('gauge-number');
  const gaugeUnit = $('gauge-unit');
  const pillPing = $('phase-ping');
  const pillDown = $('phase-download');
  const pillUp = $('phase-upload');
  let activePhase = 'idle';

  function updateGauge() {
    if (!gaugeArc || !gaugeNumber || !gaugeUnit) return;
    const r = result;
    let frac = 0;
    let num = '--';
    let label = 'ready';
    let cls = 'gauge-arc';

    if (activePhase === 'ping') {
      frac = r.pingProgress ?? 0.08;
      num = r.ping == null ? '...' : r.ping.toFixed(0);
      label = 'ms ping';
      cls = 'gauge-arc phase-ping';
    } else if (activePhase === 'download') {
      frac = r.download > 0 ? Math.min(1, Math.log10(1 + r.download) / 3) : (r.downProgress ?? 0.05);
      num = r.download == null ? '...' : (r.download >= 100 ? r.download.toFixed(0) : r.download.toFixed(1));
      label = 'Mbps download';
      cls = 'gauge-arc phase-download';
    } else if (activePhase === 'upload') {
      frac = r.upload > 0 ? Math.min(1, Math.log10(1 + r.upload) / 3) : (r.upProgress ?? 0.05);
      num = r.upload == null ? '...' : (r.upload >= 100 ? r.upload.toFixed(0) : r.upload.toFixed(1));
      label = 'Mbps upload';
      cls = 'gauge-arc phase-upload';
    } else if (r.finished && r.download != null) {
      frac = Math.min(1, Math.log10(1 + r.download) / 3);
      num = r.download >= 100 ? r.download.toFixed(0) : r.download.toFixed(1);
      label = 'Mbps download';
      cls = 'gauge-arc phase-done';
    }

    gaugeArc.setAttribute('class', cls);
    gaugeArc.setAttribute('stroke-dashoffset', (GAUGE_ARC * (1 - Math.max(0, Math.min(1, frac)))).toFixed(2));
    gaugeNumber.textContent = num;
    gaugeUnit.textContent = label;

    const state = (name, done) => (activePhase === name ? 'active' : done ? 'done' : 'idle');
    if (pillPing) pillPing.dataset.state = state('ping', r.ping != null && activePhase !== 'ping');
    if (pillDown) pillDown.dataset.state = state('download', r.download != null && activePhase !== 'download' && activePhase !== 'ping');
    if (pillUp) pillUp.dataset.state = state('upload', Boolean(r.finished && r.upload != null));
  }

  // Stays in the page across redraws so it keeps its open state, focus and clicks.
  const more = el('details', '', el('summary', '', 'connection details'), el('dl', 'kv'));

  function draw() {
    drawn = performance.now();
    updateGauge();
    const r = result;
    const active = Boolean(run || r.finished || r.pingProgress != null);
    const rated = (kind, value, text, bold) => {
      if (text == null) return null;
      const cls = rateClass(kind, value);
      return el('span', '', el('span', `${bold ? 'big ' : ''}${cls}`.trim(), text), ' ', tag(rateTag(kind, value), cls));
    };
    const nodes = [];
    if (active) {
      nodes.push(metricGrid([
        {
          label: 'ping',
          value: unit(r.ping, 0, 'ms') ?? '...',
          tone: rateClass('ping', r.ping),
          badge: rateTag('ping', r.ping),
          progress: r.pingProgress ?? 0,
          meterClass: 'p-ping',
        },
        {
          label: 'download',
          value: speedText(r.download) ?? '...',
          tone: rateClass('download', r.download),
          badge: rateTag('download', r.download),
          progress: r.downProgress ?? 0,
          meterClass: 'p-down',
        },
        {
          label: 'upload',
          value: speedText(r.upload) ?? '...',
          tone: rateClass('upload', r.upload),
          badge: rateTag('upload', r.upload),
          progress: r.upProgress ?? 0,
          meterClass: 'p-up',
        },
      ]));
    }
    const details = kv([
      ['ip', copyValue(info.ipv4 || info.ipv6)],
      ['jitter', rated('jitter', r.jitter, unit(r.jitter, 1, 'ms'), true)],
      ['packet loss', rated('loss', r.loss, r.loss == null ? null : `${r.loss.toFixed(1)}%`, false)],
      ['test server', r.edge || (r.finished ? info.colo : null)],
      ['first byte (ttfb)', ms(r.ttfb)],
      ['dns lookup', ms(r.dns)],
      ['encryption (tls)', ms(r.tls)],
      ['network', r.finished ? info.asOrganization || info.asn : null],
      ['location', r.finished ? [info.city, info.country].filter(Boolean).join(', ') : null],
    ]);
    const out = $('out');
    if (!active || !details.childNodes.length) return out.replaceChildren(...nodes);
    more.lastChild.replaceWith(details);
    if (more.parentNode !== out) return out.replaceChildren(...nodes, more);
    while (more.previousSibling) more.previousSibling.remove();
    more.before(...nodes);
  }

  async function loadInfo() {
    const id = ++asked;
    const data = await api('/api/info').catch(() => null);
    if (data && id === asked) { info = data; draw(); }
  }

  function say(text, cls = 'dim') {
    status.className = cls;
    status.textContent = text;
  }

  function idle() {
    run = null;
    activePhase = 'idle';
    button.textContent = 'start speed test';
    updateGauge();
  }

  async function test() {
    const controller = run = new AbortController();
    const { signal } = controller;
    let fields = [];
    let phase = '';
    const begin = (name, ...keys) => {
      phase = name;
      activePhase = name;
      fields = keys;
      say(`testing ${name}...`);
      updateGauge();
    };
    const update = values => {
      if (signal.aborted) return;
      Object.assign(result, values);
      if (performance.now() - drawn > 100) draw();
    };
    const entries = () => performance.getEntriesByType('resource').filter(e => e.name.startsWith(`${HOST}/__down`));

    button.textContent = 'stop';
    result = {};
    draw();
    loadInfo();
    performance.clearResourceTimings();
    try {
      begin('ping', 'ping', 'jitter', 'loss');
      await measurePing(signal, update);
      const first = entries()[0];
      begin('download', 'download');
      await measureDownload(signal, update);
      Object.assign(result, timings(first, entries().filter(e => !e.name.includes('bytes=0&')).pop()));
      begin('upload', 'upload');
      await measureUpload(signal, update);
      result.finished = true;
      say('test complete');
    } catch (err) {
      if (signal.aborted) return; // stop already reported it, and a newer run may own the page
      for (const field of fields) delete result[field];
      say(`error: ${phase} test failed: ${err.message}`, 'err');
    }
    draw();
    idle();
  }

  const stop = () => {
    if (!run) return false;
    run.abort();
    say('stopped');
    draw();
    idle();
    return true;
  };
  button.addEventListener('click', () => { if (!stop()) test(); });
  addEventListener('kapadia:cancel', e => { if (stop()) e.preventDefault(); });
}

if (typeof document !== 'undefined') start();
