import { $, api, kv } from '../lib.js';

const HOST = 'https://speed.cloudflare.com';
const PINGS = 20;
const WARMUP = 3; // the first pings include connection setup
const STREAMS = 4;
const PHASE_MS = 10000;
const DOWN_BYTES = 100 * 1024 * 1024; // refused without a Referer header, so Referrer-Policy must send the origin
const MAX_CHUNK = 15 * 1024 * 1024;

export function pingStats(rtts, lost) {
  const used = rtts.length > WARMUP ? rtts.slice(WARMUP) : rtts;
  const mean = used.reduce((a, b) => a + b, 0) / used.length;
  const jitter = Math.sqrt(used.reduce((a, t) => a + (t - mean) ** 2, 0) / used.length);
  return { ping: mean, jitter, loss: (lost / (rtts.length + lost)) * 100 };
}

export const mbps = (bytes, ms) => (bytes * 8) / ms / 1000;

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
  const timer = setTimeout(abort, ms);
  const done = () => {
    clearTimeout(timer);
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
  for (let i = 0; i < PINGS; i++) {
    const { phase, done } = child(signal, 3000);
    const start = performance.now();
    try {
      const res = await request(`${HOST}/__down?bytes=0&r=${i}`, { method: 'HEAD', signal: phase.signal });
      rtts.push(performance.now() - start);
      edge ||= res.headers.get('cf-ray')?.split('-')[1]?.toUpperCase() || null;
    } catch (err) {
      signal.throwIfAborted();
      if (err.status) throw err;
      lost++;
    } finally {
      done();
    }
    if (rtts.length) update({ ...pingStats(rtts, lost), loss: null, edge });
  }
  if (!rtts.length) throw new Error('could not reach speed.cloudflare.com');
  update({ ...pingStats(rtts, lost), edge });
}

export async function measureDownload(signal, update, duration = PHASE_MS) {
  const { phase, done } = child(signal, duration);
  const start = performance.now();
  let bytes = 0;
  const speed = () => mbps(bytes, performance.now() - start);
  try {
    await Promise.all(Array.from({ length: STREAMS }, async (_, i) => {
      try {
        const res = await request(`${HOST}/__down?bytes=${DOWN_BYTES}&r=${i}`, { signal: phase.signal });
        const reader = res.body.getReader();
        for (;;) {
          const chunk = await reader.read();
          if (chunk.done) break;
          bytes += chunk.value.length;
          if (performance.now() - start > 100) update({ download: speed() });
        }
      } catch (err) {
        if (!phase.signal.aborted) throw err;
      }
    }));
    signal.throwIfAborted();
    if (!bytes) throw new Error('no data received');
    update({ download: speed() });
  } finally {
    done();
  }
}

export async function measureUpload(signal, update, duration = PHASE_MS) {
  const { phase, done } = child(signal, duration);
  let bytes = 0;
  let time = 0; // summed over successful requests
  let workers = 0; // streams with at least one successful request
  let failure = null;
  const speed = () => mbps(bytes, time) * workers;

  async function worker(id) {
    let size = 100 * 1024;
    let succeeded = false;
    for (let n = 0; !phase.signal.aborted; n++) {
      const start = performance.now();
      try {
        const res = await request(`${HOST}/__up?w=${id}&r=${n}`, {
          method: 'POST', body: new Blob([new Uint8Array(size)]), signal: phase.signal,
        });
        await res.arrayBuffer();
        const took = performance.now() - start;
        if (!succeeded) { succeeded = true; workers++; }
        bytes += size;
        time += took;
        update({ upload: speed() });
        // Aim for about 300ms a request so round trips do not dominate.
        if (took < 300) size = Math.min(size * (took < 150 ? 4 : 2), MAX_CHUNK);
      } catch (err) {
        if (phase.signal.aborted) break;
        failure = err;
        await pause(500);
      }
    }
  }

  try {
    await Promise.all(Array.from({ length: STREAMS }, (_, i) => worker(i)));
    signal.throwIfAborted();
    if (!workers) throw failure || new Error('no upload finished in time');
    update({ upload: speed() });
  } finally {
    done();
  }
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

function start() {
  const button = $('run');
  const status = $('status');
  let info = {};
  let result = {};
  let run = null;
  let drawn = 0;
  let asked = 0;

  function draw() {
    drawn = performance.now();
    const r = result;
    const conn = r.finished ? navigator.connection : null;
    $('out').replaceChildren(kv([
      ['ip', info.ipv4 || info.ipv6],
      ['download', unit(r.download, 1, 'Mbps'), 'big'],
      ['upload', unit(r.upload, 1, 'Mbps'), 'big'],
      ['ping', unit(r.ping, 0, 'ms'), 'big'],
      ['jitter', unit(r.jitter, 1, 'ms'), 'big'],
      ['packet loss', r.loss == null ? null : `${r.loss.toFixed(1)}%`],
      ['edge', r.edge || (r.finished ? info.colo : null)],
      ['ttfb', ms(r.ttfb)],
      ['dns', ms(r.dns)],
      ['tls', ms(r.tls)],
      ['network', r.finished ? info.asOrganization || info.asn : null],
      ['location', r.finished ? [info.city, info.country].filter(Boolean).join(', ') : null],
      ['connection type', conn?.effectiveType],
      ['bandwidth hint', conn?.downlink == null ? null : `${conn.downlink} Mbps`],
    ]));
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
    button.textContent = 'run test';
  }

  async function test() {
    const controller = run = new AbortController();
    const { signal } = controller;
    let fields = [];
    let phase = '';
    const begin = (name, ...keys) => {
      phase = name;
      fields = keys;
      say(`testing ${name}...`);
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

  button.addEventListener('click', () => {
    if (!run) return test();
    run.abort();
    say('stopped');
    draw();
    idle();
  });
  loadInfo();
}

if (typeof document !== 'undefined') start();
