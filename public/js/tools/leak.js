import { $, api, el, kv, metricGrid, related, sec } from '../lib.js';

// Added by the edge, and either repeated under network or of no interest.
const SKIP = new Set(['cf-connecting-ip', 'cf-ray', 'cf-visitor', 'x-forwarded-proto', 'x-real-ip']);
const known = value => (value === null || value === undefined || value === '' ? 'not reported' : value);
const yesNo = value => (value === undefined ? 'not reported' : value ? 'yes' : 'no');

export function serverRows(data) {
  return {
    network: [
      ['ip address', data.ip],
      ['http protocol', data.httpProtocol],
      ['tls version', data.tlsVersion],
      ['tls cipher', data.tlsCipher],
      ['connection latency', data.clientTcpRtt == null ? null : `${data.clientTcpRtt} ms`],
      ['nearest server', data.colo],
    ].map(([label, value]) => [label, known(value)]),
    headers: Object.entries(data.headers || {}).filter(([name]) => !SKIP.has(name)),
  };
}

export function webglRows(canvas) {
  try {
    const gl = canvas.getContext('webgl') || canvas.getContext('experimental-webgl');
    if (!gl) return [['graphics (webgl)', 'not available']];
    const debug = gl.getExtension('WEBGL_debug_renderer_info');
    return [
      ['graphics vendor', debug ? known(gl.getParameter(debug.UNMASKED_VENDOR_WEBGL)) : 'not available'],
      ['graphics card', debug ? known(gl.getParameter(debug.UNMASKED_RENDERER_WEBGL)) : 'not available'],
    ];
  } catch {
    return [['graphics (webgl)', 'could not be read']];
  }
}

function browserRows() {
  const n = navigator;
  return [
    ['user agent', known(n.userAgent)],
    ['platform', known(n.platform || n.userAgentData?.platform)],
    ['language', known(n.language)],
    ['languages', known(n.languages?.join(', '))],
    ['screen', `${screen.width}x${screen.height}`],
    ['window', `${innerWidth}x${innerHeight}`],
    ['color depth', known(screen.colorDepth && `${screen.colorDepth}-bit`)],
    ['timezone', known(Intl.DateTimeFormat().resolvedOptions().timeZone)],
    ['utc offset', `${-new Date().getTimezoneOffset() / 60} hours`],
    ['do not track', n.doNotTrack || 'unspecified'],
    ['cpu threads', known(n.hardwareConcurrency)],
    ['device memory', known(n.deviceMemory && `${n.deviceMemory} GB`)],
    ['cookies enabled', yesNo(n.cookieEnabled)],
    ['pdf viewer', yesNo(n.pdfViewerEnabled)],
    ...webglRows(el('canvas')),
  ];
}

async function start() {
  const status = $('status');
  const tz = known(Intl.DateTimeFormat().resolvedOptions().timeZone);
  const res = `${screen.width}x${screen.height}`;
  const summaryHost = el('div', '');
  const paintSummary = (ip = 'checking...', colo = 'checking...') => {
    summaryHost.replaceChildren(metricGrid([
      { label: 'your public ip', value: ip, copy: ip && !ip.includes('...') && ip !== 'not reported' ? ip : null },
      { label: 'nearest server', value: colo },
      { label: 'screen size', value: res, sub: `window ${innerWidth}x${innerHeight}` },
      { label: 'timezone', value: tz, sub: navigator.language || null },
    ]));
  };
  paintSummary();
  const browser = sec('your browser & device', kv(browserRows()));
  $('out').replaceChildren(summaryHost, browser, related(['scan', 'open ports and reputation of your ip address', 'self']));
  status.className = 'dim';
  status.textContent = 'checking your connection...';
  try {
    const data = await api('/api/leak');
    const { network, headers } = serverRows(data);
    paintSummary(known(data.ip), known(data.colo));
    browser.before(
      sec('your connection', kv(network)),
      el('details', '',
        el('summary', '', `request headers sent by your browser (${headers.length})`),
        kv(headers)),
    );
    status.textContent = '';
  } catch (err) {
    paintSummary('unavailable', 'unavailable');
    status.className = 'err';
    status.textContent = `error: could not read connection details from the server: ${err.message}`;
  }
}

if (typeof document !== 'undefined') start();
