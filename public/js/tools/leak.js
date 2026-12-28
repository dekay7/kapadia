import { $, api, el, kv, sec } from '../lib.js';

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
      ['tcp rtt', data.clientTcpRtt == null ? null : `${data.clientTcpRtt} ms`],
      ['edge', data.colo],
    ].map(([label, value]) => [label, known(value)]),
    headers: Object.entries(data.headers || {}).filter(([name]) => !SKIP.has(name)),
  };
}

export function webglRows(canvas) {
  try {
    const gl = canvas.getContext('webgl') || canvas.getContext('experimental-webgl');
    if (!gl) return [['webgl', 'not available']];
    const debug = gl.getExtension('WEBGL_debug_renderer_info');
    return [
      ['webgl vendor', debug ? known(gl.getParameter(debug.UNMASKED_VENDOR_WEBGL)) : 'not available'],
      ['webgl renderer', debug ? known(gl.getParameter(debug.UNMASKED_RENDERER_WEBGL)) : 'not available'],
    ];
  } catch {
    return [['webgl', 'could not be read']];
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
  const browser = sec('browser', kv(browserRows()));
  $('out').replaceChildren(browser);
  status.className = 'dim';
  status.textContent = 'asking the server...';
  try {
    const { network, headers } = serverRows(await api('/api/leak'));
    browser.before(sec('network', kv(network)), sec('headers', kv(headers)));
    status.textContent = '';
  } catch (err) {
    status.className = 'err';
    status.textContent = `error: the server part (network and headers) failed: ${err.message}`;
  }
}

if (typeof document !== 'undefined') start();
