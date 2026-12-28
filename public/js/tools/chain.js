import { $, api, el, kv, onArg, onRun, sec } from '../lib.js';

const MAX_RESOURCES = 20; // the api checks no more than this
const ORDER = ['critical', 'high', 'medium', 'unknown', 'low'];

/** What the user typed, as an http(s) URL. A bare host gets https://. */
export function toUrl(raw) {
  const text = raw.trim();
  if (!text) throw new Error('enter a url');
  const http = /^https?:\/\//i.test(text);
  if (!http && /^([a-z][a-z0-9+.-]*:\/\/|(javascript|data|mailto|file|tel|ftp):)/i.test(text)) {
    throw new Error('only http and https urls can be audited');
  }
  const url = http ? text : `https://${text}`;
  try { new URL(url); } catch { throw new Error('not a valid url'); }
  return url;
}

/** A resource that was not fully checked is never shown as low. */
export function riskOf(r) {
  const risk = ORDER.includes(r.risk) ? r.risk : 'unknown';
  return risk === 'low' && (r.error || r.truncated) ? 'unknown' : risk;
}

export function tally(data) {
  const list = data.resources;
  const checked = list.filter(r => !r.error && !r.truncated);
  const unverified = data.unverified_count ?? list.length - checked.length;
  return {
    resources: data.resource_count,
    protected: checked.filter(r => r.sri_present && r.sri_match === true).length,
    mismatch: checked.filter(r => r.sri_match === false).length,
    unprotected: data.unprotected_count,
    unverified,
    risk: data.overall_risk === 'low' && unverified ? 'unknown' : data.overall_risk,
  };
}

export const byRisk = list => [...list].sort((a, b) =>
  ORDER.indexOf(riskOf(a)) - ORDER.indexOf(riskOf(b)) || (b.risk_score || 0) - (a.risk_score || 0));

const yesNo = (value, otherwise) => (value === true ? 'yes' : value === false ? 'no' : otherwise);
const tone = value => (value === false ? 'bad' : value === true ? '' : 'dim');

export function resourceRows(r) {
  const n = r.npm;
  const unread = r.error ? 'not checked: fetch or analysis failed' : r.truncated ? 'not checked: too big to hash' : null;
  return [
    ['url', r.src],
    ['error', r.error, 'err'],
    r.truncated ? ['truncated', 'too big to hash', 'warn'] : null,
    ['risk score', r.risk_score],
    ['sha-256', r.sha256],
    ['sha-256 b64', r.sha256b64],
    ['sha-512', r.sha512],
    ['sha-512 b64', r.sha512b64],
    ['sri present', yesNo(r.sri_present, 'unknown')],
    ['sri expected', r.sri_expected],
    ['sri match', yesNo(r.sri_match, unread || (r.sri_present ? 'could not be compared' : 'no sri to compare')), tone(r.sri_match)],
    n ? ['cdn', n.cdn] : null,
    n?.pkg ? ['npm package', `${n.pkg}@${n.version}`] : ['npm package', 'none recognised', 'dim'],
    n ? ['npm file', n.file] : null,
    n ? ['npm integrity', n.integrity ? `${n.integrity}${n.integrity_type ? ` (${n.integrity_type})` : ''}` : n.error || 'not published'] : null,
    n ? ['npm match', yesNo(r.npm_match, unread || (n.integrity_type === 'tarball'
      ? 'cannot be compared: the registry hashes the whole package' : 'cannot be compared')), tone(r.npm_match)] : null,
    ['consensus', r.consensus_match === true ? 'same content on two fetches'
      : r.consensus_match === false ? 'different content on two fetches. this may indicate content injection'
        : unread || (r.sri_match === true ? 'not needed: sri matched' : 'could not be compared'), tone(r.consensus_match)],
  ];
}

function resource(r) {
  const risk = riskOf(r);
  const details = el('details', '',
    el('summary', '', el('span', risk === 'unknown' ? 'warn' : risk, risk), ` ${r.src}`),
    kv(resourceRows(r)));
  details.open = risk === 'critical';
  return el('li', '', details);
}

function copyButton(data) {
  const button = el('button', '', 'copy report');
  button.type = 'button';
  button.addEventListener('click', async () => {
    try {
      await navigator.clipboard.writeText(JSON.stringify(data, null, 2));
      button.textContent = 'copied';
    } catch {
      button.textContent = 'copy failed';
    }
  });
  return button;
}

export function render(data) {
  const t = tally(data);
  const capped = data.resources.length >= MAX_RESOURCES;
  const riskClass = { unknown: 'warn', low: 'ok' }[t.risk] || t.risk;
  const notes = [
    data.has_payment_form ? 'payment form on this page: a compromised script could capture what is typed into it' : null,
    data.has_auth_form ? 'login form on this page: a compromised script could capture what is typed into it' : null,
    data.truncated ? 'page truncated: it was too large to read in full, so later resources were not checked' : null,
    capped ? `only the first ${MAX_RESOURCES} resources are checked` : null,
  ].filter(Boolean);
  const clean = t.risk === 'low' && t.resources > 0 && !t.unverified && !data.truncated && !capped;

  return [
    el('div', '',
      el('p', `big ${riskClass}`, `${t.risk} risk, score ${data.overall_score}`),
      clean ? el('p', 'dim', 'no tampering indicators found') : null,
      t.unverified ? el('p', 'warn', 'some resources could not be checked') : null),
    kv([
      ['page', data.fetched_url],
      ['resources', t.resources],
      ['protected', t.protected],
      ['unprotected', t.unprotected, t.unprotected ? 'warn' : ''],
      t.mismatch ? ['sri mismatch', t.mismatch, 'bad'] : null,
      ['not checked', t.unverified, t.unverified ? 'warn' : ''],
    ]),
    ...notes.map(note => el('p', 'warn', note)),
    data.resources.length
      ? sec('resources', el('ul', '', ...byRisk(data.resources).map(resource)))
      : el('p', 'dim', 'no third-party scripts or stylesheets found'),
    copyButton(data),
  ];
}

if (typeof document !== 'undefined') {
  onRun($('form'), async () => {
    const url = toUrl($('url').value);
    $('url').value = url;
    return render(await api('/api/chain', { url }, 90000));
  });
  onArg(url => {
    $('url').value = url;
    $('form').requestSubmit();
  });
}
