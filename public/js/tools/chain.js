import { $, api, el, kv, metricGrid, onArg, onRun, related, sec, verdictCard } from '../lib.js';

const MAX_RESOURCES = 20; // the api checks no more than this
const MAX_PER_ORIGIN = 4;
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
    skipped: data.skipped_count || 0,
    risk: data.overall_risk === 'low' && unverified ? 'unknown' : data.overall_risk,
  };
}

export const byRisk = list => [...list].sort((a, b) =>
  ORDER.indexOf(riskOf(a)) - ORDER.indexOf(riskOf(b)) || (b.risk_score || 0) - (a.risk_score || 0));

const yesNo = (value, otherwise) => (value === true ? 'yes' : value === false ? 'no' : otherwise);
const tone = value => (value === false ? 'bad' : value === true ? 'ok' : 'dim');

export function resourceRows(r) {
  const n = r.npm;
  const unread = r.error ? 'not checked: could not download or read' : r.truncated ? 'not checked: file too large to hash' : null;
  return [
    ['url', r.src],
    ['error', r.error, 'err'],
    r.truncated ? ['truncated', 'file too large to hash', 'warn'] : null,
    ['risk score', r.risk_score],
    ['sha-256', r.sha256],
    ['sha-256 b64', r.sha256b64],
    ['sha-512', r.sha512],
    ['sha-512 b64', r.sha512b64],
    ['integrity lock (sri)', yesNo(r.sri_present, 'unknown')],
    ['expected hash', r.sri_expected],
    ['matches expected hash', yesNo(r.sri_match, unread || (r.sri_present ? 'could not be compared' : 'no integrity lock set')), tone(r.sri_match)],
    n ? ['cdn', n.cdn] : null,
    n?.pkg ? ['npm package', `${n.pkg}@${n.version}`] : ['npm package', 'none recognised', 'dim'],
    n ? ['npm file', n.file] : null,
    n ? ['npm integrity', n.integrity ? `${n.integrity}${n.integrity_type ? ` (${n.integrity_type})` : ''}` : n.error || 'not published'] : null,
    n ? ['matches npm package', yesNo(r.npm_match, unread || (n.integrity_type === 'tarball'
      ? 'cannot be compared: the registry hashes the whole package' : 'cannot be compared')), tone(r.npm_match)] : null,
    ['consistency check', r.consensus_match === true ? 'same content on two downloads'
      : r.consensus_match === false ? 'different content on two downloads. the file may be changing or tampered with'
        : unread || (r.sri_match === true ? 'not needed: integrity hash matched' : 'could not be compared'), tone(r.consensus_match)],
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
  const riskClass = { unknown: 'warn', low: 'ok' }[t.risk] || t.risk;
  const riskTag = { low: 'PASS', medium: 'WARN', unknown: 'WARN', high: 'RISK', critical: 'RISK' }[t.risk] || '';
  const notes = [
    data.has_payment_form ? 'payment form on this page: a compromised script could capture what is typed into it' : null,
    data.has_auth_form ? 'login form on this page: a compromised script could capture what is typed into it' : null,
    data.truncated ? 'page truncated: it was too large to read in full, so later resources were not checked' : null,
    t.skipped ? `${t.skipped} more external files were not checked. at most ${MAX_RESOURCES} are, and ${MAX_PER_ORIGIN} from one place` : null,
  ].filter(Boolean);
  const clean = t.risk === 'low' && t.resources > 0 && !t.unverified && !data.truncated && !t.skipped;

  return [
    verdictCard({
      badge: riskTag || 'INFO',
      tone: riskClass,
      headline: `${t.risk} risk (score ${data.overall_score})`,
      detail: clean
        ? 'no signs of tampering found.'
        : t.unverified
          ? 'some external files could not be checked.'
          : null,
      meta: data.fetched_url,
    }),
    metricGrid([
      { label: 'external files', value: String(t.resources) },
      { label: 'protected (locked)', value: String(t.protected), tone: t.protected ? 'ok' : '' },
      { label: 'unprotected', value: String(t.unprotected), tone: t.unprotected ? 'warn' : '' },
      t.mismatch
        ? { label: 'hash mismatch', value: String(t.mismatch), tone: 'bad' }
        : { label: 'could not check', value: String(t.unverified), tone: t.unverified ? 'warn' : '' },
    ]),
    ...notes.map(note => el('p', 'warn', note)),
    data.resources.length
      ? sec('external scripts & styles', el('ul', '', ...byRisk(data.resources).map(resource)))
      : el('p', 'dim', 'no external scripts or stylesheets found'),
    copyButton(data),
    related(
      ['link', 'is this page safe to open', data.fetched_url],
      ['scan', 'how well the site is secured', new URL(data.fetched_url).hostname],
    ),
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
