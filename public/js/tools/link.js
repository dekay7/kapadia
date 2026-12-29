import { $, api, el, findings, kv, onArg, onRun, related, sec, tag } from '../lib.js';
import { intelRows } from '../intel.js';

/** What the user typed, as an http(s) URL. A bare host gets https://. */
export function toUrl(raw) {
  const text = raw.trim();
  if (!text) throw new Error('enter a url');
  const http = /^https?:\/\//i.test(text);
  if (!http && /^([a-z][a-z0-9+.-]*:\/\/|(javascript|data|mailto|file|tel|ftp):)/i.test(text)) {
    throw new Error('only http and https urls can be inspected');
  }
  const url = http ? text : `https://${text}`;
  try { new URL(url); } catch { throw new Error('not a valid url'); }
  return url;
}

export function days(n) {
  if (n < 1) return 'less than 1 day';
  if (n < 365) return n === 1 ? '1 day' : `${n} days`;
  const rest = n % 365;
  return `${Math.floor(n / 365)}yr${rest ? ` ${rest}d` : ''}`;
}

const date = iso => {
  if (!iso) return null;
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? iso : d.toISOString().slice(0, 10);
};

const GRADE_CLASS = { A: 'ok', B: 'ok', C: 'warn', D: 'high', F: 'critical' };
const GRADE_TAG = { A: 'PASS', B: 'PASS', C: 'WARN', D: 'RISK', F: 'RISK' };

function summary(data) {
  const unverified = data.verified === false || data.score === null;
  const hops = data.hops?.length ?? 0;
  const redirects = data.hops?.filter(h => h.status >= 300 && h.status < 400).length ?? 0;
  // Without a VirusTotal answer a good grade is only half a check, so it is not shown as a pass.
  const vt = data.intel?.virustotal;
  const partial = GRADE_TAG[data.grade] === 'PASS' && !(vt?.ok && vt.found && vt.total);
  const cls = partial ? 'warn' : GRADE_CLASS[data.grade] || '';
  const badge = partial ? 'PARTIAL' : GRADE_TAG[data.grade] || '';
  return el('div', '',
    unverified
      ? el('p', 'big warn', tag('WARN', 'warn'), ` ${data.verdict || 'the destination could not be inspected'}`)
      : el('p', `big ${cls}`, badge ? tag(badge, cls) : null, `${badge ? ' ' : ''}${data.score}/100, grade ${data.grade}: ${data.verdict}`),
    unverified ? el('p', 'warn', 'not scored: the final destination was not inspected') : null,
    el('p', 'dim', `${hops} hop${hops === 1 ? '' : 's'}, ${redirects} redirect${redirects === 1 ? '' : 's'}`));
}

function hopItem(hop, last) {
  const marks = [];
  if (hop.status !== null && hop.status !== undefined) marks.push([String(hop.status), hop.status >= 400 ? 'err' : 'dim']);
  if (hop.unreachable) marks.push(['unreachable', 'err']);
  if (hop.domainChanged) marks.push(['domain change', 'warn']);
  if (hop.downgrade) marks.push(['https downgrade', 'critical']);
  if (hop.metaRefresh) marks.push(['meta refresh', 'warn']);
  // Where the last hop points, when that address was never requested.
  const next = last && (hop.location || hop.metaRefresh);
  return el('li', '',
    el('div', '', hop.url),
    marks.length ? el('div', '', ...marks.flatMap(([text, cls], i) => [i ? ', ' : null, el('span', cls, text)])) : null,
    hop.error ? el('div', 'err', hop.error) : null,
    next ? el('div', 'warn', `points on to ${next} (not followed)`) : null);
}

function domainRows(data) {
  const d = data.domain;
  const rows = [['domain', data.finalBaseDomain]];
  if (d) {
    const expiry = d.expiryDays;
    rows.push(
      ['registrar', d.registrar || 'not listed'],
      ['registered', date(d.registered)],
      ['age', d.agedays === null || d.agedays === undefined ? null : days(d.agedays), d.agedays < 90 ? 'warn' : ''],
      ['expires', date(d.expires)],
      expiry === null || expiry === undefined ? null
        : expiry < 0 ? ['expired', `${days(-expiry)} ago`, 'err']
          : ['expires in', days(expiry), expiry < 30 ? 'warn' : ''],
      ['updated', date(d.updated)],
      ['domain status', d.status?.join(', ')],
      ['name servers', d.nameservers?.join(', ')]);
  } else if (data.rdapError) {
    rows.push(['registration', 'no registration record found, or the lookup failed', 'warn']);
  }
  rows.push(
    ['ip address (ipv4)', data.dns?.a?.join(', ')],
    ['ip address (ipv6)', data.dns?.aaaa?.join(', ')],
    data.finalTld ? ['domain ending', `.${data.finalTld}${data.suspiciousTld ? ' (often abused)' : ''}`, data.suspiciousTld ? 'warn' : ''] : null);
  return rows;
}

export function render(data) {
  const hops = data.hops ?? [];
  const threats = intelRows(data.intel);
  const site = data.finalHostname?.includes('.') ? data.finalHostname : null;
  const domain = kv(domainRows(data));
  return [
    summary(data),
    data.signals?.length ? sec('warnings & signals', findings(data.signals.map(s => ({
      level: s.level,
      text: s.reason,
      detail: s.deduction > 0 ? `-${s.deduction} points` : null,
    })))) : null,
    // "man" is what indents a numbered list
    hops.length ? sec('where this link goes', el('div', 'man', el('ol', '', ...hops.map((h, i) => hopItem(h, i === hops.length - 1))))) : null,
    domain.childNodes.length ? sec('website registration', domain) : null,
    threats.length ? sec('known threats', kv(threats)) : null,
    data.verified ? related(
      site && ['scan', 'how well the site is secured', site],
      ['chain', 'third-party scripts on the page', data.finalUrl],
    ) : null,
  ];
}

if (typeof document !== 'undefined') {
  onRun($('form'), async () => {
    const url = toUrl($('url').value);
    $('url').value = url;
    return render(await api('/api/link', { url }, 90000));
  });
  onArg(url => {
    $('url').value = url;
    $('form').requestSubmit();
  });
}
