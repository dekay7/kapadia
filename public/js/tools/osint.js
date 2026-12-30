import { $, api, el, kv, link, metricGrid, onArg, onRun, related, sec, verdictCard } from '../lib.js';

/** What to look up: { mode, target }. mode "auto" works it out from the input. */
export function detect(input, mode = 'auto') {
  let text = String(input ?? '').trim().replace(/^mailto:/i, '');
  if (mode === 'auto') {
    mode = text.indexOf('@') > 0 ? 'email' : 'username';
  }
  if (mode === 'username') text = text.replace(/^@/, '');
  return { mode, target: text };
}

/** Split platform results. A failed lookup is never "not found". */
export function sortPlatforms(platforms) {
  const all = Object.values(platforms);
  return {
    found: all.filter(p => p.found),
    missing: all.filter(p => !p.found && !p.timedOut && !p.error),
    failed: all.filter(p => !p.found && (p.timedOut || p.error)),
  };
}

const note = (text, cls = 'dim') => el('p', cls, text);
function platformRows(data) {
  return Object.entries(data ?? {}).map(([key, value]) => {
    if (value === null || value === undefined || value === '') return null;
    const label = key.replace(/([a-z])([A-Z])/g, '$1 $2').replace(/_/g, ' ').toLowerCase();
    if (typeof value === 'boolean') return [label, value ? 'yes' : 'no'];
    return [label, /^https?:\/\//i.test(value) ? link(String(value)) : String(value)];
  });
}

function showUsername({ username, platforms = {} }) {
  const { found, missing, failed } = sortPlatforms(platforms);
  return [
    metricGrid([
      { label: 'sites checked', value: String(Object.keys(platforms).length) },
      { label: 'profiles found', value: String(found.length), tone: found.length ? 'ok' : '' },
      { label: 'not found', value: String(missing.length) },
      failed.length ? { label: 'could not check', value: String(failed.length), tone: 'warn' } : null,
    ]),
    ...found.map(p => sec(`${p.label.toLowerCase()} @${username}`,
      kv([['profile', link(p.profileUrl)], ...platformRows(p.data)]))),
    missing.length ? el('details', '',
      el('summary', '', `not found on ${missing.length} site${missing.length === 1 ? '' : 's'}`),
      kv(missing.map(p => [p.label, el('span', '', link(p.profileUrl), p.note ? ` (${p.note})` : null)]))) : null,
    failed.length ? sec('could not check', kv(failed.map(p =>
      [p.label, p.timedOut ? 'timed out' : p.error, 'warn']))) : null,
  ];
}

function showEmail(data) {
  const mx = data.mx ?? [];
  // "0 ." is a null MX: the domain says it takes no mail.
  const nullMx = mx.length > 0 && mx.every(r => !r.exchange);
  let website = ['website', data.domainHasWebsite ? 'has an a record' : 'no a record'];
  if (data.domainHasWebsite === null) website = ['website', 'could not check', 'warn'];

  let mailServer = data.acceptsMail ? 'no mx records, so mail goes to the website address' : 'no mx records';
  if (nullMx) mailServer = 'refuses all mail (null mx)';
  else if (data.hasMailRecords) mailServer = 'configured';

  const tone = data.isDisposable || mailServer !== 'configured' ? 'warn' : 'ok';
  const badge = data.isDisposable ? 'DISPOSABLE' : mailServer === 'configured' ? 'ACTIVE' : 'WARN';
  const headline = data.isDisposable
    ? 'likely a temporary or disposable email domain'
    : mailServer === 'configured'
      ? `mail server is active (${data.mailProvider || data.domain})`
      : mailServer;

  return [
    verdictCard({ badge, tone, headline, meta: data.email }),
    sec('address details', kv([
      ['address', data.email],
      ['username part', data.localPart],
      ['domain', data.domain],
      ['mail server', mailServer, mailServer === 'configured' ? 'ok' : 'warn'],
      ['free provider', data.isFreeProvider ? 'yes' : 'no'],
      ['disposable', data.isDisposable ? 'likely disposable' : 'not on blocklist', data.isDisposable ? 'warn' : 'ok'],
      ['mail provider', data.mailProvider],
      data.domainHasWebsite !== undefined && website,
    ])),
    sec('mail servers (mx)', mx.length && !nullMx
      ? kv(mx.map(r => [`priority ${r.priority}`, r.exchange]))
      : note(nullMx ? 'this domain refuses all email (null mx)' : 'no mail servers found', 'warn')),
    related(['scan', `email security of ${data.domain} (spf, dkim, dmarc)`, data.domain]),
  ];
}

const SHOW = { username: showUsername, email: showEmail };

if (typeof document !== 'undefined') {
  const form = $('form');
  const input = $('target');

  onRun(form, async () => {
    const { mode, target } = detect(input.value, form.elements.mode.value);
    if (!target) throw new Error('enter a username or email address');
    const json = await api('/api/osint', { mode, target });
    return [
      kv([
        ['looked up as', mode],
        ['target', target],
        ['checked at', new Date(json.timestamp).toLocaleTimeString()],
      ]),
      ...SHOW[mode](json.data),
    ];
  });

  onArg(arg => {
    input.value = arg;
    form.elements.mode.value = 'auto';
    form.requestSubmit();
  });
}
