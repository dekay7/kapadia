import { $, api, el, kv, link, metricGrid, onArg, onRun, related, sec, verdictCard } from '../lib.js';
import { brokerLinks, parsePerson, socialLinks } from './osint/people.js';

/** What to look up: { mode, target }. mode "auto" works it out from the input. */
export function detect(input, mode = 'auto') {
  let text = String(input ?? '').trim().replace(/^mailto:/i, '');
  if (mode === 'auto') {
    if (text.indexOf('@') > 0) mode = 'email';
    else mode = /[\s,]/.test(text) ? 'name' : 'username';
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
/** Profile details as one line: "name: jane, followers: 12". */
export function details(data) {
  return Object.entries(data ?? {})
    .filter(([, value]) => value !== null && value !== undefined && value !== '')
    .map(([key, value]) => `${key.replace(/([a-z])([A-Z])/g, '$1 $2').toLowerCase()}: ${typeof value === 'boolean' ? (value ? 'yes' : 'no') : value}`)
    .join(', ');
}

function showUsername({ username, platforms = {} }) {
  const { found, missing, failed } = sortPlatforms(platforms);
  return [
    metricGrid([
      { label: 'sites checked', value: String(found.length + missing.length) },
      { label: 'profiles found', value: String(found.length), tone: found.length ? 'ok' : '' },
      { label: 'not found', value: String(missing.length) },
      failed.length ? { label: 'check yourself', value: String(failed.length), tone: 'warn' } : null,
    ]),
    found.length ? sec('profiles found',
      note('the same username can belong to different people.'),
      kv(found.map(p => {
      const about = details(p.data);
      return [p.label, el('div', '', link(p.profileUrl), about ? note(about) : null)];
    }))) : null,
    failed.length ? sec('check these yourself',
      note('these sites gave no clear answer. open the link to see.'),
      kv(failed.map(p => [p.label, el('span', '', link(p.profileUrl), ` (${p.timedOut ? 'timed out' : p.error})`)]))) : null,
    missing.length ? el('details', '',
      el('summary', '', `not found on ${missing.length} site${missing.length === 1 ? '' : 's'}`),
      kv(missing.map(p => [p.label, el('span', '', link(p.profileUrl), p.note ? ` (${p.note})` : null)]))) : null,
  ];
}

const brokerRow = b => [b.name, el('div', '',
  el('div', 'broker-links', link(b.url, b.filled ? 'search' : 'open site'), link(b.optOut, 'opt out')),
  note(b.note))];

function showPerson(person) {
  const brokers = brokerLinks(person);
  const filled = brokers.filter(b => b.filled);
  const byHand = brokers.filter(b => !b.filled);
  const place = [person.city, person.state].filter(Boolean).join(', ');
  return [
    kv([['name', `${person.first} ${person.last}`], ['place', place || 'anywhere in the US']]),
    sec('people-search sites',
      note('open search to see if they are listed, then opt out. each site sees the search you open.'),
      kv(filled.map(brokerRow))),
    sec('search these by hand', kv(byHand.map(brokerRow))),
    sec('social profiles by name', kv(socialLinks(person).map(([name, url]) => [name, link(url, 'search')]))),
    sec('remove from many places at once', kv([
      ['California residents', link('https://privacy.ca.gov/drop/', 'one request to every registered data broker')],
      ['Google results', link('https://myactivity.google.com/results-about-you', 'remove pages showing your contact details')],
    ])),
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
    if (!target) throw new Error('enter a name, username or email address');
    if (mode === 'name') return showPerson(parsePerson(target));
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
