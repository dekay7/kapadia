import { $, api, el, kv, link, onArg, onRun, sec, tag } from '../lib.js';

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
const spoofing = spoofable => [
  'spoofing',
  el('span', '', tag(spoofable ? 'WARN' : 'OK', spoofable ? 'warn' : 'ok'), spoofable ? ' spoofable' : ' protected'),
  spoofable ? 'warn' : 'ok',
];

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
    sec('summary', kv([
      ['checked', Object.keys(platforms).length],
      ['found', found.length],
      ['not found', missing.length],
      ['could not check', failed.length || null, 'warn'],
    ])),
    ...found.map(p => sec(`${p.label.toLowerCase()} @${username}`,
      kv([['profile', link(p.profileUrl)], ...platformRows(p.data)]))),
    missing.length ? sec('not found', kv(missing.map(p =>
      [p.label, el('span', '', link(p.profileUrl), p.note ? ` (${p.note})` : null)]))) : null,
    failed.length ? sec('could not check', kv(failed.map(p =>
      [p.label, p.timedOut ? 'timed out' : p.error, 'warn']))) : null,
  ];
}

function showDMARC(p, record) {
  const enforced = policy => policy === 'reject' || policy === 'quarantine';
  const meaning = { reject: 'reject, spoofed mail is blocked', quarantine: 'quarantine, spoofed mail is flagged', none: 'none, monitoring only' };
  const alignment = a => a && (a === 's' ? 'strict' : 'relaxed');
  return kv([
    ['policy', meaning[p?.policy] ?? `${p?.policy}, not a valid policy`, enforced(p?.policy) ? 'ok' : 'warn'],
    p?.subdomainPolicy && ['subdomains', p.subdomainPolicy, enforced(p.subdomainPolicy) ? 'ok' : 'warn'],
    p?.pct !== undefined && ['coverage', p.pct < 100 ? `${p.pct}%, partial enforcement` : '100%', p.pct < 100 ? 'warn' : 'ok'],
    ['spf alignment', alignment(p?.aspf)],
    ['dkim alignment', alignment(p?.adkim)],
    ['summary reports', p?.rua?.join(', ')],
    ['failure reports', p?.ruf?.join(', ')],
    ['record', record],
  ]);
}

function showEmail(data) {
  const mx = data.mx ?? [];
  // "0 ." is a null MX: the domain says it takes no mail.
  const nullMx = mx.length > 0 && mx.every(r => !r.exchange);
  const selectors = data.dkim?.found ?? [];
  const checked = data.dkim?.checkedCount || 12;
  const unread = data.dkim?.failedCount || 0;
  let noKey = `no key at ${checked} common selectors. other selectors may exist`;
  if (unread === checked) noKey = 'could not check';
  else if (unread) noKey = `no key at ${checked - unread} selectors, could not check ${unread}. other selectors may exist`;
  const lookups = { exceeded: ', over the limit', approaching: ', near the limit' };
  const standards = [['mta-sts', data.mtaSts], ['tls-rpt', data.tlsRpt], ['bimi', data.bimi]]
    .filter(([, s]) => s)
    .map(([name, s]) => {
      if (s.present === null) return [name, 'could not check', 'warn'];
      return s.present ? [name, 'configured', 'ok'] : [name, 'not configured', 'dim'];
    });
  let website = ['website', data.domainHasWebsite ? 'has an a record' : 'no a record'];
  if (data.domainHasWebsite === null) website = ['website', 'could not check', 'warn'];

  let mailServer = 'no mx records';
  if (nullMx) mailServer = 'refuses all mail (null mx)';
  else if (data.hasMailRecords) mailServer = 'configured';

  return [
    sec('address', kv([
      ['address', data.email],
      ['username part', data.localPart],
      ['domain', data.domain],
      ['mail server', mailServer, mailServer === 'configured' ? 'ok' : 'warn'],
      ['free provider', data.isFreeProvider ? 'yes' : 'no'],
      ['disposable', data.isDisposable ? 'likely disposable' : 'not on blocklist', data.isDisposable ? 'warn' : 'ok'],
      spoofing(data.isSpoofable),
      ['mail provider', data.mailProvider],
      data.domainHasWebsite !== undefined && website,
    ])),
    sec('mail servers (mx)', mx.length && !nullMx
      ? kv(mx.map(r => [`priority ${r.priority}`, r.exchange]))
      : note(nullMx ? 'this domain refuses all email (null mx)' : 'no mail servers found', 'warn')),
    sec('sender policy (spf)', kv(data.hasSPF ? [
      ['status', data.spfStatus || 'present', /\+all|\?all/.test(data.spfStatus) ? 'warn' : 'ok'],
      data.spfLookupCount !== undefined && ['dns lookups',
        `${data.spfLookupCount} of 10${lookups[data.spfLookupWarning] ?? ''}`, data.spfLookupWarning ? 'warn' : ''],
      ['record', data.spf],
    ] : [['status', 'missing, mail from this domain can be spoofed', 'warn']])),
    sec('anti-spoofing policy (dmarc)', data.hasDMARC
      ? showDMARC(data.dmarcParsed, data.dmarc)
      : kv([['status', 'missing, no policy', 'warn']])),
    sec('email signing (dkim)', selectors.length
      ? kv([
        ['found', `${selectors.length} of ${checked} common selectors`],
        ...selectors.map(s => [s.selector,
          s.keyBits ? `${s.keyBits}-bit${s.keyBits < 2048 ? ', weak' : ''}` : 'key record, size unknown',
          s.keyBits >= 2048 ? 'ok' : 'warn']),
        unread > 0 && ['could not check', `${unread} selectors`, 'warn'],
      ])
      : note(noKey, 'warn')),
    standards.length ? sec('extra mail security', kv(standards)) : null,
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
