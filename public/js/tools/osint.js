import { $, api, el, kv, link, onArg, onRun, sec, tag } from '../lib.js';

const DNS_TYPES = ['A', 'AAAA', 'MX', 'NS', 'CNAME', 'TXT', 'SOA'];

const isIPv4 = text => /^\d{1,3}(\.\d{1,3}){3}$/.test(text) && text.split('.').every(n => n <= 255);

/** The hostname in a URL or "host/path", without IPv6 brackets. null if there is none. */
function hostname(text) {
  try {
    return new URL(text.includes('://') ? text : `http://${text}`).hostname.replace(/^\[|\]$/g, '') || null;
  } catch {
    return null;
  }
}

/** What to look up: { mode, target }. mode "auto" works it out from the input. */
export function detect(input, mode = 'auto') {
  let text = input.trim().replace(/^mailto:/i, '');
  // A URL, or a host followed by a path. Anything else with a slash is left alone.
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(text) || /^[^/@\s]+\.[^/@\s]+\//.test(text)) text = hostname(text) ?? text;

  if (mode === 'auto') {
    if (text.indexOf('@') > 0) mode = 'email';
    else if (isIPv4(text) || text.split(':').length > 2) mode = 'ip';
    else mode = text.includes('.') ? 'domain' : 'username';
  }

  if (mode === 'username') text = text.replace(/^@/, '');
  if (mode === 'ip') text = text.replace(/^\[|\]$/g, '');
  if (mode === 'domain') {
    // URL parsing also handles ports, capitals and international names.
    text = text.replace(/^@/, '');
    text = (hostname(text) ?? text).replace(/\.$/, '');
  }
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

const day = date => date?.slice(0, 10);
const note = (text, cls = 'dim') => el('p', cls, text);
const records = list => kv(list.map(r => [`ttl ${r.ttl}`, r.data]));
const spoofing = spoofable => [
  'spoofing',
  el('span', '', tag(spoofable ? 'WARN' : 'OK', spoofable ? 'warn' : 'ok'), spoofable ? ' spoofable' : ' protected'),
  spoofable ? 'warn' : 'ok',
];
const couldNot = (timedOut, what) => note(`could not check: ${what} ${timedOut ? 'timed out' : 'returned nothing'}`, 'warn');
const late = (timedOut, what) => (timedOut ? note(`${what} timed out, this may be incomplete`, 'warn') : null);

// null means the lookup failed. "my ip" never asks for a name.
function reverseRow(name, own) {
  if (name) return ['reverse dns', name];
  if (own) return ['reverse dns', 'not looked up', 'dim'];
  return name === null ? ['reverse dns', 'could not check', 'warn'] : ['reverse dns', 'none returned', 'dim'];
}

function showIP(data, own) {
  const g = data.geo;
  const network = sec('network', kv([
    ['ip', data.ip],
    ['type', data.classification || 'public', data.classification === 'cgnat' ? 'warn' : ''],
    reverseRow(data.reverseDns, own),
  ]));
  if (!g) return [network, sec('location', couldNot(data.geoTimedOut, 'geolocation'))];

  const { latitude: lat, longitude: lon } = g;
  let map = null;
  if (lat != null && lon != null) {
    const [y, x] = [lat, lon].map(encodeURIComponent);
    map = link(`https://www.openstreetmap.org/?mlat=${y}&mlon=${x}#map=12/${y}/${x}`, `${lat}, ${lon}`);
  }
  return [
    network,
    sec('location', late(data.geoTimedOut, 'geolocation'), kv([
      ['place', [g.city, g.region, g.country].filter(Boolean).join(', ')],
      ['country code', g.countryCode],
      ['postal code', g.postal],
      ['timezone', g.timezone],
      ['utc offset', g.utcOffset],
      ['coordinates', map],
    ])),
    [g.org, g.asn, g.languages, g.currency].some(Boolean) ? sec('network provider', kv([
      ['organisation', g.org],
      ['network id (asn)', g.asn],
      ['languages', g.languages],
      ['currency', g.currency],
    ])) : null,
  ];
}

function showDomain(data) {
  const r = data.rdap;
  const types = DNS_TYPES.filter(type => data.dns?.[type]?.length);
  const failed = DNS_TYPES.filter(type => data.dns?.[type] === null);
  const subs = data.subdomains ?? [];
  // With no records at all there is nothing to base a spoofing verdict on.
  const empty = !types.length && !data.spf && !data.dmarc;
  const policy = (record, status, weak) => (record
    ? [status || 'present', weak.some(w => status?.includes(w)) ? 'warn' : 'ok']
    : ['not set', 'warn']);

  let certificates;
  if (subs.length) {
    // The server returns at most 40 names.
    const count = `${subs.length >= 40 ? 'first 40' : subs.length} subdomains`;
    certificates = [
      note(data.certCount ? `${count} from ${data.certCount} certificates` : count),
      kv(subs.map(s => [day(s.notBefore) || 'no date', s.name])),
    ];
  } else if (data.subdomainsTimedOut) {
    certificates = [note('could not check', 'warn')];
  } else if (data.certCount) {
    certificates = [note(`no subdomains in ${data.certCount} certificates`)];
  } else {
    certificates = [note('could not check or none logged: crt.sh returned nothing', 'warn')];
  }

  return [
    sec('registration', r ? late(data.rdapTimedOut, 'rdap') : couldNot(data.rdapTimedOut, 'rdap'), r ? kv([
      ['registrar', r.registrar],
      ['registrant', r.registrant],
      ['registered', day(r.events?.registration)],
      ['expires', day(r.events?.expiration)],
      ['last changed', day(r.events?.['last changed'])],
      ['status', r.status?.join(', ')],
      ['nameservers', r.nameservers?.filter(Boolean).join(', ')],
    ]) : null),
    sec('dns', ...(types.length || failed.length
      ? DNS_TYPES.filter(type => types.includes(type) || failed.includes(type)).map(type => el('div', '',
        el('h3', '', type.toLowerCase()),
        failed.includes(type) ? note('could not check', 'warn') : records(data.dns[type])))
      : [note('no records found', 'warn')])),
    sec('email security', empty ? note(failed.length ? 'could not check' : 'no records to judge', 'warn') : kv([
      spoofing(data.isSpoofable),
      ['spf', ...policy(data.spf, data.spfStatus, ['+all', '?all'])],
      ['dmarc', ...policy(data.dmarc, data.dmarcStatus, ['none'])],
      ['spf record', data.spf],
      ['dmarc record', data.dmarc],
    ])),
    sec('subdomains (from certificates)', late(data.subdomainsTimedOut, 'crt.sh'), ...certificates),
  ];
}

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

const SHOW = { ip: showIP, domain: showDomain, username: showUsername, email: showEmail };

if (typeof document !== 'undefined') {
  const form = $('form');
  const input = $('target');
  let self = false; // set only while the "my ip" button submits

  onRun(form, async () => {
    const own = self;
    const { mode, target } = own ? { mode: 'ip', target: 'self' } : detect(input.value, form.elements.mode.value);
    if (!target) throw new Error('enter an ip, domain, username, or email');
    const json = await api('/api/osint', { mode, target });
    return [
      kv([
        ['looked up as', own ? 'ip (yours)' : mode],
        ['target', own ? json.data.ip : target],
        ['checked at', new Date(json.timestamp).toLocaleTimeString()],
      ]),
      ...SHOW[mode](json.data, own),
    ];
  });

  $('self').addEventListener('click', () => {
    input.value = '';
    self = true;
    form.requestSubmit();
    self = false;
  });

  onArg(arg => {
    input.value = arg;
    form.elements.mode.value = 'auto';
    form.requestSubmit();
  });
}
