// Email header analysis. Runs in the browser. Only the osint button sends anything.
import { $, api, el, findings, kv, onRun, related, sec, stepList, tag, verdictCard } from '../lib.js';
import { intelRows } from '../intel.js';

const MAX_HEADERS = 1024 * 1024;

/** Header block of a pasted email as [{ name, value }], top to bottom. The body is dropped first. */
export function parseHeaders(raw) {
  const block = raw.trim().split(/\r?\n\r?\n/, 1)[0];
  if (block.length > MAX_HEADERS) throw new Error('the headers are larger than 1 MB');
  const headers = [];
  for (const line of block.replace(/\r?\n(?=[ \t])/g, '').split(/\r?\n/)) {
    const match = line.match(/^([A-Za-z0-9-]+)[ \t]*:(.*)$/);
    if (match) headers.push({ name: match[1].toLowerCase(), value: match[2].trim() });
  }
  if (!headers.length) throw new Error('no email headers found. paste the headers or the full source');
  return headers;
}

const all = (headers, name) => headers.filter(h => h.name === name).map(h => h.value);
const first = (headers, name) => all(headers, name)[0] ?? null;

const unquote = text => text.replace(/"(?:\\.|[^"\\])*"/g, ' ');
function uncomment(text) {
  const out = [];
  const opens = [];
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (ch === '\\' && opens.length > 0 && i + 1 < text.length) {
      out.push(ch, text[++i]);
    } else if (ch === '(') {
      opens.push(out.length);
      out.push(ch);
    } else if (ch === ')' && opens.length > 0) {
      out.length = opens.pop();
      out.push(' ');
    } else {
      out.push(ch);
    }
  }
  return out.join('');
}

/** Domain of an address header. A display name cannot choose it: quotes and comments go first. */
export function extractDomain(value) {
  if (!value) return null;
  const bare = uncomment(unquote(value));
  const angle = [...bare.matchAll(/<([^<>]*)>/g)].at(-1);
  const address = (angle ? angle[1] : bare).trim();
  if (!address.includes('@')) return null;
  return address.slice(address.lastIndexOf('@') + 1).toLowerCase().match(/^[^\s,;>]*/)[0].replace(/\.$/, '') || null;
}

/** Decode RFC 2047 words (=?utf-8?B?...?=). One that cannot be decoded stays as it is. */
function decodeWords(text) {
  return text.replace(/\?=[ \t]+(?==\?)/g, '?=').replace(/=\?([^?*]+)(?:\*[^?]*)?\?([bq])\?([^?]*)\?=/gi, (word, charset, mode, data) => {
    try {
      const binary = mode.toLowerCase() === 'b'
        ? atob(data)
        : data.replace(/_/g, ' ').replace(/=([0-9a-f]{2})/gi, (_, hex) => String.fromCharCode(parseInt(hex, 16)));
      return new TextDecoder(charset).decode(Uint8Array.from(binary, c => c.charCodeAt(0)));
    } catch {
      return word;
    }
  });
}

// A bare "a.b" counts as a domain only with a real ending, so "J.Smith" is a name.
const TLDS = new Set(('com net org edu gov mil int info biz app dev xyz top online site shop store tech cloud live ' +
  'email support bank pay secure help link click work world today news group ' +
  'ac ae ai am ar at au be bg br by ca cc ch cl cn co cz de dk ee eg es eu fi fr gg gr hk hr hu ' +
  'id ie il in io ir is it jp ke kr kz li lt lu lv ma me mx my ng nl no nz pe ph pk pl pt ro rs ru ' +
  'sa se sg si sk su th tk tn to tr tv tw ua uk us uy ve vn ws za').split(' '));

/** Domains written in the display name of an address header, as addresses or bare. */
export function displayDomains(value) {
  if (!value) return [];
  const blank = match => ' '.repeat(match.length);
  const angle = value.replace(/"(?:\\.|[^"\\])*"/g, blank).replace(/\([^()]*\)/g, blank).lastIndexOf('<');
  if (angle < 1) return [];
  const found = [];
  const name = decodeWords(value.slice(0, angle)).replace(/["\\]/g, '')
    .replace(/[^\s<>()\[\],;:@]+@((?:[\p{L}\p{N}-]+\.)+[\p{L}\p{N}-]{2,})/gu, (_, domain) => {
      found.push(domain);
      return ' ';
    });
  for (const [domain] of name.matchAll(/(?<![\p{L}\p{N}.-])(?:[\p{L}\p{N}-]+\.)+[a-z]{2,}(?![\p{L}\p{N}-]|\.[\p{L}\p{N}])/giu)) {
    const tld = domain.slice(domain.lastIndexOf('.') + 1);
    // "J.Li" is an initial and a surname.
    if (TLDS.has(tld.toLowerCase()) && !/^\p{L}\.\p{Lu}\p{Ll}+$/u.test(domain)) found.push(domain);
  }
  return found.map(domain => domain.toLowerCase());
}

const SECOND_LEVEL = new Set('com co org net edu gov ac go ne or gob nom ltd plc sch mil'.split(' '));

/** Organisational domain, as used for DMARC relaxed alignment. */
export function orgDomain(domain) {
  const parts = domain.toLowerCase().split('.');
  const [second, tld] = parts.slice(-2);
  const three = tld?.length === 2 && (SECOND_LEVEL.has(second) || `${second}.${tld}` === 'me.uk');
  return parts.slice(three ? -3 : -2).join('.');
}

const signingDomain = part => (part.match(/header\.d=([a-z0-9._-]+)/i) ?? part.match(/header\.i=[^\s@]*@([a-z0-9._-]+)/i))?.[1].toLowerCase() ?? null;

/** One Authentication-Results header. Only the start of each ";" part counts as a result. */
export function parseAuthResults(value, from = null) {
  const found = {};
  const signatures = [];
  for (const part of uncomment(unquote(value)).split(';')) {
    const match = part.match(/^\s*(spf|dkim|dmarc)\s*=\s*([a-z]+)/i);
    if (!match) continue;
    const entry = { result: match[2].toLowerCase(), part };
    if (match[1].toLowerCase() === 'dkim') signatures.push(entry);
    else found[match[1].toLowerCase()] ??= entry;
  }
  // Mail often has several signatures, and one that passes is enough. The sender's own comes first.
  const passed = signatures.filter(s => s.result === 'pass');
  const own = passed.find(s => from && orgDomain(signingDomain(s.part) ?? '') === orgDomain(from));
  found.dkim = own ?? passed[0] ?? signatures[0];
  const prop = (method, re) => found[method]?.part.match(re)?.[1] ?? null;
  return {
    spf: found.spf?.result ?? null,
    dkim: found.dkim?.result ?? null,
    dmarc: found.dmarc?.result ?? null,
    dkimDomain: found.dkim ? signingDomain(found.dkim.part) : null,
    dkimSelector: prop('dkim', /header\.s=([a-z0-9._-]+)/i),
    dkimAlg: prop('dkim', /header\.a=([a-z0-9-]+)/i),
    mailfrom: prop('spf', /smtp\.mailfrom=([^\s;]+)/i),
    dmarcPolicy: unquote(value).match(/\bdmarc=[a-z]+\s*\(p=([a-z]+)/i)?.[1].toLowerCase() ?? null,
  };
}

function parseDkimSignature(value) {
  const tag = name => value.match(new RegExp(`(?:^|;)\\s*${name}\\s*=\\s*([^\\s;]+)`))?.[1] ?? null;
  return { d: tag('d')?.toLowerCase() ?? null, s: tag('s'), a: tag('a') };
}

export function parseReceived(value) {
  const bare = uncomment(value);
  const ip = value.match(/\[(\d{1,3}(?:\.\d{1,3}){3})\]/)?.[1] ?? value.match(/\[IPv6:([0-9a-f:]+)\]/i)?.[1] ?? null;
  const protocol = /\bwith\s+Microsoft SMTP Server\b/i.test(bare)
    ? 'MICROSOFT SMTP'
    : bare.match(/\bwith\s+([^\s;]+)/i)?.[1].toUpperCase() ?? null;
  const time = bare.includes(';') ? new Date(bare.slice(bare.lastIndexOf(';') + 1).trim()) : null;
  return {
    ip,
    fromHost: bare.match(/^from\s+([^\s;]+)/i)?.[1] ?? null,
    byHost: bare.match(/\bby\s+([^\s;]+)/i)?.[1] ?? null,
    protocol,
    usedTls: /ESMTPS|SMTPS|STARTTLS/.test(protocol ?? '') || /\bversion=TLS|\busing TLS/i.test(value),
    timestamp: time && !Number.isNaN(time.getTime()) ? time : null,
  };
}

// [level, points, text] for each result that is not a pass.
const AUTH_PROBLEMS = {
  spf: {
    fail: ['high', 15, 'SPF failed. the sending server is not authorized for this domain'],
    softfail: ['medium', 8, "SPF softfail. the sender is not fully authorized by the domain's policy"],
    missing: ['low', 5, 'SPF missing. no sender authorization check was recorded'],
    other: ['low', 5, 'SPF did not pass'],
  },
  dkim: {
    fail: ['critical', 20, 'DKIM failed. the signature is invalid or the message was changed'],
    missing: ['medium', 10, 'DKIM missing. no signature check was recorded'],
    other: ['medium', 10, 'DKIM did not pass'],
  },
  dmarc: {
    fail: ['critical', 25, "DMARC failed. the sender's domain policy rejected this email"],
    missing: ['high', 15, 'DMARC missing. no domain policy check was recorded'],
    other: ['high', 15, 'DMARC did not pass'],
  },
};
const METHODS = Object.keys(AUTH_PROBLEMS);

export function analyze(headers) {
  const problems = [];
  const add = (level, points, text) => problems.push({ level, points, text });

  // Only the topmost header is the receiver's. Lower ones may have been written by the sender.
  const auth = parseAuthResults(first(headers, 'authentication-results') ?? '', extractDomain(first(headers, 'from')));
  const signature = parseDkimSignature(first(headers, 'dkim-signature') ?? '');
  auth.dkimDomain ??= signature.d;
  if (signature.d === auth.dkimDomain) {
    auth.dkimSelector ??= signature.s;
    auth.dkimAlg ??= signature.a;
  }

  const checked = METHODS.some(m => auth[m]);
  if (!checked) {
    add('high', 15, 'no authentication results found. try pasting more of the email source');
  } else {
    for (const method of METHODS) {
      const result = auth[method];
      if (result === 'pass') continue;
      const table = AUTH_PROBLEMS[method];
      const listed = table[result ?? 'missing'];
      const [level, points, text] = listed ?? table.other;
      add(level, points, listed ? text : `${text} (${result})`);
    }
    if (auth.dmarc === 'pass' && auth.dmarcPolicy === 'none') {
      add('info', 0, 'DMARC policy is "none". the domain monitors but does not block spoofed mail');
    }
  }

  const fromHeaders = all(headers, 'from');
  const dupFrom = fromHeaders.length > 1;
  if (dupFrom) {
    add('critical', 30, `multiple From headers (${fromHeaders.length}): email clients may show a different sender than what was authenticated`);
  }

  const domains = {
    from: extractDomain(first(headers, 'from')),
    dkim: auth.dkimDomain,
    returnPath: extractDomain(first(headers, 'return-path')),
    replyTo: extractDomain(first(headers, 'reply-to')),
    messageId: first(headers, 'message-id')?.match(/@([a-z0-9._-]+)>/i)?.[1].toLowerCase() ?? null,
  };
  const { from } = domains;
  const differs = domain => Boolean(from && domain && orgDomain(from) !== orgDomain(domain));
  const posedAs = displayDomains(first(headers, 'from')).find(differs);
  if (posedAs) add('critical', 30, `impersonation: the display name shows ${posedAs}, but the email is from ${from}`);
  if (differs(domains.dkim)) add('high', 15, `sender mismatch: shown domain ${from}, signing domain ${domains.dkim}`);
  if (differs(domains.returnPath)) add('medium', 10, `return-path mismatch: sender ${from}, bounces go to ${domains.returnPath}`);
  if (differs(domains.replyTo)) add('low', 5, `reply-to mismatch: replies go to ${domains.replyTo}, not ${from}`);
  if (differs(domains.messageId)) add('low', 5, `message-id mismatch: id domain ${domains.messageId}, sender ${from}`);

  // Received headers are newest first; reverse into the order the mail travelled.
  const hops = all(headers, 'received').map(parseReceived).reverse();
  const known = hops.filter(h => h.protocol || h.usedTls);
  const plain = known.filter(h => !h.usedTls).length;
  if (known.length && plain === known.length) add('high', 20, 'no encryption: the email travelled over unencrypted connections');
  else if (plain) add('medium', 10, `partial encryption: ${plain} of ${known.length} hops were not encrypted`);

  hops.forEach((hop, i) => {
    const hours = i && hop.timestamp && hops[i - 1].timestamp ? (hop.timestamp - hops[i - 1].timestamp) / 36e5 : 0;
    if (hours > 24) add('high', 10, `long delay: held about ${Math.round(hours)} hours before hop ${i + 1}`);
    else if (hours > 2) add('medium', 5, `delay: held about ${Math.round(hours * 10) / 10} hours before hop ${i + 1}`);
  });

  const score = Math.max(0, 100 - problems.reduce((sum, p) => sum + p.points, 0));
  const grade = score >= 90 ? 'A' : score >= 75 ? 'B' : score >= 55 ? 'C' : score >= 35 ? 'D' : 'F';
  let verdict;
  if (score < 35) verdict = 'high risk: this email may be spoofed or malicious';
  else if (score < 55) verdict = 'multiple failures: treat this email with caution';
  else if (dupFrom) verdict = 'suspected impersonation: multiple From headers found';
  else if (posedAs) verdict = 'suspected impersonation: the display name does not match the real sender';
  else if (!checked) verdict = 'unverified: there are no authentication results to judge by';
  else if (METHODS.some(m => auth[m] !== 'pass')) verdict = 'not every authentication check succeeded. read the problems below';
  else if (score >= 90) verdict = 'looks genuine: spf, dkim, and dmarc passed';
  else if (score >= 75) verdict = 'mostly genuine: minor issues found';
  else verdict = 'some concerns: read the problems below';

  return { score, grade, verdict, problems, auth, domains, differs, hops };
}

// Hostname suffixes. Cloud names are rented by anyone, so they are checked first.
const CLOUD_HOSTS = {
  'Google Cloud': ['googleusercontent.com'],
  'Amazon AWS': ['amazonaws.com'],
  'Microsoft Azure': ['cloudapp.azure.com', 'cloudapp.net'],
  DigitalOcean: ['digitalocean.com'],
  'Akamai / Linode': ['linode.com', 'linodeusercontent.com', 'akamaitechnologies.com'],
  Vultr: ['vultr.com', 'vultrusercontent.com'],
  Hetzner: ['your-server.de', 'hetzner.com', 'hetzner.de'],
  OVH: ['ovh.net', 'ovh.ca', 'ovh.us'],
  'Oracle Cloud': ['oraclecloud.com', 'oraclevcn.com'],
};
const MAIL_HOSTS = {
  Mailgun: ['mailgun.net', 'mailgun.org'],
  SendGrid: ['sendgrid.net'],
  SparkPost: ['sparkpostmail.com'],
  Mailchimp: ['mcsv.net', 'mcdlv.net', 'rsgsv.net', 'mandrillapp.com'],
  Postmark: ['mtasv.net', 'postmarkapp.com'],
  'Amazon SES': ['amazonses.com'],
  Google: ['google.com'],
  Microsoft: ['outlook.com', 'hotmail.com', 'microsoft.com'],
  Yahoo: ['yahoo.com', 'yahoodns.net'],
  'Proton Mail': ['protonmail.ch', 'protonmail.com', 'proton.me'],
  Fastmail: ['fastmail.com', 'messagingengine.com'],
};
const CLOUD_ORGS = /\b(amazon|aws|google cloud|azure|digitalocean|linode|akamai|vultr|hetzner|ovh|cloudflare)\b/i;

const lookupHost = (table, host) => Object.keys(table).find(name => table[name].some(s => host.endsWith(`.${s}`))) ?? null;

/** What the sending address looks like. A mail service is only named if confirm(host) says the PTR is real. */
export async function sendingService(org, reverseDns, confirm) {
  const host = (reverseDns ?? '').toLowerCase().replace(/\.$/, '');
  const cloud = lookupHost(CLOUD_HOSTS, host);
  if (cloud) return { type: 'cloud', label: `${cloud} (cloud hosting)` };
  const mail = lookupHost(MAIL_HOSTS, host);
  const confirmed = mail ? await confirm(host) : null;
  if (confirmed) return { type: 'mail', label: `${mail} mail servers`, confirmed };
  const rented = org?.match(CLOUD_ORGS)?.[1];
  if (rented) return { type: 'cloud', label: `${rented} (cloud or network provider)`, confirmed, claimed: mail };
  return { type: 'unknown', label: null, confirmed, claimed: mail };
}

const canonical = ip => (ip.includes(':') ? new URL(`http://[${ip}]/`).hostname : ip);

/** Forward-confirm a reverse-DNS name. null means it could not be checked. */
async function resolvesTo(host, ip) {
  try {
    const records = await api('/api/dns', { domain: host });
    const want = canonical(ip);
    return [...records.A ?? [], ...records.AAAA ?? []].some(r => {
      try { return canonical(r.data) === want; } catch { return false; }
    });
  } catch {
    return null;
  }
}

/** Only reputation is shown. How well the sender's site is set up says nothing about this email. */
const reputation = ({ intel }) => intelRows(intel && { virustotal: intel.virustotal, abuseipdb: intel.abuseipdb });

async function ipRows(scanData, ip) {
  const net = scanData.network || {};
  const geo = net.geo;
  const org = geo?.org?.replace(/^AS\d+\s+/, '');
  const service = await sendingService(org, net.reverseDns, host => resolvesTo(host, ip));
  const location = [geo?.city, geo?.region, geo?.country].filter(Boolean).join(', ');
  let ptrNote = '';
  if (service.confirmed === true) ptrNote = ' (resolves back to this ip)';
  else if (service.confirmed === false) ptrNote = ' (does not resolve back to this ip)';
  else if (service.claimed) ptrNote = ' (could not be confirmed)';
  let assessment = ['unknown sender infrastructure', 'dim'];
  if (service.type === 'mail') assessment = ['known mail service', 'ok'];
  else if (service.type === 'cloud') assessment = ['cloud hosting. verify the sender is legitimate', 'warn'];
  else if (service.claimed) assessment = [`claims to be ${service.claimed}, not confirmed`, 'warn'];
  return kv([
    ['location', location || (net.geoTimedOut ? 'lookup timed out' : 'not found'), location ? '' : 'warn'],
    ['network', org],
    ['reverse dns', net.reverseDns ? net.reverseDns + ptrNote : 'none found'],
    ['sent via', service.label],
    ['assessment', ...assessment],
    ...reputation(scanData),
  ]);
}

function domainRows(scanData) {
  const rdap = scanData.rdap?.ok ? scanData.rdap : null;
  const registered = rdap?.events?.registration;
  const days = registered ? Math.floor((Date.now() - new Date(registered)) / 864e5) : -1;
  let age = null;
  if (days >= 0) {
    const [n, unit] = days < 30 ? [days, 'day'] : days < 365 ? [Math.floor(days / 30), 'month'] : [Math.floor(days / 365), 'year'];
    age = `${registered.slice(0, 10)} (${n} ${unit}${n === 1 ? '' : 's'} old)${days < 180 ? ', recently registered' : ''}`;
  }
  const spoofable = scanData.dns?.isSpoofable;
  return kv([
    spoofable !== null && spoofable !== undefined
      ? ['spoof protection', spoofable ? 'none. anyone can send mail as this domain' : 'domain policy blocks spoofed mail', spoofable ? 'warn' : 'ok']
      : ['spoof protection', 'could not check', 'warn'],
    ['registered', age ?? (scanData.rdap?.timedOut ? 'lookup timed out' : 'not available'), age && days >= 180 ? '' : 'warn'],
    ['registrar', rdap?.registrar],
    ...reputation(scanData),
  ]);
}

function osint(ip, domain) {
  const targets = [
    ip && { label: 'originating ip', target: ip, rows: payload => ipRows(payload, ip) },
    domain && { label: 'sender domain', target: domain, rows: domainRows },
  ].filter(Boolean);
  if (!targets.length) return null;

  const button = el('button', '', 'check sender ip & domain');
  button.type = 'button';
  const results = el('div', 'out');
  results.setAttribute('role', 'status');

  let busy = false;
  button.addEventListener('click', async () => {
    if (busy) return;
    busy = true;
    button.setAttribute('aria-busy', 'true');
    results.replaceChildren(el('p', 'dim', 'checking...'));
    const blocks = await Promise.all(targets.map(async ({ label, target, rows }) => {
      let body;
      try {
        body = await rows(await api('/api/scan', { target }));
      } catch (err) {
        body = el('p', 'err', `error: ${err.message}`);
      }
      return el('div', '', el('h3', '', `${label} ${target}`), body);
    }));
    results.replaceChildren(...blocks);
    busy = false;
    button.removeAttribute('aria-busy');
  });

  return sec('sender background check',
    el('p', 'note', `sends only ${new Intl.ListFormat('en').format(targets.map(t => `the ${t.label} (${t.target})`))}. a mail server's hostname is also looked up to confirm it.`),
    button, results);
}

function delay(ms) {
  if (ms < 0) return 'unknown';
  const s = Math.round(ms / 1000);
  if (s < 60) return `${s}s`;
  return s < 3600 ? `${Math.round(s / 60)}m` : `${Math.round(s / 3600)}h`;
}

const GRADE_CLASS = { A: 'ok', B: 'ok', C: 'warn', D: 'high', F: 'critical' };
const GRADE_TAG = { A: 'PASS', B: 'PASS', C: 'WARN', D: 'RISK', F: 'RISK' };

function report(headers) {
  const { score, grade, verdict, problems, auth, domains, differs, hops } = analyze(headers);

  const authRow = (method, ...details) => [
    method,
    [auth[method] ?? 'missing', ...details].filter(Boolean).join('  '),
    auth[method] === 'pass' ? 'ok' : auth[method] === 'fail' ? 'err' : 'warn',
  ];
  const domainRow = (label, domain) =>
    domain && [label, differs(domain) ? `${domain} (mismatch)` : domain, differs(domain) ? 'warn' : ''];

  const relay = hops.map((hop, i) => {
    const previous = hops[i - 1]?.timestamp;
    const from = [hop.fromHost, hop.ip && `[${hop.ip}]`].filter(Boolean).join(' ') || 'unknown';
    const details = [
      hop.protocol ?? 'protocol unknown',
      hop.usedTls ? 'encrypted' : hop.protocol && 'not encrypted',
      previous && hop.timestamp && `delay ${delay(hop.timestamp - previous)}`,
    ].filter(Boolean).join(', ');
    return [el('div', '', `from ${from} by ${hop.byHost ?? 'unknown'}`), el('div', 'plain-hint', details)];
  });

  const authPill = (name, key, explain, extra) => {
    const status = auth[key] || 'none';
    const tone = status === 'pass' ? 'ok' : /^(fail|softfail|permerror|temperror)$/.test(status) ? 'bad' : 'dim';
    const label = status === 'pass' ? 'PASS' : tone === 'bad' ? 'FAIL' : 'NONE';
    return el('div', 'auth-pill',
      el('div', 'auth-pill-head', el('span', '', name), tag(label, tone)),
      el('div', 'auth-pill-desc', extra ? `${status} (${extra}): ${explain}` : `${status}: ${explain}`),
    );
  };

  const cls = GRADE_CLASS[grade] || '';
  const badge = GRADE_TAG[grade] || '';
  return [
    verdictCard({
      badge: badge || 'INFO',
      tone: cls,
      grade,
      headline: `${score}/100`,
      detail: verdict,
    }),
    problems.length
      ? findings(problems.map(p => ({ level: p.level, text: p.text, detail: p.points ? `-${p.points} points` : null })))
      : el('p', 'dim', 'no problems found'),
    sec('authentication checks',
      el('div', 'auth-strip',
        authPill('SPF', 'spf', 'checks if the sending server is allowed', auth.mailfrom),
        authPill('DKIM', 'dkim', 'checks the digital signature', auth.dkimDomain),
        authPill('DMARC', 'dmarc', 'checks the domain anti-spoofing rule', auth.dmarcPolicy ? `p=${auth.dmarcPolicy}` : null),
      ),
    ),
    sec('sender details', kv([
      ...['from', 'to', 'reply-to', 'return-path', 'date', 'subject', 'message-id'].map(name => [name, first(headers, name)]),
      domainRow('from domain', domains.from),
      domainRow('dkim domain', domains.dkim),
      domainRow('return-path domain', domains.returnPath),
      domainRow('reply-to domain', domains.replyTo),
      domainRow('message-id domain', domains.messageId),
    ])),
    relay.length ? sec('delivery path (oldest to newest)', stepList(relay)) : null,
    osint(hops[0]?.ip, domains.from),
    related(
      ['link', 'check a link from this email before opening it'],
      domains.from && ['scan', `email security of ${domains.from}`, domains.from],
    ),
  ];
}

if (typeof document !== 'undefined') {
  const form = $('form');
  onRun(form, () => {
    if (!$('source').value.trim()) throw new Error('paste email headers or the full source first');
    return report(parseHeaders($('source').value));
  });
  form.addEventListener('reset', () => { $('out').replaceChildren(); $('status').textContent = ''; });
}
