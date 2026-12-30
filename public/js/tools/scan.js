import { $, api, el, findings, kv, link, onArg, onRun, related, sec, tag, verdictCard } from '../lib.js';
import { intelRows } from '../intel.js';

const GRADE_CLASS = { A: 'ok', B: 'ok', C: 'warn', D: 'high', F: 'critical' };
const GRADE_TAG = { A: 'PASS', B: 'PASS', C: 'WARN', D: 'RISK', F: 'RISK' };

/** Clean user input before sending to /api/scan. */
export function normalizeTarget(raw) {
  const text = String(raw ?? '').trim();
  if (!text) throw new Error('enter a domain name or ip address');
  return text;
}

const day = iso => (iso ? String(iso).slice(0, 10) : null);

function summary(data) {
  const unverified = data.verified === false || data.score === null;
  const cls = GRADE_CLASS[data.grade] || '';
  const badge = GRADE_TAG[data.grade] || '';
  const kindLabel = data.kind === 'ip'
    ? (data.self ? 'your ip address' : 'ip address')
    : 'domain';
  const meta = data.kind === 'domain'
    ? `${kindLabel}: ${data.target} - grades security setup, not whether it is safe to visit`
    : `${kindLabel}: ${data.target}`;
  if (unverified) {
    return verdictCard({
      badge: 'WARN',
      tone: 'warn',
      headline: data.verdict || 'could not complete security checks',
      meta,
    });
  }
  return verdictCard({
    badge: badge || 'INFO',
    tone: cls,
    grade: data.grade,
    headline: `security setup ${data.score}/100`,
    detail: data.verdict,
    meta,
  });
}

function networkSection(net, self) {
  if (!net) return null;
  const g = net.geo;
  let rdnsRow;
  if (net.reverseDns) rdnsRow = ['reverse dns', net.reverseDns];
  else if (self) rdnsRow = ['reverse dns', 'not looked up', 'dim'];
  else rdnsRow = net.reverseDns === null ? ['reverse dns', 'could not check', 'warn'] : ['reverse dns', 'none returned', 'dim'];

  let map = null;
  if (g?.latitude != null && g?.longitude != null) {
    const [y, x] = [g.latitude, g.longitude].map(encodeURIComponent);
    map = link(`https://www.openstreetmap.org/?mlat=${y}&mlon=${x}#map=12/${y}/${x}`, `${g.latitude}, ${g.longitude}`);
  }

  const rows = [
    ['ip', net.ip],
    ['type', net.classification || 'public', net.classification === 'cgnat' ? 'warn' : ''],
    rdnsRow,
  ];
  if (g) {
    rows.push(
      ['location', [g.city, g.region, g.country].filter(Boolean).join(', ')],
      ['timezone', g.timezone],
      ['coordinates', map],
      ['organisation', g.org],
      ['asn', g.asn ? String(g.asn) : null],
    );
  } else {
    rows.push(['location', net.geoTimedOut ? 'geolocation timed out' : 'could not look up geolocation', 'warn']);
  }

  return sec('network & location', kv(rows));
}

function intelSection(intel) {
  const rows = intelRows(intel);
  return rows.length ? sec('threat intelligence', kv(rows)) : null;
}

function exposureSection(exposure) {
  if (!exposure) return null;
  const hosts = exposure.hosts || [];
  if (!hosts.length) {
    if (exposure.ipv6Only) {
      return sec('exposure (shodan internetdb)', el('p', 'dim', 'ipv6 address; shodan internetdb indexes ipv4 addresses only'));
    }
    return sec('exposure (shodan internetdb)', el('p', 'warn', 'no public ipv4 addresses resolved'));
  }

  const blocks = hosts.map(h => {
    if (!h.ok) {
      return kv([
        ['ip', h.ip],
        ['status', `could not check (${h.error || 'lookup failed'})`, 'warn'],
      ]);
    }
    if (!h.found) {
      return kv([
        ['ip', h.ip],
        ['open ports', 'none indexed in internetdb', 'ok'],
      ]);
    }
    return kv([
      ['ip', h.ip],
      ['open ports', h.ports.length ? h.ports.join(', ') : 'none indexed'],
      ['known cves', h.vulns.length ? h.vulns.join(', ') : 'none reported', h.vulns.length ? 'critical' : 'ok'],
      ['software (cpes)', h.cpes.length ? h.cpes.join(', ') : null],
      ['tags', h.tags.length ? h.tags.join(', ') : null],
      ['hostnames', h.hostnames.length ? h.hostnames.join(', ') : null],
    ]);
  });

  return sec('exposure (shodan internetdb)', ...blocks);
}

function webSection(web) {
  if (!web) return null;
  const rows = [];

  if (web.httpRedirect?.ok) {
    rows.push([
      'http to https',
      web.httpRedirect.redirectsToHttps
        ? `redirects (${web.httpRedirect.status})`
        : `does not redirect (${web.httpRedirect.status})`,
      web.httpRedirect.redirectsToHttps ? 'ok' : 'warn',
    ]);
  } else {
    rows.push(['http to https', 'could not check', 'dim']);
  }

  if (web.https?.ok) {
    const h = web.https.headers;
    rows.push(
      ['final url', link(web.https.finalUrl)],
      ['status', String(web.https.status)],
      ['hsts', h.hsts.present ? h.hsts.value : 'not set', h.hsts.strong ? 'ok' : 'warn'],
      ['csp', h.csp.present ? h.csp.value : 'not set', h.csp.present && h.csp.restrictsScripts !== false && !h.csp.unsafeInline && !h.csp.unsafeEval ? 'ok' : 'warn'],
      ['x-frame-options', h.xFrameOptions.present ? h.xFrameOptions.value : (h.csp.frameAncestors ? 'covered by csp frame-ancestors' : 'not set'), h.clickjackingProtected ? 'ok' : 'warn'],
      ['x-content-type-options', h.xContentTypeOptions.present ? h.xContentTypeOptions.value : 'not set', h.xContentTypeOptions.nosniff ? 'ok' : 'warn'],
      ['referrer-policy', h.referrerPolicy.present ? h.referrerPolicy.value : 'not set', h.referrerPolicy.present ? 'ok' : 'warn'],
      ['permissions-policy', h.permissionsPolicy.present ? h.permissionsPolicy.value : 'not set', h.permissionsPolicy.present ? 'ok' : 'dim'],
      ['coop', h.coop.present ? h.coop.value : null],
      ['header leaks', h.leaks.length ? h.leaks.join(', ') : null, h.leaks.length ? 'warn' : ''],
    );
  } else if (web.https) {
    rows.push(['https', `could not check (${web.https.error || 'unreachable'})`, 'err']);
  }

  if (web.securityTxt?.ok) {
    if (web.securityTxt.found) {
      const detail = [
        web.securityTxt.contacts?.[0],
        web.securityTxt.expires ? `expires ${web.securityTxt.expires}` : null,
        web.securityTxt.expired ? '(expired)' : null,
      ].filter(Boolean).join(' - ');
      rows.push(['security.txt', detail || 'present', web.securityTxt.expired ? 'warn' : 'ok']);
    } else {
      rows.push(['security.txt', 'not found', 'dim']);
    }
  } else {
    rows.push(['security.txt', 'could not check', 'dim']);
  }

  return sec('web & headers', kv(rows));
}

function dnsSection(dns) {
  if (!dns) return null;
  return sec('dns', kv([
    ['ipv4', dns.a?.length ? dns.a.join(', ') : null],
    ['ipv6', dns.aaaa?.length ? dns.aaaa.join(', ') : null],
    [
      'dnssec',
      dns.dnssec === true ? 'validated' : dns.dnssec === false ? 'not enabled' : 'could not check',
      dns.dnssec === true ? 'ok' : dns.dnssec === false ? 'warn' : 'dim',
    ],
    [
      'caa',
      !dns.caa?.ok ? 'could not check' : dns.caa.records.length ? dns.caa.records.join('; ') : 'not set',
      !dns.caa?.ok ? 'dim' : dns.caa.records.length ? 'ok' : 'dim',
    ],
  ]));
}

/** One row for DKIM. Selectors cannot be listed, so finding none proves nothing. */
export function dkimRow(dkim) {
  const { found: all = [], checkedCount = 0, failedCount = 0 } = dkim ?? {};
  const found = all.filter(s => !s.revoked);
  const failed = failedCount ? `, ${failedCount} could not be checked` : '';
  if (found.length) {
    const weak = found.some(s => s.keyBits && s.keyBits < 2048);
    const keys = found.map(s => (s.keyBits ? `${s.selector} (${s.keyBits}-bit${s.keyBits < 2048 ? ', weak' : ''})` : s.selector));
    return ['dkim', keys.join(', ') + failed, weak ? 'warn' : 'ok'];
  }
  if (all.length) return ['dkim', `only revoked keys, at ${all.length} common selectors${failed}`, 'dim'];
  if (failedCount >= checkedCount) return ['dkim', 'could not check', 'warn'];
  return ['dkim', `no key at ${checkedCount - failedCount} common selectors${failed}. others may exist`, 'dim'];
}

function dmarcRows(dmarc) {
  if (!dmarc) return [['dmarc', 'could not check', 'dim']];
  if (!dmarc.present) return [['dmarc', 'missing', 'warn']];
  if (dmarc.duplicate) return [['dmarc', 'invalid, more than one record, so receivers ignore it', 'warn']];
  const p = dmarc.parsed ?? {};
  const meaning = { reject: 'reject, spoofed mail is blocked', quarantine: 'quarantine, spoofed mail is flagged', none: 'none, monitoring only' };
  const alignment = a => (a === 's' ? 'strict' : 'relaxed');
  return [
    ['dmarc', meaning[dmarc.policy] ?? `${dmarc.policy}, not a valid policy`, dmarc.strong ? 'ok' : 'warn'],
    dmarc.inheritedFrom ? ['dmarc from', dmarc.inheritedFrom] : null,
    p.subdomainPolicy ? ['dmarc subdomains', p.subdomainPolicy, /^(reject|quarantine)$/.test(p.subdomainPolicy) ? 'ok' : 'warn'] : null,
    p.pct < 100 ? ['dmarc coverage', `${p.pct}%, partial enforcement`, 'warn'] : null,
    ['dmarc alignment', `spf ${alignment(p.aspf)}, dkim ${alignment(p.adkim)}`],
    ['dmarc reports', [...p.rua ?? [], ...p.ruf ?? []].join(', ')],
    ['dmarc record', dmarc.record],
  ];
}

export function emailRows(dns) {
  const { mx, spf } = dns;
  const nullMx = mx?.length > 0 && mx.every(r => !r.exchange);
  let mail = ['mail servers', 'none', 'dim'];
  if (!mx) mail = ['mail servers', 'could not check', 'dim'];
  else if (nullMx) mail = ['mail servers', 'refuses all mail (null mx)'];
  else if (mx.length) mail = ['mail servers', mx.map(r => `${r.exchange} (${r.priority})`).join(', ')];

  const standard = (label, record) => (record
    ? [label, record.present ? 'present' : 'not set', record.present ? 'ok' : 'dim']
    : [label, 'could not check', 'dim']);

  return [
    typeof dns.isSpoofable === 'boolean' ? [
      'email spoofing',
      el('span', '', tag(dns.isSpoofable ? 'WARN' : 'OK', dns.isSpoofable ? 'warn' : 'ok'), dns.isSpoofable ? ' spoofable' : ' protected'),
      dns.isSpoofable ? 'warn' : 'ok',
    ] : null,
    mail,
    spf ? [
      'spf',
      spf.present ? `${spf.detail.toLowerCase()} (${spf.lookups}/10 dns lookups)` : 'missing',
      spf.strong && spf.lookupWarning !== 'exceeded' ? 'ok' : 'warn',
    ] : ['spf', 'could not check', 'dim'],
    ['spf record', spf?.record],
    dkimRow(dns.dkim),
    ...dmarcRows(dns.dmarc),
    standard('mta-sts', dns.mtaSts),
    standard('tls-rpt', dns.tlsRpt),
    standard('bimi', dns.bimi),
  ];
}

function registrationSection(rdap, certs) {
  if (!rdap && !certs) return null;
  const kids = [];
  if (rdap?.ok) {
    kids.push(kv([
      ['registrar', rdap.registrar],
      ['registrant', rdap.registrant],
      ['registered', day(rdap.events?.registration)],
      ['expires', day(rdap.events?.expiration)],
      ['updated', day(rdap.events?.['last changed'])],
      ['status', rdap.status?.length ? rdap.status.join(', ') : null],
      ['name servers', rdap.nameservers?.length ? rdap.nameservers.join(', ') : null],
    ]));
  } else if (rdap) {
    kids.push(el('p', 'warn', rdap.timedOut ? 'registration lookup timed out' : 'no registration record returned'));
  }

  if (certs?.ok) {
    if (certs.subdomains?.length) {
      kids.push(kv([
        ['cert logs (crt.sh)', `${certs.certCount} certificate${certs.certCount === 1 ? '' : 's'}, ${certs.subdomains.length} subdomain${certs.subdomains.length === 1 ? '' : 's'}`],
        ['subdomains', certs.subdomains.join(', ')],
      ]));
    } else {
      kids.push(el('p', 'dim', `crt.sh: ${certs.certCount} certificates, no subdomains listed`));
    }
  } else if (certs) {
    kids.push(el('p', 'dim', certs.timedOut ? 'certificate log lookup (crt.sh) timed out' : 'could not check certificate logs'));
  }

  return sec('registration & certificates', ...kids);
}

function relatedTools(data) {
  if (data.kind !== 'domain') return related(['leak', 'what your own browser and connection reveal']);
  return related(
    ['link', 'is it safe to open', data.target],
    ['chain', 'third-party scripts it loads', data.target],
    ['dns', 'raw dns records', data.target],
  );
}

export function render(data) {
  return [
    summary(data),
    data.findings?.length ? sec('findings', findings(data.findings.map(f => ({
      level: f.level,
      text: f.text,
      detail: [f.detail, f.deduction ? `-${f.deduction} points` : null].filter(Boolean).join(' - ') || null,
    })))) : null,
    data.kind === 'ip' ? networkSection(data.network, data.self) : null,
    intelSection(data.intel),
    exposureSection(data.exposure),
    data.kind === 'domain' ? webSection(data.web) : null,
    data.kind === 'domain' ? dnsSection(data.dns) : null,
    data.kind === 'domain' && data.dns ? sec('email security', kv(emailRows(data.dns))) : null,
    data.kind === 'domain' ? registrationSection(data.rdap, data.certs) : null,
    relatedTools(data),
  ];
}

if (typeof document !== 'undefined') {
  const form = $('form');
  const input = $('target');
  let useSelf = false;

  onRun(form, async () => {
    const target = useSelf ? 'self' : normalizeTarget(input.value);
    useSelf = false;
    const data = await api('/api/scan', { target });
    return render(data);
  });

  $('self').addEventListener('click', () => {
    useSelf = true;
    input.value = 'self';
    form.requestSubmit();
  });

  onArg(arg => {
    input.value = arg;
    form.requestSubmit();
  });
}
