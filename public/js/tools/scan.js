import { $, api, el, findings, kv, link, onArg, onRun, sec, tag } from '../lib.js';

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
  return el('div', '',
    unverified
      ? el('p', 'big warn', tag('WARN', 'warn'), ` ${data.verdict || 'could not complete security checks'}`)
      : el('p', `big ${cls}`, badge ? tag(badge, cls) : null, `${badge ? ' ' : ''}${data.score}/100, grade ${data.grade}: ${data.verdict}`),
    el('p', 'dim', `${kindLabel}: ${data.target}`),
  );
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
  if (!intel) return null;
  const rows = [];

  if (intel.virustotal) {
    const vt = intel.virustotal;
    if (!vt.ok) {
      rows.push(['virustotal', `could not check (${vt.error || 'lookup failed'})`, 'warn']);
    } else if (!vt.found) {
      rows.push(['virustotal', 'no record found', 'dim']);
    } else {
      const cls = vt.malicious >= 3 ? 'critical' : vt.malicious >= 1 ? 'high' : vt.suspicious >= 2 ? 'warn' : 'ok';
      const summaryText = `${vt.malicious} malicious, ${vt.suspicious} suspicious, ${vt.harmless} harmless (${vt.total} engines)`;
      rows.push([
        'virustotal',
        vt.link ? el('span', '', `${summaryText} `, link(vt.link, 'report')) : summaryText,
        cls,
      ]);
    }
  }

  if (intel.abuseipdb) {
    const ab = intel.abuseipdb;
    if (!ab.ok) {
      rows.push(['abuseipdb', `could not check (${ab.error || 'lookup failed'})`, 'warn']);
    } else {
      const cls = ab.confidence >= 50 ? 'high' : ab.confidence >= 20 ? 'warn' : 'ok';
      const parts = [
        `${ab.confidence}% confidence`,
        `${ab.totalReports} report${ab.totalReports === 1 ? '' : 's'}`,
        ab.isTor ? 'tor exit' : null,
        ab.isp || null,
      ].filter(Boolean);
      rows.push(['abuseipdb', parts.join(' - '), cls]);
    }
  }

  if (intel.greynoise) {
    const gn = intel.greynoise;
    if (!gn.ok) {
      rows.push(['greynoise', `could not check (${gn.error || 'lookup failed'})`, 'warn']);
    } else {
      const cls = gn.classification === 'malicious' ? 'high' : (gn.noise && gn.classification !== 'benign') ? 'warn' : 'ok';
      const label = gn.riot
        ? `benign service${gn.name ? ` (${gn.name})` : ''}`
        : gn.observed
          ? `${gn.classification}${gn.noise ? ', internet scanner' : ''}${gn.name ? ` (${gn.name})` : ''}`
          : 'not observed in internet scanning';
      rows.push([
        'greynoise',
        gn.link ? el('span', '', `${label} `, link(gn.link, 'report')) : label,
        cls,
      ]);
    }
  }

  if (intel.urlscan) {
    const us = intel.urlscan;
    if (!us.ok) {
      rows.push(['urlscan.io', `could not check (${us.error || 'lookup failed'})`, 'warn']);
    } else if (!us.found) {
      rows.push(['urlscan.io', 'no recent public scans', 'dim']);
    } else {
      const cls = us.malicious ? 'critical' : 'ok';
      const text = `${us.malicious ? 'flagged malicious' : 'clean'} (${us.total} archived scan${us.total === 1 ? '' : 's'})`;
      rows.push([
        'urlscan.io',
        us.reportUrl ? el('span', '', `${text} `, link(us.reportUrl, 'latest report')) : text,
        cls,
      ]);
    }
  }

  if (!rows.length) return null;
  return sec('threat intelligence', kv(rows));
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
      ['csp', h.csp.present ? h.csp.value : 'not set', h.csp.present && !h.csp.unsafeInline && !h.csp.unsafeEval ? 'ok' : 'warn'],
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
  const rows = [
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
  ];

  if (dns.spf) {
    rows.push([
      'spf',
      dns.spf.present ? `${dns.spf.detail.toLowerCase()} (${dns.spf.lookups}/10 dns lookups)` : 'missing',
      dns.spf.strong && dns.spf.lookupWarning !== 'exceeded' ? 'ok' : 'warn',
    ]);
  } else {
    rows.push(['spf', 'could not check', 'dim']);
  }

  if (dns.dmarc) {
    rows.push([
      'dmarc',
      dns.dmarc.present ? `p=${dns.dmarc.policy}` : 'missing',
      dns.dmarc.strong ? 'ok' : 'warn',
    ]);
  } else {
    rows.push(['dmarc', 'could not check', 'dim']);
  }

  if (dns.isSpoofable !== null && dns.isSpoofable !== undefined) {
    rows.push([
      'email spoofing',
      el('span', '', tag(dns.isSpoofable ? 'WARN' : 'OK', dns.isSpoofable ? 'warn' : 'ok'), dns.isSpoofable ? ' spoofable' : ' protected'),
      dns.isSpoofable ? 'warn' : 'ok',
    ]);
  }
  if (dns.mtaSts) {
    rows.push(['mta-sts', dns.mtaSts.present ? 'present' : 'not set', dns.mtaSts.present ? 'ok' : 'dim']);
  }
  if (dns.tlsRpt) {
    rows.push(['tls-rpt', dns.tlsRpt.present ? 'present' : 'not set', dns.tlsRpt.present ? 'ok' : 'dim']);
  }

  return sec('dns & email security', kv(rows));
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
  if (data.kind !== 'domain') return null;
  const target = encodeURIComponent(data.target);
  const toolLink = (path, label) => {
    const a = el('a', '', label);
    a.href = `${path}#${target}`;
    return a;
  };
  return sec('related tools', el('p', 'dim',
    toolLink('/dns/', 'raw dns records'), ' · ',
    toolLink('/chain/', 'supply chain audit'), ' · ',
    toolLink('/link/', 'link redirect trace'),
  ));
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
