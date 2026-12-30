import { $, api, copyValue, kv, onArg, onRun, related, sec, el } from '../lib.js';

const TYPES = [
  ['A', 'website address (a / ipv4)'],
  ['AAAA', 'website address (aaaa / ipv6)'],
  ['CNAME', 'alias (cname)'],
  ['MX', 'mail servers (mx)'],
  ['NS', 'name servers (ns)'],
  ['TXT', 'verification & text (txt)'],
  ['SOA', 'zone authority (soa)'],
];

onRun($('form'), async () => {
  const domain = $('domain').value.trim();
  const data = await api('/api/dns', { domain });
  const found = TYPES.filter(([type]) => data[type]?.length);
  if (!found.length) return el('p', 'dim', 'no records found');
  return [
    ...found.map(([type, label]) => sec(label, kv(data[type].map(r => [`ttl ${r.ttl}s`, copyValue(r.data)])))),
    data.failed?.length ? el('p', 'warn', `could not check: ${data.failed.join(', ').toLowerCase()}. try again`) : null,
    related(['scan', 'grades this domain\'s security setup', domain]),
  ];
});

onArg(domain => {
  $('domain').value = domain;
  $('form').requestSubmit();
});
