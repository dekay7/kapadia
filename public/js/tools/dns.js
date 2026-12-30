import { $, api, kv, onArg, onRun, related, sec, el } from '../lib.js';

const TYPES = [
  ['A', 'a (ipv4 address)'],
  ['AAAA', 'aaaa (ipv6 address)'],
  ['CNAME', 'cname (alias)'],
  ['MX', 'mx (mail server)'],
  ['NS', 'ns (name server)'],
  ['TXT', 'txt (text record)'],
  ['SOA', 'soa (zone authority)'],
];

onRun($('form'), async () => {
  const domain = $('domain').value.trim();
  const data = await api('/api/dns', { domain });
  const found = TYPES.filter(([type]) => data[type]?.length);
  if (!found.length) return el('p', 'dim', 'no records found');
  return [
    ...found.map(([type, label]) => sec(label, kv(data[type].map(r => [`ttl ${r.ttl}s`, r.data])))),
    data.failed?.length ? el('p', 'warn', `could not check: ${data.failed.join(', ').toLowerCase()}. try again`) : null,
    related(['scan', 'grades this domain\'s security setup', domain]),
  ];
});

onArg(domain => {
  $('domain').value = domain;
  $('form').requestSubmit();
});
