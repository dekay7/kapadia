import { $, api, kv, onArg, onRun, sec, el } from '../lib.js';

const TYPES = ['A', 'AAAA', 'CNAME', 'MX', 'NS', 'TXT', 'SOA'];

onRun($('form'), async () => {
  const data = await api('/api/dns', { domain: $('domain').value.trim() });
  const found = TYPES.filter(type => data[type]?.length);
  if (!found.length) return el('p', 'dim', 'no records found');
  return found.map(type => sec(type.toLowerCase(), kv(data[type].map(r => [`ttl ${r.ttl}`, r.data]))));
});

onArg(domain => {
  $('domain').value = domain;
  $('form').requestSubmit();
});
