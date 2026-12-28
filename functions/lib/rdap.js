// Direct RDAP lookups using official TLD registries and IANA's bootstrap file,
// falling back to rdap.org only when needed.

const DIRECT = {
  com: 'https://rdap.verisign.com/com/v1/',
  net: 'https://rdap.verisign.com/net/v1/',
  org: 'https://rdap.publicinterestregistry.org/rdap/',
  dev: 'https://pubapi.registry.google/rdap/',
  app: 'https://pubapi.registry.google/rdap/',
  page: 'https://pubapi.registry.google/rdap/',
  io: 'https://rdap.identitydigital.services/rdap/',
  info: 'https://rdap.identitydigital.services/rdap/',
  ai: 'https://rdap.identitydigital.services/rdap/',
  xyz: 'https://rdap.centralnic.com/xyz/',
  co: 'https://rdap.registry.co/rdap/',
  uk: 'https://rdap.nominet.uk/uk/',
  ca: 'https://rdap.ca.fury.ca/rdap/',
  edu: 'https://rdap.educause.edu/',
  gov: 'https://rdap.nic.gov/rdap/',
};

let ianaMap = null;

async function ianaBase(tld, headers) {
  if (!ianaMap) {
    try {
      const res = await fetch('https://data.iana.org/rdap/dns.json', {
        headers: { ...headers, Accept: 'application/json' },
        signal: AbortSignal.timeout(4000),
      });
      if (res.ok) {
        const json = await res.json();
        const map = {};
        for (const [tlds, urls] of json.services || []) {
          const base = urls.find(u => u.startsWith('https://')) || urls[0];
          if (!base) continue;
          const norm = base.endsWith('/') ? base : `${base}/`;
          for (const t of tlds) map[t.toLowerCase()] = norm;
        }
        ianaMap = map;
      }
    } catch { /* fall through to rdap.org */ }
  }
  return ianaMap?.[tld] || null;
}

/**
 * Fetch RDAP JSON for a domain, preferring the official TLD registry directly
 * (rdap.org often rate-limits Cloudflare Worker egress IPs).
 */
export async function fetchRdap(domain, headers = {}, timeoutMs = 5000) {
  const tld = domain.toLowerCase().split('.').pop();
  const base = DIRECT[tld] || await ianaBase(tld, headers);
  const urls = [];
  if (base) urls.push(`${base}domain/${encodeURIComponent(domain)}`);
  urls.push(`https://rdap.org/domain/${encodeURIComponent(domain)}`);

  let lastRes = null;
  let lastErr = null;
  for (const url of urls) {
    try {
      const res = await fetch(url, {
        headers: { ...headers, Accept: 'application/rdap+json, application/json' },
        signal: AbortSignal.timeout(timeoutMs),
      });
      if (res.ok || res.status === 404) return res;
      lastRes = res;
    } catch (err) {
      lastErr = err;
    }
  }
  if (lastRes) return lastRes;
  throw lastErr || new Error('RDAP lookup failed');
}
