// Direct RDAP lookups using official TLD registries and IANA's bootstrap file,
// falling back to rdap.org and Cloudflare's registrar RDAP when needed.

const DIRECT = new Map(Object.entries({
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
}));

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
        const map = new Map();
        for (const [tlds, urls] of json.services || []) {
          const base = urls.find(u => u.startsWith('https://')) || urls[0];
          if (!base) continue;
          const norm = base.endsWith('/') ? base : `${base}/`;
          for (const t of tlds) map.set(t.toLowerCase(), norm);
        }
        ianaMap = map;
      }
    } catch { /* fall through to rdap.org */ }
  }
  return ianaMap?.get(tld) || null;
}

/**
 * Fetch and parse RDAP JSON for a domain inside its own timeout, so slower
 * sibling requests (like crt.sh) cannot cause AbortSignal.timeout to kill an
 * unread response stream.
 */
export async function fetchRdapJson(domain, headers = {}, timeoutMs = 5000) {
  const tld = domain.toLowerCase().split('.').pop();
  const base = DIRECT.get(tld) || await ianaBase(tld, headers);
  const enc = encodeURIComponent(domain);
  const urls = [];
  if (base) urls.push(`${base}domain/${enc}`);
  urls.push(`https://rdap.org/domain/${enc}`);
  urls.push(`https://rdap.cloudflare.com/rdap/v1/domain/${enc}`);

  let lastStatus = 0;
  let lastErr = null;
  for (const url of urls) {
    try {
      const res = await fetch(url, {
        headers: { ...headers, Accept: 'application/rdap+json, application/json' },
        signal: AbortSignal.timeout(timeoutMs),
      });
      if (res.ok) return { ok: true, status: res.status, data: await res.json() };
      lastStatus = res.status;
      // 404 from the authoritative TLD registry means the domain is not registered.
      if (res.status === 404 && base && url.startsWith(base)) {
        return { ok: false, status: 404, data: null };
      }
    } catch (err) {
      lastErr = err;
    }
  }
  if (lastStatus) return { ok: false, status: lastStatus, data: null };
  throw lastErr || new Error('RDAP lookup failed');
}
