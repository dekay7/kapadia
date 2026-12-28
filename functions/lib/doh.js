/**
 * DNS over HTTPS lookups through Cloudflare's JSON API.
 */

const DOH_BASE = 'https://cloudflare-dns.com/dns-query';
const TYPES = { A: 1, NS: 2, CNAME: 5, SOA: 6, PTR: 12, MX: 15, TXT: 16, AAAA: 28, CAA: 257 };

/** A TXT record arrives as one or more quoted strings. Unquote and join them. */
export function txtValue(data) {
  const chunks = String(data).match(/"(?:[^"\\]|\\.)*"/g);
  if (!chunks) return String(data);
  return chunks
    .map(c => c.slice(1, -1).replace(/\\(\d{3}|.)/g, (_, e) => (e.length === 3 ? String.fromCharCode(+e) : e)))
    .join('');
}

/**
 * Returns { ok, status, records }. records hold only the requested type (no
 * CNAMEs in an A answer). ok is false when the lookup itself failed; NXDOMAIN
 * (status 3) is a successful lookup.
 */
export async function dohLookup(name, type, timeoutMs = 4000) {
  try {
    const res = await fetch(`${DOH_BASE}?name=${encodeURIComponent(name)}&type=${type}`, {
      headers: { Accept: 'application/dns-json' },
      signal: AbortSignal.timeout(timeoutMs),
    });
    if (!res.ok) return { ok: false, status: null, records: [] };
    const data = await res.json();
    return {
      ok: data.Status === 0 || data.Status === 3,
      status: data.Status,
      ad: Boolean(data.AD),
      records: (data.Answer || []).filter(r => r.type === TYPES[type]),
    };
  } catch {
    return { ok: false, status: null, ad: false, records: [] };
  }
}
