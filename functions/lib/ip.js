/**
 * IP address and hostname checks shared by the API functions.
 */

/** Dotted-decimal IPv4 to an array of 4 numbers, or null. */
export function parseIPv4(str) {
  const parts = str.trim().split('.');
  if (parts.length !== 4 || !parts.every(p => /^\d{1,3}$/.test(p))) return null;
  const nums = parts.map(Number);
  return nums.some(n => n > 255) ? null : nums;
}

/** IPv6 (compressed, bracketed or with a dotted tail) to 8 16-bit words, or null. */
export function parseIPv6(str) {
  let s = str.toLowerCase().replace(/^\[|\]$/g, '').split('%')[0];
  const dotted = s.match(/^(.*:)(\d+\.\d+\.\d+\.\d+)$/);
  if (dotted) {
    const o = parseIPv4(dotted[2]);
    if (!o) return null;
    s = dotted[1] + ((o[0] << 8) | o[1]).toString(16) + ':' + ((o[2] << 8) | o[3]).toString(16);
  }
  const halves = s.split('::');
  if (halves.length > 2) return null;
  const [left, right] = halves.map(h => (h ? h.split(':') : []));
  const missing = 8 - left.length - (right?.length ?? 0);
  if (halves.length === 1 ? missing !== 0 : missing < 1) return null;
  const words = [...left, ...Array(missing).fill('0'), ...(right ?? [])];
  return words.every(w => /^[0-9a-f]{1,4}$/.test(w)) ? words.map(w => parseInt(w, 16)) : null;
}

export function isPrivateIPv4(o) {
  const [a, b, c] = o;
  return (
    a === 0 ||
    a === 10 ||
    (a === 100 && b >= 64 && b <= 127) ||
    a === 127 ||
    (a === 169 && b === 254) ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 0 && (c === 0 || c === 2)) ||
    (a === 192 && b === 88 && c === 99) ||
    (a === 192 && b === 168) ||
    (a === 198 && (b === 18 || b === 19)) ||
    (a === 198 && b === 51 && c === 100) ||
    (a === 203 && b === 0 && c === 113) ||
    a >= 224
  );
}

/** False for anything that is not an IPv6 address, so hostnames are never judged here. */
export function isPrivateIPv6(raw) {
  const w = parseIPv6(raw);
  if (!w) return false;
  const embedded = () => isPrivateIPv4([w[6] >> 8, w[6] & 255, w[7] >> 8, w[7] & 255]);
  const zero = (from, to) => w.slice(from, to).every(x => x === 0);

  if (zero(0, 7) && w[7] <= 1) return true;                         // :: and ::1
  if (zero(0, 5) && w[5] === 0xffff) return embedded();             // ::ffff:0:0/96
  if (zero(0, 4) && w[4] === 0xffff && w[5] === 0) return embedded(); // ::ffff:0:0:0/96
  if (zero(0, 6)) return embedded();                                // ::a.b.c.d
  if (w[0] === 0x64 && w[1] === 0xff9b) {
    if (w[2] === 1) return true;                                    // 64:ff9b:1::/48, local use
    if (zero(2, 6)) return embedded();                              // 64:ff9b::/96, NAT64
  }
  if (w[0] === 0x0100 && zero(1, 4)) return true;                   // 100::/64, discard-only
  if (w[0] === 0x2001 && (w[1] === 0x0000 || w[1] === 0x0db8)) return true; // Teredo, documentation
  if (w[0] === 0x2001 && w[1] === 0x0002 && w[2] === 0) return true; // 2001:2::/48, benchmarking
  if (w[0] === 0x2002) return true;                                 // 2002::/16, deprecated 6to4
  return (
    (w[0] & 0xfe00) === 0xfc00 ||                                   // fc00::/7, ULA
    (w[0] & 0xffc0) === 0xfe80 ||                                   // fe80::/10, link-local
    (w[0] & 0xffc0) === 0xfec0 ||                                   // fec0::/10, deprecated site-local
    (w[0] & 0xff00) === 0xff00                                      // ff00::/8, multicast
  );
}

export function isPrivateAddress(ip) {
  const o = parseIPv4(ip);
  return o ? isPrivateIPv4(o) : isPrivateIPv6(ip);
}

/** Normalize a client IP for rate limiting; IPv6 clients are grouped by /64 prefix. */
export function rateLimitClientKey(ip) {
  const raw = String(ip || '').trim();
  if (!raw || raw === 'unknown') return 'unknown';
  const v4 = parseIPv4(raw);
  if (v4) return v4.join('.');
  const v6 = parseIPv6(raw);
  if (v6) return `${v6.slice(0, 4).map(w => w.toString(16).padStart(4, '0')).join(':')}::/64`;
  return raw.toLowerCase();
}

/** The /48 an IPv6 client is in, the block a home or company is given. null for IPv4. */
export function rateLimitSiteKey(ip) {
  const v6 = parseIPv6(String(ip || '').trim());
  return v6 ? `${v6.slice(0, 3).map(w => w.toString(16).padStart(4, '0')).join(':')}::/48` : null;
}

/** Lower-case a URL hostname and drop IPv6 brackets and trailing dots. */
export function normalizeHost(hostname) {
  return hostname.toLowerCase().replace(/^\[|\]$/g, '').replace(/\.+$/, '');
}

export function isIPHost(hostname) {
  const h = normalizeHost(hostname);
  return parseIPv4(h) !== null || parseIPv6(h) !== null;
}

const BLOCKED_HOSTS = new Set([
  'localhost', 'metadata.google.internal', 'computemetadata.internal', 'metadata.internal',
  'kapadia.org',
]);

const BLOCKED_SUFFIXES = ['.localhost', '.local', '.internal', '.kapadia.org', '.pages.dev'];

export function isBlockedHost(hostname) {
  const h = normalizeHost(hostname);
  return !h || BLOCKED_HOSTS.has(h) || BLOCKED_SUFFIXES.some(s => h.endsWith(s)) || isPrivateAddress(h);
}

// Suffixes that count as one label, such as co.uk
const TWO_LEVEL_TLDS = new Set([
  'co.uk', 'com.au', 'co.jp', 'co.nz', 'org.uk', 'me.uk',
  'net.au', 'com.br', 'co.in', 'co.za', 'co.kr', 'com.mx',
]);

// Second-level labels that act as part of the suffix under a two-letter TLD
const SECOND_LEVEL = new Set([
  'com', 'co', 'org', 'net', 'edu', 'gov', 'ac', 'go', 'ne', 'or',
  'gob', 'nom', 'ltd', 'plc', 'sch', 'mil',
]);

/** The registrable domain of a hostname: www.example.co.uk -> example.co.uk. */
export function getBaseDomain(hostname) {
  const h = normalizeHost(hostname);
  if (isIPHost(h)) return h;
  const parts = h.split('.');
  if (parts.length <= 2) return h;
  const [second, tld] = parts.slice(-2);
  const three = TWO_LEVEL_TLDS.has(`${second}.${tld}`) || (tld.length === 2 && SECOND_LEVEL.has(second));
  return parts.slice(three ? -3 : -2).join('.');
}
