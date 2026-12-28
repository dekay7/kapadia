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
  const [a, b] = o;
  return (
    a === 10 ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 168) ||
    a === 127 ||
    (a === 169 && b === 254) ||
    (a === 100 && b >= 64 && b <= 127) ||
    a === 0 ||
    a >= 240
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
  if (zero(0, 6)) return embedded();                                // ::a.b.c.d
  if (w[0] === 0x64 && w[1] === 0xff9b) {
    if (w[2] === 1) return true;                                    // 64:ff9b:1::/48, local use
    if (zero(2, 6)) return embedded();                              // 64:ff9b::/96, NAT64
  }
  return (w[0] & 0xfe00) === 0xfc00 || (w[0] & 0xffc0) === 0xfe80;  // fc00::/7, fe80::/10
}

export function isPrivateAddress(ip) {
  const o = parseIPv4(ip);
  return o ? isPrivateIPv4(o) : isPrivateIPv6(ip);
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
]);

export function isBlockedHost(hostname) {
  const h = normalizeHost(hostname);
  return !h || BLOCKED_HOSTS.has(h) || h.endsWith('.localhost') || isPrivateAddress(h);
}
