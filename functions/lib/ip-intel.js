/**
 * Shared IP network intelligence: geolocation (ipwho.is -> ipapi.co -> geojs.io),
 * reverse DNS (PTR via Cloudflare DoH), and IP classification.
 */

import { isPrivateIPv4, isPrivateIPv6, parseIPv4, parseIPv6 } from './ip.js';
import { dohLookup } from './doh.js';

const GEO_TIMEOUT_MS = 5000;

/** Formats an IPv6 address for reverse DNS lookup (ip6.arpa). '' if invalid. */
export function formatIPv6Ptr(ip) {
  const words = parseIPv6(ip);
  if (!words) return '';
  const nibbles = words.map(w => w.toString(16).padStart(4, '0')).join('');
  return [...nibbles].reverse().join('.') + '.ip6.arpa';
}

export function classifyIP(ip) {
  const o = parseIPv4(ip);
  if (o) {
    const [a, b] = o;
    if (a === 255) return 'broadcast';
    if (a === 169 && b === 254) return 'link-local';
    if (a === 100 && b >= 64 && b <= 127) return 'cgnat';
    if (a === 0) return 'unspecified';
    if (isPrivateIPv4(o)) return 'private';
    return 'public';
  }
  if (isPrivateIPv6(ip)) return 'private';
  return 'public';
}

export async function lookupIpIntel(ip, cfData = null, headers = {}) {
  if (cfData) {
    return {
      ip,
      geo: {
        ip,
        city: cfData.city || null,
        region: cfData.region || null,
        regionCode: cfData.regionCode || null,
        country: cfData.countryName || cfData.country || null,
        countryCode: cfData.country || null,
        postal: cfData.postalCode || null,
        latitude: cfData.latitude || null,
        longitude: cfData.longitude || null,
        timezone: cfData.timezone || null,
        utcOffset: null,
        org: cfData.asOrganization || null,
        asn: cfData.asn || null,
      },
      geoTimedOut: false,
      reverseDns: null,
      classification: classifyIP(ip),
    };
  }

  const isV6 = ip.includes(':');
  const ptrDomain = isV6 ? formatIPv6Ptr(ip) : `${ip.split('.').reverse().join('.')}.in-addr.arpa`;

  const [geoResult, ptrResult] = await Promise.allSettled([
    fetch(`https://ipwho.is/${encodeURIComponent(ip)}`, {
      headers,
      signal: AbortSignal.timeout(GEO_TIMEOUT_MS),
    }),
    dohLookup(ptrDomain, 'PTR'),
  ]);

  const isTimedOut = err => err?.name === 'TimeoutError' || err?.name === 'AbortError';

  let geo = null;
  let geoTimedOut = geoResult.status === 'rejected' && isTimedOut(geoResult.reason);
  if (geoResult.status === 'fulfilled' && geoResult.value.ok) {
    try {
      const raw = await geoResult.value.json();
      if (raw.success) {
        geo = {
          ip: raw.ip,
          city: raw.city || null,
          region: raw.region || null,
          regionCode: raw.region_code || null,
          country: raw.country || null,
          countryCode: raw.country_code || null,
          postal: raw.postal || null,
          latitude: raw.latitude || null,
          longitude: raw.longitude || null,
          timezone: raw.timezone?.id || null,
          utcOffset: raw.timezone?.utc || null,
          org: raw.connection?.org || null,
          asn: raw.connection?.asn || null,
        };
      }
    } catch { /* fall through to next provider */ }
  }

  if (!geo) {
    try {
      const res = await fetch(`https://ipapi.co/${encodeURIComponent(ip)}/json/`, {
        headers,
        signal: AbortSignal.timeout(GEO_TIMEOUT_MS),
      });
      if (res.ok) {
        const raw = await res.json();
        if (!raw.error) {
          geoTimedOut = false;
          geo = {
            ip: raw.ip,
            city: raw.city || null,
            region: raw.region || null,
            regionCode: raw.region_code || null,
            country: raw.country_name || null,
            countryCode: raw.country_code || null,
            postal: raw.postal || null,
            latitude: raw.latitude || null,
            longitude: raw.longitude || null,
            timezone: raw.timezone || null,
            utcOffset: raw.utc_offset || null,
            org: raw.org || null,
            asn: raw.asn || null,
          };
        }
      }
    } catch (err) {
      if (isTimedOut(err)) geoTimedOut = true;
    }
  }

  if (!geo) {
    try {
      const res = await fetch(`https://get.geojs.io/v1/ip/geo/${encodeURIComponent(ip)}.json`, {
        headers,
        signal: AbortSignal.timeout(GEO_TIMEOUT_MS),
      });
      if (res.ok) {
        const raw = await res.json();
        if (raw.country || raw.organization_name || raw.asn) {
          geoTimedOut = false;
          geo = {
            ip: raw.ip || ip,
            city: raw.city || null,
            region: raw.region || null,
            regionCode: null,
            country: raw.country || null,
            countryCode: raw.country_code || null,
            postal: null,
            latitude: raw.latitude != null ? Number(raw.latitude) : null,
            longitude: raw.longitude != null ? Number(raw.longitude) : null,
            timezone: raw.timezone || null,
            utcOffset: null,
            org: raw.organization_name || raw.organization || null,
            asn: raw.asn || null,
          };
        }
      }
    } catch (err) {
      if (isTimedOut(err)) geoTimedOut = true;
    }
  }

  let reverseDns = null; // null = lookup failed, '' = no PTR record
  if (ptrResult.status === 'fulfilled' && ptrResult.value.ok) {
    reverseDns = ptrResult.value.records[0]?.data.replace(/\.$/, '') ?? '';
  }

  return { ip, geo, geoTimedOut, reverseDns, classification: classifyIP(ip) };
}
