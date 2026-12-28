/** What Cloudflare tells us about the person making this request. */
export function visitor(request) {
  const ip = request.headers.get('CF-Connecting-IP');
  const cf = request.cf || {};
  const isV6 = Boolean(ip?.includes(':'));
  return {
    ipv4: isV6 ? null : ip,
    ipv6: isV6 ? ip : request.headers.get('CF-Connecting-IPv6'),
    country: cf.country || null,
    city: cf.city || null,
    region: cf.region || null,
    timezone: cf.timezone || null,
    network: cf.asOrganization || null,
  };
}
