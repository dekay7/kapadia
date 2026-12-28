/**
 * Cloudflare Pages Middleware
 *
 * - curl/wget hitting / or /index.html on any host variant → plain IP text
 *   • Connecting via IPv4  → returns IPv4 address  (curl  kapadia.org)
 *   • Connecting via IPv6  → returns IPv6 address  (curl -6 kapadia.org)
 * - Browsers hitting / get their IP and location written into the page here, so
 *   the home page needs no JavaScript or second request for it.
 * - All other requests pass through normally.
 */
import { visitor } from './lib/visitor.js';

const esc = s => String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');

function visitorRows(request) {
  const v = visitor(request);
  return [
    ['ip', v.ipv4],
    ['ipv6', v.ipv6],
    ['location', [v.city, v.region, v.country].filter(Boolean).join(', ')],
    ['timezone', v.timezone],
    ['network', v.network],
  ].filter(([, value]) => value).map(([label, value]) => `<dt>${label}</dt><dd>${esc(value)}</dd>`).join('');
}

/** Classify a raw IP string as 'v4', 'v6', or null. */
function ipVersion(ip) {
  if (!ip || ip === 'unknown') return null;
  return ip.includes(':') ? 'v6' : 'v4';
}

/** Pull the real connecting IP from Cloudflare headers. */
function getConnectingIP(request) {
  return request.headers.get('CF-Connecting-IP') || null;
}

/** Return true if the User-Agent belongs to a CLI HTTP client. */
function isCliClient(ua) {
  return (
    ua.startsWith('curl/') ||
    ua.startsWith('wget/') ||
    ua.startsWith('httpie/') ||
    ua === 'httpie' ||
    ua.includes('windowspowershell/') ||
    ua.includes(' powershell/')
  );
}

export async function onRequest(context) {
  const { request, next } = context;
  const url = new URL(request.url);
  const ua = (request.headers.get('User-Agent') || '').toLowerCase();

  const isCli = isCliClient(ua);

  // Match / and /index.html on the apex domain
  const isRoot =
    url.pathname === '/' ||
    url.pathname === '' ||
    url.pathname === '/index.html';

  if (isCli && isRoot) {
    const ip = getConnectingIP(request);

    if (!ip) {
      return new Response('unknown\n', {
        status: 200,
        headers: { 'Content-Type': 'text/plain; charset=utf-8', 'Cache-Control': 'no-store' },
      });
    }

    const ver = ipVersion(ip);

    // Return the connecting IP as plain text.
    // curl uses IPv4 by default → returns IPv4.
    // curl -6 forces IPv6 → returns IPv6.
    return new Response(ip + '\n', {
      status: 200,
      headers: {
        'Content-Type': 'text/plain; charset=utf-8',
        'Cache-Control': 'no-store',
        // Hint to the client which version they got
        'X-IP-Version': ver || 'unknown',
      },
    });
  }

  const response = await next();
  if (!isRoot || !response.headers.get('Content-Type')?.includes('text/html')) return response;

  const rows = visitorRows(request);
  const page = new HTMLRewriter().on('#visitor', {
    element(el) {
      if (!rows) return;
      el.removeAttribute('hidden');
      el.setInnerContent(rows, { html: true });
    },
  }).transform(response);
  // The page now holds this visitor's address, so nothing may cache it.
  const headers = new Headers(page.headers);
  headers.set('Cache-Control', 'private, no-store');
  headers.delete('ETag');
  return new Response(page.body, { status: page.status, headers });
}
