/**
 * Cloudflare Pages Middleware
 *
 * - curl/wget hitting / or /index.html on any host variant → plain IP text
 *   • Connecting via IPv4  → returns IPv4 address  (curl  kapadia.org)
 *   • Connecting via IPv6  → returns IPv6 address  (curl -6 kapadia.org)
 * - Browsers hitting / get their IP and location written into the page here, so
 *   the home page needs no JavaScript or second request for it.
 * - Requests for text/markdown get Markdown where there is a Markdown page.
 * - All other requests pass through normally.
 */
import { visitor } from './lib/visitor.js';
import { SECURITY_HEADERS } from './lib/cors.js';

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

/** Map a page URL to its pre-rendered Markdown file when a client asks for text/markdown. */
function markdownPathFor(pathname) {
  const clean = pathname.replace(/\/+$/, '') || '/';
  if (clean === '/' || clean === '/index.html' || clean === '/man' || clean === '/docs') return '/llms.txt';
  if (clean === '/api') return '/docs/api.md';
  const man = clean.match(/^\/(?:man|docs)\/([a-z0-9-]+)$/);
  if (man) return `/docs/${man[1]}.md`;
  const top = clean.match(/^\/([a-z0-9-]+)$/);
  if (top) return `/docs/${top[1]}.md`;
  return null;
}

export async function onRequest(context) {
  const { request, next, env } = context;
  const url = new URL(request.url);
  const ua = (request.headers.get('User-Agent') || '').toLowerCase();
  const accept = (request.headers.get('Accept') || '').toLowerCase();

  // Agents requesting text/markdown get pre-rendered Markdown instead of HTML.
  if ((request.method === 'GET' || request.method === 'HEAD') && accept.includes('text/markdown') && env?.ASSETS) {
    const mdPath = markdownPathFor(url.pathname);
    if (mdPath) {
      const mdRes = await env.ASSETS.fetch(new Request(new URL(mdPath, url), { method: request.method }));
      if (mdRes.ok) {
        const headers = new Headers(mdRes.headers);
        headers.set('Content-Type', 'text/markdown; charset=utf-8');
        headers.set('Vary', 'Accept');
        headers.set('Access-Control-Allow-Origin', '*');
        for (const [k, v] of Object.entries(SECURITY_HEADERS)) headers.set(k, v);
        return new Response(mdRes.body, { status: mdRes.status, headers });
      }
    }
  }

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
        headers: { 'Content-Type': 'text/plain; charset=utf-8', 'Cache-Control': 'no-store', ...SECURITY_HEADERS },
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
        ...SECURITY_HEADERS,
      },
    });
  }

  const response = await next();
  if (!response.headers.get('Content-Type')?.includes('text/html')) return response;
  if (!isRoot) {
    const headers = new Headers(response.headers);
    headers.append('Vary', 'Accept');
    return new Response(response.body, { status: response.status, headers });
  }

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
  headers.append('Vary', 'Accept');
  headers.delete('ETag');
  return new Response(page.body, { status: page.status, headers });
}
