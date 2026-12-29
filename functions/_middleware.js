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
import { SECURITY_HEADERS } from './lib/cors.js';

const esc = s => String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');

const EYE_SVG =
  '<svg class="icon-show" viewBox="0 0 24 24" aria-hidden="true"><path d="M2 12s3.5-6 10-6 10 6 10 6-3.5 6-10 6-10-6-10-6Z"/><circle cx="12" cy="12" r="3"/></svg>' +
  '<svg class="icon-hide" viewBox="0 0 24 24" aria-hidden="true"><path d="M9.88 9.88a3 3 0 1 0 4.24 4.24"/><path d="M10.73 5.08A10.43 10.43 0 0 1 12 5c7 0 10 7 10 7a13.16 13.16 0 0 1-1.67 2.68"/><path d="M6.61 6.61A13.53 13.53 0 0 0 2 12s3 7 10 7a9.74 9.74 0 0 0 5.39-1.61"/><line x1="2" y1="2" x2="22" y2="22"/></svg>';

export function visitorRows(request) {
  const v = visitor(request);
  const rows = [
    ['ip', v.ipv4],
    ['ipv6', v.ipv6],
    ['location', [v.city, v.region, v.country].filter(Boolean).join(', ')],
    ['timezone', v.timezone],
    ['network', v.network],
  ].filter(([, value]) => value);
  return rows.map(([label, value], i) => {
    const val = `<span class="secret-mask reveal-mask" aria-hidden="true">••••••••</span><span class="secret-val">${esc(value)}</span>`;
    if (i === 0) {
      const btn = `<button type="button" class="reveal-btn" data-reveal data-reveal-target="visitor" data-reveal-label="connection details" aria-pressed="false" aria-label="show connection details">${EYE_SVG}</button>`;
      return `<dt>${label}</dt><dd><span class="reveal">${val}${btn}</span></dd>`;
    }
    return `<dt>${label}</dt><dd>${val}</dd>`;
  }).join('');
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
      el.setAttribute('data-revealed', 'false');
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
