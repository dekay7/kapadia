/**
 * Public profile checks on social sites, without a login.
 * Each check returns { found, data?, error? }. error means the site gave no
 * clear answer, so found: false must not be read as "no such account".
 * Instagram and Facebook usually show Cloudflare's servers a generic page.
 */

const HEADERS = {
  'User-Agent': 'kapadia.org-osint/1.0 (https://kapadia.org/osint/)',
  'Accept-Language': 'en',
};
const TIMEOUT_MS = 9000;
const MAX_HEAD_BYTES = 64 * 1024;

const UNCLEAR = 'no clear answer';
const missing = { found: false };
const unclear = (error = UNCLEAR) => ({ found: false, error });
const found = (name) => ({ found: true, data: name ? { name } : null });

const get = url => fetch(url, { headers: HEADERS, redirect: 'manual', signal: AbortSignal.timeout(TIMEOUT_MS) });
const drop = res => res.body?.cancel().catch(() => {});

const ENTITIES = { amp: '&', lt: '<', gt: '>', quot: '"', apos: "'" };
function decodeEntities(text) {
  return text.replace(/&(?:#x([0-9a-f]{1,6})|#(\d{1,7})|(amp|lt|gt|quot|apos));/gi, (all, hex, dec, name) => {
    if (name) return ENTITIES[name.toLowerCase()];
    const code = parseInt(hex ?? dec, hex ? 16 : 10);
    return code > 0 && code <= 0x10ffff ? String.fromCodePoint(code) : all;
  });
}

/** The page's og:title, reading no further than it has to. null if there is none near the top. */
export async function readOgTitle(res) {
  if (!res.body) return null;
  const reader = res.body.getReader();
  const decoder = new TextDecoder();
  let text = '';
  let bytes = 0;
  try {
    while (bytes < MAX_HEAD_BYTES) {
      const { done, value } = await reader.read();
      if (done) break;
      bytes += value.byteLength;
      text += decoder.decode(value, { stream: true });
      const tag = text.match(/<meta[^>]{0,300}property=["']og:title["'][^>]{0,600}>/i)?.[0];
      const content = tag?.match(/content=(?:"([^"]*)"|'([^']*)')/i);
      if (content) return decodeEntities(content[1] ?? content[2]).trim().slice(0, 200);
    }
    return null;
  } finally {
    await reader.cancel().catch(() => {});
  }
}

/** 200 and 404 are answers. Anything else is not. */
async function byStatus(url) {
  const res = await get(url);
  await drop(res);
  if (res.status === 200) return found();
  return res.status === 404 ? missing : unclear(`HTTP ${res.status}`);
}

/** The profile's name from og:title. parse(title) returns null when the page is not a profile. */
async function byTitle(url, parse) {
  const res = await get(url);
  if (res.status !== 200) {
    await drop(res);
    if (res.status === 404) return missing;
    return unclear(res.status >= 300 && res.status < 400 ? UNCLEAR : `HTTP ${res.status}`);
  }
  const title = await readOgTitle(res);
  // An empty name is still a profile. null is not.
  const name = title ? parse(title) : null;
  return name === null ? unclear() : found(name);
}

/** A JSON endpoint. gone: the status that means "no such account". */
async function byJson(url, gone, parse) {
  const res = await get(url);
  if (res.status === 200) return parse(await res.json());
  const body = (await res.text().catch(() => '')).slice(0, 300);
  return gone(res.status, body) ? missing : unclear(`HTTP ${res.status}`);
}

const before = (title, mark) => {
  const at = title.indexOf(mark);
  return at > 0 ? title.slice(0, at).trim() : null;
};
const mentions = (title, user) => title.toLowerCase().includes(user.toLowerCase());

// Facebook pages that are not profiles.
const FACEBOOK_PAGES = new Set(['about', 'events', 'gaming', 'groups', 'help', 'home', 'login', 'marketplace', 'pages', 'policies', 'privacy', 'reel', 'search', 'settings', 'signup', 'watch']);

async function facebook(user) {
  if (FACEBOOK_PAGES.has(user.toLowerCase())) return unclear();
  const url = `https://www.facebook.com/${encodeURIComponent(user)}`;
  const res = await get(url);
  if (res.status >= 300 && res.status < 400) {
    await drop(res);
    // A real profile redirects to its own spelling: /nasa to /NASA/.
    let path = '';
    try { path = new URL(res.headers.get('location'), url).pathname; } catch { /* no usable redirect */ }
    return path.replace(/\/$/, '').toLowerCase() === `/${user.toLowerCase()}` ? found() : unclear();
  }
  if (res.status !== 200) {
    await drop(res);
    return unclear(`HTTP ${res.status}`);
  }
  const title = await readOgTitle(res);
  return title && !/^(facebook|log in)/i.test(title) ? found(title) : unclear();
}

export const SOCIAL_SITES = [
  {
    id: 'instagram', label: 'Instagram', profile: u => `https://www.instagram.com/${u}/`,
    check: (u, url) => byTitle(url, t => (/instagram/i.test(t) && mentions(t, u) ? before(t, ' \u2022 ')?.replace(/\s*\(@[^)]*\)$/, '') ?? null : null)),
  },
  { id: 'facebook', label: 'Facebook', profile: u => `https://www.facebook.com/${u}`, check: facebook },
  {
    id: 'tiktok', label: 'TikTok', profile: u => `https://www.tiktok.com/@${u}`,
    check: (u, url) => byJson(`https://www.tiktok.com/oembed?url=${encodeURIComponent(url)}`, s => s === 400 || s === 404, j => found(j.author_name)),
  },
  {
    id: 'x', label: 'X', profile: u => `https://x.com/${u}`,
    check: (u, url) => byJson(`https://publish.x.com/oembed?url=${encodeURIComponent(url)}`, s => s === 404, j => (j.url ? found() : unclear())),
  },
  { id: 'youtube', label: 'YouTube', profile: u => `https://www.youtube.com/@${u}`, check: (u, url) => byStatus(url) },
  {
    id: 'threads', label: 'Threads', profile: u => `https://www.threads.com/@${u}`,
    check: (u, url) => byTitle(url, t => (mentions(t, `(@${u})`) ? before(t, ' (@') : null)),
  },
  { id: 'snapchat', label: 'Snapchat', profile: u => `https://www.snapchat.com/@${u}`, check: (u, url) => byStatus(url) },
  {
    id: 'pinterest', label: 'Pinterest', profile: u => `https://www.pinterest.com/${u}/`,
    check: (u, url) => byJson(`https://www.pinterest.com/oembed.json?url=${encodeURIComponent(url)}`, (s, body) => s === 404 || (s === 400 && /not found/i.test(body)), j => found(j.title)),
  },
  { id: 'linkedin', label: 'LinkedIn', profile: u => `https://www.linkedin.com/in/${u}`, blocked: true },
  { id: 'reddit', label: 'Reddit', profile: u => `https://www.reddit.com/user/${u}/`, blocked: true },
  {
    id: 'twitch', label: 'Twitch', profile: u => `https://www.twitch.tv/${u}`,
    check: (u, url) => byTitle(url, t => (mentions(t, u) ? before(t, ' - Twitch') : null)),
  },
  {
    id: 'telegram', label: 'Telegram', profile: u => `https://t.me/${u}`,
    check: (u, url) => byTitle(url, t => (/^Telegram: /.test(t) ? null : t)),
  },
  {
    id: 'bluesky', label: 'Bluesky', profile: u => `https://bsky.app/profile/${u.includes('.') ? u : `${u}.bsky.social`}`,
    check: (u) => byJson(`https://public.api.bsky.app/xrpc/app.bsky.actor.getProfile?actor=${encodeURIComponent(u.includes('.') ? u : `${u}.bsky.social`)}`,
      (s, body) => s === 400 && /not found/i.test(body),
      j => ({ found: true, data: { name: j.displayName || null, bio: j.description?.slice(0, 200) || null, followers: j.followersCount, created: j.createdAt?.slice(0, 10) } })),
  },
  {
    id: 'mastodon', label: 'Mastodon (mastodon.social)', profile: u => `https://mastodon.social/@${u}`,
    check: u => byJson(`https://mastodon.social/api/v1/accounts/lookup?acct=${encodeURIComponent(u)}`, s => s === 404,
      j => ({ found: true, data: { name: j.display_name || null, followers: j.followers_count, created: j.created_at?.slice(0, 10) } })),
  },
  {
    id: 'tumblr', label: 'Tumblr', profile: u => `https://www.tumblr.com/${u}`,
    // The name becomes part of the hostname, so only valid labels are requested.
    check: u => (/^[a-z0-9](?:[a-z0-9-]{0,30}[a-z0-9])?$/i.test(u) ? byStatus(`https://${u.toLowerCase()}.tumblr.com/`) : missing),
  },
  {
    id: 'soundcloud', label: 'SoundCloud', profile: u => `https://soundcloud.com/${u}`,
    check: (u, url) => byJson(`https://soundcloud.com/oembed?format=json&url=${encodeURIComponent(url)}`, s => s === 404, j => found(j.author_name)),
  },
  {
    id: 'steam', label: 'Steam', profile: u => `https://steamcommunity.com/id/${u}`,
    async check(u, url) {
      const res = await get(`${url}?xml=1`);
      if (res.status !== 200) { await drop(res); return unclear(`HTTP ${res.status}`); }
      const xml = (await res.text()).slice(0, 5000);
      if (/could not be found/i.test(xml)) return missing;
      return xml.includes('<steamID64>') ? found(xml.match(/<steamID><!\[CDATA\[(.*?)\]\]>/)?.[1]) : unclear();
    },
  },
];

/** { id: { label, found, data, profileUrl, error?, timedOut? } } for every site. */
export async function checkSocial(username) {
  const entries = await Promise.all(SOCIAL_SITES.map(async ({ id, label, profile, check, blocked }) => {
    const profileUrl = profile(encodeURIComponent(username));
    if (blocked) return [id, { label, found: false, data: null, profileUrl, error: 'blocks automated checks' }];
    try {
      const { found: yes, data = null, error } = await check(username, profileUrl);
      return [id, { label, found: yes, data, profileUrl, ...(error && { error }) }];
    } catch (err) {
      const timedOut = err?.name === 'TimeoutError' || err?.name === 'AbortError';
      return [id, { label, found: false, data: null, profileUrl, timedOut, error: timedOut ? 'timeout' : 'request failed' }];
    }
  }));
  return Object.fromEntries(entries);
}
