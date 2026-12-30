/**
 * Just enough HTML tokenising to read tag attributes.
 */

const NAMED = { amp: '&', lt: '<', gt: '>', quot: '"', apos: "'" };

export function decodeEntities(s) {
  return s.replace(/&(#x[0-9a-f]+|#\d+|amp|lt|gt|quot|apos);/gi, (match, e) => {
    if (e[0] !== '#') return NAMED[e.toLowerCase()];
    const code = e[1].toLowerCase() === 'x' ? parseInt(e.slice(2), 16) : Number(e.slice(1));
    return code <= 0x10ffff ? String.fromCodePoint(code) : match;
  });
}

const OPEN_NAMES = new Set(['base', 'script', 'style', 'link', 'meta', 'form', 'input', 'select']);
const OPEN = /<(?:base|script|style|link|meta|form|input|select)(?=[\s/>])/iy;
const SPACE = /[\s/]*/y;
const NAME = /=?[^\s/>=<]*/y;
const EQUALS = /\s*=\s*/y;
const BARE = /[^\s>]*/y;

/** Text a sticky pattern matches at a position, or null. */
function take(re, html, at) {
  re.lastIndex = at;
  return re.exec(html)?.[0] ?? null;
}

/**
 * Read attributes from just after a tag name, the way a browser does. Returns { attrs, end }.
 * end is where to go on reading, and attrs is null for a tag that never closes.
 * Written as one pass because a regex here can take seconds on a hostile page.
 */
function readAttrs(html, start) {
  const attrs = {};
  let at = start;
  for (;;) {
    at += take(SPACE, html, at).length;
    if (at >= html.length) return { attrs: null, end: at };
    if (html[at] === '>') return { attrs, end: at + 1 };
    if (html[at] === '<') return { attrs: null, end: at }; // "<" ends an unfinished tag
    const name = take(NAME, html, at);
    at += name.length;
    let value = '';
    const equals = take(EQUALS, html, at);
    if (equals !== null) {
      at += equals.length;
      const quote = html[at];
      if (quote === '"' || quote === "'") {
        const close = html.indexOf(quote, at + 1);
        if (close < 0) return { attrs: null, end: html.length }; // a browser drops the rest too
        value = html.slice(at + 1, close);
        at = close + 1;
      } else {
        value = take(BARE, html, at);
        at += value.length;
      }
    }
    const key = name.toLowerCase();
    if (key && !Object.hasOwn(attrs, key)) {
      Object.defineProperty(attrs, key, { value: decodeEntities(value), enumerable: true, writable: true, configurable: true });
    }
  }
}

// Inside these a browser sees plain text, so "<!--" in a title does not start a comment.
const RAW_TEXT = /<(script|style|title|textarea|xmp|iframe|noembed|noframes)(?=[\s/>])/iy;
const COMMENT = /<!--(?:-?>|[\s\S]*?(?:--!?>|$))/y;

/** [{ name, attrs }] for the tags above, skipping comments and script bodies. */
export function parseTags(html) {
  const tags = [];
  for (let at = html.indexOf('<'); at >= 0 && at < html.length; at = html.indexOf('<', at)) {
    if (html.startsWith('<!--', at)) {
      at += take(COMMENT, html, at).length;
      continue;
    }
    const raw = take(RAW_TEXT, html, at);
    const open = raw ?? take(OPEN, html, at);
    if (!open) { at++; continue; }
    const name = open.slice(1).toLowerCase();
    const { attrs, end } = readAttrs(html, at + open.length);
    at = end;
    if (!attrs) continue;
    if (OPEN_NAMES.has(name)) tags.push({ name, attrs });
    if (raw) {
      const body = new RegExp(`</${name}(?=[\\s/>])`, 'gi');
      body.lastIndex = at;
      if (!body.exec(html)) break;
      at = body.lastIndex;
    }
  }
  return tags;
}

/** What a page's relative addresses start from: its first <base href>, or its own address. */
export function baseUrlOf(html, pageUrl) {
  const href = parseTags(html || '').find(t => t.name === 'base' && t.attrs.href !== undefined)?.attrs.href;
  try {
    const base = new URL(href.trim(), pageUrl);
    return /^https?:$/.test(base.protocol) ? base.href : pageUrl;
  } catch {
    return pageUrl;
  }
}
