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

// Quotes only open a value after "=". "<" ends an unfinished tag.
const ATTRS = `((?:=\\s*"[^"]*"|=\\s*'[^']*'|=(?!\\s*["'])|[^<>=])*)`;
const TOKEN = new RegExp(
  `<!--[\\s\\S]*?(?:-->|$)` +
  `|<(script|style)(?=[\\s/>])${ATTRS}>[\\s\\S]*?(?:</\\1\\s*>|$)` +
  `|<(link|meta|form|input|select)(?=[\\s/>])${ATTRS}>`,
  'gi',
);
const ATTR = /([^\s"'<>/=]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'>]+)))?/g;

/** [{ name, attrs }] for the tags above, skipping comments and script bodies. */
export function parseTags(html) {
  const tags = [];
  for (const m of html.matchAll(TOKEN)) {
    const name = (m[1] || m[3])?.toLowerCase();
    if (!name) continue;
    const attrs = {};
    for (const a of (m[2] ?? m[4] ?? '').matchAll(ATTR)) {
      attrs[a[1].toLowerCase()] ??= decodeEntities(a[2] ?? a[3] ?? a[4] ?? '');
    }
    tags.push({ name, attrs });
  }
  return tags;
}
