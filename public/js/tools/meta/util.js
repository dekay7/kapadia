// Shared binary, compression, XML/XMP, and format-detection helpers for /meta/.

const UTF8 = new TextDecoder('utf-8');
const LATIN1 = new TextDecoder('latin1');
const ENC = new TextEncoder();

export const MAX_INFLATE = 8 * 1024 * 1024;
export const MAX_INFLATE_TOTAL = 16 * 1024 * 1024;

/** Null-prototype map so untrusted metadata keys never collide with Object.prototype. */
export const newMeta = () => Object.create(null);

export function createBudget(limit = MAX_INFLATE_TOTAL) {
  return { remaining: limit };
}

export function consumeBudget(budget, bytesLen) {
  if (!budget) return;
  budget.remaining -= bytesLen;
  if (budget.remaining < 0) throw new Error('decompressed content exceeds limit');
}

export function setMeta(meta, key, value) {
  if (!key || value === null || value === undefined || value === '') return;
  meta[key] = value;
}

/** Add values to a comma-separated tag, each one once. */
export function addMeta(meta, key, values) {
  const all = new Set(Object.hasOwn(meta, key) ? String(meta[key]).split(', ') : []);
  for (const value of [values].flat()) if (value) all.add(value);
  if (all.size) meta[key] = [...all].join(', ');
}

export function appendMeta(meta, key, value, sep = ', ') {
  if (!key || value === null || value === undefined || value === '') return;
  if (Object.hasOwn(meta, key) && meta[key] !== '') {
    meta[key] = `${meta[key]}${sep}${value}`;
  } else {
    meta[key] = value;
  }
}

export function copyMeta(target, source) {
  if (!source || typeof source !== 'object') return target;
  for (const key of Object.keys(source)) {
    const val = source[key];
    if (val === null || val === undefined || val === '') continue;
    Object.defineProperty(target, key, { value: val, enumerable: true, writable: true, configurable: true });
  }
  return target;
}

export const utf8 = (bytes, from = 0, to = bytes.length) => UTF8.decode(bytes.subarray(from, to));
export const latin1 = (bytes, from = 0, to = bytes.length) => LATIN1.decode(bytes.subarray(from, to));
export const encodeUtf8 = text => ENC.encode(text);

export function ascii(bytes, from = 0, to = bytes.length) {
  const end = Math.min(to, bytes.length);
  let out = '';
  for (let i = Math.max(0, from); i < end; i++) out += String.fromCharCode(bytes[i]);
  return out;
}

export const u16be = (b, o) => ((b[o] << 8) | b[o + 1]) >>> 0;
export const u16le = (b, o) => (b[o] | (b[o + 1] << 8)) >>> 0;
export const u32be = (b, o) => ((b[o] << 24) | (b[o + 1] << 16) | (b[o + 2] << 8) | b[o + 3]) >>> 0;
export const u32le = (b, o) => (b[o] | (b[o + 1] << 8) | (b[o + 2] << 16) | (b[o + 3] << 24)) >>> 0;
export const u64be = (b, o) => u32be(b, o) * 4294967296 + u32be(b, o + 4);

export const w16le = (b, o, v) => { b[o] = v & 0xff; b[o + 1] = (v >>> 8) & 0xff; };
export const w32be = (b, o, v) => {
  b[o] = (v >>> 24) & 0xff;
  b[o + 1] = (v >>> 16) & 0xff;
  b[o + 2] = (v >>> 8) & 0xff;
  b[o + 3] = v & 0xff;
};
export const w32le = (b, o, v) => {
  b[o] = v & 0xff;
  b[o + 1] = (v >>> 8) & 0xff;
  b[o + 2] = (v >>> 16) & 0xff;
  b[o + 3] = (v >>> 24) & 0xff;
};
export const w64be = (b, o, v) => {
  const hi = Math.floor(v / 4294967296);
  const lo = v >>> 0;
  w32be(b, o, hi);
  w32be(b, o + 4, lo);
};

export function concat(parts) {
  let total = 0;
  for (const p of parts) total += p.length;
  const out = new Uint8Array(total);
  let at = 0;
  for (const p of parts) {
    out.set(p, at);
    at += p.length;
  }
  return out;
}

export function indexOfBytes(haystack, needle, from = 0) {
  if (!needle.length || from + needle.length > haystack.length) return -1;
  const first = needle[0];
  outer: for (let i = Math.max(0, from); i <= haystack.length - needle.length; i++) {
    if (haystack[i] !== first) continue;
    for (let j = 1; j < needle.length; j++) {
      if (haystack[i + j] !== needle[j]) continue outer;
    }
    return i;
  }
  return -1;
}

// Standard IEEE 802.3 CRC-32 (ZIP, PNG).
const CRC_TABLE = new Uint32Array(256);
for (let i = 0; i < 256; i++) {
  let c = i;
  for (let k = 0; k < 8; k++) c = (c & 1) ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1);
  CRC_TABLE[i] = c >>> 0;
}

export function crc32(bytes, start = 0, end = bytes.length) {
  let c = 0xffffffff;
  for (let i = start; i < end; i++) c = CRC_TABLE[(c ^ bytes[i]) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}

// Non-reflected CRC-32 with polynomial 0x04c11db7 (Ogg page checksum).
const OGG_CRC_TABLE = new Uint32Array(256);
for (let i = 0; i < 256; i++) {
  let r = (i << 24) >>> 0;
  for (let k = 0; k < 8; k++) r = (r & 0x80000000) ? (((r << 1) ^ 0x04c11db7) >>> 0) : ((r << 1) >>> 0);
  OGG_CRC_TABLE[i] = r;
}

export function oggCrc32(bytes) {
  let c = 0;
  for (let i = 0; i < bytes.length; i++) {
    c = ((c << 8) ^ OGG_CRC_TABLE[((c >>> 24) ^ bytes[i]) & 0xff]) >>> 0;
  }
  return c >>> 0;
}

/** Bounded native inflate ('deflate' for zlib, 'deflate-raw' for ZIP), with optional shared file budget. */
export async function inflate(bytes, format = 'deflate', maxBytes = MAX_INFLATE, budget = null) {
  if (typeof DecompressionStream === 'undefined') throw new Error('browser does not support decompression');
  const cap = budget ? Math.min(maxBytes, Math.max(0, budget.remaining)) : maxBytes;
  const ds = new DecompressionStream(format);
  const writer = ds.writable.getWriter();
  const reader = ds.readable.getReader();
  const writeTask = writer.write(bytes).then(() => writer.close()).catch(() => {});
  const chunks = [];
  let total = 0;
  try {
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (budget) budget.remaining -= value.byteLength;
      if (total > cap || (budget && budget.remaining < 0)) {
        await reader.cancel().catch(() => {});
        throw new Error('compressed stream exceeds limit');
      }
      chunks.push(value);
    }
  } finally {
    await writeTask;
  }
  return concat(chunks);
}

/** Native deflate ('deflate' for zlib, 'deflate-raw' for ZIP). */
export async function deflate(bytes, format = 'deflate') {
  if (typeof CompressionStream === 'undefined') throw new Error('browser does not support compression');
  const cs = new CompressionStream(format);
  const writer = cs.writable.getWriter();
  const reader = cs.readable.getReader();
  const writeTask = writer.write(bytes).then(() => writer.close()).catch(() => {});
  const chunks = [];
  try {
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      chunks.push(value);
    }
  } finally {
    await writeTask;
  }
  return concat(chunks);
}

export function decodeXmlEntities(text) {
  return text.replace(/&(#x[0-9a-fA-F]+|#\d+|amp|lt|gt|quot|apos);/g, (_, ref) => {
    if (ref === 'amp') return '&';
    if (ref === 'lt') return '<';
    if (ref === 'gt') return '>';
    if (ref === 'quot') return '"';
    if (ref === 'apos') return "'";
    const code = ref[1] === 'x' || ref[1] === 'X' ? parseInt(ref.slice(2), 16) : parseInt(ref.slice(1), 10);
    return Number.isFinite(code) && code >= 0 && code <= 0x10ffff ? String.fromCodePoint(code) : '';
  });
}

export function stripXmlTags(xml) {
  return decodeXmlEntities(xml.replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ').trim());
}

/** Find closing '>' of an XML tag starting at '<', respecting quoted attributes. */
function findTagClose(text, start) {
  let quote = 0;
  for (let i = start + 1; i < text.length; i++) {
    const c = text.charCodeAt(i);
    if (quote) {
      if (c === quote) quote = 0;
    } else if (c === 0x22 || c === 0x27) {
      quote = c;
    } else if (c === 0x3e) {
      return i;
    }
  }
  return -1;
}

const ATTR_NAME = /[^\s=>"'/]+/y;
const ATTR_VALUE = /\s*=\s*(?:"([^"]*)"|'([^']*)')/y;

/**
 * Rewrite attributes in every tag. change(tag, attr, value) gets lower-cased names and returns the new value,
 * null to drop the attribute, or undefined to leave it. Text, comments and CDATA are not touched. O(N).
 */
export function mapXmlTags(text, change) {
  const parts = [];
  let copied = 0;
  for (let pos = 0; ;) {
    const lt = text.indexOf('<', pos);
    if (lt < 0) break;
    const skip = [['<!--', '-->'], ['<?', '?>'], ['<![CDATA[', ']]>'], ['</', '>'], ['<!', '>']].find(([open]) => text.startsWith(open, lt));
    if (skip) {
      const end = text.indexOf(skip[1], lt + skip[0].length);
      if (end < 0) break;
      pos = end + skip[1].length;
      continue;
    }
    const gt = findTagClose(text, lt);
    if (gt < 0) break;
    pos = gt + 1;
    const space = text.slice(lt, gt).search(/\s/);
    if (space < 0) continue;
    const tag = text.slice(lt + 1, lt + space).toLowerCase();
    for (let at = lt + space; at < gt;) {
      const start = at;
      while (at < gt && /\s/.test(text[at])) at++;
      ATTR_NAME.lastIndex = at;
      const attr = ATTR_NAME.exec(text)?.[0];
      if (!attr) { at++; continue; }
      ATTR_VALUE.lastIndex = at + attr.length;
      const m = ATTR_VALUE.exec(text);
      if (!m) { at += attr.length; continue; }
      at = ATTR_VALUE.lastIndex;
      const value = change(tag, attr.toLowerCase(), m[1] ?? m[2]);
      if (value === undefined) continue;
      parts.push(text.slice(copied, start));
      if (value !== null) parts.push(`${text.slice(start, at).match(/^\s*/)[0]}${attr}="${value.replace(/"/g, '&quot;')}"`);
      copied = at;
    }
  }
  parts.push(text.slice(copied));
  return parts.join('');
}

/** Remove <!-- ... --> comments in O(N) time without regex backtracking. */
export function stripXmlComments(text, gap = '') {
  if (!text.includes('<!--')) return text;
  const parts = [];
  let pos = 0;
  while (pos < text.length) {
    const start = text.indexOf('<!--', pos);
    if (start < 0) { parts.push(text.slice(pos)); break; }
    parts.push(text.slice(pos, start));
    const end = text.indexOf('-->', start + 4);
    if (end < 0) break;
    parts.push(gap);
    pos = end + 3;
  }
  return parts.join('');
}

/** Extract XML comments in O(N) time. */
export function extractXmlComments(text) {
  const comments = [];
  let pos = 0;
  while (pos < text.length) {
    const start = text.indexOf('<!--', pos);
    if (start < 0) break;
    const end = text.indexOf('-->', start + 4);
    if (end < 0) break;
    const val = text.slice(start + 4, end).replace(/\s+/g, ' ').trim();
    if (val) comments.push(val);
    pos = end + 3;
  }
  return comments;
}

/**
 * Extract inner content of XML elements whose lower-cased local name (or full name) matches `matchName(fullLower, localLower)`.
 * Strictly O(N) even on thousands of unclosed tags.
 */
export function extractXmlBlocks(text, matchName) {
  const results = [];
  const unclosed = new Set();
  const lowerText = text.toLowerCase();
  let pos = 0;
  const len = text.length;
  while (pos < len) {
    const lt = text.indexOf('<', pos);
    if (lt < 0) break;
    if (text.startsWith('<!--', lt)) {
      const end = text.indexOf('-->', lt + 4);
      if (end < 0) break;
      pos = end + 3;
      continue;
    }
    if (text.startsWith('<?', lt)) {
      const end = text.indexOf('?>', lt + 2);
      if (end < 0) break;
      pos = end + 2;
      continue;
    }
    if (text.startsWith('<![CDATA[', lt)) {
      const end = text.indexOf(']]>', lt + 9);
      if (end < 0) break;
      pos = end + 3;
      continue;
    }
    const gt = findTagClose(text, lt);
    if (gt < 0) break;
    pos = gt + 1;
    if (text[lt + 1] === '/' || text[lt + 1] === '!') continue;
    const selfClosing = text[gt - 1] === '/';
    const header = text.slice(lt + 1, selfClosing ? gt - 1 : gt).trim();
    const spaceIdx = header.search(/[\s/]/);
    const fullName = spaceIdx < 0 ? header : header.slice(0, spaceIdx);
    const fullLower = fullName.toLowerCase();
    const colon = fullLower.indexOf(':');
    const localLower = colon >= 0 ? fullLower.slice(colon + 1) : fullLower;
    if (selfClosing || unclosed.has(fullLower) || !matchName(fullLower, localLower)) continue;

    // Scan forward linearly to find the matching closing tag (respecting nesting of same tag).
    const closeNeedle = `</${fullLower}`;
    const openNeedle = `<${fullLower}`;
    let depth = 1;
    let scan = pos;
    let innerEnd = -1;
    while (scan < len && depth > 0) {
      const nextLt = lowerText.indexOf('<', scan);
      if (nextLt < 0) break;
      if (lowerText.startsWith('<!--', nextLt)) {
        const ce = lowerText.indexOf('-->', nextLt + 4);
        if (ce < 0) break;
        scan = ce + 3;
        continue;
      }
      if (text.startsWith('<![CDATA[', nextLt)) {
        const ce = text.indexOf(']]>', nextLt + 9);
        if (ce < 0) break;
        scan = ce + 3;
        continue;
      }
      const nextGt = findTagClose(text, nextLt);
      if (nextGt < 0) break;
      if (lowerText.startsWith(closeNeedle, nextLt)) {
        const ch = lowerText[nextLt + closeNeedle.length];
        if (ch === '>' || ch === ' ' || ch === '\t' || ch === '\n' || ch === '\r') {
          depth--;
          if (depth === 0) { innerEnd = nextLt; pos = nextGt + 1; break; }
        }
      } else if (lowerText.startsWith(openNeedle, nextLt) && text[nextGt - 1] !== '/') {
        const ch = lowerText[nextLt + openNeedle.length];
        if (ch === '>' || ch === ' ' || ch === '\t' || ch === '\n' || ch === '\r' || ch === '/') depth++;
      }
      scan = nextGt + 1;
    }
    if (innerEnd >= 0) {
      results.push({ name: fullName, inner: text.slice(gt + 1, innerEnd) });
    } else {
      unclosed.add(fullLower);
    }
  }
  return results;
}

/**
 * Strip XML elements (paired or self-closing) whose lower-cased (full, local) name matches `matchName`.
 * Strictly O(N) with no regex backtracking.
 */
export function stripXmlBlocks(text, matchName) {
  const parts = [];
  const unclosed = new Set();
  let copyFrom = 0;
  let pos = 0;
  const len = text.length;
  const lower = text.toLowerCase();
  while (pos < len) {
    const lt = text.indexOf('<', pos);
    if (lt < 0) break;
    if (text.startsWith('<!--', lt)) {
      const end = text.indexOf('-->', lt + 4);
      if (end < 0) break;
      pos = end + 3;
      continue;
    }
    if (text.startsWith('<?', lt)) {
      const end = text.indexOf('?>', lt + 2);
      if (end < 0) break;
      pos = end + 2;
      continue;
    }
    if (text.startsWith('<![CDATA[', lt)) {
      const end = text.indexOf(']]>', lt + 9);
      if (end < 0) break;
      pos = end + 3;
      continue;
    }
    const gt = findTagClose(text, lt);
    if (gt < 0) break;
    if (text[lt + 1] === '/' || text[lt + 1] === '!') { pos = gt + 1; continue; }
    const selfClosing = text[gt - 1] === '/';
    const header = text.slice(lt + 1, selfClosing ? gt - 1 : gt).trim();
    const spaceIdx = header.search(/[\s/]/);
    const fullName = spaceIdx < 0 ? header : header.slice(0, spaceIdx);
    const fullLower = fullName.toLowerCase();
    const colon = fullLower.indexOf(':');
    const localLower = colon >= 0 ? fullLower.slice(colon + 1) : fullLower;

    if (!matchName(fullLower, localLower)) { pos = gt + 1; continue; }
    if (selfClosing) {
      parts.push(text.slice(copyFrom, lt));
      copyFrom = gt + 1;
      pos = gt + 1;
      continue;
    }
    if (unclosed.has(fullLower)) { pos = gt + 1; continue; }

    const closeNeedle = `</${fullLower}`;
    const openNeedle = `<${fullLower}`;
    let depth = 1;
    let scan = gt + 1;
    let closeEnd = -1;
    while (scan < len && depth > 0) {
      const nextLt = lower.indexOf('<', scan);
      if (nextLt < 0) break;
      if (lower.startsWith('<!--', nextLt)) {
        const ce = lower.indexOf('-->', nextLt + 4);
        if (ce < 0) break;
        scan = ce + 3;
        continue;
      }
      if (text.startsWith('<![CDATA[', nextLt)) {
        const ce = text.indexOf(']]>', nextLt + 9);
        if (ce < 0) break;
        scan = ce + 3;
        continue;
      }
      const nextGt = findTagClose(text, nextLt);
      if (nextGt < 0) break;
      if (lower.startsWith(closeNeedle, nextLt)) {
        const ch = lower[nextLt + closeNeedle.length];
        if (ch === '>' || ch === ' ' || ch === '\t' || ch === '\n' || ch === '\r') {
          depth--;
          if (depth === 0) { closeEnd = nextGt + 1; break; }
        }
      } else if (lower.startsWith(openNeedle, nextLt) && text[nextGt - 1] !== '/') {
        const ch = lower[nextLt + openNeedle.length];
        if (ch === '>' || ch === ' ' || ch === '\t' || ch === '\n' || ch === '\r' || ch === '/') depth++;
      }
      scan = nextGt + 1;
    }
    if (closeEnd >= 0) {
      parts.push(text.slice(copyFrom, lt));
      copyFrom = closeEnd;
      pos = closeEnd;
    } else {
      unclosed.add(fullLower);
      pos = gt + 1;
    }
  }
  parts.push(text.slice(copyFrom));
  return parts.join('');
}

/** Pull XMP tags from an XML packet without DOMParser (strictly linear O(N), null-prototype safe). */
export function parseXmpXml(xmlText) {
  const meta = newMeta();
  if (!xmlText || !xmlText.includes('<')) return meta;
  const clean = stripXmlComments(xmlText);

  const assign = (rawKey, rawVal) => {
    const val = decodeXmlEntities(String(rawVal)).replace(/\s+/g, ' ').trim();
    if (!val) return;
    const key = rawKey.includes(':') ? rawKey.split(':')[1] : rawKey;
    if (!key || key === 'about' || key === 'parseType' || key === 'lang' || key.startsWith('xmlns')) return;
    if (!Object.hasOwn(meta, key)) meta[key] = val;
    else if (Array.isArray(meta[key])) {
      if (!meta[key].includes(val)) meta[key].push(val);
    } else if (meta[key] !== val) {
      meta[key] = [meta[key], val];
    }
  };

  const stack = [];
  const len = clean.length;
  for (let pos = 0; pos < len;) {
    const lt = clean.indexOf('<', pos);
    if (lt < 0) break;
    if (clean.startsWith('<?', lt)) {
      const end = clean.indexOf('?>', lt + 2);
      if (end < 0) break;
      pos = end + 2;
      continue;
    }
    if (clean.startsWith('<![CDATA[', lt)) {
      const end = clean.indexOf(']]>', lt + 9);
      if (end < 0) break;
      pos = end + 3;
      continue;
    }
    const gt = findTagClose(clean, lt);
    if (gt < 0) break;
    pos = gt + 1;

    if (clean[lt + 1] === '!') continue;

    // Closing tag </name>
    if (clean[lt + 1] === '/') {
      const closeName = clean.slice(lt + 2, gt).trim().toLowerCase();
      // Search near top of stack (bounded to prevent quadratic scans on pathological inputs).
      let matchIdx = -1;
      const minIdx = Math.max(0, stack.length - 64);
      for (let i = stack.length - 1; i >= minIdx; i--) {
        if (stack[i].lower === closeName) { matchIdx = i; break; }
      }
      if (matchIdx < 0) continue;
      const frame = stack[matchIdx];
      stack.length = matchIdx;

      if (frame.lower === 'rdf:li') {
        const item = stripXmlTags(clean.slice(frame.bodyStart, lt));
        if (item) {
          for (let i = stack.length - 1; i >= 0; i--) {
            if (stack[i].isField) { stack[i].listItems.push(item); break; }
          }
        }
      } else if (frame.isField) {
        if (frame.listItems.length) {
          for (const item of frame.listItems) assign(frame.name, item);
        } else {
          const inner = clean.slice(frame.bodyStart, lt);
          if (!inner.includes('<')) assign(frame.name, inner);
        }
      }
      continue;
    }

    // Opening or self-closing tag
    const selfClosing = clean[gt - 1] === '/';
    const rawHeader = clean.slice(lt + 1, selfClosing ? gt - 1 : gt).trim();
    const spaceIdx = rawHeader.search(/\s/);
    const name = spaceIdx < 0 ? rawHeader : rawHeader.slice(0, spaceIdx);
    const attrs = spaceIdx < 0 ? '' : rawHeader.slice(spaceIdx + 1);
    const lower = name.toLowerCase();

    if (lower === 'rdf:description' && attrs) {
      for (const attr of attrs.matchAll(/\b([a-zA-Z0-9_-]+:[a-zA-Z0-9_-]+)\s*=\s*(?:"([^"]*)"|'([^']*)')/g)) {
        const attrLower = attr[1].toLowerCase();
        if (attrLower.startsWith('xmlns:') || attrLower.startsWith('rdf:') || attrLower.startsWith('xml:')) continue;
        assign(attr[1], attr[2] ?? attr[3] ?? '');
      }
    }

    if (!selfClosing && stack.length < 256) {
      const isField = name.includes(':') && !/^(?:x|rdf|xmpmeta):/i.test(name);
      stack.push({ name, lower, bodyStart: gt + 1, isField, listItems: [] });
    }
  }

  return meta;
}

/** Parse ISO-6709 GPS string such as "+37.3318-122.0312+042.5/". */
export function parseIso6709(str) {
  if (typeof str !== 'string') return null;
  const m = str.trim().match(/^([+-]\d+(?:\.\d+)?)([+-]\d+(?:\.\d+)?)([+-]\d+(?:\.\d+)?)?\/?$/);
  if (!m) return null;
  const toDeg = (s, degDigits) => {
    const sign = s[0] === '-' ? -1 : 1;
    const body = s.slice(1);
    const dot = body.indexOf('.');
    const intLen = dot === -1 ? body.length : dot;
    if (intLen <= degDigits) return Number(s);
    const d = Number(body.slice(0, degDigits));
    if (intLen === degDigits + 2) return sign * (d + Number(body.slice(degDigits)) / 60);
    if (intLen === degDigits + 4) {
      return sign * (d + Number(body.slice(degDigits, degDigits + 2)) / 60 + Number(body.slice(degDigits + 2)) / 3600);
    }
    return NaN;
  };
  const lat = toDeg(m[1], 2);
  const lon = toDeg(m[2], 3);
  if (!Number.isFinite(lat) || !Number.isFinite(lon) || Math.abs(lat) > 90 || Math.abs(lon) > 180) return null;
  const alt = m[3] ? Number(m[3]) : undefined;
  return Number.isFinite(alt) ? { lat, lon, alt } : { lat, lon };
}

export const FORMATS = {
  'image/jpeg': { ext: 'jpg', label: 'jpeg', category: 'image' },
  'image/png': { ext: 'png', label: 'png', category: 'image' },
  'image/webp': { ext: 'webp', label: 'webp', category: 'image' },
  'image/gif': { ext: 'gif', label: 'gif', category: 'image' },
  'image/svg+xml': { ext: 'svg', label: 'svg', category: 'image' },
  'image/tiff': { ext: 'tiff', label: 'tiff', category: 'image' },
  'image/heic': { ext: 'heic', label: 'heic', category: 'image' },
  'image/avif': { ext: 'avif', label: 'avif', category: 'image' },
  'application/pdf': { ext: 'pdf', label: 'pdf', category: 'document' },
  'application/vnd.openxmlformats-officedocument.wordprocessingml.document': { ext: 'docx', label: 'docx', category: 'document' },
  'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet': { ext: 'xlsx', label: 'xlsx', category: 'document' },
  'application/vnd.openxmlformats-officedocument.presentationml.presentation': { ext: 'pptx', label: 'pptx', category: 'document' },
  'application/vnd.oasis.opendocument.text': { ext: 'odt', label: 'odt', category: 'document' },
  'application/vnd.oasis.opendocument.spreadsheet': { ext: 'ods', label: 'ods', category: 'document' },
  'application/vnd.oasis.opendocument.presentation': { ext: 'odp', label: 'odp', category: 'document' },
  'application/epub+zip': { ext: 'epub', label: 'epub', category: 'document' },
  'application/zip': { ext: 'zip', label: 'zip', category: 'archive' },
  'audio/mpeg': { ext: 'mp3', label: 'mp3', category: 'audio' },
  'audio/flac': { ext: 'flac', label: 'flac', category: 'audio' },
  'audio/wav': { ext: 'wav', label: 'wav', category: 'audio' },
  'audio/ogg': { ext: 'ogg', label: 'ogg', category: 'audio' },
  'audio/mp4': { ext: 'm4a', label: 'm4a', category: 'audio' },
  'video/mp4': { ext: 'mp4', label: 'mp4', category: 'video' },
  'video/quicktime': { ext: 'mov', label: 'mov', category: 'video' },
  'video/x-msvideo': { ext: 'avi', label: 'avi', category: 'video' },
};

/** Inspect ZIP filenames (and stored mimetype entry if first) to distinguish Office/ODF/EPUB/ZIP. */
function detectZipSubtype(b) {
  // Fast check: ODF and EPUB store an uncompressed "mimetype" as the first local entry.
  if (b.length >= 38 && u32le(b, 0) === 0x04034b50) {
    const method = u16le(b, 8);
    const nameLen = u16le(b, 26);
    const extraLen = u16le(b, 28);
    const compSize = u32le(b, 18);
    if (method === 0 && nameLen === 8 && ascii(b, 30, 38) === 'mimetype') {
      const dataAt = 30 + nameLen + extraLen;
      if (dataAt + compSize <= b.length && compSize < 256) {
        const mime = ascii(b, dataAt, dataAt + compSize).trim();
        if (FORMATS[mime]) return mime;
      }
    }
  }

  // Scan Central Directory (from EOCD) or fall back to local headers for OOXML markers.
  const names = new Set();
  let eocd = -1;
  const searchFrom = Math.max(0, b.length - 65557);
  for (let i = b.length - 22; i >= searchFrom; i--) {
    if (u32le(b, i) === 0x06054b50) { eocd = i; break; }
  }
  if (eocd >= 0) {
    const cdSize = u32le(b, eocd + 12);
    const cdOff = u32le(b, eocd + 16);
    for (let p = cdOff; p + 46 <= b.length && p < cdOff + cdSize;) {
      if (u32le(b, p) !== 0x02014b50) break;
      const nLen = u16le(b, p + 28);
      const eLen = u16le(b, p + 30);
      const cLen = u16le(b, p + 32);
      if (p + 46 + nLen > b.length) break;
      names.add(utf8(b, p + 46, p + 46 + nLen));
      p += 46 + nLen + eLen + cLen;
    }
  } else {
    // Prefix-only buffer: scan visible local file headers.
    for (let p = 0; p + 30 <= b.length;) {
      if (u32le(b, p) !== 0x04034b50) break;
      const nLen = u16le(b, p + 26);
      const eLen = u16le(b, p + 28);
      const cSize = u32le(b, p + 18);
      if (p + 30 + nLen > b.length) break;
      names.add(utf8(b, p + 30, p + 30 + nLen));
      const flags = u16le(b, p + 6);
      if ((flags & 0x08) && cSize === 0) break;
      p += 30 + nLen + eLen + cSize;
    }
  }

  for (const n of names) {
    if (n.startsWith('word/')) return 'application/vnd.openxmlformats-officedocument.wordprocessingml.document';
    if (n.startsWith('xl/')) return 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet';
    if (n.startsWith('ppt/')) return 'application/vnd.openxmlformats-officedocument.presentationml.presentation';
  }
  if (names.has('META-INF/container.xml')) return 'application/epub+zip';
  if (names.has('meta.xml') && names.has('content.xml')) return 'application/vnd.oasis.opendocument.text';
  return 'application/zip';
}

function isSvg(b) {
  const headLen = Math.min(b.length, 4096);
  if (headLen < 4) return false;
  for (let i = 0; i < headLen; i++) if (b[i] === 0) return false;
  const text = utf8(b, 0, headLen).replace(/^\ufeff/, '').trimStart();
  if (!text.startsWith('<')) return false;
  // Strip XML declaration, DOCTYPE, processing instructions and comments before checking root element.
  const stripped = text
    .replace(/^<\?xml[\s\S]*?\?>\s*/i, '')
    .replace(/^(?:<!--[\s\S]*?-->\s*|<!DOCTYPE[^>]*>\s*|<\?[\s\S]*?\?>\s*)*/gi, '');
  return /^<svg(?:\s|>|\/)/i.test(stripped);
}

/** Check if offset starts a valid MPEG Audio frame (for headerless MP3s). */
function isMpegFrame(b, at = 0) {
  if (at + 4 > b.length) return false;
  if (b[at] !== 0xff || (b[at + 1] & 0xe0) !== 0xe0) return false;
  const version = (b[at + 1] >> 3) & 0x03;
  const layer = (b[at + 1] >> 1) & 0x03;
  const bitrateIdx = (b[at + 2] >> 4) & 0x0f;
  const sampleIdx = (b[at + 2] >> 2) & 0x03;
  if (version === 1 || layer !== 1 || bitrateIdx === 0 || bitrateIdx === 15 || sampleIdx === 3) return false;
  const bitrates = version === 3
    ? [0, 32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320]
    : [0, 8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160];
  const rates = version === 3 ? [44100, 48000, 32000]
    : version === 2 ? [22050, 24000, 16000]
    : [11025, 12000, 8000];
  const pad = (b[at + 2] >> 1) & 0x01;
  const frameLen = Math.floor(((version === 3 ? 144 : 72) * bitrates[bitrateIdx] * 1000) / rates[sampleIdx]) + pad;
  if (frameLen < 24) return false;
  // Require either a second valid sync frame or a trailing ID3v1 tag so random bytes don't match.
  if (at + frameLen + 2 <= b.length && b[at + frameLen] === 0xff && (b[at + frameLen + 1] & 0xe0) === 0xe0) return true;
  if (b.length >= 128 && ascii(b, b.length - 128, b.length - 125) === 'TAG') return true;
  return false;
}

/** Detect the real format strictly from the file's bytes. null if unsupported. */
export function detectType(b) {
  if (!b || b.length < 4) return null;
  if (b[0] === 0xff && b[1] === 0xd8 && b[2] === 0xff) return 'image/jpeg';
  if (b.length >= 8 && b[0] === 0x89 && ascii(b, 1, 4) === 'PNG' && b[4] === 0x0d && b[5] === 0x0a) return 'image/png';
  if (b.length >= 6 && (ascii(b, 0, 6) === 'GIF87a' || ascii(b, 0, 6) === 'GIF89a')) return 'image/gif';
  if (['II*\0', 'MM\0*'].includes(ascii(b, 0, 4))) return 'image/tiff';
  if (b.length >= 12 && ascii(b, 0, 4) === 'RIFF') {
    const form = ascii(b, 8, 12);
    if (form === 'WEBP') return 'image/webp';
    if (form === 'WAVE') return 'audio/wav';
    if (form === 'AVI ') return 'video/x-msvideo';
  }
  if (b.length >= 12 && ascii(b, 4, 8) === 'ftyp') {
    const major = ascii(b, 8, 12);
    const boxSize = Math.min(u32be(b, 0), b.length);
    const brands = new Set([major]);
    for (let p = 16; p + 4 <= boxSize; p += 4) brands.add(ascii(b, p, p + 4));
    if (major === 'avif' || major === 'avis' || brands.has('avif') || brands.has('avis')) return 'image/avif';
    if (['heic', 'heix', 'hevc', 'hevx', 'mif1', 'msf1'].includes(major) || brands.has('heic') || brands.has('heix')) return 'image/heic';
    if (major === 'qt  ') return 'video/quicktime';
    if (major === 'M4A ' || major === 'M4B ' || major === 'M4P ') return 'audio/mp4';
    return 'video/mp4';
  }
  if (b.length >= 5 && ascii(b, 0, 5) === '%PDF-') return 'application/pdf';
  if (u32le(b, 0) === 0x04034b50 || u32le(b, 0) === 0x06054b50) return detectZipSubtype(b);
  if (ascii(b, 0, 4) === 'fLaC') return 'audio/flac';
  if (ascii(b, 0, 4) === 'OggS') return 'audio/ogg';
  if (ascii(b, 0, 3) === 'ID3' && b.length >= 10 && b[3] <= 4 && b[4] === 0) {
    const after = 10 + ((b[6] & 0x7f) << 21 | (b[7] & 0x7f) << 14 | (b[8] & 0x7f) << 7 | (b[9] & 0x7f)) + ((b[5] & 0x10) ? 10 : 0);
    return ascii(b, after, after + 4) === 'fLaC' ? 'audio/flac' : 'audio/mpeg';
  }
  if (isMpegFrame(b, 0)) return 'audio/mpeg';
  if (isSvg(b)) return 'image/svg+xml';
  return null;
}
