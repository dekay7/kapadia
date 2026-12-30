// Pure-JS PDF metadata inspector and offset-preserving binary scrubber.
import {
  addMeta, copyMeta, createBudget, deflate, encodeUtf8, inflate, latin1,
  MAX_INFLATE, newMeta, parseXmpXml, utf8,
} from './util.js';
import { blankJpegMetadata, readImageMeta } from './image.js';
import { embeddedReport, listNames } from './embedded.js';

// Pictures are far larger than the metadata streams the default limits are meant for.
const MAX_PICTURE = 64 * 1024 * 1024;
const MAX_PICTURE_TOTAL = 256 * 1024 * 1024;

const INFO_KEYS = new Set([
  'Title', 'Author', 'Subject', 'Keywords', 'Creator', 'Producer',
  'CreationDate', 'ModDate', 'Trapped',
]);

/** Decode PDF Name hex escapes (ISO 32000-1 7.3.5): /A#75thor -> Author. */
function decodePdfName(raw) {
  if (!raw || !raw.includes('#')) return raw;
  return raw.replace(/#([0-9a-fA-F]{2})/g, (_, hex) => String.fromCharCode(parseInt(hex, 16)));
}

/** Decode a PDF literal string (...) or hex string <...>. */
function decodePdfString(raw) {
  if (!raw) return '';
  let bytes;
  if (raw.startsWith('<') && raw.endsWith('>')) {
    const hex = raw.slice(1, -1).replace(/\s+/g, '');
    const padded = hex.length % 2 ? `${hex}0` : hex;
    bytes = new Uint8Array(padded.length / 2);
    for (let i = 0; i < padded.length; i += 2) bytes[i / 2] = parseInt(padded.slice(i, i + 2), 16);
  } else if (raw.startsWith('(') && raw.endsWith(')')) {
    const body = raw.slice(1, -1);
    const out = [];
    for (let i = 0; i < body.length; i++) {
      const ch = body.charCodeAt(i);
      if (ch === 0x5c && i + 1 < body.length) { // backslash escape
        const next = body[++i];
        if (next === 'n') out.push(0x0a);
        else if (next === 'r') out.push(0x0d);
        else if (next === 't') out.push(0x09);
        else if (next === 'b') out.push(0x08);
        else if (next === 'f') out.push(0x0c);
        else if (next === '\r') { if (body[i + 1] === '\n') i++; }
        else if (next === '\n') { /* line continuation */ }
        else if (next >= '0' && next <= '7') {
          let oct = next;
          if (body[i + 1] >= '0' && body[i + 1] <= '7') oct += body[++i];
          if (body[i + 1] >= '0' && body[i + 1] <= '7') oct += body[++i];
          out.push(parseInt(oct, 8) & 0xff);
        } else {
          out.push(next.charCodeAt(0));
        }
      } else {
        out.push(ch & 0xff);
      }
    }
    bytes = Uint8Array.from(out);
  } else {
    return raw.trim();
  }

  if (bytes.length >= 2 && bytes[0] === 0xfe && bytes[1] === 0xff) {
    return new TextDecoder('utf-16be').decode(bytes.subarray(2)).replace(/\0/g, '').trim();
  }
  if (bytes.length >= 2 && bytes[0] === 0xff && bytes[1] === 0xfe) {
    return new TextDecoder('utf-16le').decode(bytes.subarray(2)).replace(/\0/g, '').trim();
  }
  if (bytes.length >= 3 && bytes[0] === 0xef && bytes[1] === 0xbb && bytes[2] === 0xbf) {
    return utf8(bytes, 3).replace(/\0/g, '').trim();
  }
  return latin1(bytes).replace(/\0/g, '').trim();
}

/** Format PDF date "D:YYYYMMDDHHmmSSOHH'mm'" into readable form. */
function formatPdfDate(val) {
  const m = val.match(/^D:(\d{4})(\d{2})?(\d{2})?(\d{2})?(\d{2})?(\d{2})?([Zz+-])?(\d{2})?'?(\d{2})?'?/);
  if (!m) return val;
  const [, y, mo = '01', d = '01', h = '00', mi = '00', s = '00', tz, tzh, tzm] = m;
  const base = `${y}-${mo}-${d} ${h}:${mi}:${s}`;
  if (!tz) return base;
  if (tz === 'Z' || tz === 'z') return `${base} UTC`;
  return `${base} ${tz}${tzh || '00'}:${tzm || '00'}`;
}

const isPdfDelim = ch => ch === undefined || /[\s/<>()[\]{}%]/.test(ch);

/** Advance past a PDF literal string starting at '('. Returns index just after closing ')'. */
function skipPdfString(text, start, limit = text.length) {
  let depth = 1;
  let i = start + 1;
  while (i < limit && depth > 0) {
    const ch = text[i];
    if (ch === '\\') { i += 2; continue; }
    if (ch === '(') depth++;
    else if (ch === ')') depth--;
    i++;
  }
  return Math.min(i, limit);
}

/** Find matching '>>' for a '<<' at start, respecting nested dicts, comments, and (...) strings. */
function findDictEnd(text, start, limit = text.length) {
  let depth = 0;
  for (let i = start; i < limit; i++) {
    const ch = text[i];
    if (ch === '(') { i = skipPdfString(text, i, limit) - 1; continue; }
    if (ch === '%') {
      while (i < limit && text[i] !== '\n' && text[i] !== '\r') i++;
      continue;
    }
    if (ch === '<' && text[i + 1] === '<') { depth++; i++; continue; }
    if (ch === '>' && text[i + 1] === '>') {
      depth--;
      if (depth === 0) return i + 2;
      i++;
    }
  }
  return -1;
}

/** Parse key-value pairs in a flat PDF dictionary (returns entries with byte/char spans and decoded names). */
function parsePdfDict(text, dictStart, dictEnd) {
  const entries = [];
  if (dictStart < 0 || dictEnd <= dictStart + 4) return entries;
  let i = dictStart + 2;
  const limit = dictEnd - 2;

  const skipWs = () => {
    while (i < limit) {
      if (/\s/.test(text[i])) { i++; continue; }
      if (text[i] === '%') { while (i < limit && text[i] !== '\n' && text[i] !== '\r') i++; continue; }
      break;
    }
  };

  while (i < limit) {
    skipWs();
    if (i >= limit || text[i] !== '/') break;
    const entryStart = i;
    i++;
    const keyStart = i;
    while (i < limit && !isPdfDelim(text[i])) i++;
    const key = decodePdfName(text.slice(keyStart, i));
    skipWs();
    if (i >= limit) break;

    const valStart = i;
    let kind = 'other';
    if (text[i] === '(') {
      kind = 'string';
      i = skipPdfString(text, i, limit);
    } else if (text[i] === '<' && text[i + 1] !== '<') {
      kind = 'hex';
      const close = text.indexOf('>', i + 1);
      i = close >= 0 && close < limit ? close + 1 : limit;
    } else if (text[i] === '<' && text[i + 1] === '<') {
      kind = 'dict';
      const close = findDictEnd(text, i, limit);
      i = close > 0 && close <= limit ? close : limit;
    } else if (text[i] === '[') {
      kind = 'array';
      let depth = 1;
      i++;
      while (i < limit && depth > 0) {
        if (text[i] === '(') { i = skipPdfString(text, i, limit); continue; }
        if (text[i] === '%') { while (i < limit && text[i] !== '\n' && text[i] !== '\r') i++; continue; }
        if (text[i] === '[') depth++;
        else if (text[i] === ']') depth--;
        i++;
      }
    } else if (text[i] === '/') {
      kind = 'name';
      i++;
      while (i < limit && !isPdfDelim(text[i])) i++;
    } else {
      const refMatch = text.slice(i, Math.min(limit, i + 28)).match(/^(\d+)\s+(\d+)\s+R\b/);
      if (refMatch) {
        kind = 'ref';
        i += refMatch[0].length;
      } else {
        while (i < limit && !isPdfDelim(text[i])) i++;
      }
    }
    entries.push({ key, kind, raw: text.slice(valStart, i), entryStart, valStart, valEnd: i });
  }
  return entries;
}

/**
 * Enumerate top-level indirect objects in a PDF Latin-1 string.
 * Respects literal strings (...), comments, dictionaries, and stream lengths so
 * tokens like "endobj" inside a title or stream payload never truncate an object.
 */
function scanObjects(text) {
  const objects = [];
  const re = /(?:^|[\r\n\s])(\d+)\s+(\d+)\s+obj(?=$|[\s/<>()[\]{}%])/g;
  const len = text.length;
  let m;

  while ((m = re.exec(text)) !== null) {
    const objNum = Number(m[1]);
    const gen = Number(m[2]);
    const bodyStart = m.index + m[0].length;

    let p = bodyStart;
    while (p < len) {
      if (/\s/.test(text[p])) { p++; continue; }
      if (text[p] === '%') { while (p < len && text[p] !== '\n' && text[p] !== '\r') p++; continue; }
      break;
    }

    let dictStart = -1;
    let dictEnd = -1;
    let streamStart = -1;
    let streamEnd = -1;

    if (text[p] === '<' && text[p + 1] === '<') {
      dictStart = p;
      dictEnd = findDictEnd(text, dictStart, len);
      if (dictEnd > 0) {
        p = dictEnd;
        const afterDict = text.slice(dictEnd, Math.min(len, dictEnd + 32));
        const sm = afterDict.match(/^\s*stream(?:\r\n|\n|\r)/);
        if (sm) {
          streamStart = dictEnd + sm[0].length;
          const dictText = text.slice(dictStart, dictEnd);
          const lenMatch = dictText.match(/\/Length\s+(\d+)\b(?!\s+\d+\s+R)/);
          let endstreamAt = -1;
          if (lenMatch) {
            const declared = streamStart + Number(lenMatch[1]);
            if (declared <= len && declared >= streamStart) {
              const tail = text.slice(declared, Math.min(len, declared + 24));
              const esm = tail.match(/^\s*endstream\b/);
              if (esm) {
                streamEnd = declared;
                endstreamAt = declared + esm[0].length;
              }
            }
          }
          if (endstreamAt < 0) {
            const es = text.indexOf('endstream', streamStart);
            if (es >= streamStart) {
              streamEnd = es;
              if (streamEnd > streamStart && text[streamEnd - 1] === '\n') streamEnd--;
              if (streamEnd > streamStart && text[streamEnd - 1] === '\r') streamEnd--;
              endstreamAt = es + 9;
            }
          }
          if (endstreamAt >= 0) p = endstreamAt;
        }
      } else {
        dictStart = -1;
      }
    }

    // Scan forward outside strings/comments to locate delimiter-bounded 'endobj'.
    let endIdx = -1;
    while (p < len) {
      const ch = text[p];
      if (ch === '(') { p = skipPdfString(text, p, len); continue; }
      if (ch === '<' && text[p + 1] !== '<') {
        const close = text.indexOf('>', p + 1);
        p = close >= 0 ? close + 1 : len;
        continue;
      }
      if (ch === '%') {
        while (p < len && text[p] !== '\n' && text[p] !== '\r') p++;
        continue;
      }
      if (ch === 'e' && text.startsWith('endobj', p) && isPdfDelim(text[p - 1]) && isPdfDelim(text[p + 6])) {
        endIdx = p;
        break;
      }
      p++;
    }

    if (endIdx < 0) continue;
    if (dictEnd > endIdx) { dictStart = -1; dictEnd = -1; }
    objects.push({ objNum, gen, bodyStart, endIdx, dictStart, dictEnd, streamStart, streamEnd });
    re.lastIndex = endIdx + 6;
  }
  return objects;
}

/** Resolve /Length on a stream dict (direct integer or indirect object ref). */
function streamLengthInfo(dictText, objects) {
  const direct = dictText.match(/\/Length\s+(\d+)\b(?!\s+\d+\s+R)/);
  if (direct) {
    const numStart = direct.index + direct[0].length - direct[1].length;
    return { value: Number(direct[1]), numStart, numEnd: numStart + direct[1].length, indirect: null };
  }
  const ref = dictText.match(/\/Length\s+(\d+)\s+(\d+)\s+R\b/);
  if (ref) {
    const target = objects.find(o => o.objNum === Number(ref[1]) && o.gen === Number(ref[2]));
    if (target) return { value: null, indirect: target };
  }
  return null;
}

/** Parse /ID [ item1 item2 ] spans (both hex <...> and literal (...) strings). */
function findPdfIds(text) {
  const ids = [];
  for (const m of text.matchAll(/\/ID\s*\[/g)) {
    let i = m.index + m[0].length;
    const items = [];
    while (i < text.length && items.length < 2) {
      while (i < text.length && /\s/.test(text[i])) i++;
      if (text[i] === ']') break;
      if (text[i] === '<' && text[i + 1] !== '<') {
        const close = text.indexOf('>', i + 1);
        if (close < 0) break;
        items.push({ kind: 'hex', start: i + 1, end: close, raw: text.slice(i, close + 1) });
        i = close + 1;
      } else if (text[i] === '(') {
        const end = skipPdfString(text, i);
        if (end <= i + 1 || text[end - 1] !== ')') break;
        items.push({ kind: 'string', start: i + 1, end: end - 1, raw: text.slice(i, end) });
        i = end;
      } else {
        break;
      }
    }
    if (items.length) ids.push(items);
  }
  return ids;
}

/** Locate Info object numbers, encryption, signatures, and revisions from trailers & XRef streams. */
function scanPdfStructure(text, objects) {
  const infoRefs = new Set();
  let encrypted = false;
  let signed = false;

  const inspectTrailerDict = dictText => {
    for (const m of dictText.matchAll(/\/Info\s+(\d+)\s+\d+\s+R\b/g)) infoRefs.add(Number(m[1]));
    if (/\/Encrypt\b/.test(dictText)) encrypted = true;
  };

  for (const m of text.matchAll(/trailer\s*<</g)) {
    const start = m.index + m[0].length - 2;
    const end = findDictEnd(text, start);
    if (end > 0) inspectTrailerDict(text.slice(start, end));
  }
  for (const o of objects) {
    if (o.dictStart < 0 || o.dictEnd <= o.dictStart + 4) continue;
    const dict = text.slice(o.dictStart, o.dictEnd);
    if (/\/Type\s*\/XRef\b/.test(dict)) inspectTrailerDict(dict);
    if (/\/Type\s*\/Sig\b/.test(dict) || (/\/ByteRange\s*\[/.test(dict) && /\/Contents\s*</.test(dict))) {
      signed = true;
    }
  }

  // A file saved for fast web view has a second end mark without a second revision.
  const linearized = /\/Linearized\b/.test(text.slice(0, 2048)) ? 1 : 0;
  const revisions = (text.match(/%%EOF/g) || []).length - linearized;
  // An Info object that is in the file but could not be read, because the object before it is broken.
  const known = new Set(objects.map(o => o.objNum));
  const lostInfo = [...infoRefs].some(n => !known.has(n) && new RegExp(`(?:^|\\D)${n}\\s{1,9}\\d{1,9}\\s{1,9}obj\\b`).test(text));
  return { lostInfo, infoRefs, encrypted, signed, revisions };
}

// Keys that place a dictionary inside the document, such as a bookmark, which has a /Title too.
const STRUCTURE_KEYS = new Set(['Parent', 'Prev', 'Next', 'First', 'Last', 'Count', 'Dest', 'A', 'SE', 'S', 'K', 'Kids']);

/** An Info dictionary that no trailer points at any more, left over from an earlier save. */
function isInfoDictEntries(entries) {
  let infoHits = 0;
  for (const e of entries) {
    if (STRUCTURE_KEYS.has(e.key)) return false;
    if (e.key === 'Type' || e.key === 'Subtype' || e.key === 'Filter' || e.key === 'Length') return false;
    if (INFO_KEYS.has(e.key) && (e.kind === 'string' || e.kind === 'hex' || e.kind === 'ref')) infoHits++;
  }
  return infoHits >= 1;
}

// Comments, highlights and stamps. A form field also has a /T, but there it is the field's own name.
const MARKUP = new Set(['Text', 'FreeText', 'Line', 'Square', 'Circle', 'Polygon', 'PolyLine', 'Highlight', 'Underline', 'Squiggly',
  'StrikeOut', 'Stamp', 'Caret', 'Ink', 'Popup', 'FileAttachment', 'Sound', 'Redact']);
const SIGNER_KEYS = ['Name', 'Location', 'Reason', 'ContactInfo', 'M'];
const LOCAL_FILE = /^(?:file:|[a-z]:[\\/]|\/[a-z]\/|\\\\|\/(?:users|home)\/)/i;

/** Every dictionary in a span of PDF text, nested ones too, as parsed entries. */
function* eachDict(text, start, end, depth = 0) {
  const entries = parsePdfDict(text, start, end);
  yield entries;
  if (depth > 8) return;
  for (const e of entries) {
    if (e.kind === 'dict') yield* eachDict(text, e.valStart, e.valEnd, depth + 1);
    if (e.kind !== 'array') continue;
    for (let at = e.valStart + 1; at < e.valEnd; at++) {
      if (text[at] === '(') { at = skipPdfString(text, at, e.valEnd) - 1; continue; }
      if (text[at] !== '<' || text[at + 1] !== '<') continue;
      const close = findDictEnd(text, at, e.valEnd);
      if (close < 0) break;
      yield* eachDict(text, at, close, depth + 1);
      at = close - 1;
    }
  }
}

/**
 * Names and private data outside the Info dictionary: comment authors, signers, attached files, editor data.
 * remove holds the spans to blank, and kept names what cannot be cleaned.
 */
function personalEntries(text, start, end, objNum) {
  const found = { tags: [], remove: [], kept: [] };
  for (const entries of eachDict(text, start, end)) {
    const get = key => entries.find(e => e.key === key);
    const isText = e => e && (e.kind === 'string' || e.kind === 'hex');
    const note = (key, e) => { const val = decodePdfString(e.raw); if (val) found.tags.push([key, val]); };
    if (get('Subtype')?.kind === 'name' && MARKUP.has(get('Subtype').raw.slice(1))) {
      if (isText(get('T'))) note('CommentAuthors', get('T'));
      for (const key of ['T', 'CreationDate', 'M']) if (get(key)) found.remove.push([get(key).entryStart, get(key).valEnd]);
    }
    if (get('ByteRange') && get('Contents')?.kind === 'hex') {
      if (isText(get('Name'))) note('Signer', get('Name'));
      for (const key of SIGNER_KEYS) if (get(key)) found.remove.push([get(key).entryStart, get(key).valEnd]);
      found.signature = get('Contents');
    }
    if (get('EF')) found.kept.push(`attached file in object ${objNum}`);
    for (const key of ['F', 'UF']) {
      if (isText(get(key)) && LOCAL_FILE.test(decodePdfString(get(key).raw))) {
        note('SavedPath', get(key));
        if (!get('EF')) found.kept.push(`linked file in object ${objNum}`);
      }
    }
    if (get('PieceInfo')) {
      const apps = [...get('PieceInfo').raw.matchAll(/\/([^\s/<>()[\]{}%]+)/g)].map(m => decodePdfName(m[1])).filter(n => n !== 'LastModified' && n !== 'Private');
      found.tags.push(['EditorData', apps[0] || 'present']);
      found.kept.push(`editor data in object ${objNum}`);
    }
    if (get('DSS')) found.kept.push('certificates of the signature');
  }
  found.kept = [...new Set(found.kept)];
  return found;
}

/** Object numbers that some dictionary names as its /Metadata, whatever type they give themselves. */
const metadataTargets = text => new Set([...text.matchAll(/\/Metadata\s+(\d+)\s+\d+\s+R\b/g)].map(m => Number(m[1])));

/** Reverse PNG row predictors (PDF /Predictor 10-15). */
function unpredictPng(buf, columns, colors = 1, bpc = 8) {
  const bpp = Math.max(1, Math.ceil((colors * bpc) / 8));
  const rowBytes = Math.ceil((columns * colors * bpc) / 8);
  const stride = rowBytes + 1;
  if (rowBytes <= 0 || buf.length % stride !== 0) return null;
  const rows = buf.length / stride;
  const out = new Uint8Array(rows * rowBytes);
  for (let r = 0; r < rows; r++) {
    const filter = buf[r * stride];
    const inOff = r * stride + 1;
    const outOff = r * rowBytes;
    const prevOff = (r - 1) * rowBytes;
    for (let i = 0; i < rowBytes; i++) {
      const raw = buf[inOff + i];
      const left = i >= bpp ? out[outOff + i - bpp] : 0;
      const up = r > 0 ? out[prevOff + i] : 0;
      const upLeft = (r > 0 && i >= bpp) ? out[prevOff + i - bpp] : 0;
      let val;
      if (filter === 0) val = raw;
      else if (filter === 1) val = (raw + left) & 0xff;
      else if (filter === 2) val = (raw + up) & 0xff;
      else if (filter === 3) val = (raw + ((left + up) >> 1)) & 0xff;
      else if (filter === 4) {
        const p = left + up - upLeft;
        const pa = Math.abs(p - left);
        const pb = Math.abs(p - up);
        const pc = Math.abs(p - upLeft);
        const pr = pa <= pb && pa <= pc ? left : (pb <= pc ? up : upLeft);
        val = (raw + pr) & 0xff;
      } else {
        return null;
      }
      out[outOff + i] = val;
    }
  }
  return out;
}

/** Re-apply PNG Up filter (filter byte 2) for Predictor 10-15 re-encoding. */
function repredictPngUp(buf, columns, colors = 1, bpc = 8) {
  const rowBytes = Math.ceil((columns * colors * bpc) / 8);
  const stride = rowBytes + 1;
  const rows = buf.length / rowBytes;
  const out = new Uint8Array(rows * stride);
  for (let r = 0; r < rows; r++) {
    out[r * stride] = 2; // Up filter
    const curOff = r * rowBytes;
    const prevOff = (r - 1) * rowBytes;
    for (let i = 0; i < rowBytes; i++) {
      const up = r > 0 ? buf[prevOff + i] : 0;
      out[r * stride + 1 + i] = (buf[curOff + i] - up) & 0xff;
    }
  }
  return out;
}

/** Decompress a FlateDecode PDF stream (including PNG Predictor 10-15) with shared budget. */
async function readFlateStream(bytes, obj, dictText, budget) {
  if (obj.streamStart < 0 || obj.streamEnd < obj.streamStart) return { unsupported: true };
  if (!/\/Filter\s*(?:\/FlateDecode|\[\s*\/FlateDecode\s*\])/.test(dictText)) return { unsupported: true };

  let predictor = 1;
  let columns = 1;
  let colors = 1;
  let bpc = 8;
  const dpMatch = dictText.match(/\/DecodeParms\s*<</);
  if (dpMatch) {
    const dpStart = dpMatch.index + dpMatch[0].length - 2;
    const dpEnd = findDictEnd(dictText, dpStart);
    const dpText = dpEnd > 0 ? dictText.slice(dpStart, dpEnd) : '';
    predictor = Number(dpText.match(/\/Predictor\s+(\d+)/)?.[1] ?? 1);
    columns = Number(dpText.match(/\/Columns\s+(\d+)/)?.[1] ?? 1);
    colors = Number(dpText.match(/\/Colors\s+(\d+)/)?.[1] ?? 1);
    bpc = Number(dpText.match(/\/BitsPerComponent\s+(\d+)/)?.[1] ?? 8);
    if (predictor !== 1 && (predictor < 10 || predictor > 15)) return { unsupported: true };
  }

  let end = obj.streamEnd;
  const lenMatch = dictText.match(/\/Length\s+(\d+)\b(?!\s+\d+\s+R)/);
  if (lenMatch) {
    const declared = obj.streamStart + Number(lenMatch[1]);
    if (declared <= bytes.length && declared >= obj.streamStart) end = declared;
  }
  const inflated = await inflate(bytes.subarray(obj.streamStart, end), 'deflate', MAX_INFLATE, budget);
  if (predictor >= 10 && predictor <= 15) {
    const data = unpredictPng(inflated, columns, colors, bpc);
    if (!data) return { unsupported: true };
    return { data, predictor, columns, colors, bpc, unsupported: false };
  }
  return { data: inflated, predictor: 1, columns, colors, bpc, unsupported: false };
}

/** Parse objects inside a decompressed /ObjStm buffer. */
function parseObjStm(buf, firstOffset) {
  const text = latin1(buf);
  const header = text.slice(0, firstOffset).trim().split(/\s+/).map(Number);
  const items = [];
  for (let i = 0; i + 1 < header.length; i += 2) {
    const objNum = header[i];
    const start = firstOffset + header[i + 1];
    const end = i + 3 < header.length ? firstOffset + header[i + 3] : text.length;
    if (start >= firstOffset && end <= text.length && start < end) {
      items.push({ objNum, start, end });
    }
  }
  return { text, items };
}

/** Filter names of a stream, outermost first. */
function streamFilters(dictText) {
  const m = dictText.match(/\/Filter\s*(\[[^\]]*\]|\/[^\s/<>()[\]{}%]+)/);
  return m ? [...m[1].matchAll(/\/([^\s/<>()[\]{}%]+)/g)].map(f => decodePdfName(f[1])) : [];
}

const isJpegFilter = name => name === 'DCTDecode' || name === 'DCT';

/**
 * The JPEG a stream holds, exactly as the camera wrote it, or null when it holds something else.
 * readable is false when it is wrapped in a filter this tool cannot undo.
 */
async function pictureStream(bytes, obj, dictText, budget) {
  if (obj.streamStart < 0 || obj.streamEnd <= obj.streamStart) return null;
  const filters = streamFilters(dictText);
  if (filters.includes('JPXDecode')) return { readable: false };
  if (!isJpegFilter(filters.at(-1))) return null;
  const raw = bytes.subarray(obj.streamStart, obj.streamEnd);
  if (filters.length === 1) return { readable: true, wrapped: false, data: raw };
  if (filters.length === 2 && ['FlateDecode', 'Fl'].includes(filters[0]) && !/\/Predictor\s+(?!1\b)\d/.test(dictText)) {
    return { readable: true, wrapped: true, data: await inflate(raw, 'deflate', MAX_PICTURE, budget) };
  }
  return { readable: false };
}

/** Inspect metadata in a PDF file. */
export async function readPdfMeta(bytes, exifr = null) {
  const text = latin1(bytes);
  const objects = scanObjects(text);
  const { infoRefs, encrypted, signed, revisions, lostInfo } = scanPdfStructure(text, objects);
  const meta = newMeta();
  const warnings = [];
  let failed = lostInfo;
  const budget = createBudget();

  if (encrypted) {
    warnings.push('pdf is encrypted; metadata cannot be read or stripped here');
    meta.Encrypted = 'yes';
    return { meta, failed: true, encrypted: true, warnings };
  }

  const byNum = new Map();
  for (const o of objects) byNum.set(o.objNum, o);

  const extractInfoFromDict = (src, dictStart, dictEnd) => {
    const entries = parsePdfDict(src, dictStart, dictEnd);
    for (const e of entries) {
      let rawVal = e.raw;
      if (e.kind === 'ref') {
        const rm = e.raw.match(/^(\d+)\s+\d+\s+R$/);
        const target = rm ? byNum.get(Number(rm[1])) : null;
        if (target) rawVal = text.slice(target.bodyStart, target.endIdx).trim();
      }
      if (rawVal.startsWith('(') || rawVal.startsWith('<')) {
        let val = decodePdfString(rawVal);
        if (!val) continue;
        if (e.key === 'CreationDate' || e.key === 'ModDate' || /^D:\d{4}/.test(val)) val = formatPdfDate(val);
        meta[e.key] = val;
      }
    }
  };

  let unreadableStreams = false;
  const embedded = embeddedReport();
  const xmpTargets = metadataTargets(text);
  const isXmp = (o, dictText) => /\/Type\s*\/Metadata\b/.test(dictText) || xmpTargets.has(o.objNum);
  const readPersonal = (src, start, end, objNum) => {
    const found = personalEntries(src, start, end, objNum);
    for (const [key, value] of found.tags) addMeta(meta, key, value);
    for (const name of found.kept) embedded.unread(name);
  };

  // 1. Direct Info objects and Metadata/ObjStm streams.
  for (const o of objects) {
    if (o.dictStart < 0 || o.dictEnd <= o.dictStart + 4) continue;
    const dictText = text.slice(o.dictStart, o.dictEnd);
    if (infoRefs.has(o.objNum)) {
      extractInfoFromDict(text, o.dictStart, o.dictEnd);
    } else {
      readPersonal(text, o.dictStart, o.dictEnd, o.objNum);
    }
    // Metadata XMP streams (uncompressed or FlateDecode).
    if (isXmp(o, dictText) && o.streamStart >= 0 && o.streamEnd > o.streamStart) {
      let xml = null;
      if (/\/Filter\b/.test(dictText)) {
        try {
          const dec = await readFlateStream(bytes, o, dictText, budget);
          if (dec.unsupported) unreadableStreams = true;
          else xml = utf8(dec.data);
        } catch {
          unreadableStreams = true;
        }
      } else {
        xml = utf8(bytes, o.streamStart, o.streamEnd);
      }
      if (xml && xml.includes('<')) copyMeta(meta, parseXmpXml(xml));
    }
    // Compressed Object Streams (/ObjStm) may contain /Info dictionaries.
    if (/\/Type\s*\/ObjStm\b/.test(dictText) && o.streamStart >= 0) {
      const firstMatch = dictText.match(/\/First\s+(\d+)\b/);
      if (firstMatch) {
        try {
          const dec = await readFlateStream(bytes, o, dictText, budget);
          if (dec.unsupported) {
            unreadableStreams = true;
          } else {
            const { text: stmText, items } = parseObjStm(dec.data, Number(firstMatch[1]));
            for (const item of items) {
              const trimStart = item.start + (stmText.slice(item.start, item.end).match(/^\s*/)?.[0].length ?? 0);
              if (stmText[trimStart] === '<' && stmText[trimStart + 1] === '<') {
                const dEnd = findDictEnd(stmText, trimStart, item.end);
                if (dEnd > 0 && dEnd <= item.end) {
                  const entries = parsePdfDict(stmText, trimStart, dEnd);
                  if (infoRefs.has(item.objNum) || isInfoDictEntries(entries)) {
                    extractInfoFromDict(stmText, trimStart, dEnd);
                  } else {
                    readPersonal(stmText, trimStart, dEnd, item.objNum);
                  }
                }
              }
            }
          }
        } catch {
          unreadableStreams = true;
        }
      }
    }
  }

  // Photos are often stored as the original JPEG, with the camera's own tags.
  const pictureBudget = createBudget(MAX_PICTURE_TOTAL);
  for (const o of objects) {
    if (o.dictStart < 0) continue;
    const name = `picture in object ${o.objNum}`;
    try {
      const picture = await pictureStream(bytes, o, text.slice(o.dictStart, o.dictEnd), pictureBudget);
      if (!picture) continue;
      if (!picture.readable) { embedded.unread(name); continue; }
      const found = await readImageMeta(picture.data, 'image/jpeg', exifr);
      delete found.meta.Orientation;
      embedded.add(name, found);
    } catch {
      embedded.unread(name);
    }
  }
  embedded.finish(meta, warnings);

  if (unreadableStreams) {
    failed = true;
    warnings.push('some compressed pdf metadata streams could not be decoded');
  }

  // Fallback: scan for any uncompressed XMP packet directly in the PDF bytes.
  let from = 0;
  while (true) {
    const start = text.indexOf('<x:xmpmeta', from);
    if (start < 0) break;
    const end = text.indexOf('</x:xmpmeta>', start);
    if (end < 0) break;
    copyMeta(meta, parseXmpXml(utf8(bytes, start, end + 12)));
    from = end + 12;
  }

  // Check trailer /ID arrays (both hex <...> and literal (...) strings).
  for (const items of findPdfIds(text)) {
    const first = items[0];
    if (first.kind === 'hex') {
      const combined = items.map(it => text.slice(it.start, it.end)).join('');
      if (/[1-9a-fA-F]/.test(combined)) {
        meta.DocumentID = text.slice(first.start, first.end);
        break;
      }
    } else {
      const combined = items.map(it => text.slice(it.start, it.end)).join('');
      if (/[^0]/.test(combined)) {
        const val = decodePdfString(first.raw);
        if (val) { meta.DocumentID = val; break; }
      }
    }
  }

  if (revisions > 1) meta.IncrementalRevisions = String(revisions);
  if (signed) {
    meta.DigitalSignature = 'present';
    warnings.push('pdf is digitally signed; stripping metadata will invalidate the signature');
  }

  return { meta, failed, encrypted: false, warnings };
}

function writeLengthInPlace(out, absStart, absEnd, newLen) {
  const width = absEnd - absStart;
  const digits = String(newLen);
  if (digits.length > width) return false;
  out.fill(0x20, absStart, absEnd);
  out.set(encodeUtf8(digits), absStart);
  return true;
}

/** Scrub metadata from a PDF in-place (preserving every byte offset and xref table). */
export async function stripPdfFile(bytes) {
  const text = latin1(bytes);
  const objects = scanObjects(text);
  const { infoRefs, encrypted, signed, lostInfo } = scanPdfStructure(text, objects);
  if (encrypted) throw new Error('encrypted pdfs cannot be stripped here');
  if (lostInfo) throw new Error('this pdf is damaged, so its metadata could not be removed');

  const out = bytes.slice();
  const kept = []; // pictures that still hold whatever they held
  const pictureBudget = createBudget(MAX_PICTURE_TOTAL);
  const indirectStringsToBlank = new Set();
  const budget = createBudget();
  const xmpTargets = metadataTargets(text);

  // 1. Blank all direct /Info dictionaries (across all revisions) and collect indirect string refs.
  for (const o of objects) {
    if (o.dictStart < 0 || o.dictEnd <= o.dictStart + 4) continue;
    const dictText = text.slice(o.dictStart, o.dictEnd);
    const entries = parsePdfDict(text, o.dictStart, o.dictEnd);

    if (infoRefs.has(o.objNum) || isInfoDictEntries(entries)) {
      for (const e of entries) {
        if (e.kind === 'ref') {
          const rm = e.raw.match(/^(\d+)\s+\d+\s+R$/);
          if (rm) indirectStringsToBlank.add(Number(rm[1]));
        }
      }
      // Blank entire interior of << ... >> so zero metadata keys or values remain.
      out.fill(0x20, o.dictStart + 2, o.dictEnd - 2);
      continue;
    }

    // Names outside the Info dictionary: comment authors and signers.
    const personal = personalEntries(text, o.dictStart, o.dictEnd, o.objNum);
    for (const [from, to] of personal.remove) out.fill(0x20, from, to);
    // The signature no longer matches anyway, and it holds the signer's certificate.
    if (personal.signature) out.fill(0x30, personal.signature.valStart + 1, personal.signature.valEnd - 1);
    kept.push(...personal.kept);

    // Clean photos stored as JPEG, in place.
    try {
      const picture = await pictureStream(bytes, o, dictText, pictureBudget);
      if (picture) {
        let done = false;
        if (picture.readable && !picture.wrapped) {
          done = blankJpegMetadata(out, o.streamStart, o.streamEnd);
        } else if (picture.readable && blankJpegMetadata(picture.data, 0, picture.data.length)) {
          const packed = await deflate(picture.data, 'deflate');
          const lenInfo = streamLengthInfo(dictText, objects);
          if (packed.length <= o.streamEnd - o.streamStart && lenInfo && !lenInfo.indirect) {
            out.fill(0x20, o.streamStart, o.streamEnd);
            out.set(packed, o.streamStart);
            done = writeLengthInPlace(out, o.dictStart + lenInfo.numStart, o.dictStart + lenInfo.numEnd, packed.length);
          }
        }
        if (!done) kept.push(`picture in object ${o.objNum}`);
        continue;
      }
    } catch {
      kept.push(`picture in object ${o.objNum}`);
      continue;
    }

    // Blank /Metadata N G R reference in Catalog dicts.
    if (/\/Type\s*\/Catalog\b/.test(dictText)) {
      for (const e of entries) {
        if (e.key === 'Metadata' && e.kind === 'ref') {
          out.fill(0x20, e.entryStart, e.valEnd);
        }
      }
    }

    // Scrub /Type /Metadata streams (uncompressed or FlateDecode).
    if ((/\/Type\s*\/Metadata\b/.test(dictText) || xmpTargets.has(o.objNum)) && o.streamStart >= 0 && o.streamEnd > o.streamStart) {
      if (/\/Filter\b/.test(dictText)) {
        if (!/\/Filter\s*(?:\/FlateDecode|\[\s*\/FlateDecode\s*\])/.test(dictText)) {
          throw new Error('compressed metadata stream uses an unsupported filter');
        }
        const lenInfo = streamLengthInfo(dictText, objects);
        const compressedEmpty = await deflate(Uint8Array.from([0x20]), 'deflate');
        const avail = o.streamEnd - o.streamStart;
        if (compressedEmpty.length <= avail && lenInfo && !lenInfo.indirect) {
          out.fill(0x20, o.streamStart, o.streamEnd);
          out.set(compressedEmpty, o.streamStart);
          writeLengthInPlace(out, o.dictStart + lenInfo.numStart, o.dictStart + lenInfo.numEnd, compressedEmpty.length);
        } else {
          throw new Error('compressed metadata stream could not be scrubbed in place');
        }
      } else {
        out.fill(0x20, o.streamStart, o.streamEnd);
      }
    }

    // Scrub /Info dicts hidden inside FlateDecode /ObjStm streams (including PNG Predictor 10-15).
    if (/\/Type\s*\/ObjStm\b/.test(dictText) && o.streamStart >= 0) {
      const firstMatch = dictText.match(/\/First\s+(\d+)\b/);
      if (firstMatch) {
        const dec = await readFlateStream(bytes, o, dictText, budget);
        if (dec.unsupported) {
          throw new Error('compressed pdf object stream uses an unsupported filter');
        }
        const { text: stmText, items } = parseObjStm(dec.data, Number(firstMatch[1]));
        const modified = dec.data.slice();
        let touched = false;
        let names = 0; // names blanked in here that are not document properties
        for (const item of items) {
          const trimStart = item.start + (stmText.slice(item.start, item.end).match(/^\s*/)?.[0].length ?? 0);
          if (stmText[trimStart] === '<' && stmText[trimStart + 1] === '<') {
            const dEnd = findDictEnd(stmText, trimStart, item.end);
            if (dEnd > 0 && dEnd <= item.end) {
              const stmEntries = parsePdfDict(stmText, trimStart, dEnd);
              if (infoRefs.has(item.objNum) || isInfoDictEntries(stmEntries)) {
                modified.fill(0x20, trimStart + 2, dEnd - 2);
                touched = true;
              } else {
                const inside = personalEntries(stmText, trimStart, dEnd, item.objNum);
                for (const [from, to] of inside.remove) modified.fill(0x20, from, to);
                names += inside.remove.length;
                kept.push(...inside.kept);
              }
            }
          }
        }
        if (touched || names) {
          const payload = dec.predictor >= 10
            ? repredictPngUp(modified, dec.columns, dec.colors, dec.bpc)
            : modified;
          const recomp = await deflate(payload, 'deflate');
          const lenInfo = streamLengthInfo(dictText, objects);
          const avail = o.streamEnd - o.streamStart;
          if (recomp.length <= avail && lenInfo && !lenInfo.indirect) {
            out.fill(0x20, o.streamStart, o.streamEnd);
            out.set(recomp, o.streamStart);
            writeLengthInPlace(out, o.dictStart + lenInfo.numStart, o.dictStart + lenInfo.numEnd, recomp.length);
          } else if (touched) {
            throw new Error('compressed object stream grew after scrubbing');
          } else {
            kept.push(`comment names in object ${o.objNum}`);
          }
        }
      }
    }
  }

  // 2. Blank any indirect string objects that were referenced from /Info.
  if (indirectStringsToBlank.size) {
    for (const o of objects) {
      if (!indirectStringsToBlank.has(o.objNum)) continue;
      const body = text.slice(o.bodyStart, o.endIdx);
      const lead = body.match(/^\s*/)?.[0].length ?? 0;
      const s = o.bodyStart + lead;
      if ((text[s] === '(' || text[s] === '<') && s + 2 <= o.endIdx) {
        out.fill(0x20, s, o.endIdx);
        out[s] = 0x28; // '('
        out[s + 1] = 0x29; // ')'
      }
    }
  }

  // 3. Blank any remaining uncompressed XMP packets anywhere in the file.
  let from = 0;
  while (true) {
    const start = text.indexOf('<x:xmpmeta', from);
    if (start < 0) break;
    const end = text.indexOf('</x:xmpmeta>', start);
    if (end < 0) break;
    out.fill(0x20, start, end + 12);
    from = end + 12;
  }

  // 4. Zero out trailer /ID fingerprints (both hex <...> and literal (...) strings, exact same byte width).
  for (const items of findPdfIds(text)) {
    for (const it of items) {
      if (it.end > it.start) out.fill(0x30, it.start, it.end); // '0'
    }
  }

  const caveats = [];
  if (signed) caveats.push('digital signature invalidated');
  if (kept.length) caveats.push(`not cleaned inside: ${listNames(kept)}`);
  return {
    bytes: out,
    type: 'application/pdf',
    note: caveats.length ? `lossless (${caveats.join(', ')})` : 'lossless',
    kept,
  };
}
