// Image metadata inspection & stripping: JPEG, PNG, WebP, GIF, SVG, HEIC, AVIF, TIFF.
import {
  ascii, concat, copyMeta, createBudget, decodeXmlEntities, encodeUtf8,
  extractXmlBlocks, extractXmlComments, inflate, latin1, MAX_INFLATE,
  detectType, mapXmlTags, newMeta, parseXmpXml, stripXmlBlocks, stripXmlComments, stripXmlTags,
  u16be, u16le, u32be, u32le, utf8, w32le,
} from './util.js';

const EXIFR_OPTIONS = {
  gps: true, xmp: true, iptc: true, icc: false, jfif: false, thumbnail: false, userComment: true,
};

/** EXIF UserComment: 8 bytes naming the character set, then the text. */
function decodeUserComment(bytes) {
  const code = ascii(bytes, 0, 8);
  let body = bytes;
  let charset = 'utf-8';
  if (/^(ASCII|UNICODE|JIS|\0{8})/.test(code)) body = bytes.subarray(8);
  if (code.startsWith('UNICODE')) charset = body[0] === 0 ? 'utf-16be' : 'utf-16le';
  if (code.startsWith('JIS')) charset = 'iso-2022-jp';
  return new TextDecoder(charset).decode(body).replace(/\0/g, '').trim();
}

async function readXmp(data, exifr) {
  const xml = utf8(data);
  const parsed = parseXmpXml(xml);
  if (exifr?.sidecar) {
    try {
      const { xmlns, errors, ...spaces } = await exifr.sidecar(data, EXIFR_OPTIONS, 'xmp') || {};
      if (!errors) {
        for (const [name, value] of Object.entries(spaces)) {
          if (value && typeof value === 'object' && !Array.isArray(value)) copyMeta(parsed, value);
          else if (value !== undefined) parsed[name] = value;
        }
      }
    } catch {
      // Fall back to pure-JS XMP parser result.
    }
  }
  return parsed;
}

/** Skip compressed picture data from i up to the next real marker, or to end. */
function skipJpegScan(b, i, end) {
  while (i < end && !(b[i] === 0xff && b[i + 1] !== 0x00 && !(b[i + 1] >= 0xd0 && b[i + 1] <= 0xd7) && b[i + 1] !== 0xff)) i++;
  return i;
}

/** What the EXIF reader leaves out: comments, plain XMP, other camera segments, and data after the picture. */
function readJpegExtra(bytes) {
  const meta = newMeta();
  const comments = [];
  const others = new Set();
  let sawPicture = false;
  for (let i = 2; i + 1 < bytes.length;) {
    if (bytes[i] !== 0xff) break;
    while (i < bytes.length && bytes[i] === 0xff) i++;
    if (i >= bytes.length) break;
    const marker = bytes[i++];
    if (marker === 0xd9) { // EOI: phones put a short video or a second photo after it
      const extra = bytes.subarray(i);
      if (extra.some(b => b !== 0)) meta.TrailingData = `${extra.length} bytes after the picture`;
      break;
    }
    if (marker === 0x01 || (marker >= 0xd0 && marker <= 0xd8)) continue;
    if (i + 2 > bytes.length) break;
    const len = u16be(bytes, i);
    if (len < 2 || i + len > bytes.length) break;
    if (marker === 0xda) {
      sawPicture = true;
      i = skipJpegScan(bytes, i + len, bytes.length);
      continue;
    }
    if (marker === 0xfe) {
      const text = utf8(bytes, i + 2, i + len).replace(/\0/g, '').trim();
      if (text) comments.push(text);
    } else if (marker === 0xe1 && ascii(bytes, i + 2, i + 31) === 'http://ns.adobe.com/xap/1.0/\0') {
      copyMeta(meta, parseXmpXml(utf8(bytes, i + 31, i + len)));
    } else if (isJpegMetadata(marker, bytes.subarray(i, i + len)) && bytes.subarray(i + 2, i + len).some(b => b !== 0 && b !== 0x20) && !JPEG_READ.has(ascii(bytes, i + 2, i + 6))) {
      const name = latin1(bytes, i + 2, i + len).match(/^[\x20-\x7e]{2,30}/)?.[0].trim();
      others.add(`APP${marker - 0xe0}${name ? ` (${name})` : ''}`);
    }
    i += len;
  }
  if (comments.length) meta.Comment = comments.join(' | ');
  if (others.size) meta.OtherSegments = [...others].join(', ');
  return { meta, errors: sawPicture ? [] : ['the picture data was not found'] };
}

// Segments that are read elsewhere: EXIF, and IPTC inside "Photoshop 3.0".
const JPEG_READ = new Set(['Exif', 'Phot']);

/** Whether a JPEG segment is metadata. body starts at the two length bytes. */
function isJpegMetadata(marker, body) {
  // EXIF/XMP (APP1), IPTC/Photoshop/Meta (APP3-APP13, APP15), comments (COM).
  if (marker === 0xfe || marker === 0xe1 || (marker >= 0xe3 && marker <= 0xed) || marker === 0xef) return true;
  // APP0 and APP14 also carry previews and camera notes. Only the JFIF and Adobe headers affect the picture.
  if (marker === 0xe0) return ascii(body, 2, 7) !== 'JFIF\0';
  if (marker === 0xee) return ascii(body, 2, 7) !== 'Adobe';
  // Keep APP2 only for ICC color profiles; MPF/FlashPix/embedded previews go.
  return marker === 0xe2 && ascii(body, 2, 14) !== 'ICC_PROFILE\0';
}

/** Orientation (2 to 8) from an EXIF segment body, or 0. */
function exifOrientation(body) {
  if (ascii(body, 2, 8) !== 'Exif\0\0') return 0;
  const tiff = body.subarray(8);
  const order = ascii(tiff, 0, 2);
  if (tiff.length < 14 || (order !== 'II' && order !== 'MM')) return 0;
  const [u16, u32] = order === 'II' ? [u16le, u32le] : [u16be, u32be];
  const ifd = u32(tiff, 4);
  if (ifd + 2 > tiff.length) return 0;
  for (let i = 0, at = ifd + 2; i < u16(tiff, ifd) && at + 12 <= tiff.length; i++, at += 12) {
    if (u16(tiff, at) === 0x0112) {
      const value = u16(tiff, at + 8);
      return value >= 2 && value <= 8 ? value : 0;
    }
  }
  return 0;
}

/** An EXIF segment that holds nothing but Orientation. */
const orientationSegment = value => Uint8Array.from([
  0xff, 0xe1, 0, 34, 0x45, 0x78, 0x69, 0x66, 0, 0, // length, "Exif\0\0"
  0x4d, 0x4d, 0, 42, 0, 0, 0, 8, 0, 1, // big-endian TIFF, one tag
  0x01, 0x12, 0, 3, 0, 0, 0, 1, 0, value, 0, 0, 0, 0, 0, 0,
]);

export const JPEG_KEEP_ORIENTATION = { keepOrientation: true };

/** Losslessly strip metadata segments from a JPEG. Without keepOrientation the caller bakes rotation in via canvas. */
export function stripJpegLossless(bytes, { keepOrientation = false } = {}) {
  if (bytes.length < 4 || bytes[0] !== 0xff || bytes[1] !== 0xd8) {
    throw new Error('not a valid jpeg');
  }
  const out = [Uint8Array.from([0xff, 0xd8])];
  let i = 2;
  let sawSos = false;
  let orientation = 0;

  while (i < bytes.length) {
    if (bytes[i] !== 0xff) throw new Error('unexpected jpeg structure');
    while (i < bytes.length && bytes[i] === 0xff) i++;
    if (i >= bytes.length) break;
    const marker = bytes[i++];

    if (marker === 0xd9) { // EOI: stop here and drop any trailing garbage.
      out.push(Uint8Array.from([0xff, 0xd9]));
      break;
    }
    if (marker === 0x01 || (marker >= 0xd0 && marker <= 0xd8)) {
      out.push(Uint8Array.from([0xff, marker]));
      continue;
    }
    if (i + 2 > bytes.length) throw new Error('jpeg segment is cut short');
    const len = u16be(bytes, i);
    if (len < 2 || i + len > bytes.length) throw new Error('jpeg segment is cut short');

    if (marker === 0xda) { // SOS: keep header + entropy-coded scan data until next non-RST marker.
      sawSos = true;
      const segStart = i;
      let scan = i + len;
      while (scan < bytes.length) {
        if (bytes[scan] === 0xff) {
          let next = scan + 1;
          while (next < bytes.length && bytes[next] === 0xff) next++;
          if (next >= bytes.length) { scan = bytes.length; break; }
          const m = bytes[next];
          if (m === 0x00 || (m >= 0xd0 && m <= 0xd7)) {
            scan = next + 1;
            continue;
          }
          break;
        }
        scan++;
      }
      out.push(Uint8Array.from([0xff, marker]), bytes.subarray(segStart, scan));
      i = scan;
      continue;
    }

    const seg = bytes.subarray(i, i + len);
    i += len;

    if (isJpegMetadata(marker, seg)) {
      if (keepOrientation && marker === 0xe1) orientation ||= exifOrientation(seg);
      continue;
    }
    // Strip any embedded thumbnail from APP0 JFIF while keeping aspect/density header.
    if (marker === 0xe0 && len > 16 && ascii(seg, 2, 7) === 'JFIF\0' && (seg[14] !== 0 || seg[15] !== 0)) {
      const cleanApp0 = seg.slice(0, 16);
      cleanApp0[0] = 0;
      cleanApp0[1] = 16;
      cleanApp0[14] = 0;
      cleanApp0[15] = 0;
      out.push(Uint8Array.from([0xff, marker]), cleanApp0);
      continue;
    }

    out.push(Uint8Array.from([0xff, marker]), seg);
  }

  if (!sawSos) throw new Error('jpeg has no image data');
  if (orientation) out.splice(1, 0, orientationSegment(orientation));
  const result = concat(out);
  // Ensure EOI terminator if source lacked one.
  if (result[result.length - 2] !== 0xff || result[result.length - 1] !== 0xd9) {
    return concat([result, Uint8Array.from([0xff, 0xd9])]);
  }
  return result;
}

/**
 * Zero the metadata of a JPEG held in out[start, end) without moving a byte, for PDF streams.
 * False when the data does not read as a JPEG to its end, so the caller must not call it clean.
 */
export function blankJpegMetadata(out, start, end) {
  if (end - start < 4 || out[start] !== 0xff || out[start + 1] !== 0xd8) return false;
  let i = start + 2;
  while (i < end) {
    if (out[i] !== 0xff) return false;
    while (i < end && out[i] === 0xff) i++;
    if (i >= end) return false;
    const marker = out[i++];
    if (marker === 0xd9) { // EOI: whatever follows is not part of the picture.
      out.fill(0, i, end);
      return true;
    }
    if (marker === 0x01 || (marker >= 0xd0 && marker <= 0xd8)) continue;
    if (i + 2 > end) return false;
    const len = u16be(out, i);
    if (len < 2 || i + len > end) return false;
    if (isJpegMetadata(marker, out.subarray(i, i + len))) out.fill(0, i + 2, i + len);
    else if (marker === 0xe0 && len > 16) out.fill(0, i + 16, i + len); // the small preview
    i += len;
    if (marker === 0xda) {
      i = skipJpegScan(out, i, end);
      if (i >= end) return true; // no EOI, but every segment was seen
    }
  }
  return true;
}

/** Read PNG text, time, ICC profile, and EXIF chunks directly (keeps parser errors separate from tags). */
async function readPngChunks(bytes, exifr) {
  const meta = newMeta();
  const errors = [];
  const others = new Set();
  const budget = createBudget();
  for (let at = 8; at + 12 <= bytes.length;) {
    const len = u32be(bytes, at);
    const kind = ascii(bytes, at + 4, at + 8);
    const dataStart = at + 8;
    const dataEnd = dataStart + len;
    if (dataEnd + 4 > bytes.length) { errors.push('png chunk is cut short'); break; }
    const data = bytes.subarray(dataStart, dataEnd);
    try {
      if (kind === 'tEXt') {
        const nul = data.indexOf(0);
        if (nul > 0) {
          const key = latin1(data, 0, nul).trim();
          const val = latin1(data, nul + 1).trim();
          if (key && val) meta[key] = val;
        }
      } else if (kind === 'zTXt') {
        const nul = data.indexOf(0);
        if (nul > 0 && nul + 2 <= data.length && data[nul + 1] === 0) {
          const key = latin1(data, 0, nul).trim();
          const val = latin1(await inflate(data.subarray(nul + 2), 'deflate', MAX_INFLATE, budget)).trim();
          if (key && val) meta[key] = val;
        }
      } else if (kind === 'iTXt') {
        const nul = data.indexOf(0);
        if (nul > 0 && nul + 3 <= data.length) {
          const key = latin1(data, 0, nul).trim();
          const compFlag = data[nul + 1];
          let pos = nul + 3;
          const langEnd = data.indexOf(0, pos);
          if (langEnd >= 0) {
            const transEnd = data.indexOf(0, langEnd + 1);
            if (transEnd >= 0) {
              const raw = data.subarray(transEnd + 1);
              const decoded = compFlag === 1 ? await inflate(raw, 'deflate', MAX_INFLATE, budget) : raw;
              const text = utf8(decoded).trim();
              if (key === 'XML:com.adobe.xmp' || text.includes('<x:xmpmeta')) {
                copyMeta(meta, await readXmp(decoded, exifr));
              } else if (key && text) {
                meta[key] = text;
              }
            }
          }
        }
      } else if (kind === 'iCCP') {
        const nul = data.indexOf(0);
        const profileName = nul > 0 ? latin1(data, 0, nul).trim() : '';
        meta.ColorProfile = profileName || '(embedded ICC profile)';
      } else if (kind === 'tIME' && data.length === 7) {
        const p = n => String(n).padStart(2, '0');
        meta.ModifyDate = `${u16be(data, 0)}-${p(data[2])}-${p(data[3])} ${p(data[4])}:${p(data[5])}:${p(data[6])}`;
      } else if (kind === 'eXIf' && exifr?.parse) {
        const parsed = await exifr.parse(data, EXIFR_OPTIONS) || {};
        if (Array.isArray(parsed.errors)) errors.push(...parsed.errors);
        const { errors: _bad, ...tags } = parsed;
        copyMeta(meta, tags);
      } else if (kind === 'eXIf') {
        others.add('EXIF');
      } else if (!PNG_KEEP_CHUNKS.has(kind) && !PNG_HARMLESS.has(kind)) {
        others.add(kind.replace(/[^\x20-\x7e]/g, '?'));
      }
    } catch (err) {
      errors.push(err);
    }
    at = dataEnd + 4;
    if (kind === 'IEND') {
      if (bytes.subarray(at).some(b => b !== 0)) meta.TrailingData = `${bytes.length - at} bytes after the picture`;
      break;
    }
  }
  if (others.size) meta.OtherChunks = [...others].join(', ');
  return { meta, errors };
}

const PNG_KEEP_CHUNKS = new Set([
  'IHDR', 'PLTE', 'IDAT', 'IEND', 'tRNS', 'gAMA', 'cHRM', 'sRGB', 'sBIT', 'bKGD', 'pHYs',
  'acTL', 'fcTL', 'fdAT', // APNG animation chunks
]);

const PNG_HARMLESS = new Set(['hIST', 'sPLT', 'cICP', 'mDCV', 'cLLI', 'sTER', 'oFFs']);

/** Losslessly strip PNG metadata chunks (tEXt, zTXt, iTXt, eXIf, tIME, private chunks). */
export function stripPngLossless(bytes) {
  if (bytes.length < 24 || bytes[0] !== 0x89 || ascii(bytes, 1, 4) !== 'PNG') {
    throw new Error('not a valid png');
  }
  const out = [bytes.subarray(0, 8)];
  let sawIend = false;
  for (let at = 8; at + 12 <= bytes.length;) {
    const len = u32be(bytes, at);
    const kind = ascii(bytes, at + 4, at + 8);
    const next = at + 12 + len;
    if (next > bytes.length) throw new Error('png chunk is cut short');
    if (PNG_KEEP_CHUNKS.has(kind)) out.push(bytes.subarray(at, next));
    at = next;
    if (kind === 'IEND') { sawIend = true; break; }
  }
  if (!sawIend) throw new Error('png is missing IEND');
  return concat(out);
}

const WEBP_KEEP = new Set(['VP8 ', 'VP8L', 'VP8X', 'ALPH', 'ANIM', 'ANMF', 'ICCP']);

/** Where the picture ends, by its own count. */
const webpEnd = b => Math.min(b.length, 8 + u32le(b, 4) + (u32le(b, 4) % 2));

/** Pull EXIF and XMP chunks out of WebP RIFF container. */
async function readWebp(bytes, exifr) {
  const meta = newMeta();
  const errors = [];
  const others = new Set();
  const fileEnd = webpEnd(bytes);
  for (let at = 12; at + 8 <= fileEnd;) {
    const id = ascii(bytes, at, at + 4);
    const size = u32le(bytes, at + 4);
    if (at + 8 + size > fileEnd) { errors.push('the file is cut short'); break; }
    let data = bytes.subarray(at + 8, at + 8 + size);
    try {
      if (id === 'EXIF' && exifr?.parse) {
        if (ascii(data, 0, 4) === 'Exif') data = data.subarray(6);
        const parsed = await exifr.parse(data, EXIFR_OPTIONS) || {};
        if (Array.isArray(parsed.errors)) errors.push(...parsed.errors);
        const { errors: _bad, ...tags } = parsed;
        copyMeta(meta, tags);
      } else if (id === 'XMP ') {
        copyMeta(meta, await readXmp(data, exifr));
      } else if (!WEBP_KEEP.has(id)) {
        others.add(id.replace(/[^\x20-\x7e]/g, '?'));
      }
    } catch (err) {
      errors.push(err);
    }
    at += 8 + size + (size % 2);
  }
  if (others.size) meta.OtherChunks = [...others].join(', ');
  if (bytes.subarray(fileEnd).some(b => b !== 0)) meta.TrailingData = `${bytes.length - fileEnd} bytes after the picture`;
  return { meta, errors };
}

/** Losslessly strip everything but the picture from a WebP RIFF container. */
export function stripWebpLossless(bytes) {
  if (bytes.length < 12 || ascii(bytes, 0, 4) !== 'RIFF' || ascii(bytes, 8, 12) !== 'WEBP') {
    throw new Error('not a valid webp');
  }
  const chunks = [];
  const fileEnd = webpEnd(bytes);
  for (let at = 12; at + 8 <= fileEnd;) {
    const id = ascii(bytes, at, at + 4);
    const size = u32le(bytes, at + 4);
    const padded = size + (size % 2);
    if (at + 8 + size > fileEnd) throw new Error('webp chunk is cut short');
    if (WEBP_KEEP.has(id)) {
      const end = Math.min(at + 8 + padded, bytes.length);
      const copy = bytes.slice(at, end);
      if (id === 'VP8X' && copy.length >= 12) {
        // Clear XMP (bit 2 = 0x04) and EXIF (bit 3 = 0x08) flags.
        copy[8] &= ~(0x04 | 0x08);
      }
      chunks.push(copy);
      if (copy.length < 8 + padded) chunks.push(new Uint8Array([0]));
    }
    at += 8 + padded;
  }
  const body = concat(chunks);
  if (!body.length) throw new Error('no picture was found in this webp');
  const header = new Uint8Array(12);
  header.set(encodeUtf8('RIFF'), 0);
  w32le(header, 4, 4 + body.length);
  header.set(encodeUtf8('WEBP'), 8);
  return concat([header, body]);
}

/** Walk GIF sub-blocks starting at pos, returning { bytes, next }. */
function readGifSubBlocks(b, pos) {
  const parts = [];
  while (pos < b.length) {
    const size = b[pos++];
    if (size === 0) return { data: concat(parts), next: pos };
    if (pos + size > b.length) throw new Error('gif block is cut short');
    parts.push(b.subarray(pos, pos + size));
    pos += size;
  }
  throw new Error('gif block terminator missing');
}

// Loop counts and the color profile. Editors store IPTC, Photoshop data and more in blocks of their own.
const GIF_KEEP_APPS = new Set(['NETSCAPE2.0', 'ANIMEXTS1.0', 'ICCRGBG1012']);

/** Inspect GIF comments and XMP Application Extensions. */
async function readGif(bytes, exifr) {
  const meta = newMeta();
  const comments = [];
  const others = new Set();
  const errors = [];
  if (bytes.length < 13) return { meta, errors: ['gif header is cut short'] };
  const packed = bytes[10];
  let pos = 13 + ((packed & 0x80) ? 3 * (1 << ((packed & 0x07) + 1)) : 0);

  while (pos < bytes.length) {
    const intro = bytes[pos++];
    if (intro === 0x3b) { // Trailer
      if (bytes.subarray(pos).some(b => b !== 0)) meta.TrailingData = `${bytes.length - pos} bytes after the picture`;
      break;
    }
    if (intro === 0x2c) { // Image Descriptor
      if (pos + 9 > bytes.length) break;
      const lct = bytes[pos + 8];
      pos += 9 + ((lct & 0x80) ? 3 * (1 << ((lct & 0x07) + 1)) : 0) + 1; // +1 LZW min code size
      pos = readGifSubBlocks(bytes, pos).next;
    } else if (intro === 0x21) { // Extension
      if (pos >= bytes.length) break;
      const label = bytes[pos++];
      if (label === 0xfe) { // Comment Extension
        const { data, next } = readGifSubBlocks(bytes, pos);
        const text = utf8(data).replace(/\0/g, '').trim();
        if (text) comments.push(text);
        pos = next;
      } else if (label === 0xff) { // Application Extension
        if (pos + 1 > bytes.length) break;
        const appLen = bytes[pos++];
        const appId = ascii(bytes, pos, pos + appLen);
        pos += appLen;
        if (appId === 'XMP DataXMP') {
          // XMP in GIF ends with the 258-byte magic trailer (0x01, 0xff..0x01, 0x00, 0x00).
          const text = latin1(bytes, pos);
          const endTag = text.indexOf('</x:xmpmeta>');
          if (endTag >= 0) {
            const xmpBytes = bytes.subarray(pos, pos + endTag + 12);
            copyMeta(meta, await readXmp(xmpBytes, exifr));
            const trailerEnd = text.indexOf('\x01\x00\x00', endTag);
            pos = trailerEnd >= 0 ? pos + trailerEnd + 3 : bytes.length;
          } else {
            pos = readGifSubBlocks(bytes, pos).next;
          }
        } else {
          if (!GIF_KEEP_APPS.has(appId)) others.add(appId.replace(/[^\x20-\x7e]/g, '?'));
          pos = readGifSubBlocks(bytes, pos).next;
        }
      } else {
        pos = readGifSubBlocks(bytes, pos).next;
      }
    } else {
      errors.push('unexpected gif block');
      break;
    }
  }
  if (comments.length) meta.Comment = comments.join(' | ');
  if (others.size) meta.ApplicationData = [...others].join(', ');
  return { meta, errors };
}

/** Losslessly strip GIF comments and XMP extensions while keeping frames & animation. */
export function stripGifLossless(bytes) {
  if (bytes.length < 13) throw new Error('not a valid gif');
  const packed = bytes[10];
  let pos = 13 + ((packed & 0x80) ? 3 * (1 << ((packed & 0x07) + 1)) : 0);
  const out = [bytes.subarray(0, pos)];

  while (pos < bytes.length) {
    const start = pos;
    const intro = bytes[pos++];
    if (intro === 0x3b) { out.push(Uint8Array.from([0x3b])); break; }
    if (intro === 0x2c) {
      if (pos + 9 > bytes.length) throw new Error('gif image descriptor is cut short');
      const lct = bytes[pos + 8];
      pos += 9 + ((lct & 0x80) ? 3 * (1 << ((lct & 0x07) + 1)) : 0) + 1;
      pos = readGifSubBlocks(bytes, pos).next;
      out.push(bytes.subarray(start, pos));
    } else if (intro === 0x21) {
      if (pos >= bytes.length) throw new Error('gif extension is cut short');
      const label = bytes[pos++];
      if (label === 0xfe) {
        pos = readGifSubBlocks(bytes, pos).next; // drop Comment Extension
      } else if (label === 0xff) {
        const appLen = bytes[pos++];
        const appId = ascii(bytes, pos, pos + appLen);
        pos += appLen;
        if (appId === 'XMP DataXMP') {
          const text = latin1(bytes, pos);
          const endTag = text.indexOf('</x:xmpmeta>');
          const trailerEnd = endTag >= 0 ? text.indexOf('\x01\x00\x00', endTag) : -1;
          pos = trailerEnd >= 0 ? pos + trailerEnd + 3 : readGifSubBlocks(bytes, pos).next;
        } else {
          pos = readGifSubBlocks(bytes, pos).next;
          if (GIF_KEEP_APPS.has(appId)) out.push(bytes.subarray(start, pos));
        }
      } else {
        pos = readGifSubBlocks(bytes, pos).next;
        out.push(bytes.subarray(start, pos));
      }
    } else {
      throw new Error('unexpected gif block');
    }
  }
  return concat(out);
}

/** Remove <?xpacket ...?> processing instructions linearly. */
function stripXpacketPi(text) {
  const lower = text.toLowerCase();
  if (!lower.includes('<?xpacket')) return text;
  const parts = [];
  let pos = 0;
  while (pos < text.length) {
    const start = lower.indexOf('<?xpacket', pos);
    if (start < 0) { parts.push(text.slice(pos)); break; }
    parts.push(text.slice(pos, start));
    const end = lower.indexOf('?>', start + 9);
    if (end < 0) break;
    pos = end + 2;
  }
  return parts.join('');
}

// Inkscape writes line breaks in the data as &#10;, and some tools percent-encode it.
const DATA_IMAGE = /data:image\/[\w.+-]+(?:\s*;\s*[\w-]+=[^;,"'\s]*)*\s*;\s*base64\s*,((?:[A-Za-z0-9+/=\s]|&#x?[0-9a-f]+;|%[0-9a-f]{2})+)/gi;

const fromBase64 = text => Uint8Array.from(atob(decodeXmlEntities(text)
  .replace(/%([0-9a-f]{2})/gi, (_, hex) => String.fromCharCode(parseInt(hex, 16)))
  .replace(/\s+/g, '')), c => c.charCodeAt(0));

function toBase64(bytes) {
  let bin = '';
  for (let i = 0; i < bytes.length; i += 0x8000) bin += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  return btoa(bin);
}

const STRIP_INSIDE_SVG = {
  'image/jpeg': bytes => stripJpegLossless(bytes, JPEG_KEEP_ORIENTATION),
  'image/png': stripPngLossless,
  'image/webp': stripWebpLossless,
  'image/gif': stripGifLossless,
  'image/svg+xml': bytes => stripSvgLossless(bytes),
};

/** Clean every picture stored inside the SVG as a data: URL. Throws rather than keep one that cannot be read. */
function stripDataImages(text) {
  return text.replace(DATA_IMAGE, (url, data) => {
    const bytes = fromBase64(data);
    const type = detectType(bytes);
    if (!type) return url; // bitmaps and icons, which have no place for metadata
    if (!Object.hasOwn(STRIP_INSIDE_SVG, type)) throw new Error(`the svg holds a ${type.split('/')[1]} picture that cannot be cleaned here`);
    return `data:${type};base64,${toBase64(STRIP_INSIDE_SVG[type](bytes))}`;
  });
}

/** Tags of the pictures stored inside an SVG, first picture first. */
async function readDataImages(text, exifr) {
  const meta = newMeta();
  const errors = [];
  for (const [, data] of text.matchAll(DATA_IMAGE)) {
    try {
      const bytes = fromBase64(data);
      const type = detectType(bytes);
      if (!type) continue;
      if (!type.startsWith('image/')) throw new Error('not a picture');
      const found = await readImageMeta(bytes, type, exifr);
      if (found.failed) errors.push('embedded picture');
      for (const key of Object.keys(found.meta)) {
        if (key !== 'Orientation' && !Object.hasOwn(meta, key)) copyMeta(meta, { [key]: found.meta[key] });
      }
    } catch (err) {
      errors.push(err);
    }
  }
  return { meta, errors };
}

/** Inspect SVG metadata, namespaced RDF/XMP, xpacket PIs, XML comments, and leaky editor attributes. */
function readSvg(bytes) {
  const text = utf8(bytes);
  const meta = newMeta();

  // Extract metadata, xmpmeta, and RDF blocks (with or without namespace prefixes) in linear O(N) time.
  const metaBlocks = extractXmlBlocks(text, (_full, local) => local === 'metadata' || local === 'xmpmeta' || local === 'rdf');
  for (const block of metaBlocks) {
    copyMeta(meta, parseXmpXml(block.inner));
  }

  if (text.toLowerCase().includes('<?xpacket') && !Object.keys(meta).length) {
    meta.XMPPacket = 'present';
  }

  const titles = extractXmlBlocks(text, (_full, local) => local === 'title');
  if (titles.length) {
    const v = stripXmlTags(titles[0].inner);
    if (v) meta.Title = v;
  }
  const descs = extractXmlBlocks(text, (_full, local) => local === 'desc');
  if (descs.length) {
    const v = stripXmlTags(descs[0].inner);
    if (v) meta.Description = v;
  }

  const comments = extractXmlComments(text);
  if (comments.length) meta.Comment = comments.join(' | ');

  const names = { 'inkscape:export-filename': 'ExportFilename', 'sodipodi:docname': 'DocName', 'inkscape:version': 'Software', 'data-name': 'DocumentName' };
  const paths = new Set();
  mapXmlTags(text, (_tag, attr, raw) => {
    const value = decodeXmlEntities(raw).trim();
    if (isLocalLink(attr, value)) paths.add(value);
    else if (value && Object.hasOwn(names, attr) && !Object.hasOwn(meta, names[attr])) meta[names[attr]] = value;
  });
  if (paths.size) meta.SavedPath = [...paths].join(', ');
  const ai = illustratorPrefix(text);
  if (ai && new RegExp(`<${ai}:\\w`, 'i').test(text)) meta.IllustratorData = 'present';
  return { meta, errors: [] };
}

// A link to a file on the author's own disk, with the folders it sits in.
const LOCAL_LINK = /^(?:file:|[a-z]:[\\/]|\\\\)/i;
const isLocalLink = (attr, value) => (attr === 'href' || attr === 'xlink:href') && LOCAL_LINK.test(value);

// What drawing programs add to a tag for themselves.
const EDITOR_ATTR = /^(?:(?:inkscape|sodipodi|sketch):|data-name$)/;

/** The prefix of Illustrator's private elements, which can hold the whole original drawing. */
const illustratorPrefix = text => text.match(/xmlns:([\w-]+)\s*=\s*["'](?:&ns_ai;|https?:\/\/ns\.adobe\.com\/AdobeIllustrator\/[^"']*)["']/i)?.[1].toLowerCase();

/** Strip SVG metadata blocks (including namespaced & top-level XMP/RDF), xpacket PIs, comments, and editor attributes. */
export function stripSvgLossless(bytes) {
  let text = utf8(bytes);
  text = stripXmlComments(text);
  text = stripXpacketPi(text);
  const ai = illustratorPrefix(text);
  text = stripXmlBlocks(text, (full, local) => (
    (ai && full.startsWith(`${ai}:`)) ||
    local === 'metadata' || local === 'xmpmeta' || local === 'rdf' ||
    local === 'desc' || local === 'title' || full === 'sodipodi:namedview'
  ));
  text = mapXmlTags(text, (_tag, attr, value) => {
    if (EDITOR_ATTR.test(attr)) return null;
    return isLocalLink(attr, value) ? value.split(/[\\/]/).pop() : undefined;
  });
  const clean = encodeUtf8(stripDataImages(text));
  // A broken file can hide a block from the steps above. Never call that clean.
  if (Object.keys(readSvg(clean).meta).length) throw new Error('this svg is damaged, so its metadata could not be removed');
  return clean;
}

/** Inspect metadata for any supported image format. */
export async function readImageMeta(bytes, type, exifr) {
  const meta = newMeta();
  const errs = [];
  let failed = false;
  try {
    if (type === 'image/webp') {
      const res = await readWebp(bytes, exifr);
      copyMeta(meta, res.meta);
      errs.push(...res.errors);
    } else if (type === 'image/gif') {
      const res = await readGif(bytes, exifr);
      copyMeta(meta, res.meta);
      errs.push(...res.errors);
    } else if (type === 'image/svg+xml') {
      const inside = await readDataImages(utf8(bytes), exifr);
      copyMeta(meta, inside.meta);
      errs.push(...inside.errors);
      copyMeta(meta, readSvg(bytes).meta);
    } else if (type === 'image/png') {
      if (exifr?.parse) {
        const fromExifr = await exifr.parse(bytes, EXIFR_OPTIONS) || {};
        if (Array.isArray(fromExifr.errors)) errs.push(...fromExifr.errors);
        const { errors: _bad, ...tags } = fromExifr;
        copyMeta(meta, tags);
      }
      const fromChunks = await readPngChunks(bytes, exifr);
      copyMeta(meta, fromChunks.meta);
      errs.push(...fromChunks.errors);
    } else {
      if (exifr?.parse) {
        const fromExifr = await exifr.parse(bytes, EXIFR_OPTIONS) || {};
        if (Array.isArray(fromExifr.errors)) errs.push(...fromExifr.errors);
        const { errors: _bad, ...tags } = fromExifr;
        copyMeta(meta, tags);
      }
      if (type === 'image/jpeg') {
        const extra = readJpegExtra(bytes);
        copyMeta(meta, extra.meta);
        errs.push(...extra.errors);
      }
      // exifr skips the XMP packet in HEIC and AVIF containers.
      if (type === 'image/heic' || type === 'image/avif') {
        const text = latin1(bytes);
        const from = text.indexOf('<x:xmpmeta');
        const to = text.indexOf('</x:xmpmeta>', from);
        if (from >= 0 && to >= 0) copyMeta(meta, await readXmp(bytes.subarray(from, to + 12), exifr));
      }
    }
  } catch {
    failed = true;
  }

  if (errs.length) failed = true;
  if (meta.userComment instanceof Uint8Array) meta.userComment = decodeUserComment(meta.userComment);
  return { meta, failed, encrypted: false, warnings: [] };
}

/** Redraw through canvas in browser (for HEIC/AVIF/TIFF and rotated JPEGs). */
async function stripCanvas(file, type) {
  if (typeof createImageBitmap !== 'function' || typeof document === 'undefined') {
    throw new Error(`stripping ${type.slice(6)} requires a browser with image decoding support`);
  }
  let bitmap;
  try {
    bitmap = await createImageBitmap(file);
  } catch {
    throw new Error(`this browser cannot decode ${type.slice(6)} files, so it cannot strip this one`);
  }
  try {
    const canvas = document.createElement('canvas');
    canvas.width = bitmap.width;
    canvas.height = bitmap.height;
    const context = canvas.getContext('2d');
    if (!context) throw new Error('canvas is not available');
    context.drawImage(bitmap, 0, 0);
    const encode = mime => new Promise(resolve => canvas.toBlob(resolve, mime, 0.92));
    const wanted = type === 'image/png' || type === 'image/webp' ? type : 'image/jpeg';
    let blob = await encode(wanted);
    if (blob?.type !== wanted) blob = await encode('image/jpeg');
    if (!blob) throw new Error('the image could not be re-encoded. it may be too large');
    return { bytes: new Uint8Array(await blob.arrayBuffer()), type: blob.type };
  } finally {
    bitmap.close();
  }
}

function needsRotationBake(meta) {
  const o = meta?.Orientation;
  if (o === undefined || o === null || o === 1 || o === 'Horizontal (normal)') return false;
  return true;
}

/** Strip metadata from any supported image format (lossless whenever possible). */
export async function stripImageFile(bytes, type, { file, meta } = {}) {
  if (type === 'image/png') return { bytes: stripPngLossless(bytes), type, note: 'lossless' };
  if (type === 'image/webp') return { bytes: stripWebpLossless(bytes), type, note: 'lossless' };
  if (type === 'image/gif') return { bytes: stripGifLossless(bytes), type, note: 'lossless' };
  if (type === 'image/svg+xml') return { bytes: stripSvgLossless(bytes), type, note: 'lossless' };
  if (type === 'image/jpeg') {
    if (needsRotationBake(meta) && typeof createImageBitmap === 'function' && file) {
      const res = await stripCanvas(file, type);
      return { ...res, note: 're-encoded to keep orientation' };
    }
    return { bytes: stripJpegLossless(bytes), type, note: 'lossless' };
  }
  const source = file || new Blob([bytes], { type });
  const res = await stripCanvas(source, type);
  return { ...res, note: 're-encoded' };
}
