// Pure-JS audio & video metadata inspector and lossless stripper: MP3, FLAC, WAV, AVI, OGG, MP4/MOV/M4A.
import {
  appendMeta, ascii, concat, copyMeta, encodeUtf8, indexOfBytes, latin1, newMeta, oggCrc32,
  parseIso6709, parseXmpXml, u16be, u32be, u32le, u64be, utf8, w32le,
} from './util.js';

// ── MP3 (ID3v2, ID3v1, APEv2) ───────────────────────────────────────────────

const ID3_FRAMES = {
  TIT2: 'Title', TT2: 'Title',
  TPE1: 'Artist', TP1: 'Artist',
  TPE2: 'AlbumArtist', TP2: 'AlbumArtist',
  TALB: 'Album', TAL: 'Album',
  TCOM: 'Composer', TCM: 'Composer',
  TYER: 'Year', TYE: 'Year',
  TDRC: 'CreationDate', TDRL: 'ReleaseDate',
  TCON: 'Genre', TCO: 'Genre',
  TSSE: 'Encoder', TSS: 'Encoder',
  TENC: 'EncodedBy', TEN: 'EncodedBy',
  TCOP: 'Copyright', TCR: 'Copyright',
  TPUB: 'Publisher', TPB: 'Publisher',
  WOAR: 'ArtistURL', WCOM: 'URL',
};

const syncsafe = (b, o) => ((b[o] & 0x7f) << 21) | ((b[o + 1] & 0x7f) << 14) | ((b[o + 2] & 0x7f) << 7) | (b[o + 3] & 0x7f);

function decodeId3Text(encoding, payload) {
  if (!payload.length) return '';
  if (encoding === 0) return latin1(payload).replace(/\0+$/g, '').trim();
  if (encoding === 3) return utf8(payload).replace(/\0+$/g, '').trim();
  if (encoding === 2) return new TextDecoder('utf-16be').decode(payload).replace(/\0+$/g, '').trim();
  if (encoding === 1) {
    if (payload.length >= 2 && payload[0] === 0xfe && payload[1] === 0xff) {
      return new TextDecoder('utf-16be').decode(payload.subarray(2)).replace(/\0+$/g, '').trim();
    }
    if (payload.length >= 2 && payload[0] === 0xff && payload[1] === 0xfe) {
      return new TextDecoder('utf-16le').decode(payload.subarray(2)).replace(/\0+$/g, '').trim();
    }
    return new TextDecoder('utf-16le').decode(payload).replace(/\0+$/g, '').trim();
  }
  return utf8(payload).replace(/\0+$/g, '').trim();
}

function splitId3Null(encoding, buf) {
  if (encoding === 1 || encoding === 2) {
    for (let i = 0; i + 1 < buf.length; i += 2) {
      if (buf[i] === 0 && buf[i + 1] === 0) return [buf.subarray(0, i), buf.subarray(i + 2)];
    }
    return [buf, new Uint8Array(0)];
  }
  const idx = buf.indexOf(0);
  return idx >= 0 ? [buf.subarray(0, idx), buf.subarray(idx + 1)] : [buf, new Uint8Array(0)];
}

/** Whether a frame, padding or the end of the tag starts here. */
const frameAt = (b, at, end) => at === end || (at < end && (b[at] === 0 || /^[A-Z0-9]{4}$/.test(ascii(b, at, at + 4))));

/** Reads one tag into meta and returns where it ends. problems grows when part of it could not be read. */
function readId3v2At(bytes, offset, meta, problems = []) {
  if (offset + 10 > bytes.length || ascii(bytes, offset, offset + 3) !== 'ID3') return offset;
  const ver = bytes[offset + 3];
  const flags = bytes[offset + 5];
  const tagSize = syncsafe(bytes, offset + 6);
  const tagEnd = Math.min(bytes.length, offset + 10 + tagSize);
  let pos = offset + 10;

  if (flags & 0x40) { // Extended header
    if (pos + 4 <= tagEnd) {
      const extLen = ver === 4 ? syncsafe(bytes, pos) : u32be(bytes, pos);
      pos += ver === 4 ? extLen : 4 + extLen;
    }
  }

  let picCount = 0;
  const others = new Set(); // frames that are not shown, such as POPM, which can hold an email address
  while (pos < tagEnd) {
    if (bytes[pos] === 0) break; // Padding
    let id, size, headerLen;
    if (ver === 2) {
      if (pos + 6 > tagEnd) break;
      id = ascii(bytes, pos, pos + 3);
      size = (bytes[pos + 3] << 16) | (bytes[pos + 4] << 8) | bytes[pos + 5];
      headerLen = 6;
    } else {
      if (pos + 10 > tagEnd) break;
      id = ascii(bytes, pos, pos + 4);
      size = u32be(bytes, pos + 4);
      headerLen = 10;
      // Some programs write 2.4 sizes the 2.3 way, so take the reading that lands on another frame.
      if (ver === 4 && (size > 0x7f7f7f7f || frameAt(bytes, pos + 10 + syncsafe(bytes, pos + 4), tagEnd) || !frameAt(bytes, pos + 10 + size, tagEnd))) {
        size = syncsafe(bytes, pos + 4);
      }
    }
    if (!/^[A-Z0-9]{3,4}$/.test(id) || pos + headerLen + size > tagEnd) { problems.push('damaged tag'); break; }
    const body = bytes.subarray(pos + headerLen, pos + headerLen + size);
    pos += headerLen + size;

    if (id === 'APIC' || id === 'PIC') {
      picCount++;
      continue;
    }
    if (id === 'COMM' || id === 'COM') {
      if (body.length > 4) {
        const enc = body[0];
        const [, valBytes] = splitId3Null(enc, body.subarray(4));
        const val = decodeId3Text(enc, valBytes);
        if (val) meta.Comment = meta.Comment ? `${meta.Comment} | ${val}` : val;
      }
      continue;
    }
    if (id === 'TXXX' || id === 'TXX') {
      if (body.length > 1) {
        const enc = body[0];
        const [descB, valB] = splitId3Null(enc, body.subarray(1));
        const key = decodeId3Text(enc, descB) || 'UserText';
        const val = decodeId3Text(enc, valB);
        if (val) meta[key] = val;
      }
      continue;
    }
    if (ID3_FRAMES[id]) {
      const val = id.startsWith('W') ? latin1(body).replace(/\0+$/g, '').trim() : decodeId3Text(body[0], body.subarray(1));
      if (val) meta[ID3_FRAMES[id]] = val;
    } else if (id.startsWith('T') && body.length > 1) {
      const val = decodeId3Text(body[0], body.subarray(1));
      if (val) meta[id] = val;
    } else if (id === 'PRIV' && latin1(body, 0, 4) === 'XMP\0') {
      copyMeta(meta, parseXmpXml(utf8(body, 4)));
    } else if (size) {
      others.add(id);
    }
  }
  if (others.size) appendMeta(meta, 'OtherTags', [...others].join(', '));
  if (picCount) meta.CoverArt = `${picCount} embedded image${picCount > 1 ? 's' : ''}`;
  return tagEnd + ((flags & 0x10) ? 10 : 0);
}

/** Where the ID3v2 tags at the front end. */
function skipId3v2(bytes) {
  let at = 0;
  while (at + 10 <= bytes.length && ascii(bytes, at, at + 3) === 'ID3') {
    at += 10 + syncsafe(bytes, at + 6) + ((bytes[at + 5] & 0x10) ? 10 : 0);
    if (at > bytes.length) throw new Error('the id3 tag is cut short');
  }
  return at;
}

/** The tags after the sound, last one first, as { kind, start, end }. They can be stacked in any order. */
function trailingTags(bytes, from) {
  const tags = [];
  let end = bytes.length;
  const has = (text, before) => end - before >= from && ascii(bytes, end - before, end - before + text.length) === text;
  for (;;) {
    let kind = '';
    let size = 0;
    if (has('TAG', 128)) {
      [kind, size] = ['id3v1', 128];
      if (has('TAG+', 355)) size = 355;
    } else if (has('APETAGEX', 32)) {
      kind = 'ape';
      size = u32le(bytes, end - 20) + ((u32le(bytes, end - 12) & 0x80000000) ? 32 : 0);
    } else if (has('LYRICS200', 9)) {
      kind = 'lyrics';
      size = Number(ascii(bytes, end - 15, end - 9)) + 15;
      if (ascii(bytes, end - size, end - size + 11) !== 'LYRICSBEGIN') size = 0;
    } else if (has('LYRICSEND', 9)) {
      kind = 'lyrics';
      const start = latin1(bytes, Math.max(from, end - 5120), end).lastIndexOf('LYRICSBEGIN');
      if (start >= 0) size = Math.min(end - from, 5120) - start;
    } else if (has('3DI', 10)) {
      kind = 'id3v2';
      size = syncsafe(bytes, end - 4) + 20;
    }
    if (!(size > 0) || end - size < from) {
      if (kind) throw new Error('a tag at the end is damaged');
      return tags;
    }
    tags.push({ kind, start: end - size, end });
    end -= size;
  }
}

function readApeTag(bytes, { start, end }, meta) {
  let at = end - u32le(bytes, end - 20);
  for (let n = u32le(bytes, end - 16); n > 0 && at + 8 < end - 32; n--) {
    const size = u32le(bytes, at);
    const text = (u32le(bytes, at + 4) & 6) === 0;
    const nul = bytes.indexOf(0, at + 8);
    if (nul < 0 || at < start || nul + 1 + size > end - 32) throw new Error('the ape tag is damaged');
    const key = ascii(bytes, at + 8, nul);
    if (key && size && !Object.hasOwn(meta, key)) meta[key] = text ? utf8(bytes, nul + 1, nul + 1 + size).replace(/\0/g, ', ').trim() : `${size} bytes`;
    at = nul + 1 + size;
  }
}

function readMp3Meta(bytes) {
  const meta = newMeta();
  const problems = [];
  let pos = 0;
  while (pos + 10 <= bytes.length && ascii(bytes, pos, pos + 3) === 'ID3') {
    const next = readId3v2At(bytes, pos, meta, problems);
    if (next <= pos) break;
    pos = next;
  }
  try {
    for (const tag of trailingTags(bytes, skipId3v2(bytes))) {
      if (tag.kind === 'ape') readApeTag(bytes, tag, meta);
      else if (tag.kind === 'lyrics') meta.Lyrics = 'present';
      else if (tag.kind === 'id3v2') readId3v2At(bytes, tag.start, meta, problems);
      else {
        const b = bytes.subarray(tag.end - 128, tag.end);
        const str = (s, e) => latin1(b, s, e).replace(/\0+$/g, '').trim();
        if (!meta.Title && str(3, 33)) meta.Title = str(3, 33);
        if (!meta.Artist && str(33, 63)) meta.Artist = str(33, 63);
        if (!meta.Album && str(63, 93)) meta.Album = str(63, 93);
        if (!meta.Year && str(93, 97)) meta.Year = str(93, 97);
        const cmt = str(97, b[125] === 0 ? 125 : 127);
        if (!meta.Comment && cmt) meta.Comment = cmt;
      }
    }
  } catch (err) {
    problems.push(err);
  }
  return { meta, failed: problems.length > 0, encrypted: false, warnings: [] };
}

export function stripMp3Lossless(bytes) {
  const start = skipId3v2(bytes);
  const end = trailingTags(bytes, start).at(-1)?.start ?? bytes.length;
  if (end - start < 4) throw new Error('no sound was found in this mp3');
  return { bytes: bytes.slice(start, end), type: 'audio/mpeg', note: 'lossless' };
}

// ── FLAC & OGG Vorbis Comments ──────────────────────────────────────────────

const VORBIS_KEY_MAP = {
  title: 'Title', artist: 'Artist', albumartist: 'AlbumArtist', album: 'Album',
  date: 'CreationDate', year: 'Year', comment: 'Comment', description: 'Description',
  composer: 'Composer', copyright: 'Copyright', encoder: 'Encoder', encoded_by: 'EncodedBy',
  organization: 'Publisher', location: 'Location', contact: 'Author', genre: 'Genre',
};

function parseVorbisComment(buf, offset, meta) {
  if (offset + 4 > buf.length) return;
  const vendorLen = u32le(buf, offset);
  let pos = offset + 4;
  if (pos + vendorLen + 4 > buf.length) return;
  const vendor = utf8(buf, pos, pos + vendorLen).trim();
  if (vendor) meta.Encoder = vendor;
  pos += vendorLen;
  const count = u32le(buf, pos);
  pos += 4;
  for (let i = 0; i < count && pos + 4 <= buf.length; i++) {
    const len = u32le(buf, pos);
    pos += 4;
    if (pos + len > buf.length) break;
    const entry = utf8(buf, pos, pos + len);
    pos += len;
    const eq = entry.indexOf('=');
    if (eq > 0) {
      const rawKey = entry.slice(0, eq).trim();
      const val = entry.slice(eq + 1).trim();
      if (!val) continue;
      const lower = rawKey.toLowerCase();
      const key = Object.hasOwn(VORBIS_KEY_MAP, lower) ? VORBIS_KEY_MAP[lower] : rawKey;
      appendMeta(meta, key, val, ', ');
    }
  }
}

function readFlacMeta(bytes) {
  // Some programs put ID3 tags around a FLAC file.
  const { meta, failed } = readMp3Meta(bytes);
  if (failed) return { meta, failed, encrypted: false, warnings: [] };
  let picCount = 0;
  let pos = skipId3v2(bytes) + 4;
  while (pos + 4 <= bytes.length) {
    const hdr = bytes[pos];
    const last = (hdr & 0x80) !== 0;
    const kind = hdr & 0x7f;
    const len = (bytes[pos + 1] << 16) | (bytes[pos + 2] << 8) | bytes[pos + 3];
    pos += 4;
    if (pos + len > bytes.length) return { meta, failed: true, encrypted: false, warnings: [] };
    if (kind === 4) parseVorbisComment(bytes.subarray(pos, pos + len), 0, meta);
    else if (kind === 6) picCount++;
    pos += len;
    if (last) break;
  }
  if (picCount) meta.CoverArt = `${picCount} embedded image${picCount > 1 ? 's' : ''}`;
  return { meta, failed: false, encrypted: false, warnings: [] };
}

export function stripFlacLossless(source) {
  const start = skipId3v2(source);
  const bytes = source.subarray(start, trailingTags(source, start).at(-1)?.start ?? source.length);
  if (ascii(bytes, 0, 4) !== 'fLaC') throw new Error('not a valid flac file');
  const keptBlocks = [];
  let pos = 4;
  let audioStart = 0;
  while (pos + 4 <= bytes.length) {
    const hdr = bytes[pos];
    const last = (hdr & 0x80) !== 0;
    const kind = hdr & 0x7f;
    const len = (bytes[pos + 1] << 16) | (bytes[pos + 2] << 8) | bytes[pos + 3];
    const end = pos + 4 + len;
    if (end > bytes.length) throw new Error('flac metadata block is cut short');
    // Keep only STREAMINFO (0) and SEEKTABLE (3); drop VORBIS_COMMENT (4), PICTURE (6), APPLICATION (2), etc.
    if (kind === 0 || kind === 3) keptBlocks.push(bytes.slice(pos, end));
    pos = end;
    if (last) { audioStart = pos; break; }
  }
  if (!keptBlocks.length || !audioStart) throw new Error('flac is missing STREAMINFO');
  for (let i = 0; i < keptBlocks.length; i++) {
    keptBlocks[i][0] = (keptBlocks[i][0] & 0x7f) | (i === keptBlocks.length - 1 ? 0x80 : 0);
  }
  return { bytes: concat([encodeUtf8('fLaC'), ...keptBlocks, bytes.subarray(audioStart)]), type: 'audio/flac', note: 'lossless' };
}

// ── OGG (Vorbis / Opus) ─────────────────────────────────────────────────────

function parseOggPages(bytes) {
  const pages = [];
  let pos = 0;
  while (pos + 27 <= bytes.length && ascii(bytes, pos, pos + 4) === 'OggS') {
    const headerType = bytes[pos + 5];
    const serial = u32le(bytes, pos + 14);
    const seq = u32le(bytes, pos + 18);
    const segCount = bytes[pos + 26];
    if (pos + 27 + segCount > bytes.length) break;
    let bodyLen = 0;
    for (let i = 0; i < segCount; i++) bodyLen += bytes[pos + 27 + i];
    const dataStart = pos + 27 + segCount;
    const end = dataStart + bodyLen;
    if (end > bytes.length) break;
    pages.push({ start: pos, end, headerType, serial, seq, segCount, dataStart, bodyLen });
    pos = end;
  }
  pages.damaged = pos < bytes.length;
  return pages;
}

/** Walk Ogg lacing tables for `serial` starting at `startIdx`, reassembling at least `targetCount` packets. */
function collectOggPackets(bytes, pages, serial, startIdx, targetCount) {
  const packets = [];
  let curParts = [];
  let lastIdx = -1;
  for (let i = startIdx; i < pages.length; i++) {
    const pg = pages[i];
    if (pg.serial !== serial) continue;
    let dataPos = pg.dataStart;
    for (let s = 0; s < pg.segCount; s++) {
      const lace = bytes[pg.start + 27 + s];
      if (lace > 0) {
        curParts.push(bytes.subarray(dataPos, dataPos + lace));
        dataPos += lace;
      }
      if (lace < 255) {
        packets.push(concat(curParts));
        curParts = [];
      }
    }
    lastIdx = i;
    if (packets.length >= targetCount && curParts.length === 0) break;
  }
  return { packets, lastIdx, complete: curParts.length === 0 };
}

/** Page numbers where a stream begins. A file can hold several, side by side or one after another. */
const oggStreams = pages => pages.flatMap((pg, i) => (pg.headerType & 0x02 ? [i] : []));

function readOggMeta(bytes) {
  const meta = newMeta();
  const pages = parseOggPages(bytes);
  const starts = oggStreams(pages);
  let failed = pages.damaged || !starts.length;
  for (const at of starts) {
    const [pkt] = collectOggPackets(bytes, pages, pages[at].serial, at + 1, 1).packets;
    const found = newMeta();
    if (pkt && ascii(pkt, 0, 8) === 'OpusTags') parseVorbisComment(pkt, 8, found);
    else if (pkt && pkt[0] === 3 && ascii(pkt, 1, 7) === 'vorbis') parseVorbisComment(pkt, 7, found);
    else failed = true; // another codec, whose tags are not read here
    for (const key of Object.keys(found)) appendMeta(meta, key, found[key], ' | ');
  }
  return { meta, failed, encrypted: false, warnings: [] };
}

/** Pack one or more header packets into valid Ogg page(s) (granule=0 on completing pages, -1 on spans). */
function buildOggHeaderPages(templateHeader, startSeq, packets) {
  const items = [];
  for (const pkt of packets) {
    let off = 0;
    while (pkt.length - off >= 255) {
      items.push({ lace: 255, data: pkt.subarray(off, off + 255), continued: off > 0 });
      off += 255;
    }
    items.push({ lace: pkt.length - off, data: pkt.subarray(off), continued: off > 0 });
  }

  const out = [];
  let seq = startSeq;
  for (let i = 0; i < items.length;) {
    const chunk = items.slice(i, i + 255);
    i += chunk.length;
    const bodyLen = chunk.reduce((n, x) => n + x.data.length, 0);
    const page = new Uint8Array(27 + chunk.length + bodyLen);
    page.set(templateHeader.subarray(0, 26), 0);
    page[5] = chunk[0].continued ? 0x01 : 0x00;
    const completesPacket = chunk.some(x => x.lace < 255);
    page.fill(completesPacket ? 0x00 : 0xff, 6, 14);
    w32le(page, 18, seq++);
    w32le(page, 22, 0);
    page[26] = chunk.length;
    let at = 27 + chunk.length;
    for (let k = 0; k < chunk.length; k++) {
      page[27 + k] = chunk[k].lace;
      page.set(chunk[k].data, at);
      at += chunk[k].data.length;
    }
    w32le(page, 22, oggCrc32(page));
    out.push(page);
  }
  return { pages: out, nextSeq: seq };
}

export function stripOggLossless(bytes) {
  const pages = parseOggPages(bytes);
  if (pages.length < 2) throw new Error('invalid ogg stream');
  if (pages.damaged) throw new Error('this ogg file is damaged or cut short');
  // Each stream has tags of its own, and only the first one's would be removed.
  if (oggStreams(pages).length !== 1) throw new Error('ogg files with more than one stream are not supported');
  const firstSerial = pages[0].serial;
  const firstHdrIdx = pages.findIndex((pg, idx) => idx > 0 && pg.serial === firstSerial);
  if (firstHdrIdx < 0) throw new Error('invalid ogg stream');
  const p1 = pages[firstHdrIdx];
  const pktHead = bytes.subarray(p1.dataStart, p1.end);

  let emptyPayload = null;
  let targetHeaderPackets = 1;
  if (pktHead.length >= 8 && ascii(pktHead, 0, 8) === 'OpusTags') {
    // OpusTags + 0-length vendor + 0 comments
    emptyPayload = concat([encodeUtf8('OpusTags'), new Uint8Array(8)]);
    targetHeaderPackets = 1;
  } else if (pktHead.length >= 7 && pktHead[0] === 3 && ascii(pktHead, 1, 7) === 'vorbis') {
    // \x03vorbis + 0-length vendor + 0 comments + framing bit 0x01; preserve packet 2 (\x05vorbis setup)
    emptyPayload = concat([Uint8Array.from([3]), encodeUtf8('vorbis'), new Uint8Array(8), Uint8Array.from([1])]);
    targetHeaderPackets = 2;
  } else {
    throw new Error('unsupported ogg codec; only vorbis and opus are supported');
  }

  const { packets, lastIdx, complete } = collectOggPackets(bytes, pages, firstSerial, firstHdrIdx, targetHeaderPackets);
  if (!complete || packets.length < targetHeaderPackets || lastIdx < firstHdrIdx) {
    throw new Error('ogg header packets are incomplete');
  }

  const replacementPackets = [emptyPayload, ...packets.slice(1)];
  const built = buildOggHeaderPages(bytes.subarray(p1.start, p1.start + 27), p1.seq, replacementPackets);

  const out = [bytes.subarray(pages[0].start, pages[0].end)];
  // Preserve any interleaved non-primary-serial pages that appeared between BOS and lastIdx.
  for (let i = 1; i <= lastIdx; i++) {
    if (pages[i].serial !== firstSerial) out.push(bytes.subarray(pages[i].start, pages[i].end));
  }
  out.push(...built.pages);

  let nextSeq = built.nextSeq;
  for (let i = lastIdx + 1; i < pages.length; i++) {
    const pg = pages[i];
    if (pg.serial === firstSerial) {
      if (pg.seq !== nextSeq) {
        const copy = bytes.slice(pg.start, pg.end);
        w32le(copy, 18, nextSeq);
        w32le(copy, 22, 0);
        w32le(copy, 22, oggCrc32(copy));
        out.push(copy);
      } else {
        out.push(bytes.subarray(pg.start, pg.end));
      }
      nextSeq++;
    } else {
      out.push(bytes.subarray(pg.start, pg.end));
    }
  }

  return { bytes: concat(out), type: 'audio/ogg', note: 'lossless' };
}

// ── WAV & AVI (RIFF containers) ─────────────────────────────────────────────

const RIFF_INFO_KEYS = {
  INAM: 'Title', IART: 'Artist', ICRD: 'CreationDate', ISFT: 'Software',
  ICMT: 'Comment', ICOP: 'Copyright', IENG: 'Engineer', IGNR: 'Genre',
  IPRD: 'Album', ISRC: 'Source', ITCH: 'Technician', ISBJ: 'Subject', IKEY: 'Keywords',
};

// What a player needs. Everything else in the file is a tag, a note, or something only its maker reads.
const WAV_KEEP = new Set(['fmt ', 'fact', 'data', 'cue ', 'smpl', 'inst', 'slnt', 'LIST wavl']);
const AVI_KEEP = new Set(['LIST hdrl', 'avih', 'LIST strl', 'strh', 'strf', 'indx', 'vprp', 'LIST odml', 'dmlh', 'LIST movi', 'idx1']);
const AVI_LISTS = new Set(['LIST hdrl', 'LIST strl', 'LIST odml']);

/** Chunks in [start, end) as { id, at, data, end }. id is "LIST INFO" for a list of that kind. Throws when one is cut short. */
function* riffChunks(bytes, start, end) {
  for (let at = start; at + 8 <= end;) {
    const declared = u32le(bytes, at + 4);
    const size = declared === 0xffffffff ? end - at - 8 : declared; // written by a program that could not go back
    if (at + 8 + size > end) throw new Error('riff chunk is cut short');
    let id = ascii(bytes, at, at + 4);
    if (id === 'LIST' && size >= 4) id += ` ${ascii(bytes, at + 8, at + 12)}`;
    const next = Math.min(at + 8 + size + (size % 2), end);
    yield { id, at, data: bytes.subarray(at + 8, at + 8 + size), end: next };
    at = next;
  }
}

/** The RIFF blocks of a file. Long AVI files have several. */
function riffForms(bytes) {
  const forms = [];
  for (let at = 0; at + 12 <= bytes.length && ascii(bytes, at, at + 4) === 'RIFF';) {
    const size = u32le(bytes, at + 4);
    // Recorders that were cut off leave the size at 0.
    const end = size >= 4 && at + 8 + size <= bytes.length ? at + 8 + size : bytes.length;
    forms.push({ start: at + 12, end });
    at = end + (end % 2);
  }
  return forms;
}

function readRiffMeta(bytes) {
  const meta = newMeta();
  const problems = [];
  const others = new Set();
  const isAvi = ascii(bytes, 8, 12) === 'AVI ';
  const keep = isAvi ? AVI_KEEP : WAV_KEEP;
  const read = (start, end) => {
    for (const { id, at, data, end: next } of riffChunks(bytes, start, end)) {
      if (id === 'LIST INFO') {
        for (const sub of riffChunks(data, 4, data.length)) {
          const val = utf8(sub.data).replace(/\0+$/g, '').trim();
          if (val) meta[Object.hasOwn(RIFF_INFO_KEYS, sub.id) ? RIFF_INFO_KEYS[sub.id] : sub.id] = val;
        }
      } else if (id === 'bext' && data.length >= 348) {
        const s = (a, b) => latin1(data, a, b).replace(/\0+$/g, '').trim();
        if (s(0, 256)) meta.Description = s(0, 256);
        if (s(256, 288)) meta.Originator = s(256, 288);
        if (s(288, 320)) meta.OriginatorReference = s(288, 320);
        if (s(320, 330)) meta.OriginationDate = `${s(320, 330)} ${s(330, 338)}`.trim();
      } else if (id === 'iXML') {
        copyMeta(meta, parseXmpXml(utf8(data)));
        const proj = utf8(data).match(/<PROJECT>([^<]+)<\/PROJECT>/i);
        if (proj?.[1]?.trim()) meta.Project = proj[1].trim();
      } else if (id === '_PMX') {
        copyMeta(meta, parseXmpXml(utf8(data)));
      } else if ((id === 'id3 ' || id === 'ID3 ') && ascii(data, 0, 3) === 'ID3') {
        readId3v2At(data, 0, meta, problems);
      } else if (id === 'IDIT') {
        meta.CreationDate = latin1(data).replace(/[\0\s]+$/g, '');
      } else if (isAvi && AVI_LISTS.has(id)) {
        read(at + 12, next);
      } else if (!keep.has(id) && data.some(b => b !== 0)) {
        others.add(id.trim());
      }
    }
  };
  try {
    for (const { start, end } of riffForms(bytes)) read(start, end);
  } catch (err) {
    problems.push(err);
  }
  others.delete('JUNK'); // filler, which a clean copy zeroes
  if (others.size) meta.OtherChunks = [...others].join(', ');
  return { meta, failed: problems.length > 0, encrypted: false, warnings: [] };
}

export function stripRiffLossless(bytes, type) {
  if (type === 'video/x-msvideo') return stripAviInPlace(bytes, type);
  const chunks = [];
  const [{ start, end }] = riffForms(bytes);
  for (const chunk of riffChunks(bytes, start, end)) {
    if (!WAV_KEEP.has(chunk.id)) continue;
    chunks.push(bytes.subarray(chunk.at, chunk.end));
    if ((chunk.end - chunk.at) % 2) chunks.push(new Uint8Array(1));
  }
  const body = concat(chunks);
  if (!body.length) throw new Error('no sound was found in this wav');
  const header = new Uint8Array(12);
  header.set(encodeUtf8('RIFF'), 0);
  w32le(header, 4, 4 + body.length);
  header.set(encodeUtf8('WAVE'), 8);
  return { bytes: concat([header, body]), type, note: 'lossless' };
}

/** AVI indexes hold positions in the file, so tags are turned into empty filler instead of being cut out. */
function stripAviInPlace(bytes, type) {
  const out = bytes.slice();
  const forms = riffForms(bytes);
  const clean = (start, end) => {
    for (const { id, at, end: next } of riffChunks(bytes, start, end)) {
      if (AVI_LISTS.has(id)) clean(at + 12, next);
      else if (!AVI_KEEP.has(id)) {
        out.set(encodeUtf8('JUNK'), at);
        out.fill(0, at + 8, next);
      }
    }
  };
  for (const { start, end } of forms) clean(start, end);
  return { bytes: out.slice(0, forms.at(-1).end), type, note: 'lossless' };
}

// ── MP4 / MOV / M4A (ISO BMFF) ──────────────────────────────────────────────

const XMP_UUID = 'be7acfcb97a942e89c71999491e3afac';
const MAC_EPOCH_OFFSET = 2082844800; // Seconds between 1904-01-01 and 1970-01-01.

const MP4_ATOM_KEYS = {
  '\xa9nam': 'Title', '\xa9ART': 'Artist', aART: 'AlbumArtist', '\xa9alb': 'Album',
  '\xa9day': 'CreationDate', '\xa9too': 'Software', '\xa9cmt': 'Comment',
  '\xa9wrt': 'Composer', cprt: 'Copyright', desc: 'Description', ldes: 'Description',
  '\xa9gen': 'Genre', '\xa9xyz': 'LocationISO6709', '\xa9mak': 'Make', '\xa9mod': 'Model',
  '\xa9swr': 'Software', purd: 'PurchaseDate', ownr: 'Owner', apID: 'AppleID',
};

const QT_KEY_MAP = {
  'com.apple.quicktime.location.iso6709': 'LocationISO6709',
  'com.apple.quicktime.make': 'Make',
  'com.apple.quicktime.model': 'Model',
  'com.apple.quicktime.software': 'Software',
  'com.apple.quicktime.creationdate': 'CreationDate',
  'com.apple.quicktime.author': 'Author',
  'com.apple.quicktime.artist': 'Artist',
  'com.apple.quicktime.title': 'Title',
  'com.apple.quicktime.comment': 'Comment',
  'com.apple.quicktime.description': 'Description',
  'com.apple.quicktime.copyright': 'Copyright',
};

function readBoxHeader(b, pos, end) {
  if (pos + 8 > end) return null;
  let size = u32be(b, pos);
  const type = ascii(b, pos + 4, pos + 8);
  let headerLen = 8;
  if (size === 1) {
    if (pos + 16 > end) return null;
    size = u64be(b, pos + 8);
    headerLen = 16;
  } else if (size === 0) {
    size = end - pos;
  }
  if (size < headerLen || pos + size > end) return null;
  return { type, start: pos, headerLen, end: pos + size, dataStart: pos + headerLen, size };
}

function macTime(sec) {
  if (!sec || sec <= 0) return null;
  const unix = (sec - MAC_EPOCH_OFFSET) * 1000;
  const d = new Date(unix);
  if (Number.isNaN(d.getTime()) || d.getUTCFullYear() < 1971 || d.getUTCFullYear() > 2100) return null;
  return d.toISOString().replace('T', ' ').replace(/\.\d{3}Z$/, ' UTC');
}

function hexBytes(b, from, to) {
  let out = '';
  for (let i = from; i < to; i++) out += b[i].toString(16).padStart(2, '0');
  return out;
}

function applyLocation(meta, isoStr) {
  const gps = parseIso6709(isoStr);
  if (gps) {
    meta.latitude = gps.lat;
    meta.longitude = gps.lon;
    if (gps.alt !== undefined) meta.GPSAltitude = gps.alt;
  } else {
    meta.Location = isoStr;
  }
}

function readIlst(b, start, end, keys, meta) {
  for (let pos = start; pos < end;) {
    const item = readBoxHeader(b, pos, end);
    if (!item) break;
    pos = item.end;
    let keyName = null;
    if (keys && keys.length) {
      const idx = u32be(b, item.start + 4); // 1-based index into mdta keys
      if (idx >= 1 && idx <= keys.length) {
        const raw = keys[idx - 1];
        keyName = QT_KEY_MAP[raw.toLowerCase()] || raw;
      }
    }
    if (!keyName) keyName = MP4_ATOM_KEYS[item.type] || null;

    if (item.type === 'covr') { meta.CoverArt = 'embedded artwork'; continue; }
    if (item.type === '----') {
      // Freeform iTunes atom: mean + name + data
      let name = '';
      let val = '';
      for (let sub = item.dataStart; sub < item.end;) {
        const sb = readBoxHeader(b, sub, item.end);
        if (!sb) break;
        sub = sb.end;
        if (sb.type === 'name' && sb.size > 12) name = utf8(b, sb.dataStart + 4, sb.end).trim();
        else if (sb.type === 'data' && sb.size > 16) val = utf8(b, sb.dataStart + 8, sb.end).trim();
      }
      if (name && val) meta[name] = val;
      continue;
    }

    for (let sub = item.dataStart; sub < item.end;) {
      const sb = readBoxHeader(b, sub, item.end);
      if (!sb) break;
      sub = sb.end;
      if (sb.type === 'data' && sb.size > 16) {
        const dataType = u32be(b, sb.dataStart);
        if (dataType === 1 || dataType === 0) { // UTF-8
          const val = utf8(b, sb.dataStart + 8, sb.end).replace(/\0+$/g, '').trim();
          if (val) {
            if (keyName === 'LocationISO6709') applyLocation(meta, val);
            else if (keyName) meta[keyName] = val;
          }
        } else if (dataType === 2) { // UTF-16BE
          const val = new TextDecoder('utf-16be').decode(b.subarray(sb.dataStart + 8, sb.end)).trim();
          if (val && keyName) meta[keyName] = val;
        }
      }
    }
  }
}

function isPrintable4cc(b, at, end) {
  if (at + 4 > end) return false;
  for (let i = 0; i < 4; i++) {
    const c = b[at + i];
    if (c < 0x20 || c > 0x7e) return false;
  }
  return true;
}

function readMetaBox(b, start, end, meta) {
  // QuickTime 'meta' may be either a FullBox (4-byte version/flags) or directly contain child boxes.
  let pos = start;
  const direct = readBoxHeader(b, start, end);
  const full = readBoxHeader(b, start + 4, end);
  const directOk = Boolean(direct && isPrintable4cc(b, start + 4, end));
  const fullOk = Boolean(full && isPrintable4cc(b, start + 8, end));
  if (!directOk && fullOk) pos = start + 4;
  const keys = [];
  for (; pos < end;) {
    const child = readBoxHeader(b, pos, end);
    if (!child) break;
    pos = child.end;
    if (child.type === 'keys' && child.size >= 16) {
      const count = u32be(b, child.dataStart + 4);
      let kp = child.dataStart + 8;
      for (let i = 0; i < count && kp + 8 <= child.end; i++) {
        const kSize = u32be(b, kp);
        if (kSize < 8 || kp + kSize > child.end) break;
        keys.push(utf8(b, kp + 8, kp + kSize));
        kp += kSize;
      }
    } else if (child.type === 'ilst') {
      readIlst(b, child.dataStart, child.end, keys, meta);
    }
  }
}

function readUdtaBox(b, start, end, meta) {
  for (let pos = start; pos < end;) {
    const child = readBoxHeader(b, pos, end);
    if (!child) break;
    pos = child.end;
    if (child.type === 'meta') {
      readMetaBox(b, child.dataStart, child.end, meta);
    } else if (child.type === 'XMP_') {
      copyMeta(meta, parseXmpXml(utf8(b, child.dataStart, child.end)));
    } else if (Object.hasOwn(MP4_ATOM_KEYS, child.type) && child.size >= 12) {
      // QuickTime international text box: 2-byte length + 2-byte language + text.
      const strLen = u16be(b, child.dataStart);
      const text = utf8(b, child.dataStart + 4, Math.min(child.end, child.dataStart + 4 + strLen)).trim();
      if (text) {
        if (child.type === '\xa9xyz') applyLocation(meta, text);
        else meta[MP4_ATOM_KEYS[child.type]] = text;
      }
    } else if (child.type === 'loci') {
      // 3GPP location: version, language, place name, role, then longitude and latitude in 16.16.
      const nul = b.indexOf(0, child.dataStart + 6);
      if (nul > 0 && nul + 10 <= child.end) {
        const degrees = at => (u32be(b, at) | 0) / 65536;
        meta.latitude = degrees(nul + 6);
        meta.longitude = degrees(nul + 2);
        const place = utf8(b, child.dataStart + 6, nul).trim();
        if (place) meta.Location = place;
      }
    } else if (child.size > child.headerLen) {
      const kind = child.type.replace(/[^\x20-\x7e]/g, '').trim();
      if (kind) appendMeta(meta, 'UserData', kind);
    }
  }
}

function readIsoMeta(bytes) {
  const meta = newMeta();
  const readHeaderTimes = box => {
    const ver = bytes[box.dataStart];
    if (ver === 1 && box.size < box.headerLen + 20) return;
    if (ver !== 1 && box.size < box.headerLen + 12) return;
    const cTime = ver === 1 ? u64be(bytes, box.dataStart + 4) : u32be(bytes, box.dataStart + 4);
    const mTime = ver === 1 ? u64be(bytes, box.dataStart + 12) : u32be(bytes, box.dataStart + 8);
    const c = macTime(cTime);
    const m = macTime(mTime);
    if (c && !meta.CreationDate) meta.CreationDate = c;
    if (m && !meta.ModifyDate) meta.ModifyDate = m;
  };
  let failed = false;
  const walk = (start, end, depth) => {
    if (depth > 6) return;
    for (let pos = start; pos < end;) {
      const box = readBoxHeader(bytes, pos, end);
      if (!box) { if (depth || isPlayerBox(bytes, pos)) failed = true; break; }
      pos = box.end;
      if (box.type === 'moov' || box.type === 'trak' || box.type === 'mdia') {
        walk(box.dataStart, box.end, depth + 1);
      } else if (box.type === 'mvhd' || box.type === 'tkhd' || box.type === 'mdhd') {
        readHeaderTimes(box);
      } else if (box.type === 'udta') {
        readUdtaBox(bytes, box.dataStart, box.end, meta);
      } else if (box.type === 'meta') {
        readMetaBox(bytes, box.dataStart, box.end, meta);
      } else if (box.type === 'uuid' && box.size >= 24 && hexBytes(bytes, box.dataStart, box.dataStart + 16) === XMP_UUID) {
        copyMeta(meta, parseXmpXml(utf8(bytes, box.dataStart + 16, box.end)));
      } else if (isMakerBox(bytes, box, depth)) {
        appendMeta(meta, 'UserData', box.type === 'uuid' ? 'uuid box' : box.type.trim());
      }
    }
  };
  walk(0, bytes.length, 0);
  if (!childBox(bytes, 0, bytes.length, 'moov')) failed = true;
  const warnings = [];
  const tracks = movieTracks(bytes);
  const names = new Set(tracks.flatMap(t => trackNames(bytes, t.box)).map(n => latin1(bytes, n.from, n.to).replace(/[^\x20-\x7e]/g, '').trim()));
  for (const name of names) if (!name || /^(?:apple |core )?(?:media )?(?:video|sound|audio) ?(?:media )?(?:handler)?$/i.test(name)) names.delete(name);
  if (names.size) meta.TrackNames = [...names].join(', ');
  const data = tracks.filter(t => isDataTrack(t)).length;
  if (data) meta.SensorTrack = `${data} data track${data > 1 ? 's' : ''}, may log location throughout the recording`;
  else if (dashcamBlocks(bytes).length) meta.SensorTrack = 'dashcam gps log';
  if (tracks.some(t => TEXT_HANDLERS.has(t.handler))) {
    warnings.push('has a subtitle track. some drones write their location there, and it is not removed');
  }
  return { meta, failed, encrypted: false, warnings };
}

/** First child box of a type inside [start, end), or null. */
function childBox(b, start, end, type) {
  for (let pos = start; pos < end;) {
    const box = readBoxHeader(b, pos, end);
    if (!box) return null;
    if (box.type === type) return box;
    pos = box.end;
  }
  return null;
}

const boxPath = (b, box, ...types) => types.reduce((at, type) => at && childBox(b, at.dataStart, at.end, type), box);

const handlerOf = (b, trak) => {
  const hdlr = boxPath(b, trak, 'mdia', 'hdlr');
  return hdlr && hdlr.size >= hdlr.headerLen + 12 ? ascii(b, hdlr.dataStart + 8, hdlr.dataStart + 12) : '';
};

// Any other kind of track is a sensor recording. Action cameras, drones and phones log GPS there many times a second.
const PLAYER_HANDLERS = new Set(['', 'vide', 'soun', 'tmcd', 'text', 'sbtl', 'subt', 'clcp', 'hint', 'auxv', 'pict', 'odsm', 'sdsm',
  'subp', 'musi', 'MPEG', 'sprt']);
const isDataTrack = track => !PLAYER_HANDLERS.has(track.handler);
const TEXT_HANDLERS = new Set(['text', 'sbtl', 'subt', 'subp']); // some drones write GPS as subtitles

/** Tracks of a movie as { box, handler }. */
function movieTracks(b) {
  const moov = childBox(b, 0, b.length, 'moov');
  const tracks = [];
  for (let pos = moov?.dataStart ?? 0; moov && pos < moov.end;) {
    const box = readBoxHeader(b, pos, moov.end);
    if (!box) break;
    pos = box.end;
    if (box.type === 'trak') tracks.push({ box, handler: handlerOf(b, box) });
  }
  return tracks;
}

// What players read at the top of the file and in moov. The rest is left by the camera or editor.
const TOP_BOXES = new Set(['ftyp', 'styp', 'moov', 'mdat', 'moof', 'mfra', 'sidx', 'ssix', 'wide', 'pdin']);
const MOOV_BOXES = new Set(['mvhd', 'trak', 'mvex', 'iods', 'pssh', 'clip', 'ctab', 'cmov', 'rmra', 'prfl']);
const FILLER = new Set(['free', 'skip']);
const SPHERICAL_UUID = 'ffcc8263f8554a938814587a02521fdd'; // tells players that a video is 360 degrees

const isPlayerBox = (b, pos) => TOP_BOXES.has(ascii(b, pos + 4, pos + 8));

/** Whether a box holds something other than what a player needs. depth 0 is the top of the file, 1 is inside moov. */
function isMakerBox(b, box, depth) {
  if (FILLER.has(box.type)) return false;
  if (box.type === 'uuid') return box.size < box.headerLen + 16 || hexBytes(b, box.dataStart, box.dataStart + 16) !== SPHERICAL_UUID;
  if (depth === 0) return !TOP_BOXES.has(box.type);
  return box.type === 'udta' || box.type === 'meta' || (depth === 1 && !MOOV_BOXES.has(box.type));
}

/** Where a track holds free text, such as "GoPro AVC encoder": its handler name and the encoder name. */
function trackNames(b, trak) {
  const spans = [];
  const hdlr = boxPath(b, trak, 'mdia', 'hdlr');
  if (hdlr && hdlr.dataStart + 24 < hdlr.end) spans.push({ from: hdlr.dataStart + 24, to: hdlr.end });
  const stsd = handlerOf(b, trak) === 'vide' && boxPath(b, trak, 'mdia', 'minf', 'stbl', 'stsd');
  for (let pos = stsd ? stsd.dataStart + 8 : 0; stsd && pos < stsd.end;) {
    const entry = readBoxHeader(b, pos, stsd.end);
    if (!entry) break;
    if (entry.size >= 86) spans.push({ from: pos + 50, to: pos + 82 });
    pos = entry.end;
  }
  return spans;
}

/** GPS logs that dashcams write between the frames, as [from, to] pairs. */
function dashcamBlocks(b) {
  const mark = encodeUtf8('freeGPS ');
  const blocks = [];
  for (let at = indexOfBytes(b, mark, 4); at >= 0; at = indexOfBytes(b, mark, at + 8)) {
    const size = u32be(b, at - 4);
    if (size >= 16 && size <= 1 << 20 && at - 4 + size <= b.length) blocks.push([at + 4, at - 4 + size]);
  }
  return blocks;
}

/** Where a track's samples sit in the file, as [from, to] pairs. Throws if its tables do not add up. */
function sampleRanges(b, trak) {
  const stbl = boxPath(b, trak, 'mdia', 'minf', 'stbl');
  const table = type => {
    const box = stbl && childBox(b, stbl.dataStart, stbl.end, type);
    return box ? { at: box.dataStart, end: box.end } : null;
  };
  const [stsz, stsc, stco, co64] = ['stsz', 'stsc', 'stco', 'co64'].map(table);
  const chunks = stco ?? co64;
  const wide = stco ? 4 : 8;
  if (!stsz || !stsc || !chunks) throw new Error('a data track could not be read, so it cannot be removed');
  const fixed = u32be(b, stsz.at + 4);
  const samples = u32be(b, stsz.at + 8);
  const runs = u32be(b, stsc.at + 4);
  const chunkCount = u32be(b, chunks.at + 4);
  if ((!fixed && stsz.at + 12 + samples * 4 > stsz.end) || stsc.at + 8 + runs * 12 > stsc.end ||
    chunks.at + 8 + chunkCount * wide > chunks.end) throw new Error('a data track is damaged, so it cannot be removed');
  const ranges = [];
  let sample = 0;
  let run = 0;
  for (let c = 0; c < chunkCount && sample < samples; c++) {
    while (run + 1 < runs && u32be(b, stsc.at + 8 + (run + 1) * 12) <= c + 1) run++;
    const from = wide === 4 ? u32be(b, chunks.at + 8 + c * 4) : u64be(b, chunks.at + 8 + c * 8);
    let to = from;
    for (let n = u32be(b, stsc.at + 12 + run * 12); n > 0 && sample < samples; n--, sample++) {
      to += fixed || u32be(b, stsz.at + 12 + sample * 4);
    }
    if (to > b.length) throw new Error('a data track is damaged, so it cannot be removed');
    ranges.push([from, to]);
  }
  return ranges;
}

const ISO_CONTAINERS = new Set(['moov', 'trak', 'mdia', 'minf', 'stbl', 'edts', 'dinf']);

/** Turn a box into empty filler of the same size. */
function blankBox(out, box) {
  out.set(encodeUtf8('free'), box.start + 4);
  out.fill(0, box.dataStart, box.end);
}

/**
 * Clean the boxes in [start, end) without moving a byte. Sample tables, fragments and indexes all hold
 * positions in the file, so cutting something out could break the video.
 */
function cleanIsoBoxes(out, start, end, depth) {
  for (let pos = start; pos < end;) {
    const box = readBoxHeader(out, pos, end);
    if (!box) {
      if (depth === 0) return pos;
      if (end - pos < 8) return end;
      throw new Error('this video is damaged, so it cannot be cleaned');
    }
    pos = box.end;
    if (FILLER.has(box.type) || isMakerBox(out, box, depth)) {
      blankBox(out, box);
    } else if (box.type === 'trak' && isDataTrack({ handler: handlerOf(out, box) })) {
      blankBox(out, box);
    } else if (ISO_CONTAINERS.has(box.type) && depth < 7) {
      if (box.type === 'trak') for (const { from, to } of trackNames(out, box)) out.fill(0, from, to);
      cleanIsoBoxes(out, box.dataStart, box.end, depth + 1);
    } else if (box.type === 'mvhd' || box.type === 'tkhd' || box.type === 'mdhd') {
      const times = out[box.dataStart] === 1 ? 16 : 8;
      out.fill(0, Math.min(box.dataStart + 4, box.end), Math.min(box.dataStart + 4 + times, box.end));
    }
  }
  return end;
}

export function stripIsoLossless(source, type) {
  if (!childBox(source, 0, source.length, 'moov')) throw new Error('missing moov box in media file');
  const tracks = movieTracks(source);
  const sensors = tracks.filter(isDataTrack);
  // Dropping the track only hides its samples from players, so the samples go too.
  if (sensors.length && childBox(source, 0, source.length, 'moof')) {
    throw new Error('this fragmented video has a data track that cannot be removed here');
  }
  const out = source.slice();
  for (const { box } of sensors) for (const [from, to] of sampleRanges(source, box)) out.fill(0, from, to);
  const dashcam = dashcamBlocks(source);
  for (const [from, to] of dashcam) out.fill(0, from, to);
  const end = cleanIsoBoxes(out, 0, out.length, 0);
  if (end < out.length && isPlayerBox(source, end)) throw new Error('this video is cut short, so it cannot be cleaned');
  const caveats = [];
  if (sensors.length) caveats.push('sensor track removed');
  if (dashcam.length) caveats.push('dashcam gps log removed');
  if (tracks.some(t => TEXT_HANDLERS.has(t.handler))) caveats.push('subtitles kept');
  // Whatever follows the last box, such as a camera's own log, is not part of the video.
  return { bytes: out.slice(0, end), type, note: caveats.length ? `lossless (${caveats.join(', ')})` : 'lossless' };
}

// ── Unified media dispatch ──────────────────────────────────────────────────

export function readMediaMeta(bytes, type) {
  if (type === 'audio/mpeg') return readMp3Meta(bytes);
  if (type === 'audio/flac') return readFlacMeta(bytes);
  if (type === 'audio/ogg') return readOggMeta(bytes);
  if (type === 'audio/wav' || type === 'video/x-msvideo') return readRiffMeta(bytes);
  return readIsoMeta(bytes);
}

export function stripMediaFile(bytes, type) {
  if (type === 'audio/mpeg') return stripMp3Lossless(bytes);
  if (type === 'audio/flac') return stripFlacLossless(bytes);
  if (type === 'audio/ogg') return stripOggLossless(bytes);
  if (type === 'audio/wav' || type === 'video/x-msvideo') return stripRiffLossless(bytes, type);
  return stripIsoLossless(bytes, type);
}
