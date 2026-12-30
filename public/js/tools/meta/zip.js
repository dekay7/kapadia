// Pure-JS ZIP reader/writer plus Office (DOCX/XLSX/PPTX), OpenDocument (ODT/ODS/ODP), EPUB, and ZIP metadata handlers.
import {
  addMeta, concat, consumeBudget, copyMeta, crc32, createBudget, decodeXmlEntities,
  deflate, encodeUtf8, inflate, MAX_INFLATE, newMeta, stripXmlComments, stripXmlTags,
  u16le, u32le, utf8, w16le, w32le,
} from './util.js';
import { embeddedKind, embeddedReport, listNames, readEmbedded, stripEmbedded } from './embedded.js';
import {
  isCoreProperties, isDataSource, isEpubPart, isEpubRecord, isOdfPart, isOfficePart, isOfficeRecord,
  scrubEpubPage, scrubOdf, scrubOffice, scrubOpf,
} from './office.js';

// Pictures and clips are far larger than the XML the default limits are meant for.
const MAX_EMBEDDED = 64 * 1024 * 1024;
const MAX_EMBEDDED_TOTAL = 256 * 1024 * 1024;

/** Parse a ZIP archive from its Central Directory. */
export function parseZip(bytes) {
  let eocd = -1;
  const searchFrom = Math.max(0, bytes.length - 65557);
  for (let i = bytes.length - 22; i >= searchFrom; i--) {
    if (u32le(bytes, i) === 0x06054b50) {
      const commentLen = u16le(bytes, i + 20);
      if (i + 22 + commentLen === bytes.length) { eocd = i; break; }
    }
  }
  if (eocd < 0) throw new Error('invalid zip structure');
  const cdCount = u16le(bytes, eocd + 10);
  const cdSize = u32le(bytes, eocd + 12);
  const cdOff = u32le(bytes, eocd + 16);
  const commentLen = u16le(bytes, eocd + 20);
  if (cdOff === 0xffffffff || cdSize === 0xffffffff || cdCount === 0xffff) {
    throw new Error('zip64 archives are not supported');
  }
  if (cdOff + cdSize > bytes.length) throw new Error('zip directory is cut short');

  const comment = commentLen ? utf8(bytes, eocd + 22, eocd + 22 + commentLen) : '';
  const entries = [];
  let p = cdOff;
  const cdEnd = cdOff + cdSize;
  while (p + 46 <= cdEnd) {
    if (u32le(bytes, p) !== 0x02014b50) throw new Error('corrupt zip central directory');
    const versionMadeBy = u16le(bytes, p + 4);
    const versionNeeded = u16le(bytes, p + 6);
    const flags = u16le(bytes, p + 8);
    const method = u16le(bytes, p + 10);
    const modTime = u16le(bytes, p + 12);
    const modDate = u16le(bytes, p + 14);
    const crc = u32le(bytes, p + 16);
    const compSize = u32le(bytes, p + 20);
    const uncompSize = u32le(bytes, p + 24);
    const nameLen = u16le(bytes, p + 28);
    const extraLen = u16le(bytes, p + 30);
    const entryCommentLen = u16le(bytes, p + 32);
    const intAttr = u16le(bytes, p + 36);
    const extAttr = u32le(bytes, p + 38);
    const localOff = u32le(bytes, p + 42);
    if (p + 46 + nameLen + extraLen + entryCommentLen > cdEnd) throw new Error('zip entry is cut short');

    const name = utf8(bytes, p + 46, p + 46 + nameLen);
    const cdExtra = bytes.subarray(p + 46 + nameLen, p + 46 + nameLen + extraLen);
    const entryComment = entryCommentLen
      ? utf8(bytes, p + 46 + nameLen + extraLen, p + 46 + nameLen + extraLen + entryCommentLen)
      : '';

    if (localOff + 30 > bytes.length || u32le(bytes, localOff) !== 0x04034b50) {
      throw new Error(`missing local header for ${name}`);
    }
    const localNameLen = u16le(bytes, localOff + 26);
    const localExtraLen = u16le(bytes, localOff + 28);
    const dataStart = localOff + 30 + localNameLen + localExtraLen;
    if (dataStart + compSize > bytes.length) throw new Error(`entry ${name} is cut short`);
    const localExtra = bytes.subarray(localOff + 30 + localNameLen, dataStart);
    const compressedData = bytes.subarray(dataStart, dataStart + compSize);

    entries.push({
      name, nameBytes: bytes.subarray(p + 46, p + 46 + nameLen), versionMadeBy, versionNeeded, flags, method, modTime, modDate,
      crc, compSize, uncompSize, intAttr, extAttr,
      cdExtra, localExtra, comment: entryComment, compressedData,
    });
    p += 46 + nameLen + extraLen + entryCommentLen;
  }
  return { entries, comment };
}

/** Decompress a single ZIP entry to raw bytes, respecting an optional shared file budget. */
export async function readZipEntry(entry, budget = null, maxBytes = MAX_INFLATE) {
  if (entry.flags & 0x01) throw new Error('encrypted zip entries are not supported');
  let data;
  if (entry.method === 0) {
    consumeBudget(budget, entry.compressedData.length);
    data = entry.compressedData;
  } else if (entry.method === 8) {
    data = await inflate(entry.compressedData, 'deflate-raw', maxBytes, budget);
  } else {
    throw new Error(`unsupported zip compression method ${entry.method}`);
  }
  // Writing a damaged part back with a new checksum would hide the damage.
  if (crc32(data) !== entry.crc >>> 0) throw new Error(`${entry.name} is damaged`);
  return data;
}

/** Keep only the extra field that spells a file name in Unicode. The rest are owners, times and tool notes. */
function cleanExtra(extra) {
  if (!extra || !extra.length) return new Uint8Array(0);
  const kept = [];
  for (let i = 0; i + 4 <= extra.length;) {
    const len = u16le(extra, i + 2);
    if (i + 4 + len > extra.length) break;
    if (u16le(extra, i) === 0x7075) kept.push(extra.subarray(i, i + 4 + len));
    i += 4 + len;
  }
  return concat(kept);
}

/**
 * Build a clean ZIP archive from entries.
 * Each item: { name, data? (uncompressed Uint8Array), compressedData?, method?, crc?, uncompSize?, store?, nameBytes?, flags? }.
 */
export async function buildZip(items, { comment = '' } = {}) {
  const locals = [];
  const centrals = [];
  let offset = 0;

  for (const item of items) {
    const nameBytes = item.nameBytes ?? encodeUtf8(item.name);
    let method;
    let compressed;
    let uncompSize;
    let crc;

    if (item.data !== undefined) {
      uncompSize = item.data.length;
      crc = crc32(item.data);
      if (item.store || uncompSize < 64) {
        method = 0;
        compressed = item.data;
      } else {
        const def = await deflate(item.data, 'deflate-raw');
        if (def.length < uncompSize) {
          method = 8;
          compressed = def;
        } else {
          method = 0;
          compressed = item.data;
        }
      }
    } else {
      method = item.method ?? 0;
      compressed = item.compressedData;
      uncompSize = item.uncompSize ?? compressed.length;
      crc = item.crc ?? crc32(compressed);
    }

    // UTF-8 names, unless an older archive's own bytes are copied across. Bits 1 and 2 tell some methods how to unpack.
    // The data-descriptor bit is cleared since sizes are written inline.
    const flags = item.nameBytes ? (item.flags ?? 0) & 0x0806 : 0x0800;
    const localExtra = item.localExtra ? cleanExtra(item.localExtra) : new Uint8Array(0);
    const cdExtra = item.cdExtra ? cleanExtra(item.cdExtra) : new Uint8Array(0);

    const local = new Uint8Array(30 + nameBytes.length + localExtra.length);
    w32le(local, 0, 0x04034b50);
    w16le(local, 4, method === 8 ? 20 : 10);
    w16le(local, 6, flags);
    w16le(local, 8, method);
    w16le(local, 10, item.modTime ?? 0);
    w16le(local, 12, item.modDate ?? 0x0021); // 1980-01-01
    w32le(local, 14, crc);
    w32le(local, 18, compressed.length);
    w32le(local, 22, uncompSize);
    w16le(local, 26, nameBytes.length);
    w16le(local, 28, localExtra.length);
    local.set(nameBytes, 30);
    local.set(localExtra, 30 + nameBytes.length);

    const cd = new Uint8Array(46 + nameBytes.length + cdExtra.length);
    w32le(cd, 0, 0x02014b50);
    w16le(cd, 4, 20); // generic MS-DOS creator OS
    w16le(cd, 6, method === 8 ? 20 : 10);
    w16le(cd, 8, flags);
    w16le(cd, 10, method);
    w16le(cd, 12, item.modTime ?? 0);
    w16le(cd, 14, item.modDate ?? 0x0021);
    w32le(cd, 16, crc);
    w32le(cd, 20, compressed.length);
    w32le(cd, 24, uncompSize);
    w16le(cd, 28, nameBytes.length);
    w16le(cd, 30, cdExtra.length);
    w16le(cd, 32, 0); // no comment
    w16le(cd, 34, 0);
    w16le(cd, 36, item.intAttr ?? 0);
    w32le(cd, 38, item.extAttr ?? 0);
    w32le(cd, 42, offset);
    cd.set(nameBytes, 46);
    cd.set(cdExtra, 46 + nameBytes.length);

    locals.push(local, compressed);
    centrals.push(cd);
    offset += local.length + compressed.length;
  }

  const cdBytes = concat(centrals);
  const commentBytes = encodeUtf8(comment);
  const eocd = new Uint8Array(22 + commentBytes.length);
  w32le(eocd, 0, 0x06054b50);
  w16le(eocd, 4, 0);
  w16le(eocd, 6, 0);
  w16le(eocd, 8, items.length);
  w16le(eocd, 10, items.length);
  w32le(eocd, 12, cdBytes.length);
  w32le(eocd, 16, offset);
  w16le(eocd, 20, commentBytes.length);
  eocd.set(commentBytes, 22);

  return concat([...locals, cdBytes, eocd]);
}

function xmlTags(xml, map) {
  const out = {};
  for (const [pattern, key] of map) {
    const m = xml.match(new RegExp(`<${pattern}\\b[^>]*>([\\s\\S]*?)<\\/${pattern}>`, 'i'));
    if (m) {
      const val = stripXmlTags(m[1]);
      if (val) out[key] = val;
    }
  }
  return out;
}

const OOXML_TYPES = new Set([
  'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
  'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
  'application/vnd.openxmlformats-officedocument.presentationml.presentation',
]);

const ODF_TYPES = new Set([
  'application/vnd.oasis.opendocument.text',
  'application/vnd.oasis.opendocument.spreadsheet',
  'application/vnd.oasis.opendocument.presentation',
]);

const ZIP_OS = {
  0: 'MS-DOS / Windows', 3: 'Unix', 7: 'Macintosh', 10: 'Windows NTFS', 19: 'macOS',
};

function dosDate(date, time) {
  if (!date && !time) return null;
  const year = ((date >> 9) & 0x7f) + 1980;
  const month = (date >> 5) & 0x0f;
  const day = date & 0x1f;
  if (year === 1980 && month === 1 && day === 1 && time === 0) return null;
  if (month < 1 || month > 12 || day < 1 || day > 31) return null;
  const h = (time >> 11) & 0x1f;
  const m = (time >> 5) & 0x3f;
  const s = (time & 0x1f) * 2;
  const p = n => String(n).padStart(2, '0');
  return `${year}-${p(month)}-${p(day)} ${p(h)}:${p(m)}:${p(s)}`;
}

function inspectUnixExtra(extra) {
  const ids = [];
  for (let i = 0; i + 4 <= extra.length;) {
    const id = u16le(extra, i);
    const len = u16le(extra, i + 2);
    if (i + 4 + len > extra.length) break;
    if (id === 0x7875 && len >= 5) {
      const uidLen = extra[i + 5];
      if (i + 6 + uidLen < i + 4 + len) {
        const gidLen = extra[i + 6 + uidLen];
        let uid = 0;
        for (let k = uidLen - 1; k >= 0; k--) uid = uid * 256 + extra[i + 6 + k];
        let gid = 0;
        for (let k = gidLen - 1; k >= 0; k--) gid = gid * 256 + extra[i + 7 + uidLen + k];
        ids.push(`uid=${uid}, gid=${gid}`);
      }
    } else if (id === 0x7855 && len >= 4) {
      ids.push(`uid=${u16le(extra, i + 4)}, gid=${u16le(extra, i + 6)}`);
    }
    i += 4 + len;
  }
  return ids;
}

const OOXML_COMMENT_RE = /^(?:word\/comments\.xml|xl\/threadedComments\/[^/]+\.xml|xl\/comments(?:\d+|\/comment\d+)\.xml|ppt\/comments\/[^/]+\.xml)$/i;
const OOXML_PRINTER_RE = /^(?:word|xl|ppt)\/printerSettings\//i;
const isThumbnail = name => /^(?:docProps\/thumbnail\.|Thumbnails\/)/i.test(name);
const isMacJunk = name => name.startsWith('__MACOSX/') || name === '.DS_Store' || name.endsWith('/.DS_Store');

/** Resolve a relationship Target relative to its .rels file's owning directory inside the ZIP. */
function resolveRelTarget(relsPath, target) {
  if (!target || /^[a-z][a-z0-9+.-]*:/i.test(target) || target.startsWith('\\\\')) return null;
  if (target.startsWith('/')) return target.replace(/^\/+/, '');
  // e.g. "_rels/.rels" -> "", "word/_rels/document.xml.rels" -> "word", "xl/worksheets/_rels/sheet1.xml.rels" -> "xl/worksheets"
  const relsIdx = relsPath.lastIndexOf('/_rels/');
  const base = relsIdx >= 0 ? relsPath.slice(0, relsIdx) : '';
  const parts = (base ? `${base}/${target}` : target).split('/');
  const out = [];
  for (const part of parts) {
    if (!part || part === '.') continue;
    if (part === '..') out.pop();
    else out.push(part);
  }
  return out.join('/');
}

/** Check if a word/_rels/settings.xml.rels <Relationship ...> is an external/attachedTemplate leak. */
function isLeakySettingsRel(tag) {
  if (/attachedTemplate/i.test(tag)) return true;
  const tm = tag.match(/\bTarget="([^"]+)"/i);
  if (!tm) return false;
  const t = decodeXmlEntities(tm[1]).trim();
  return /^(?:file:|\\\\|https?:)/i.test(t);
}

// Excel writes the folder a workbook was last saved in, which often holds the Windows user name.
const ABS_PATH = /<(?:\w+:)?absPath\b[^>]*?(?:\/>|>\s*<\/(?:\w+:)?absPath\s*>)/gi;
/** Tells the package files of an EPUB, which hold its metadata. A book can have more than one. */
function epubPackages(container) {
  const named = new Set([...(container ?? '').matchAll(/\bfull-path\s*=\s*(?:"([^"]+)"|'([^']+)')/gi)].map(m => decodeXmlEntities(m[1] ?? m[2])));
  return name => named.has(name) || /\.opf$/i.test(name);
}

const ODF_SIGNATURES = 'META-INF/documentsignatures.xml';

/** Inspect metadata in DOCX, XLSX, PPTX, ODT, ODS, ODP, EPUB, or generic ZIP. */
export async function readZipMeta(bytes, type, exifr = null) {
  const zip = parseZip(bytes);
  const byName = new Map(zip.entries.map(e => [e.name, e]));
  const meta = newMeta();
  const warnings = [];
  const dataSources = [];
  let encrypted = false;
  const budget = createBudget();
  const sweepBudget = createBudget(MAX_EMBEDDED_TOTAL);
  const add = found => { for (const [key, value] of found) addMeta(meta, key, value); };
  const readText = async name => {
    const entry = byName.get(name);
    return entry ? utf8(await readZipEntry(entry, budget)) : null;
  };

  try {
    if (OOXML_TYPES.has(type)) {
      for (const { name } of zip.entries.filter(e => isCoreProperties(e.name))) {
        const core = await readText(name);
        copyMeta(meta, xmlTags(core, [
          ['dc:title', 'Title'],
          ['dc:subject', 'Subject'],
          ['dc:creator', 'Author'],
          ['cp:keywords', 'Keywords'],
          ['dc:description', 'Description'],
          ['cp:lastModifiedBy', 'LastModifiedBy'],
          ['cp:revision', 'Revision'],
          ['cp:category', 'Category'],
          ['dcterms:created', 'CreationDate'],
          ['dcterms:modified', 'ModifyDate'],
          ['cp:lastPrinted', 'LastPrinted'],
        ]));
      }
      const app = await readText('docProps/app.xml');
      if (app) {
        copyMeta(meta, xmlTags(app, [
          ['Application', 'Application'],
          ['AppVersion', 'AppVersion'],
          ['Company', 'Company'],
          ['Manager', 'Manager'],
          ['Template', 'Template'],
          ['HyperlinkBase', 'HyperlinkBase'],
          ['TotalTime', 'EditingMinutes'],
          ['Pages', 'Pages'],
          ['Words', 'Words'],
          ['Slides', 'Slides'],
        ]));
      }
      const custom = await readText('docProps/custom.xml');
      if (custom) {
        for (const m of custom.matchAll(/<property\b[^>]*\bname="([^"]+)"[^>]*>([\s\S]*?)<\/property>/gi)) {
          const val = stripXmlTags(m[2]);
          if (val) meta[`Custom:${decodeXmlEntities(m[1])}`] = val;
        }
      }
      const thumb = zip.entries.find(e => /^docProps\/thumbnail\./i.test(e.name));
      if (thumb) meta.Thumbnail = `${thumb.name} (${thumb.uncompSize} bytes)`;

      // Word reviewer directory (word/people.xml) holds names and email/AD userIds.
      const people = new Set();
      const reviewers = await readText('word/people.xml');
      if (reviewers) {
        const peopleList = new Set();
        for (const m of reviewers.matchAll(/\b(?:w15:)?author="([^"]+)"/gi)) peopleList.add(decodeXmlEntities(m[1]).trim());
        for (const m of reviewers.matchAll(/\b(?:w15:)?userId="([^"]+)"/gi)) peopleList.add(decodeXmlEntities(m[1]).trim());
        const vals = [...peopleList].filter(Boolean);
        if (vals.length) meta.Reviewers = vals.join(', ');
      }

      const workbook = await readText('xl/workbook.xml');
      const saved = workbook?.match(ABS_PATH)?.[0].match(/\burl="([^"]*)"/i)?.[1];
      if (saved) meta.SavedPath = decodeXmlEntities(saved);

      // Attached template or external path references in word/_rels/settings.xml.rels.
      const settingsRels = await readText('word/_rels/settings.xml.rels');
      if (settingsRels) {
        const targets = new Set();
        for (const m of settingsRels.matchAll(/<Relationship\b[^>]*>/gi)) {
          if (!isLeakySettingsRel(m[0])) continue;
          const tm = m[0].match(/\bTarget="([^"]+)"/i);
          if (tm?.[1]) targets.add(decodeXmlEntities(tm[1]).trim());
        }
        if (targets.size) meta.AttachedTemplate = [...targets].join(', ');
      }

      // Embedded printer settings binaries (printer names, macOS plists, print server paths).
      const printers = zip.entries.filter(e => OOXML_PRINTER_RE.test(e.name));
      if (printers.length) {
        meta.PrinterSettings = `${printers.length} embedded file${printers.length > 1 ? 's' : ''}`;
      }

      if (zip.entries.some(e => /^ppt\/changesInfos\//i.test(e.name))) {
        for (const entry of zip.entries.filter(e => /^ppt\/changesInfos\/[^/]+\.xml$/i.test(e.name))) {
          const xml = utf8(await readZipEntry(entry, budget));
          for (const m of xml.matchAll(/<pc:chgData\s[^<>]*\bname="([^"<>]*)"/gi)) people.add(decodeXmlEntities(m[1]).trim());
        }
        addMeta(meta, 'TrackedChangeAuthors', people.size ? [...people] : 'present');
      }

      if (zip.entries.some(e => /^_xmlsignatures\//i.test(e.name))) {
        meta.DigitalSignature = 'present';
        warnings.push('document is digitally signed; a clean copy has no signature');
      }

      // Comments, tracked changes, and the names and folders kept in the other parts.
      let trackedChanges = false;
      for (const entry of zip.entries) {
        if (!isOfficePart(entry.name) || isOfficeRecord(entry.name) || entry.name === 'word/people.xml') continue;
        const xml = utf8(await readZipEntry(entry, budget));
        if (isDataSource(entry.name, xml)) { dataSources.push(entry.name); continue; }
        if (/^word\//i.test(entry.name) && /<w:(?:ins|del|moveFrom|moveTo)\s/i.test(xml)) trackedChanges = true;
        add(scrubOffice(entry.name, xml.replace(ABS_PATH, '')).found);
      }
      if (zip.entries.some(e => OOXML_COMMENT_RE.test(e.name))) {
        warnings.push('document contains comments in the body. stripping removes the names, not the comments');
      }
      if (trackedChanges) {
        warnings.push('document contains tracked changes in the body. accept or reject them in your editor before sharing');
      }
    } else if (ODF_TYPES.has(type)) {
      const odfMeta = await readText('meta.xml');
      if (odfMeta) {
        copyMeta(meta, xmlTags(odfMeta, [
          ['dc:title', 'Title'],
          ['dc:subject', 'Subject'],
          ['dc:description', 'Description'],
          ['meta:initial-creator', 'InitialCreator'],
          ['dc:creator', 'Author'],
          ['meta:printed-by', 'PrintedBy'],
          ['meta:creation-date', 'CreationDate'],
          ['dc:date', 'ModifyDate'],
          ['meta:print-date', 'PrintDate'],
          ['meta:generator', 'Generator'],
          ['meta:editing-cycles', 'Revision'],
          ['meta:editing-duration', 'EditingDuration'],
          ['meta:keyword', 'Keywords'],
        ]));
        const tpl = odfMeta.match(/<meta:template\b[^>]*xlink:href="([^"]+)"/i);
        if (tpl) meta.Template = decodeXmlEntities(tpl[1]);
        for (const m of odfMeta.matchAll(/<meta:user-defined\b[^>]*meta:name="([^"]+)"[^>]*>([\s\S]*?)<\/meta:user-defined>/gi)) {
          const val = stripXmlTags(m[2]);
          if (val) meta[`Custom:${decodeXmlEntities(m[1])}`] = val;
        }
      }
      const thumb = byName.get('Thumbnails/thumbnail.png');
      if (thumb) meta.Thumbnail = `Thumbnails/thumbnail.png (${thumb.uncompSize} bytes)`;
      if (byName.has(ODF_SIGNATURES)) {
        meta.DigitalSignature = 'present';
        warnings.push('document is digitally signed; a clean copy has no signature');
      }
      for (const entry of zip.entries.filter(e => isOdfPart(e.name))) {
        const xml = utf8(await readZipEntry(entry, sweepBudget, MAX_EMBEDDED));
        if (/<(?:text|table):tracked-changes[\s>]/i.test(xml)) {
          warnings.push('document contains tracked changes in the body. accept or reject them in your editor before sharing');
        }
        if (/<office:annotation[\s>]/i.test(xml)) {
          warnings.push('document contains comments in the body. stripping removes the names, not the comments');
        }
        add(scrubOdf(entry.name, xml).found);
      }
    } else if (type === 'application/epub+zip') {
      const isPackage = epubPackages(await readText('META-INF/container.xml'));
      for (const { name } of zip.entries.filter(e => isPackage(e.name))) {
        const opf = await readText(name);
        // Read the whole document, for the same reason the scrub does.
        const metaBlock = stripXmlComments(opf, ' ');
        copyMeta(meta, xmlTags(metaBlock, [
          ['dc:title', 'Title'],
          ['dc:creator', 'Author'],
          ['dc:contributor', 'Contributor'],
          ['dc:publisher', 'Publisher'],
          ['dc:date', 'CreationDate'],
          ['dc:rights', 'Copyright'],
          ['dc:subject', 'Subject'],
          ['dc:description', 'Description'],
          ['dc:source', 'Source'],
          ['dc:identifier', 'Identifier'],
        ]));
        add(scrubOpf(opf).found);
      }
      const purchase = zip.entries.filter(e => isEpubRecord(e.name));
      for (const entry of purchase) {
        const plist = utf8(await readZipEntry(entry, budget));
        for (const m of plist.matchAll(/<key>(appleId|userName|artistName|purchaseDate)<\/key>\s*<\w+>([^<]+)</gi)) {
          meta[{ appleid: 'AppleID', username: 'Owner', artistname: 'Author', purchasedate: 'PurchaseDate' }[m[1].toLowerCase()]] ??= decodeXmlEntities(m[2]).trim();
        }
      }
      if (purchase.length) meta.StoreRecord = purchase.map(e => e.name).join(', ');
      for (const entry of zip.entries.filter(e => isEpubPart(e.name))) {
        add(scrubEpubPage(entry.name, utf8(await readZipEntry(entry, sweepBudget, MAX_EMBEDDED))).found);
      }
    } else {
      // Generic ZIP archive metadata.
      if (zip.entries.some(e => e.flags & 0x01)) {
        encrypted = true;
        warnings.push('some files in this archive are encrypted');
      }
      if (zip.comment) meta.ArchiveComment = zip.comment;
      const entryComments = zip.entries.filter(e => e.comment).map(e => `${e.name}: ${e.comment}`);
      if (entryComments.length) meta.EntryComments = entryComments.join('; ');
      const osSet = new Set(zip.entries.map(e => ZIP_OS[e.versionMadeBy >> 8]).filter(Boolean));
      if (osSet.size && !(osSet.size === 1 && osSet.has('MS-DOS / Windows'))) {
        meta.CreatorOS = [...osSet].join(', ');
      }
      const uids = new Set();
      let newest = '';
      for (const e of zip.entries) {
        for (const id of inspectUnixExtra(e.cdExtra)) uids.add(id);
        for (const id of inspectUnixExtra(e.localExtra)) uids.add(id);
        const dt = dosDate(e.modDate, e.modTime);
        if (dt && dt > newest) newest = dt;
      }
      if (uids.size) meta.UnixOwner = [...uids].join('; ');
      if (newest) meta.ModifyDate = newest;
      if (zip.entries.some(e => isMacJunk(e.name))) meta.Software = 'macOS Archive Utility (__MACOSX)';
      if (zip.entries.some(e => embeddedKind(e.name))) {
        warnings.push('the files inside this archive are not checked or cleaned. unpack it and check them one by one');
      }
    }

    if (type !== 'application/zip') {
      const embedded = embeddedReport();
      for (const name of dataSources) embedded.unread(name);
      const mediaBudget = createBudget(MAX_EMBEDDED_TOTAL);
      for (const entry of zip.entries) {
        const kind = isMacJunk(entry.name) || isThumbnail(entry.name) ? null : embeddedKind(entry.name);
        if (kind === 'other') embedded.unread(entry.name);
        if (kind !== 'media') continue;
        try {
          embedded.add(entry.name, await readEmbedded(await readZipEntry(entry, mediaBudget, MAX_EMBEDDED), exifr));
        } catch {
          embedded.unread(entry.name);
        }
      }
      embedded.finish(meta, warnings);
    }
  } catch (err) {
    warnings.push(err.message || 'archive metadata could not be fully read');
    return { meta, failed: true, encrypted: false, warnings };
  }

  return { meta, failed: false, encrypted, warnings };
}

const CLEAN_CORE_XML = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n' +
  '<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" ' +
  'xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:dcterms="http://purl.org/dc/terms/" ' +
  'xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"/>';

const CLEAN_APP_XML = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n' +
  '<Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/extended-properties"/>';

const CLEAN_ODF_META = '<?xml version="1.0" encoding="UTF-8"?>\n' +
  '<office:document-meta xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0" office:version="1.2">' +
  '<office:meta/></office:document-meta>';

/** Strip metadata from DOCX, XLSX, PPTX, ODT, ODS, ODP, EPUB, or generic ZIP. */
export async function stripZipFile(bytes, type) {
  const zip = parseZip(bytes);
  const outEntries = [];
  const caveats = [];
  const kept = []; // embedded files that still hold whatever they held
  const budget = createBudget();
  const mediaBudget = createBudget(MAX_EMBEDDED_TOTAL);

  /** Copy an entry across, cleaning it first when it is a picture or clip. */
  const scrubBudget = createBudget(MAX_EMBEDDED_TOTAL);
  /** Rewrite one XML part. One that cannot be read is copied across and named. */
  const scrubEntry = async (entry, scrub) => {
    try {
      const xml = utf8(await readZipEntry(entry, scrubBudget, MAX_EMBEDDED));
      const clean = scrub(xml);
      if (clean !== xml) return { name: entry.name, data: encodeUtf8(clean) };
    } catch {
      kept.push(entry.name);
    }
    return copyEntry(entry);
  };
  const copyEntry = async entry => {
    const same = {
      name: entry.name, method: entry.method, crc: entry.crc,
      uncompSize: entry.uncompSize, compressedData: entry.compressedData,
    };
    const kind = embeddedKind(entry.name);
    if (kind === 'other') kept.push(entry.name);
    if (kind !== 'media') return same;
    try {
      const data = stripEmbedded(await readZipEntry(entry, mediaBudget, MAX_EMBEDDED));
      return { name: entry.name, data };
    } catch {
      kept.push(entry.name);
      return same;
    }
  };

  if (OOXML_TYPES.has(type)) {
    const removed = new Set();
    const hasPrinters = zip.entries.some(e => OOXML_PRINTER_RE.test(e.name));
    const hasPptComments = zip.entries.some(e => /^ppt\/comments\//i.test(e.name));
    for (const entry of zip.entries) {
      if (isMacJunk(entry.name)) continue;
      if (
        entry.name === 'docProps/custom.xml' ||
        /^docProps\/thumbnail\./i.test(entry.name) ||
        entry.name === 'word/people.xml' ||
        isOfficeRecord(entry.name) ||
        OOXML_PRINTER_RE.test(entry.name) ||
        (entry.name === 'ppt/commentAuthors.xml' && !hasPptComments)
      ) {
        removed.add(entry.name);
        continue;
      }
      if (isCoreProperties(entry.name)) {
        outEntries.push({ name: entry.name, data: encodeUtf8(CLEAN_CORE_XML) });
      } else if (entry.name === 'docProps/app.xml') {
        outEntries.push({ name: entry.name, data: encodeUtf8(CLEAN_APP_XML) });
      } else if (entry.name === 'xl/workbook.xml') {
        outEntries.push(await scrubEntry(entry, xml => scrubOffice(entry.name, xml.replace(ABS_PATH, '')).xml));
      } else if (entry.name === 'word/settings.xml') {
        const xml = utf8(await readZipEntry(entry, budget))
          .replace(/<w:attachedTemplate\b[^>]*\/>/gi, '')
          .replace(/<w:attachedTemplate\b[^>]*>[\s\S]*?<\/w:attachedTemplate>/gi, '');
        outEntries.push({ name: entry.name, data: encodeUtf8(scrubOffice(entry.name, xml).xml) });
      } else if (entry.name === 'word/_rels/settings.xml.rels') {
        const xml = utf8(await readZipEntry(entry, budget))
          .replace(/<Relationship\b[^>]*\/?>/gi, tag => (isLeakySettingsRel(tag) ? '' : tag));
        outEntries.push({ name: entry.name, data: encodeUtf8(xml) });
      } else if (isOfficePart(entry.name)) {
        outEntries.push(await scrubEntry(entry, xml => {
          if (isDataSource(entry.name, xml)) kept.push(entry.name);
          const clean = scrubOffice(entry.name, xml).xml;
          return hasPrinters ? clean.replace(/<w:printerSettings\s[^<>]*\/>/gi, '') : clean;
        }));
      } else if (hasPrinters && /^xl\/(?:worksheets|chartsheets|dialogsheets)\/[^/]+\.xml$/i.test(entry.name)) {
        // The page setup points at the printer file, which is gone.
        outEntries.push(await scrubEntry(entry, xml => xml.replace(/<(?:\w+:)?pageSetup\s[^<>]*>/gi, tag => tag.replace(/\s[\w]+:id="[^"]*"/i, ''))));
      } else {
        outEntries.push(await copyEntry(entry));
      }
    }
    if (removed.size) {
      const removedLower = new Set([...removed].map(n => n.toLowerCase()));
      // Remove dangling references from every .rels file and [Content_Types].xml.
      for (let i = 0; i < outEntries.length; i++) {
        const e = outEntries[i];
        if (e.name.endsWith('.rels')) {
          const orig = e.data ? utf8(e.data) : utf8(await readZipEntry(zip.entries.find(z => z.name === e.name), budget));
          const cleaned = orig.replace(/<Relationship\b[^>]*\/?>/gi, tag => {
            const tm = tag.match(/\bTarget="([^"]+)"/i);
            if (!tm) return tag;
            const resolved = resolveRelTarget(e.name, decodeXmlEntities(tm[1]));
            return resolved && removedLower.has(resolved.toLowerCase()) ? '' : tag;
          });
          if (cleaned !== orig) outEntries[i] = { name: e.name, data: encodeUtf8(cleaned) };
        } else if (e.name === '[Content_Types].xml') {
          const orig = utf8(await readZipEntry(zip.entries.find(z => z.name === e.name), budget));
          const cleaned = orig.replace(/<Override\b[^>]*\/?>/gi, tag => {
            const pm = tag.match(/\bPartName="\/?([^"]+)"/i);
            if (!pm) return tag;
            return removedLower.has(decodeXmlEntities(pm[1]).toLowerCase()) ? '' : tag;
          });
          if (cleaned !== orig) outEntries[i] = { name: e.name, data: encodeUtf8(cleaned) };
        }
      }
    }
    if (zip.entries.some(e => OOXML_COMMENT_RE.test(e.name))) {
      caveats.push('body comments kept, without names');
    }
  } else if (ODF_TYPES.has(type)) {
    let removedThumb = false;
    // Keep mimetype first and stored uncompressed per OpenDocument spec.
    const sorted = [...zip.entries].sort((a, b) => (a.name === 'mimetype' ? -1 : b.name === 'mimetype' ? 1 : 0));
    for (const entry of sorted) {
      if (isMacJunk(entry.name)) continue;
      if (entry.name === 'Thumbnails/thumbnail.png') { removedThumb = true; continue; }
      if (entry.name === ODF_SIGNATURES) continue; // it no longer matches, and it names the signer
      if (entry.name === 'mimetype') {
        outEntries.push({ name: 'mimetype', data: await readZipEntry(entry, budget), store: true });
      } else if (/(?:^|\/)meta\.xml$/.test(entry.name)) {
        outEntries.push({ name: entry.name, data: encodeUtf8(CLEAN_ODF_META) });
      } else if (entry.name === 'META-INF/manifest.xml' && removedThumb) {
        const xml = utf8(await readZipEntry(entry, budget))
          .replace(/<manifest:file-entry\b[^>]*manifest:full-path="Thumbnails\/thumbnail\.png"[^>]*\/>/gi, '');
        outEntries.push({ name: entry.name, data: encodeUtf8(xml) });
      } else if (isOdfPart(entry.name)) {
        outEntries.push(await scrubEntry(entry, xml => scrubOdf(entry.name, xml).xml));
      } else {
        outEntries.push(await copyEntry(entry));
      }
    }
    // Re-check manifest if Thumbnails/thumbnail.png appeared after META-INF/manifest.xml.
    if (removedThumb) {
      const idx = outEntries.findIndex(e => e.name === 'META-INF/manifest.xml' && !e.data);
      if (idx >= 0) {
        const xml = utf8(await readZipEntry(zip.entries.find(z => z.name === 'META-INF/manifest.xml'), budget))
          .replace(/<manifest:file-entry\b[^>]*manifest:full-path="Thumbnails\/thumbnail\.png"[^>]*\/>/gi, '');
        outEntries[idx] = { name: 'META-INF/manifest.xml', data: encodeUtf8(xml) };
      }
    }
  } else if (type === 'application/epub+zip') {
    const containerEntry = zip.entries.find(e => e.name === 'META-INF/container.xml');
    const isPackage = epubPackages(containerEntry ? utf8(await readZipEntry(containerEntry, budget)) : '');

    const sorted = [...zip.entries].sort((a, b) => (a.name === 'mimetype' ? -1 : b.name === 'mimetype' ? 1 : 0));
    for (const entry of sorted) {
      if (isMacJunk(entry.name)) continue;
      if (entry.name === 'mimetype') {
        outEntries.push({ name: 'mimetype', data: await readZipEntry(entry, budget), store: true });
      } else if (isPackage(entry.name)) {
        outEntries.push({ name: entry.name, data: encodeUtf8(scrubOpf(utf8(await readZipEntry(entry, budget))).xml) });
      } else if (isEpubRecord(entry.name)) {
        continue;
      } else if (isEpubPart(entry.name)) {
        outEntries.push(await scrubEntry(entry, xml => scrubEpubPage(entry.name, xml).xml));
      } else {
        outEntries.push(await copyEntry(entry));
      }
    }
  } else {
    // Generic ZIP: clear archive comment, entry comments, timestamps, OS creator, Unix UID/GID extras, and macOS resource forks.
    if (zip.entries.some(e => e.flags & 0x01)) throw new Error('archives with encrypted files cannot be cleaned here');
    for (const entry of zip.entries) {
      if (isMacJunk(entry.name)) continue;
      outEntries.push({
        name: entry.name, nameBytes: entry.nameBytes, flags: entry.flags, method: entry.method, crc: entry.crc,
        uncompSize: entry.uncompSize, compressedData: entry.compressedData,
        localExtra: entry.localExtra, cdExtra: entry.cdExtra,
      });
    }
  }

  const out = await buildZip(outEntries);
  if (kept.length) caveats.push(`not cleaned inside: ${listNames(kept)}`);
  return { bytes: out, type, note: caveats.length ? `lossless (${caveats.join(', ')})` : 'lossless', kept };
}
