import assert from 'node:assert/strict';
import test from 'node:test';

import * as meta from '../public/js/tools/meta.js';
import { buildZip, parseZip, readZipEntry } from '../public/js/tools/meta/zip.js';
import {
  concat, crc32, deflate, encodeUtf8, oggCrc32, u32be, utf8, w16le, w32be, w32le,
} from '../public/js/tools/meta/util.js';

// ── Builders for synthetic test files ───────────────────────────────────────

function pngChunk(type, data) {
  const buf = new Uint8Array(12 + data.length);
  w32be(buf, 0, data.length);
  buf.set(encodeUtf8(type), 4);
  buf.set(data, 8);
  w32be(buf, 8 + data.length, crc32(buf, 4, 8 + data.length));
  return buf;
}

function makeJpegWithMeta() {
  const soi = Uint8Array.from([0xff, 0xd8]);
  const app0 = Uint8Array.from([0xff, 0xe0, 0x00, 0x10, 0x4a, 0x46, 0x49, 0x46, 0x00, 1, 1, 0, 0, 1, 0, 1, 0, 0]);
  const xmpPayload = encodeUtf8(
    'http://ns.adobe.com/xap/1.0/\0' +
    '<x:xmpmeta xmlns:x="adobe:ns:meta/"><rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#">' +
    '<rdf:Description xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:xmp="http://ns.adobe.com/xap/1.0/" xmp:CreatorTool="SecretCam 1.0">' +
    '<dc:creator><rdf:Seq><rdf:li>Jane Doe</rdf:li></rdf:Seq></dc:creator>' +
    '</rdf:Description></rdf:RDF></x:xmpmeta>',
  );
  const app1 = new Uint8Array(4 + xmpPayload.length);
  app1[0] = 0xff; app1[1] = 0xe1;
  app1[2] = ((xmpPayload.length + 2) >> 8) & 0xff;
  app1[3] = (xmpPayload.length + 2) & 0xff;
  app1.set(xmpPayload, 4);

  const commentText = encodeUtf8('confidential location note');
  const com = new Uint8Array(4 + commentText.length);
  com[0] = 0xff; com[1] = 0xfe;
  com[2] = ((commentText.length + 2) >> 8) & 0xff;
  com[3] = (commentText.length + 2) & 0xff;
  com.set(commentText, 4);

  const sos = Uint8Array.from([0xff, 0xda, 0x00, 0x08, 0x01, 0x01, 0x00, 0x00, 0x3f, 0x00, 0x11, 0x22, 0xff, 0x00, 0x33]);
  const eoi = Uint8Array.from([0xff, 0xd9]);
  const trailing = encodeUtf8('hidden-trailing-payload');
  return concat([soi, app0, app1, com, sos, eoi, trailing]);
}

async function makePngWithMeta() {
  const sig = Uint8Array.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
  const ihdr = pngChunk('IHDR', Uint8Array.from([0, 0, 0, 1, 0, 0, 0, 1, 8, 2, 0, 0, 0]));
  const text = pngChunk('tEXt', encodeUtf8('Author\0Alice Smith'));
  const zBody = await deflate(encodeUtf8('Stable Diffusion prompt: secret'), 'deflate');
  const ztxt = pngChunk('zTXt', concat([encodeUtf8('parameters\0'), Uint8Array.from([0]), zBody]));
  const itxt = pngChunk('iTXt', concat([
    encodeUtf8('XML:com.adobe.xmp\0'), Uint8Array.from([0, 0, 0, 0]),
    encodeUtf8('<x:xmpmeta><rdf:Description xmp:CreatorTool="GIMP 2.10"/></x:xmpmeta>'),
  ]));
  const time = pngChunk('tIME', Uint8Array.from([0x07, 0xea, 12, 25, 10, 30, 0]));
  const idat = pngChunk('IDAT', Uint8Array.from([0x78, 0x9c, 0x63, 0x00, 0x00, 0x00, 0x02, 0x00, 0x01]));
  const iend = pngChunk('IEND', new Uint8Array(0));
  return concat([sig, ihdr, text, ztxt, itxt, time, idat, iend]);
}

function makeWebpWithMeta() {
  const vp8xPayload = new Uint8Array(10);
  vp8xPayload[0] = 0x04 | 0x08; // XMP + EXIF flags
  const chunk = (id, data) => {
    const pad = data.length % 2 ? Uint8Array.from([0]) : new Uint8Array(0);
    const hdr = new Uint8Array(8);
    hdr.set(encodeUtf8(id), 0);
    w32le(hdr, 4, data.length);
    return concat([hdr, data, pad]);
  };
  const vp8 = chunk('VP8 ', Uint8Array.from([1, 2, 3, 4]));
  const xmp = chunk('XMP ', encodeUtf8('<x:xmpmeta><rdf:Description xmp:CreatorTool="Photoshop" dc:creator="Bob"/></x:xmpmeta>'));
  const body = concat([chunk('VP8X', vp8xPayload), vp8, xmp]);
  const hdr = new Uint8Array(12);
  hdr.set(encodeUtf8('RIFF'), 0);
  w32le(hdr, 4, 4 + body.length);
  hdr.set(encodeUtf8('WEBP'), 8);
  return concat([hdr, body]);
}

function makeGifWithMeta() {
  const header = encodeUtf8('GIF89a');
  const lsd = Uint8Array.from([1, 0, 1, 0, 0x00, 0, 0]);
  const commentBytes = encodeUtf8('shot in secret studio');
  const commentExt = concat([Uint8Array.from([0x21, 0xfe, commentBytes.length]), commentBytes, Uint8Array.from([0])]);
  const xmpData = encodeUtf8('<x:xmpmeta><rdf:Description xmp:CreatorTool="Ezgif"/></x:xmpmeta>');
  const xmpTrailer = Uint8Array.from([0x01, 0x00, 0x00]);
  const xmpExt = concat([Uint8Array.from([0x21, 0xff, 11]), encodeUtf8('XMP DataXMP'), xmpData, xmpTrailer]);
  const img = Uint8Array.from([0x2c, 0, 0, 0, 0, 1, 0, 1, 0, 0, 2, 2, 0x44, 0x01, 0x00]);
  const trailer = Uint8Array.from([0x3b]);
  return concat([header, lsd, commentExt, xmpExt, img, trailer]);
}

function box(type, payload) {
  const hdr = new Uint8Array(8);
  w32be(hdr, 0, 8 + payload.length);
  hdr.set(encodeUtf8(type), 4);
  return concat([hdr, payload]);
}

function makeMp4WithMeta() {
  const ftyp = box('ftyp', concat([encodeUtf8('isom'), new Uint8Array(4), encodeUtf8('isommp42')]));
  // mvhd v0 with creation_time = 2026-01-01 UTC in Mac epoch (1904).
  const mvhdBody = new Uint8Array(100);
  const mac2026 = Math.floor(Date.UTC(2026, 0, 1) / 1000) + 2082844800;
  w32be(mvhdBody, 4, mac2026);
  w32be(mvhdBody, 8, mac2026);
  const mvhd = box('mvhd', mvhdBody);

  // QuickTime meta with keys + ilst containing GPS ISO-6709 and Apple Make/Model.
  const keysEntries = ['com.apple.quicktime.location.ISO6709', 'com.apple.quicktime.make', 'com.apple.quicktime.model'];
  const keyBufs = keysEntries.map(k => {
    const kb = encodeUtf8(k);
    const out = new Uint8Array(8 + kb.length);
    w32be(out, 0, 8 + kb.length);
    out.set(encodeUtf8('mdta'), 4);
    out.set(kb, 8);
    return out;
  });
  const keysHdr = new Uint8Array(8);
  w32be(keysHdr, 4, keysEntries.length);
  const keysBox = box('keys', concat([keysHdr, ...keyBufs]));

  const ilstItem = (idx, text) => {
    const val = encodeUtf8(text);
    const dataHdr = new Uint8Array(8);
    w32be(dataHdr, 0, 1); // UTF-8
    const dataBox = box('data', concat([dataHdr, val]));
    const itemHdr = new Uint8Array(8);
    w32be(itemHdr, 0, 8 + dataBox.length);
    w32be(itemHdr, 4, idx);
    return concat([itemHdr, dataBox]);
  };
  const ilstBox = box('ilst', concat([
    ilstItem(1, '+37.3318-122.0312+042.5/'),
    ilstItem(2, 'Apple'),
    ilstItem(3, 'iPhone 16 Pro'),
  ]));
  const metaBox = box('meta', concat([new Uint8Array(4), keysBox, ilstBox]));

  // Build stco pointing to mdat payload offset (moov placed BEFORE mdat!).
  const mdatPayload = encodeUtf8('REAL_VIDEO_FRAMES_PAYLOAD');
  const mdat = box('mdat', mdatPayload);

  // Compute initial stco offset for moov-before-mdat: ftyp + moov(mvhd + trak(mdia(minf(stbl(stco)))) + meta) + 8
  const stcoPlaceholder = new Uint8Array(12);
  w32be(stcoPlaceholder, 4, 1);
  const makeTrak = offset => {
    const stco = new Uint8Array(12);
    w32be(stco, 4, 1);
    w32be(stco, 8, offset);
    return box('trak', box('mdia', box('minf', box('stbl', box('stco', stco)))));
  };
  const probeMoov = box('moov', concat([mvhd, makeTrak(0), metaBox]));
  const mdatPayloadOffset = ftyp.length + probeMoov.length + 8;
  const realMoov = box('moov', concat([mvhd, makeTrak(mdatPayloadOffset), metaBox]));
  return { bytes: concat([ftyp, realMoov, mdat]), mdatPayload };
}

function makeOggOpusWithMeta() {
  const mkPage = (headerType, seq, payload) => {
    const hdr = new Uint8Array(27 + 1 + payload.length);
    hdr.set(encodeUtf8('OggS'), 0);
    hdr[5] = headerType;
    w32le(hdr, 14, 0x12345678);
    w32le(hdr, 18, seq);
    hdr[26] = 1;
    hdr[27] = payload.length;
    hdr.set(payload, 28);
    w32le(hdr, 22, oggCrc32(hdr));
    return hdr;
  };
  const opusHead = concat([encodeUtf8('OpusHead'), new Uint8Array(11)]);
  const vendor = encodeUtf8('libopus 1.4');
  const tag1 = encodeUtf8('ARTIST=Secret Musician');
  const tag2 = encodeUtf8('COMMENT=Private demo');
  const cmt = new Uint8Array(8 + 4 + vendor.length + 4 + 4 + tag1.length + 4 + tag2.length);
  let p = 0;
  cmt.set(encodeUtf8('OpusTags'), p); p += 8;
  w32le(cmt, p, vendor.length); p += 4;
  cmt.set(vendor, p); p += vendor.length;
  w32le(cmt, p, 2); p += 4;
  w32le(cmt, p, tag1.length); p += 4;
  cmt.set(tag1, p); p += tag1.length;
  w32le(cmt, p, tag2.length); p += 4;
  cmt.set(tag2, p);
  const audio = encodeUtf8('OPUS_AUDIO_FRAME_BYTES');
  return concat([mkPage(0x02, 0, opusHead), mkPage(0x00, 1, cmt), mkPage(0x04, 2, audio)]);
}

// ── Tests ───────────────────────────────────────────────────────────────────

test('meta images: JPEG, PNG, WebP, GIF, and SVG inspect and losslessly strip to score 100', async () => {
  // JPEG
  const jpg = makeJpegWithMeta();
  assert.equal(meta.detectType(jpg), 'image/jpeg');
  const jpgRes = await meta.readMeta(jpg, 'image/jpeg', null);
  assert.equal(jpgRes.meta.Comment, 'confidential location note');
  assert.equal(jpgRes.meta.creator, 'Jane Doe');
  assert.equal(jpgRes.meta.CreatorTool, 'SecretCam 1.0');
  const jpgClean = await meta.stripBytes(jpg, 'image/jpeg', { meta: jpgRes.meta });
  assert.equal(meta.detectType(jpgClean.bytes), 'image/jpeg');
  assert.ok(!utf8(jpgClean.bytes).includes('Jane Doe'));
  assert.ok(!utf8(jpgClean.bytes).includes('hidden-trailing-payload'));
  assert.deepEqual((await meta.readMeta(jpgClean.bytes, 'image/jpeg', null)).meta, {});

  // PNG
  const png = await makePngWithMeta();
  assert.equal(meta.detectType(png), 'image/png');
  const pngRes = await meta.readMeta(png, 'image/png', null);
  assert.equal(pngRes.meta.Author, 'Alice Smith');
  assert.match(pngRes.meta.parameters, /Stable Diffusion/);
  assert.equal(pngRes.meta.CreatorTool, 'GIMP 2.10');
  assert.ok(pngRes.meta.ModifyDate);
  const pngClean = await meta.stripBytes(png, 'image/png');
  assert.equal(meta.detectType(pngClean.bytes), 'image/png');
  assert.deepEqual((await meta.readMeta(pngClean.bytes, 'image/png', null)).meta, {});

  // WebP
  const webp = makeWebpWithMeta();
  assert.equal(meta.detectType(webp), 'image/webp');
  const webpRes = await meta.readMeta(webp, 'image/webp', null);
  assert.equal(webpRes.meta.CreatorTool, 'Photoshop');
  assert.equal(webpRes.meta.creator, 'Bob');
  const webpClean = await meta.stripBytes(webp, 'image/webp');
  assert.equal(meta.detectType(webpClean.bytes), 'image/webp');
  assert.equal(webpClean.bytes[20] & (0x04 | 0x08), 0); // VP8X XMP & EXIF flags cleared
  assert.deepEqual((await meta.readMeta(webpClean.bytes, 'image/webp', null)).meta, {});

  // GIF
  const gif = makeGifWithMeta();
  assert.equal(meta.detectType(gif), 'image/gif');
  const gifRes = await meta.readMeta(gif, 'image/gif', null);
  assert.equal(gifRes.meta.Comment, 'shot in secret studio');
  assert.equal(gifRes.meta.CreatorTool, 'Ezgif');
  const gifClean = await meta.stripBytes(gif, 'image/gif');
  assert.equal(meta.detectType(gifClean.bytes), 'image/gif');
  assert.deepEqual((await meta.readMeta(gifClean.bytes, 'image/gif', null)).meta, {});

  // SVG
  const svg = encodeUtf8(
    '<?xml version="1.0"?>\n<!-- Created by Inkscape -->\n' +
    '<svg xmlns="http://www.w3.org/2000/svg" inkscape:export-filename="/Users/darsh/secret.png" sodipodi:docname="draft.svg">' +
    '<title>Internal Diagram</title><metadata><rdf:RDF><dc:creator>Darsh</dc:creator></rdf:RDF></metadata>' +
    '<rect width="10" height="10"/></svg>',
  );
  assert.equal(meta.detectType(svg), 'image/svg+xml');
  const svgRes = await meta.readMeta(svg, 'image/svg+xml');
  assert.equal(svgRes.meta.ExportFilename, '/Users/darsh/secret.png');
  assert.equal(svgRes.meta.DocName, 'draft.svg');
  assert.equal(svgRes.meta.creator, 'Darsh');
  const svgClean = await meta.stripBytes(svg, 'image/svg+xml');
  assert.equal(meta.detectType(svgClean.bytes), 'image/svg+xml');
  assert.ok(utf8(svgClean.bytes).includes('<rect width="10" height="10"/>'));
  assert.deepEqual((await meta.readMeta(svgClean.bytes, 'image/svg+xml')).meta, {});
});

test('meta PDF: inspects and scrubs Info, compressed XMP, ObjStm, and /ID while preserving byte offsets', async () => {
  const xmpRaw = encodeUtf8('<x:xmpmeta><rdf:Description xmp:CreatorTool="Adobe InDesign" dc:creator="Eve"/></x:xmpmeta>');
  const xmpDef = await deflate(xmpRaw, 'deflate');
  const objStmRaw = encodeUtf8('9 0 << /Author (Hidden ObjStm Author) /Producer (Secret Engine) >>');
  const objStmDef = await deflate(objStmRaw, 'deflate');

  const part1 = encodeUtf8(
    '%PDF-1.7\n' +
    '1 0 obj << /Type /Catalog /Metadata 3 0 R >> endobj\n' +
    '2 0 obj << /Author (Alice Writer) /Creator (Microsoft Word) /CreationDate (D:20260115123000Z) >> endobj\n' +
    `3 0 obj << /Type /Metadata /Subtype /XML /Filter /FlateDecode /Length ${xmpDef.length} >>\nstream\n`,
  );
  const part2 = encodeUtf8(`\nendstream\nendobj\n4 0 obj << /Type /ObjStm /N 1 /First 4 /Filter /FlateDecode /Length ${objStmDef.length} >>\nstream\n`);
  const part3 = encodeUtf8(
    '\nendstream\nendobj\n' +
    'trailer << /Root 1 0 R /Info 2 0 R /ID [<deadbeef1234> <cafebabe5678>] >>\n%%EOF\n',
  );
  const pdf = concat([part1, xmpDef, part2, objStmDef, part3]);

  assert.equal(meta.detectType(pdf), 'application/pdf');
  const inspected = await meta.readMeta(pdf, 'application/pdf');
  assert.equal(inspected.failed, false);
  assert.equal(inspected.meta.Author, 'Hidden ObjStm Author');
  assert.equal(inspected.meta.Creator, 'Microsoft Word');
  assert.equal(inspected.meta.CreatorTool, 'Adobe InDesign');
  assert.equal(inspected.meta.DocumentID, 'deadbeef1234');

  const stripped = await meta.stripBytes(pdf, 'application/pdf');
  // Byte length is preserved so all xref offsets stay intact.
  assert.equal(stripped.bytes.length, pdf.length);
  const rawOut = utf8(stripped.bytes);
  assert.ok(!rawOut.includes('Alice Writer'));
  assert.ok(!rawOut.includes('Microsoft Word'));
  assert.ok(!rawOut.includes('deadbeef1234'));

  const reinspected = await meta.readMeta(stripped.bytes, 'application/pdf');
  assert.deepEqual(reinspected.meta, {});
  assert.equal(meta.scoreMetadata(reinspected.meta).score, 100);

  // Encrypted PDF must fail inspection and refuse stripping.
  const encPdf = encodeUtf8('%PDF-1.7\ntrailer << /Encrypt 5 0 R >>\n%%EOF\n');
  const encRes = await meta.readMeta(encPdf, 'application/pdf');
  assert.equal(encRes.failed, true);
  await assert.rejects(() => meta.stripBytes(encPdf, 'application/pdf'), /encrypted/);

  // Digitally signed PDF warns the user.
  const signedPdf = encodeUtf8('%PDF-1.7\n1 0 obj << /Type /Sig /ByteRange [0 10 20 30] /Contents <ab> >> endobj\n%%EOF\n');
  const signedRes = await meta.readMeta(signedPdf, 'application/pdf');
  assert.ok(signedRes.warnings.some(w => /signature/i.test(w)));
});

test('meta Office, ODF, EPUB, and ZIP: inspects and strips metadata cleanly', async () => {
  // DOCX with core, app, custom, thumbnail, comments, and tracked changes.
  const docx = await buildZip([
    { name: '[Content_Types].xml', data: encodeUtf8('<Types><Override PartName="/docProps/custom.xml" ContentType="x"/></Types>') },
    { name: '_rels/.rels', data: encodeUtf8('<Relationships><Relationship Target="docProps/custom.xml"/></Relationships>') },
    { name: 'word/document.xml', data: encodeUtf8('<w:document><w:ins w:author="Bob Reviewer"/></w:document>') },
    { name: 'word/comments.xml', data: encodeUtf8('<w:comments><w:comment w:author="Carol Editor"/></w:comments>') },
    { name: 'docProps/core.xml', data: encodeUtf8('<cp:coreProperties><dc:creator>Alice Author</dc:creator><cp:lastModifiedBy>Dave</cp:lastModifiedBy></cp:coreProperties>') },
    { name: 'docProps/app.xml', data: encodeUtf8('<Properties><Application>Microsoft Word</Application><Company>Acme Corp</Company></Properties>') },
    { name: 'docProps/custom.xml', data: encodeUtf8('<Properties><property name="Client"><vt:lpwstr>SecretCo</vt:lpwstr></property></Properties>') },
    { name: 'docProps/thumbnail.jpeg', data: Uint8Array.from([1, 2, 3, 4]) },
  ]);
  assert.equal(meta.detectType(docx), 'application/vnd.openxmlformats-officedocument.wordprocessingml.document');
  const docxRes = await meta.readMeta(docx, meta.detectType(docx));
  assert.equal(docxRes.meta.Author, 'Alice Author');
  assert.equal(docxRes.meta.Company, 'Acme Corp');
  assert.equal(docxRes.meta['Custom:Client'], 'SecretCo');
  assert.equal(docxRes.meta.CommentAuthors, 'Carol Editor');
  assert.equal(docxRes.meta.TrackedChangeAuthors, 'Bob Reviewer');
  assert.equal(docxRes.warnings.length, 2);

  const docxClean = await meta.stripBytes(docx, meta.detectType(docx));
  const parsedClean = parseZip(docxClean.bytes);
  assert.ok(!parsedClean.entries.some(e => e.name === 'docProps/custom.xml' || e.name === 'docProps/thumbnail.jpeg'));
  const docxRe = await meta.readMeta(docxClean.bytes, meta.detectType(docxClean.bytes));
  assert.equal(docxRe.meta.Author, undefined);
  assert.equal(docxRe.meta.Company, undefined);
  assert.equal(docxRe.meta['Custom:Client'], undefined);

  // ODT keeps mimetype stored uncompressed first.
  const odt = await buildZip([
    { name: 'mimetype', data: encodeUtf8('application/vnd.oasis.opendocument.text'), store: true },
    { name: 'content.xml', data: encodeUtf8('<office:document-content/>') },
    { name: 'meta.xml', data: encodeUtf8('<office:document-meta><office:meta><dc:creator>ODF Author</dc:creator><meta:generator>LibreOffice</meta:generator></office:meta></office:document-meta>') },
    { name: 'Thumbnails/thumbnail.png', data: Uint8Array.from([9, 9, 9]) },
    { name: 'META-INF/manifest.xml', data: encodeUtf8('<manifest:manifest><manifest:file-entry manifest:full-path="Thumbnails/thumbnail.png"/></manifest:manifest>') },
  ]);
  assert.equal(meta.detectType(odt), 'application/vnd.oasis.opendocument.text');
  const odtRes = await meta.readMeta(odt, 'application/vnd.oasis.opendocument.text');
  assert.equal(odtRes.meta.Author, 'ODF Author');
  const odtClean = await meta.stripBytes(odt, 'application/vnd.oasis.opendocument.text');
  const odtParsed = parseZip(odtClean.bytes);
  assert.equal(odtParsed.entries[0].name, 'mimetype');
  assert.equal(odtParsed.entries[0].method, 0);
  assert.deepEqual((await meta.readMeta(odtClean.bytes, 'application/vnd.oasis.opendocument.text')).meta, {});

  // EPUB
  const epub = await buildZip([
    { name: 'mimetype', data: encodeUtf8('application/epub+zip'), store: true },
    { name: 'META-INF/container.xml', data: encodeUtf8('<container><rootfiles><rootfile full-path="OEBPS/content.opf"/></rootfiles></container>') },
    { name: 'OEBPS/content.opf', data: encodeUtf8('<package><metadata><dc:creator>Ebook Writer</dc:creator><dc:publisher>Secret Press</dc:publisher><dc:language>en</dc:language></metadata></package>') },
  ]);
  assert.equal(meta.detectType(epub), 'application/epub+zip');
  assert.equal((await meta.readMeta(epub, 'application/epub+zip')).meta.Author, 'Ebook Writer');
  const epubClean = await meta.stripBytes(epub, 'application/epub+zip');
  assert.deepEqual((await meta.readMeta(epubClean.bytes, 'application/epub+zip')).meta, {});

  // Generic ZIP with archive comment and Unix UID/GID extra field.
  const unixExtra = new Uint8Array(11);
  w16le(unixExtra, 0, 0x7875);
  w16le(unixExtra, 2, 7);
  unixExtra[4] = 1; // version
  unixExtra[5] = 2; w16le(unixExtra, 6, 501); // uid 501
  unixExtra[8] = 2; w16le(unixExtra, 9, 20);  // gid 20
  const rawZip = await buildZip([{ name: 'notes.txt', data: encodeUtf8('hello') }], { comment: 'secret zip comment' });
  assert.equal(meta.detectType(rawZip), 'application/zip');
  assert.equal((await meta.readMeta(rawZip, 'application/zip')).meta.ArchiveComment, 'secret zip comment');
  const cleanZip = await meta.stripBytes(rawZip, 'application/zip');
  assert.deepEqual((await meta.readMeta(cleanZip.bytes, 'application/zip')).meta, {});
});

test('meta audio & video: MP3, FLAC, WAV, OGG Opus, and MP4/MOV inspect and losslessly strip', async () => {
  // MP3 with ID3v2.3 + MPEG frame + ID3v1
  const artistPayload = concat([Uint8Array.from([3]), encodeUtf8('Secret Artist')]);
  const frameHdr = new Uint8Array(10);
  frameHdr.set(encodeUtf8('TPE1'), 0);
  w32be(frameHdr, 4, artistPayload.length);
  const id3Size = 10 + artistPayload.length;
  const id3Hdr = Uint8Array.from([0x49, 0x44, 0x33, 3, 0, 0, 0, 0, (id3Size >> 7) & 0x7f, id3Size & 0x7f]);
  // Minimal valid MPEG-1 Layer III 128kbps 44.1kHz frame (417 bytes)
  const mpegFrame = new Uint8Array(417);
  mpegFrame[0] = 0xff; mpegFrame[1] = 0xfb; mpegFrame[2] = 0x90; mpegFrame[3] = 0x00;
  const id3v1 = new Uint8Array(128);
  id3v1.set(encodeUtf8('TAG'), 0);
  id3v1.set(encodeUtf8('Old Song Title'), 3);
  const mp3 = concat([id3Hdr, frameHdr, artistPayload, mpegFrame, mpegFrame, id3v1]);

  assert.equal(meta.detectType(mp3), 'audio/mpeg');
  const mp3Res = await meta.readMeta(mp3, 'audio/mpeg');
  assert.equal(mp3Res.meta.Artist, 'Secret Artist');
  assert.equal(mp3Res.meta.Title, 'Old Song Title');
  const mp3Clean = await meta.stripBytes(mp3, 'audio/mpeg');
  assert.equal(meta.detectType(mp3Clean.bytes), 'audio/mpeg');
  assert.equal(mp3Clean.bytes.length, mpegFrame.length * 2);
  assert.deepEqual((await meta.readMeta(mp3Clean.bytes, 'audio/mpeg')).meta, {});

  // FLAC with STREAMINFO + VORBIS_COMMENT + PICTURE + audio
  const streamInfo = concat([Uint8Array.from([0x00, 0, 0, 34]), new Uint8Array(34)]);
  const vcVendor = encodeUtf8('reference libFLAC');
  const vcTag = encodeUtf8('ARTIST=FLAC Singer');
  const vcBody = new Uint8Array(4 + vcVendor.length + 4 + 4 + vcTag.length);
  w32le(vcBody, 0, vcVendor.length);
  vcBody.set(vcVendor, 4);
  w32le(vcBody, 4 + vcVendor.length, 1);
  w32le(vcBody, 8 + vcVendor.length, vcTag.length);
  vcBody.set(vcTag, 12 + vcVendor.length);
  const vcBlock = concat([Uint8Array.from([0x04, 0, 0, vcBody.length]), vcBody]);
  const picBlock = concat([Uint8Array.from([0x86, 0, 0, 4]), Uint8Array.from([1, 2, 3, 4])]);
  const flacAudio = encodeUtf8('FLAC_FRAMES');
  const flac = concat([encodeUtf8('fLaC'), streamInfo, vcBlock, picBlock, flacAudio]);

  assert.equal(meta.detectType(flac), 'audio/flac');
  const flacRes = await meta.readMeta(flac, 'audio/flac');
  assert.equal(flacRes.meta.Artist, 'FLAC Singer');
  assert.equal(flacRes.meta.CoverArt, '1 embedded image');
  const flacClean = await meta.stripBytes(flac, 'audio/flac');
  assert.equal(meta.detectType(flacClean.bytes), 'audio/flac');
  assert.ok(utf8(flacClean.bytes).endsWith('FLAC_FRAMES'));
  assert.deepEqual((await meta.readMeta(flacClean.bytes, 'audio/flac')).meta, {});

  // WAV with LIST/INFO + fmt + data
  const fmtData = new Uint8Array(16);
  const pcmData = encodeUtf8('PCM_SAMPLES!');
  const iart = encodeUtf8('Studio Engineer\0');
  const iartChunk = new Uint8Array(8 + iart.length);
  iartChunk.set(encodeUtf8('IART'), 0); w32le(iartChunk, 4, iart.length); iartChunk.set(iart, 8);
  const listBody = concat([encodeUtf8('INFO'), iartChunk]);
  const mkRiffChunk = (id, d) => {
    const h = new Uint8Array(8); h.set(encodeUtf8(id), 0); w32le(h, 4, d.length);
    return concat([h, d, d.length % 2 ? Uint8Array.from([0]) : new Uint8Array(0)]);
  };
  const wavBody = concat([mkRiffChunk('fmt ', fmtData), mkRiffChunk('LIST', listBody), mkRiffChunk('data', pcmData)]);
  const wavHdr = new Uint8Array(12);
  wavHdr.set(encodeUtf8('RIFF'), 0); w32le(wavHdr, 4, 4 + wavBody.length); wavHdr.set(encodeUtf8('WAVE'), 8);
  const wav = concat([wavHdr, wavBody]);

  assert.equal(meta.detectType(wav), 'audio/wav');
  assert.equal((await meta.readMeta(wav, 'audio/wav')).meta.Artist, 'Studio Engineer');
  const wavClean = await meta.stripBytes(wav, 'audio/wav');
  assert.equal(meta.detectType(wavClean.bytes), 'audio/wav');
  assert.ok(utf8(wavClean.bytes).includes('PCM_SAMPLES!'));
  assert.deepEqual((await meta.readMeta(wavClean.bytes, 'audio/wav')).meta, {});

  // OGG Opus
  const ogg = makeOggOpusWithMeta();
  assert.equal(meta.detectType(ogg), 'audio/ogg');
  const oggRes = await meta.readMeta(ogg, 'audio/ogg');
  assert.equal(oggRes.meta.Artist, 'Secret Musician');
  assert.equal(oggRes.meta.Comment, 'Private demo');
  const oggClean = await meta.stripBytes(ogg, 'audio/ogg');
  assert.equal(meta.detectType(oggClean.bytes), 'audio/ogg');
  assert.ok(utf8(oggClean.bytes).includes('OPUS_AUDIO_FRAME_BYTES'));
  assert.deepEqual((await meta.readMeta(oggClean.bytes, 'audio/ogg')).meta, {});

  // MP4 with QuickTime GPS + Make/Model + mvhd timestamp + moov-before-mdat stco patching
  const { bytes: mp4, mdatPayload } = makeMp4WithMeta();
  assert.equal(meta.detectType(mp4), 'video/mp4');
  const mp4Res = await meta.readMeta(mp4, 'video/mp4');
  assert.equal(mp4Res.meta.Make, 'Apple');
  assert.equal(mp4Res.meta.Model, 'iPhone 16 Pro');
  assert.deepEqual(meta.gpsCoords(mp4Res.meta), { lat: 37.3318, lon: -122.0312 });
  assert.ok(mp4Res.meta.CreationDate);

  const mp4Clean = await meta.stripBytes(mp4, 'video/mp4');
  assert.equal(meta.detectType(mp4Clean.bytes), 'video/mp4');
  assert.deepEqual((await meta.readMeta(mp4Clean.bytes, 'video/mp4')).meta, {});
  // Verify stco chunk offset was shifted accurately to still point straight at mdat payload!
  const stcoIdx = utf8(mp4Clean.bytes).indexOf('stco');
  assert.ok(stcoIdx > 0);
  const patchedOffset = u32be(mp4Clean.bytes, stcoIdx + 12);
  assert.equal(utf8(mp4Clean.bytes, patchedOffset, patchedOffset + mdatPayload.length), utf8(mdatPayload));
});

test('meta security: PDF endobj in string, hex-escaped names, literal /ID, and PNG Predictor ObjStm', async () => {
  // 1. "endobj" inside /Info string must not hide Author or wipe subsequent objects/trailer.
  const pdf = encodeUtf8(
    '%PDF-1.7\n' +
    '1 0 obj << /Type /Catalog /Pages 3 0 R >> endobj\n' +
    '2 0 obj << /Subject (How endobj works) /Author (Darsh Kapadia) >> endobj\n' +
    '3 0 obj << /Type /Pages /Count 1 /Kids [4 0 R] >> endobj\n' +
    '4 0 obj << /Type /Page /Contents 5 0 R >> endobj\n' +
    '5 0 obj << /Length 22 >>\nstream\nBT (IMPORTANT PAGE) Tj ET\nendstream\nendobj\n' +
    'trailer << /Root 1 0 R /Info 2 0 R >>\n%%EOF\n',
  );
  const res = await meta.readMeta(pdf, 'application/pdf');
  assert.equal(res.meta.Author, 'Darsh Kapadia');
  assert.equal(res.meta.Subject, 'How endobj works');
  const clean = await meta.stripBytes(pdf, 'application/pdf');
  const cleanText = utf8(clean.bytes);
  assert.equal(clean.bytes.length, pdf.length);
  assert.ok(!cleanText.includes('Darsh Kapadia'));
  assert.ok(cleanText.includes('IMPORTANT PAGE'));
  assert.ok(cleanText.includes('trailer << /Root 1 0 R /Info 2 0 R >>'));

  // 2. Hex-escaped PDF Name (/A#75thor) and literal-string /ID [(id1)(id2)].
  const hexPdf = encodeUtf8(
    '%PDF-1.7\n1 0 obj << /Type /Catalog >> endobj\n' +
    '2 0 obj << /A#75thor (Darsh Kapadia) >> endobj\n' +
    'trailer << /Root 1 0 R /Info 2 0 R /ID [(secret-doc-id-1)(secret-doc-id-2)] >>\n%%EOF\n',
  );
  const hexRes = await meta.readMeta(hexPdf, 'application/pdf');
  assert.equal(hexRes.meta.Author, 'Darsh Kapadia');
  assert.equal(hexRes.meta.DocumentID, 'secret-doc-id-1');
  assert.ok(meta.scoreMetadata(hexRes.meta).score < 100);
  const hexClean = await meta.stripBytes(hexPdf, 'application/pdf');
  assert.equal(hexClean.bytes.length, hexPdf.length);
  assert.ok(!utf8(hexClean.bytes).includes('secret-doc-id-1'));
  assert.deepEqual((await meta.readMeta(hexClean.bytes, 'application/pdf')).meta, {});

  // 3. PNG Predictor 12 /ObjStm inspects and scrubs cleanly; unsupported filter fails loud.
  const body = encodeUtf8('9 0 << /Author (Predictor Author) >>      ');
  const cols = 6;
  const rows = body.length / cols;
  const pred = new Uint8Array(rows * (cols + 1));
  for (let r = 0; r < rows; r++) {
    pred[r * (cols + 1)] = 2; // Up filter
    for (let i = 0; i < cols; i++) {
      pred[r * (cols + 1) + 1 + i] = (body[r * cols + i] - (r ? body[(r - 1) * cols + i] : 0)) & 0xff;
    }
  }
  const defPred = await deflate(pred, 'deflate');
  const predPdf = concat([
    encodeUtf8(`%PDF-1.7\n1 0 obj << /Type /Catalog >> endobj\n4 0 obj << /Type /ObjStm /N 1 /First 4 /Filter /FlateDecode /DecodeParms << /Predictor 12 /Columns 6 >> /Length ${defPred.length} >>\nstream\n`),
    defPred,
    encodeUtf8('\nendstream\nendobj\ntrailer << /Root 1 0 R /Info 9 0 R >>\n%%EOF\n'),
  ]);
  const predRes = await meta.readMeta(predPdf, 'application/pdf');
  assert.equal(predRes.failed, false);
  assert.equal(predRes.meta.Author, 'Predictor Author');
  const predClean = await meta.stripBytes(predPdf, 'application/pdf');
  assert.equal(predClean.bytes.length, predPdf.length);
  assert.deepEqual((await meta.readMeta(predClean.bytes, 'application/pdf')).meta, {});

  const badFilterPdf = encodeUtf8(
    '%PDF-1.7\n1 0 obj << /Type /Catalog >> endobj\n' +
    '4 0 obj << /Type /ObjStm /N 1 /First 4 /Filter /LZWDecode /Length 4 >>\nstream\nabcd\nendstream\nendobj\n' +
    'trailer << /Root 1 0 R /Info 9 0 R >>\n%%EOF\n',
  );
  const badRes = await meta.readMeta(badFilterPdf, 'application/pdf');
  assert.equal(badRes.failed, true);
  await assert.rejects(() => meta.stripBytes(badFilterPdf, 'application/pdf'), /unsupported filter/);
});

test('meta security: PNG spoofed errors/Encrypted tags, iCCP stripping, and SVG namespaced/XMP/ReDoS', async () => {
  // 1. PNG spoofed tEXt chunks cannot flip failed or encrypted flags, and iCCP is inspected & stripped.
  const sig = Uint8Array.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
  const ihdr = pngChunk('IHDR', Uint8Array.from([0, 0, 0, 1, 0, 0, 0, 1, 8, 2, 0, 0, 0]));
  const t1 = pngChunk('tEXt', encodeUtf8('errors\0x'));
  const t2 = pngChunk('tEXt', encodeUtf8('Encrypted\0yes'));
  const iccDef = await deflate(encodeUtf8('Custom Monitor Profile Data'), 'deflate');
  const iccp = pngChunk('iCCP', concat([encodeUtf8("Darsh's Studio Display\0"), Uint8Array.from([0]), iccDef]));
  const idat = pngChunk('IDAT', Uint8Array.from([0x78, 0x9c, 0x63, 0, 0, 0, 2, 0, 1]));
  const iend = pngChunk('IEND', new Uint8Array(0));
  const png = concat([sig, ihdr, t1, t2, iccp, idat, iend]);

  const pngRes = await meta.readMeta(png, 'image/png', null);
  assert.equal(pngRes.failed, false);
  assert.equal(pngRes.encrypted, false);
  assert.equal(pngRes.meta.ColorProfile, "Darsh's Studio Display");
  const pngClean = await meta.stripBytes(png, 'image/png');
  assert.ok(!utf8(pngClean.bytes).includes("Darsh's Studio Display"));
  assert.deepEqual((await meta.readMeta(pngClean.bytes, 'image/png', null)).meta, {});

  // 2. SVG namespaced metadata, top-level xmpmeta, and xpacket PI are inspected and stripped.
  const svg = encodeUtf8(
    '<?xml version="1.0"?>\n<?xpacket begin="" id="W5M0MpCehiHzreSzNTczkc9d"?>\n' +
    '<svg xmlns="http://www.w3.org/2000/svg" xmlns:svg="http://www.w3.org/2000/svg">\n' +
    '<svg:metadata><rdf:RDF><dc:creator>Hidden NS Author</dc:creator></rdf:RDF></svg:metadata>\n' +
    '<x:xmpmeta><rdf:Description dc:contributor="Outside XMP Author"/></x:xmpmeta>\n' +
    '<rect width="10" height="10"/></svg>',
  );
  const svgRes = await meta.readMeta(svg, 'image/svg+xml');
  assert.equal(svgRes.meta.creator, 'Hidden NS Author');
  assert.equal(svgRes.meta.contributor, 'Outside XMP Author');
  const svgClean = await meta.stripBytes(svg, 'image/svg+xml');
  const cleanStr = utf8(svgClean.bytes);
  assert.ok(!cleanStr.includes('Hidden NS Author'));
  assert.ok(!cleanStr.includes('Outside XMP Author'));
  assert.ok(!cleanStr.includes('xpacket'));
  assert.ok(cleanStr.includes('<rect width="10" height="10"/>'));
  assert.deepEqual((await meta.readMeta(svgClean.bytes, 'image/svg+xml')).meta, {});

  // 3. Adversarial unclosed XML tags must run in linear time (no ReDoS).
  const evil = encodeUtf8(`<svg><metadata>${'<dc:a>'.repeat(32000)}</metadata></svg>`);
  const t0 = performance.now();
  await meta.readMeta(evil, 'image/svg+xml');
  assert.ok(performance.now() - t0 < 500, 'SVG/XMP parser took too long on unclosed tags');
});

test('meta security: Office leaks (people, commentAuthors, attachedTemplate, printerSettings, openpyxl), Mac ZIPs, and ZIP bomb budget', async () => {
  const docx = await buildZip([
    { name: '[Content_Types].xml', data: encodeUtf8('<Types><Override PartName="/word/people.xml" ContentType="x"/><Override PartName="/word/printerSettings/printerSettings1.bin" ContentType="x"/></Types>') },
    { name: 'word/document.xml', data: encodeUtf8('<w:document/>') },
    { name: 'word/_rels/document.xml.rels', data: encodeUtf8('<Relationships><Relationship Id="r1" Target="people.xml"/><Relationship Id="r2" Target="printerSettings/printerSettings1.bin"/></Relationships>') },
    { name: 'word/people.xml', data: encodeUtf8('<w15:people><w15:person w15:author="Darsh Kapadia" w15:userId="darsh@example.com"/></w15:people>') },
    { name: 'word/settings.xml', data: encodeUtf8('<w:settings><w:attachedTemplate r:id="rId1"/></w:settings>') },
    { name: 'word/_rels/settings.xml.rels', data: encodeUtf8('<Relationships><Relationship Id="rId1" Target="file:///Users/darsh/corp.dotx" TargetMode="External"/></Relationships>') },
    { name: 'word/printerSettings/printerSettings1.bin', data: encodeUtf8('CORP-PRINTER-1') },
    { name: 'docProps/core.xml', data: encodeUtf8('<cp:coreProperties><dc:creator>Darsh</dc:creator></cp:coreProperties>') },
  ]);
  const docxRes = await meta.readMeta(docx, meta.detectType(docx));
  assert.match(docxRes.meta.Reviewers, /darsh@example\.com/);
  assert.equal(docxRes.meta.AttachedTemplate, 'file:///Users/darsh/corp.dotx');
  assert.equal(docxRes.meta.PrinterSettings, '1 embedded file');

  const docxClean = await meta.stripBytes(docx, meta.detectType(docx));
  const cleanNames = parseZip(docxClean.bytes).entries.map(e => e.name);
  assert.ok(!cleanNames.includes('word/people.xml'));
  assert.ok(!cleanNames.includes('word/printerSettings/printerSettings1.bin'));
  assert.deepEqual((await meta.readMeta(docxClean.bytes, meta.detectType(docxClean.bytes))).meta, {});

  // openpyxl comment path xl/comments/comment1.xml + ppt/commentAuthors.xml
  const xlsx = await buildZip([
    { name: 'xl/workbook.xml', data: encodeUtf8('<workbook/>') },
    { name: 'xl/comments/comment1.xml', data: encodeUtf8('<comments><authors><author>Excel Reviewer</author></authors></comments>') },
    { name: 'xl/printerSettings/printerSettings1.bin', data: encodeUtf8('PRINTER') },
  ]);
  const xlsxRes = await meta.readMeta(xlsx, meta.detectType(xlsx));
  assert.equal(xlsxRes.meta.CommentAuthors, 'Excel Reviewer');
  assert.equal(xlsxRes.meta.PrinterSettings, '1 embedded file');

  const pptx = await buildZip([
    { name: 'ppt/presentation.xml', data: encodeUtf8('<p:presentation/>') },
    { name: 'ppt/commentAuthors.xml', data: encodeUtf8('<p:cmAuthorLst><p:cmAuthor id="0" name="Slide Reviewer"/></p:cmAuthorLst>') },
  ]);
  assert.equal((await meta.readMeta(pptx, meta.detectType(pptx))).meta.CommentAuthors, 'Slide Reviewer');
  const pptxClean = await meta.stripBytes(pptx, meta.detectType(pptx));
  assert.deepEqual((await meta.readMeta(pptxClean.bytes, meta.detectType(pptxClean.bytes))).meta, {});

  // macOS ZIP strips __MACOSX/ and .DS_Store cleanly
  const macZip = await buildZip([
    { name: 'report.txt', data: encodeUtf8('hello') },
    { name: '__MACOSX/._report.txt', data: encodeUtf8('https://internal.corp/secret') },
    { name: '.DS_Store', data: Uint8Array.from([0, 0, 0, 1]) },
  ]);
  const macClean = await meta.stripBytes(macZip, 'application/zip');
  const macEntries = parseZip(macClean.bytes).entries.map(e => e.name);
  assert.deepEqual(macEntries, ['report.txt']);
  assert.deepEqual((await meta.readMeta(macClean.bytes, 'application/zip')).meta, {});

  // Shared decompression budget stops multi-entry ZIP bomb (>16 MB cumulative).
  const oneMb = new Uint8Array(1024 * 1024);
  const defOneMb = await deflate(oneMb, 'deflate-raw');
  const bomb = await buildZip([
    { name: 'xl/workbook.xml', data: encodeUtf8('<workbook/>') },
    ...Array.from({ length: 20 }, (_, i) => ({
      name: `xl/comments/comment${i + 1}.xml`,
      method: 8,
      crc: crc32(oneMb),
      uncompSize: oneMb.length,
      compressedData: defOneMb,
    })),
  ]);
  const bombRes = await meta.readMeta(bomb, meta.detectType(bomb));
  assert.equal(bombRes.failed, true);
});

test('meta security: OGG multi-page Vorbis setup preservation, prototype-key safety, MP4 FullBox/tkhd, and display truncation', async () => {
  // 1. OGG Vorbis where setup packet starts on page 1 and continues onto page 2.
  const mkPage = (headerType, seq, segs, payload) => {
    const hdr = new Uint8Array(27 + segs.length + payload.length);
    hdr.set(encodeUtf8('OggS'), 0);
    hdr[5] = headerType;
    w32le(hdr, 14, 0x11223344);
    w32le(hdr, 18, seq);
    hdr[26] = segs.length;
    for (let i = 0; i < segs.length; i++) hdr[27 + i] = segs[i];
    hdr.set(payload, 27 + segs.length);
    w32le(hdr, 22, oggCrc32(hdr));
    return hdr;
  };
  const idPkt = concat([Uint8Array.from([1]), encodeUtf8('vorbis'), new Uint8Array(23)]);
  const vendor = encodeUtf8('Xiph');
  const tag = encodeUtf8('ARTIST=Darsh');
  const cmtPkt = new Uint8Array(7 + 4 + vendor.length + 4 + 4 + tag.length + 1);
  cmtPkt[0] = 3; cmtPkt.set(encodeUtf8('vorbis'), 1);
  w32le(cmtPkt, 7, vendor.length); cmtPkt.set(vendor, 11);
  w32le(cmtPkt, 11 + vendor.length, 1);
  w32le(cmtPkt, 15 + vendor.length, tag.length); cmtPkt.set(tag, 19 + vendor.length);
  cmtPkt[cmtPkt.length - 1] = 1;
  const setupPart1 = concat([Uint8Array.from([5]), encodeUtf8('vorbis'), encodeUtf8('SETUP_PART_1_'), new Uint8Array(255 - 20)]);
  const setupPart2 = encodeUtf8('SETUP_PART_2_ESSENTIAL_CODEBOOKS');
  const audioPkt = encodeUtf8('AUDIO_DATA');
  const ogg = concat([
    mkPage(0x02, 0, [idPkt.length], idPkt),
    mkPage(0x00, 1, [cmtPkt.length, 255], concat([cmtPkt, setupPart1])),
    mkPage(0x01, 2, [setupPart2.length], setupPart2),
    mkPage(0x04, 3, [audioPkt.length], audioPkt),
  ]);
  const cleanOgg = await meta.stripBytes(ogg, 'audio/ogg');
  const oggText = utf8(cleanOgg.bytes);
  assert.ok(oggText.includes('SETUP_PART_1_'));
  assert.ok(oggText.includes('SETUP_PART_2_ESSENTIAL_CODEBOOKS'));
  assert.ok(oggText.includes('AUDIO_DATA'));
  assert.deepEqual((await meta.readMeta(cleanOgg.bytes, 'audio/ogg')).meta, {});

  // 2. Prototype keys (toString, constructor, __proto__) do not pull Object.prototype values.
  const streamInfo = concat([Uint8Array.from([0x00, 0, 0, 34]), new Uint8Array(34)]);
  const vcVendor = encodeUtf8('enc');
  const vcTag = encodeUtf8('toString=leaked');
  const vcBody = new Uint8Array(4 + vcVendor.length + 4 + 4 + vcTag.length);
  w32le(vcBody, 0, vcVendor.length); vcBody.set(vcVendor, 4);
  w32le(vcBody, 4 + vcVendor.length, 1);
  w32le(vcBody, 8 + vcVendor.length, vcTag.length); vcBody.set(vcTag, 12 + vcVendor.length);
  const flac = concat([encodeUtf8('fLaC'), streamInfo, concat([Uint8Array.from([0x84, 0, 0, vcBody.length]), vcBody])]);
  const flacRes = await meta.readMeta(flac, 'audio/flac');
  assert.equal(flacRes.meta.toString, 'leaked');

  const protoSvg = encodeUtf8('<svg><metadata><dc:constructor>y</dc:constructor><dc:__proto__>x</dc:__proto__></metadata></svg>');
  const protoSvgRes = await meta.readMeta(protoSvg, 'image/svg+xml');
  assert.equal(protoSvgRes.meta.constructor, 'y');
  assert.equal(({}).x, undefined);

  // 3. MP4 FullBox meta starting with free + tkhd timestamp when mvhd is zeroed.
  const ftyp = box('ftyp', encodeUtf8('isom\0\0\0\0isom'));
  const mvhd = box('mvhd', new Uint8Array(100));
  const tkhdBody = new Uint8Array(84);
  w32be(tkhdBody, 4, Math.floor(Date.UTC(2026, 5, 15) / 1000) + 2082844800);
  const dataHdr = new Uint8Array(8);
  w32be(dataHdr, 0, 1);
  const ilst = box('ilst', box('apID', box('data', concat([dataHdr, encodeUtf8('darsh@icloud.com')]))));
  const metaBox = box('meta', concat([new Uint8Array(4), box('free', new Uint8Array(4)), ilst]));
  const mp4 = concat([ftyp, box('moov', concat([mvhd, box('trak', box('tkhd', tkhdBody)), metaBox])), box('mdat', encodeUtf8('DATA'))]);
  const mp4Res = await meta.readMeta(mp4, 'video/mp4');
  assert.equal(mp4Res.meta.AppleID, 'darsh@icloud.com');
  assert.ok(mp4Res.meta.CreationDate);

  // 4. Huge tag strings are clipped on format().
  const huge = 'A'.repeat(10000);
  const formatted = meta.format(huge);
  assert.ok(formatted.length < 600);
  assert.match(formatted, /10000 chars/);
});

test('meta security: EPUB scrub is not cut short by a fake </metadata> or rebuilt comments', async () => {
  const author = '<dc:creator>SECRET</dc:creator>';
  const cases = [
    `<package><metadata><!-- </metadata> -->${author}</metadata></package>`,
    `<package><metadata><dc:title><![CDATA[</metadata>]]></dc:title>${author}</metadata></package>`,
    `<opf:package><opf:metadata>${author}</opf:metadata></opf:package>`,
    '<package><metadata><!<!---->-- SECRET --></metadata></package>',
  ];
  for (const opf of cases) {
    const epub = await buildZip([
      { name: 'mimetype', data: encodeUtf8('application/epub+zip'), store: true },
      { name: 'content.opf', data: encodeUtf8(opf) },
    ]);
    assert.equal((await meta.readMeta(epub, 'application/epub+zip')).meta.Author, opf.includes(author) ? 'SECRET' : undefined, opf);
    const { bytes } = await meta.stripBytes(epub, 'application/epub+zip');
    const out = utf8(await readZipEntry(parseZip(bytes).entries[1]));
    assert.doesNotMatch(out, /<!--|<dc:creator/, opf);
  }
});

// ── Pictures and clips inside documents ─────────────────────────────────────

const SECRET = 'SecretCam 1.0';
const holds = (bytes, text) => Buffer.from(bytes).includes(text);

/** The test JPEG with an EXIF segment holding Orientation 6 and a camera name. */
function makeRotatedJpeg() {
  const jpg = makeJpegWithMeta();
  const exif = concat([
    encodeUtf8('Exif\0\0II*\0'), Uint8Array.from([8, 0, 0, 0, 2, 0]),
    Uint8Array.from([0x0f, 0x01, 2, 0, 8, 0, 0, 0, 38, 0, 0, 0]),
    Uint8Array.from([0x12, 0x01, 3, 0, 1, 0, 0, 0, 6, 0, 0, 0]),
    Uint8Array.from([0, 0, 0, 0]), encodeUtf8('HideMe!\0'),
  ]);
  return concat([jpg.subarray(0, 2), Uint8Array.from([0xff, 0xe1, 0, exif.length + 2]), exif, jpg.subarray(2)]);
}

test('meta embedded: photos inside Office, OpenDocument and EPUB files are inspected and cleaned', async () => {
  const jpg = makeRotatedJpeg();
  const cases = {
    'word/media/image1.jpg': [{ name: 'word/document.xml', data: encodeUtf8('<w:document/>') }],
    'xl/media/image1.jpeg': [{ name: 'xl/workbook.xml', data: encodeUtf8('<workbook/>') }],
    'ppt/media/image1.JPG': [{ name: 'ppt/presentation.xml', data: encodeUtf8('<p:presentation/>') }],
    'Pictures/a.jpg': [{ name: 'meta.xml', data: encodeUtf8('<a/>') }, { name: 'content.xml', data: encodeUtf8('<a/>') }],
    'OEBPS/a.jpg': [{ name: 'META-INF/container.xml', data: encodeUtf8('<container/>') }],
  };
  for (const [name, parts] of Object.entries(cases)) {
    const doc = await buildZip([...parts, { name, data: jpg }]);
    const type = meta.detectType(doc);
    const before = await meta.readMeta(doc, type, null);
    assert.equal(before.meta.CreatorTool, SECRET, name);
    assert.ok(before.warnings.some(w => w.includes(name)), name);

    const res = await meta.stripBytes(doc, type);
    assert.deepEqual(res.kept, [], name);
    const photo = await readZipEntry(parseZip(res.bytes).entries.find(e => e.name === name));
    for (const text of [SECRET, 'Jane Doe', 'HideMe!', 'confidential', 'hidden-trailing-payload']) assert.ok(!holds(photo, text), `${name}: ${text}`);
    // Orientation 6 is the one tag that stays, so the photo is not shown sideways.
    assert.deepEqual([...photo.subarray(2, 38)], [
      0xff, 0xe1, 0, 34, 0x45, 0x78, 0x69, 0x66, 0, 0, 0x4d, 0x4d, 0, 42, 0, 0, 0, 8, 0, 1,
      0x01, 0x12, 0, 3, 0, 0, 0, 1, 0, 6, 0, 0, 0, 0, 0, 0]);
    assert.deepEqual((await meta.readMeta(res.bytes, type, null)).warnings, [], name);
  }
});

test('meta embedded: a file that cannot be cleaned is named, never passed as clean', async () => {
  const type = 'application/vnd.openxmlformats-officedocument.wordprocessingml.document';
  const doc = await buildZip([
    { name: 'word/document.xml', data: encodeUtf8('<w:document/>') },
    { name: 'word/media/broken.jpg', data: makeJpegWithMeta().subarray(0, 60) },
    { name: 'word/media/scan.tiff', data: encodeUtf8('II*\0rest of a tiff') },
    { name: 'word/embeddings/sheet.xlsx', data: encodeUtf8('PK') },
  ]);
  const { kept, note } = await meta.stripBytes(doc, type);
  assert.deepEqual(kept, ['word/media/broken.jpg', 'word/media/scan.tiff', 'word/embeddings/sheet.xlsx']);
  assert.match(note, /not cleaned inside: word\/media\/broken\.jpg/);
  assert.ok((await meta.readMeta(doc, type, null)).warnings.some(w => /could not be checked.*sheet\.xlsx/.test(w)));

  const zip = await buildZip([{ name: 'photo.jpg', data: makeJpegWithMeta() }]);
  assert.ok((await meta.readMeta(zip, 'application/zip', null)).warnings.some(w => /inside this archive are not checked/.test(w)));
});

test('meta embedded: Excel saved folder and comment authors are shown and removed', async () => {
  const type = 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet';
  const doc = await buildZip([
    { name: 'xl/workbook.xml', data: encodeUtf8('<workbook><mc:Choice Requires="x15"><x15ac:absPath url="C:\\Users\\jane\\" xmlns:x15ac="u"/></mc:Choice><sheets/></workbook>') },
    { name: 'xl/persons/person.xml', data: encodeUtf8('<personList><person displayName="Jane Doe" id="{1}" userId="jane@example.com" providerId="AD"/></personList>') },
  ]);
  const before = await meta.readMeta(doc, type, null);
  assert.equal(before.meta.SavedPath, 'C:\\Users\\jane\\');
  assert.equal(before.meta.Reviewers, 'Jane Doe, jane@example.com');
  assert.ok(meta.sortTags(before.meta).flagged.some(f => f.key === 'SavedPath' && f.level === 'critical'));
  const { bytes } = await meta.stripBytes(doc, type);
  const entries = parseZip(bytes).entries;
  assert.equal(utf8(await readZipEntry(entries[0])), '<workbook><mc:Choice Requires="x15"></mc:Choice><sheets/></workbook>');
  assert.match(utf8(await readZipEntry(entries[1])), /displayName="Author" id="\{1\}" userId="Author"/);
  assert.deepEqual((await meta.readMeta(bytes, type, null)).meta, {});
});

test('meta embedded: photos inside PDF and SVG files are inspected and cleaned', async () => {
  const jpg = makeJpegWithMeta();
  const packed = await deflate(jpg, 'deflate');
  const object = (n, filter, data) => [encodeUtf8(`${n} 0 obj\n<< /Type /XObject /Subtype /Image /Filter ${filter} /Length ${data.length} >>\nstream\n`), data, encodeUtf8('\nendstream\nendobj\n')];
  const pdf = concat([encodeUtf8('%PDF-1.7\n'), ...object(1, '/DCTDecode', jpg), ...object(2, '[ /FlateDecode /DCTDecode ]', packed),
    ...object(3, '/JPXDecode', encodeUtf8('jpeg 2000')), encodeUtf8('trailer\n<< /Size 4 >>\n%%EOF\n')]);
  const before = await meta.readMeta(pdf, 'application/pdf', null);
  assert.equal(before.meta.CreatorTool, SECRET);
  assert.ok(before.warnings.some(w => /picture in object 1, picture in object 2/.test(w)));

  const res = await meta.stripBytes(pdf, 'application/pdf');
  assert.equal(res.bytes.length, pdf.length);
  assert.deepEqual(res.kept, ['picture in object 3']);
  for (const text of [SECRET, 'Jane Doe', 'confidential', 'hidden-trailing-payload']) assert.ok(!holds(res.bytes, text), text);
  assert.deepEqual((await meta.readMeta(res.bytes, 'application/pdf', null)).meta, {});

  const svg = encodeUtf8(`<svg xmlns="http://www.w3.org/2000/svg"><image href="data:image/jpeg;base64,${Buffer.from(jpg).toString('base64')}"/></svg>`);
  assert.equal((await meta.readMeta(svg, 'image/svg+xml', null)).meta.CreatorTool, SECRET);
  const clean = utf8((await meta.stripBytes(svg, 'image/svg+xml')).bytes);
  const inside = Buffer.from(clean.match(/base64,([^"]+)/)[1], 'base64');
  assert.ok(inside.length > 20 && !holds(inside, SECRET));
});

test('meta embedded: a sensor track is reported, and its samples are erased from the video', async () => {
  const box = (type, ...parts) => {
    const body = concat(parts);
    const out = new Uint8Array(8 + body.length);
    w32be(out, 0, out.length);
    out.set(encodeUtf8(type), 4);
    out.set(body, 8);
    return out;
  };
  const words = (...values) => { const out = new Uint8Array(values.length * 4); values.forEach((v, i) => w32be(out, i * 4, v)); return out; };
  const track = (handler, sizes, offsets) => box('trak', box('mdia',
    box('hdlr', words(0, 0), encodeUtf8(handler), words(0, 0, 0)),
    box('minf', box('stbl',
      box('stsz', words(0, 0, sizes.length, ...sizes)),
      box('stsc', words(0, 1, 1, sizes.length / offsets.length, 1)),
      box('stco', words(0, offsets.length, ...offsets))))));
  const ftyp = box('ftyp', encodeUtf8('isom'), words(0));
  const start = ftyp.length + 8;
  const mdat = box('mdat', encodeUtf8('FRAMEONE40.68,-74.04FRAMETWO40.69,-74.05'));
  const file = concat([ftyp, mdat, box('moov', track('vide', [8, 8], [start, start + 20]), track('meta', [5, 7, 5, 7], [start + 8, start + 28]))]);

  const before = await meta.readMeta(file, 'video/mp4', null);
  assert.match(before.meta.SensorTrack, /^1 data track/);
  assert.ok(meta.scoreMetadata(before.meta).score <= 60);
  const { bytes, note } = await meta.stripBytes(file, 'video/mp4');
  assert.match(note, /sensor track removed/);
  assert.ok(holds(bytes, 'FRAMEONE') && holds(bytes, 'FRAMETWO') && holds(bytes, 'vide'));
  for (const text of ['40.6', '-74.0', 'meta']) assert.ok(!holds(bytes, text), text);
  assert.deepEqual((await meta.readMeta(bytes, 'video/mp4', null)).meta, {});
});

// ── Second review: tags in places the first pass did not look ───────────────

const LEAK = 'Jane Leak';
const EMPTY = new Uint8Array(0);
const riff = (id, ...parts) => {
  const body = concat(parts);
  const head = new Uint8Array(8);
  head.set(encodeUtf8(id));
  w32le(head, 4, body.length);
  return concat([head, body, new Uint8Array(body.length % 2)]);
};
const words32 = (...values) => {
  const out = new Uint8Array(values.length * 4);
  values.forEach((v, i) => w32be(out, i * 4, v));
  return out;
};
const text = encodeUtf8;

/** Reads, strips and reads again. The leak has to be gone and nothing may be left to report. */
async function cleaned(bytes, type, { shown = true } = {}) {
  assert.equal(meta.detectType(bytes), type);
  assert.ok(holds(bytes, LEAK));
  const before = await meta.readMeta(bytes, type, null);
  if (shown) assert.ok(Object.keys(before.meta).length, 'nothing was reported');
  const res = await meta.stripBytes(bytes, type, { meta: before.meta });
  assert.ok(!holds(res.bytes, LEAK), 'the leak is still there');
  assert.equal(meta.detectType(res.bytes), type);
  assert.deepEqual((await meta.readMeta(res.bytes, type, null)).meta, {});
  return { before, res, bytes: res.bytes };
}

test('meta review: AVI capture date and WAV studio chunks are removed, and AVI positions do not move', async () => {
  const avi = riff('RIFF', text('AVI '),
    riff('LIST', text('hdrl'), riff('avih', new Uint8Array(56)), riff('IDIT', text(`MON DEC 28 10:00:00 2026 ${LEAK}`))),
    riff('LIST', text('ncdt'), riff('nctg', text(LEAK))),
    riff('LIST', text('movi'), riff('00dc', text('FRAME'))),
    riff('idx1', new Uint8Array(16)));
  const { before, bytes } = await cleaned(avi, 'video/x-msvideo');
  assert.match(before.meta.CreationDate, /DEC 28/);
  assert.equal(bytes.length, avi.length);
  assert.equal(Buffer.from(bytes).indexOf('FRAME'), Buffer.from(avi).indexOf('FRAME'));

  const wav = riff('RIFF', text('WAVE'), riff('fmt ', new Uint8Array(16)), riff('cart', text(LEAK)),
    riff('LIST', text('adtl'), riff('labl', text(LEAK))), riff('data', text('SAMPLE')));
  const clean = await cleaned(wav, 'audio/wav');
  assert.match(clean.before.meta.OtherChunks, /cart/);
  assert.ok(holds(clean.bytes, 'SAMPLE'));
  const cut = await meta.readMeta(wav.subarray(0, wav.length - 3), 'audio/wav', null);
  assert.equal(cut.failed, true);
});

const id3 = (version, ...frames) => {
  const body = concat(frames);
  return concat([text('ID3'), Uint8Array.from([version, 0, 0, 0, 0, body.length >> 7, body.length & 0x7f]), body]);
};
const id3Frame = (id, data) => concat([text(id), words32(data.length), new Uint8Array(2), data]);
const mpeg = concat([Uint8Array.from([0xff, 0xfb, 0x90, 0]), new Uint8Array(413)]);

test('meta review: stacked, damaged and misplaced sound tags are read and removed', async () => {
  const v1 = concat([text('TAG'), text(LEAK), new Uint8Array(125 - LEAK.length)]);
  const item = concat([Uint8Array.from([LEAK.length, 0, 0, 0, 0, 0, 0, 0]), text('Artist\0'), text(LEAK)]);
  const ape = concat([item, text('APETAGEX'), Uint8Array.from([0xd0, 7, 0, 0, item.length + 32, 0, 0, 0, 1, 0, 0, 0]), new Uint8Array(12)]);
  // An APE tag after an ID3v1 tag used to hide the second one.
  const stacked = await cleaned(concat([mpeg, mpeg, v1, ape]), 'audio/mpeg');
  assert.equal(stacked.before.meta.Artist, LEAK);
  assert.equal(stacked.before.meta.Title, LEAK);
  assert.equal(stacked.bytes.length, mpeg.length * 2);

  // An empty frame used to end the reading, and the file scored 100.
  const empty = await cleaned(concat([id3(3, id3Frame('TIT2', EMPTY), id3Frame('POPM', text('x')), id3Frame('TPE1', text(`\x03${LEAK}`))), mpeg, mpeg]), 'audio/mpeg');
  assert.equal(empty.before.meta.Artist, LEAK);
  assert.equal(empty.before.meta.OtherTags, 'POPM');

  const cut = concat([text('ID3'), Uint8Array.from([3, 0, 0, 0, 0, 0x7f, 0x7f]), text(LEAK)]);
  await assert.rejects(meta.stripBytes(cut, 'audio/mpeg'), /cut short/);

  // FLAC with ID3 tags around it was taken for an MP3.
  const flac = concat([id3(3, id3Frame('TPE1', text(`\x03${LEAK}`))), text('fLaC'), Uint8Array.from([0x80, 0, 0, 34]), new Uint8Array(34), text('SOUND'), v1]);
  const fixed = await cleaned(flac, 'audio/flac');
  assert.equal(utf8(fixed.bytes.subarray(0, 4)), 'fLaC');
  assert.ok(utf8(fixed.bytes).endsWith('SOUND'));

  // Only the first of several joined streams was cleaned.
  const ogg = concat([makeOggOpusWithMeta(), makeOggOpusWithMeta()]);
  await assert.rejects(meta.stripBytes(ogg, 'audio/ogg'), /more than one stream/);
});

test('meta review: a fragmented video keeps its fragments where they are', async () => {
  // tfhd holds the fragment's position in the file. Cutting the tags out used to break playback.
  const ftyp = box('ftyp', text('isom\0\0\0\0isom'));
  const moov = box('moov', concat([box('mvhd', new Uint8Array(100)), box('trak', box('tkhd', new Uint8Array(84))),
    box('udta', box('titl', text(LEAK)))]));
  const at = ftyp.length + moov.length;
  const file = concat([ftyp, moov, box('moof', box('traf', box('tfhd', words32(1, 1, 0, at)))), box('mdat', text('FRAMES'))]);
  const { bytes } = await cleaned(file, 'video/mp4', { shown: false });
  assert.equal(bytes.length, file.length);
  assert.equal(utf8(bytes.subarray(at + 4, at + 8)), 'moof');
});

test('meta review: camera boxes, 3GPP locations and dashcam logs in a video are shown and erased', async () => {
  const ftyp = box('ftyp', text('isom\0\0\0\0isom'));
  const loci = concat([words32(0), Uint8Array.from([0x15, 0xc7]), text('Home\0'), Uint8Array.from([0]), words32((-74 * 65536) >>> 0, 40 * 65536)]);
  const moov = box('moov', concat([box('mvhd', new Uint8Array(100)), box('udta', concat([box('loci', loci), box('CAME', text(LEAK))]))]));
  const file = concat([ftyp, moov, box('mdat', text('FRAMES')), box('uuid', text(`0123456789abcdef${LEAK}`)), box('free', text(LEAK))]);
  const { before, bytes } = await cleaned(file, 'video/mp4');
  assert.deepEqual(meta.gpsCoords(before.meta), { lat: 40, lon: -74 });
  assert.match(before.meta.UserData, /CAME/);
  assert.ok(holds(bytes, 'FRAMES'));

  const log = concat([words32(64), text('freeGPS '), text(LEAK), new Uint8Array(43)]);
  const dashcam = await cleaned(concat([ftyp, box('moov', box('mvhd', new Uint8Array(100))), box('mdat', concat([text('FRAMES'), log]))]), 'video/mp4');
  assert.equal(dashcam.before.meta.SensorTrack, 'dashcam gps log');
  assert.match(dashcam.res.note, /dashcam gps log removed/);
});

test('meta review: other camera, editor and store data in pictures is shown and removed', async () => {
  const segment = (marker, data) => concat([Uint8Array.from([0xff, marker, (data.length + 2) >> 8, (data.length + 2) & 0xff]), data]);
  const jpeg = concat([Uint8Array.from([0xff, 0xd8]), segment(0xe0, text(`JFXX\0\x10${LEAK}`)), segment(0xeb, text(`JP${LEAK}`)),
    segment(0xda, Uint8Array.from([1, 1, 0, 0, 0x3f, 0])), Uint8Array.from([0x11, 0xff, 0, 0x22, 0xff, 0xd9]), text(LEAK)]);
  const photo = await cleaned(jpeg, 'image/jpeg');
  assert.match(photo.before.meta.OtherSegments, /APP11/);
  assert.match(photo.before.meta.TrailingData, /bytes after the picture/);

  const app = (id, data) => concat([Uint8Array.from([0x21, 0xff, 11]), text(id), Uint8Array.from([data.length]), data, Uint8Array.from([0])]);
  const gif = concat([text('GIF89a'), Uint8Array.from([1, 0, 1, 0, 0, 0, 0]), app('NETSCAPE2.0', Uint8Array.from([1, 0, 0])), app('MGKIPTC0000', text(LEAK)),
    Uint8Array.from([0x2c, 0, 0, 0, 0, 1, 0, 1, 0, 0, 2, 2, 0x44, 1, 0, 0x3b])]);
  const animation = await cleaned(gif, 'image/gif');
  assert.equal(animation.before.meta.ApplicationData, 'MGKIPTC0000');
  assert.ok(holds(animation.bytes, 'NETSCAPE2.0'));

  const webp = riff('RIFF', text('WEBP'), riff('VP8 ', Uint8Array.from([1, 2, 3, 4])), riff('NOTE', text(LEAK)));
  assert.equal((await cleaned(webp, 'image/webp')).before.meta.OtherChunks, 'NOTE');
});

test('meta review: SVG metadata is found behind CDATA, and Inkscape pictures and local links are cleaned', async () => {
  const svg = body => text(`<svg xmlns="http://www.w3.org/2000/svg" xmlns:i="http://ns.adobe.com/AdobeIllustrator/10.0/">${body}</svg>`);
  await cleaned(svg(`<style><![CDATA[ /* it's a style */ ]]></style><metadata><dc:creator>${LEAK}</dc:creator></metadata><rect/>`), 'image/svg+xml');
  await cleaned(svg(`<metadata><![CDATA[ don't </metadata> ]]><dc:creator>${LEAK}</dc:creator></metadata><rect/>`), 'image/svg+xml');

  const linked = await cleaned(svg(`<image xlink:href="file:///C:/Users/${LEAK}/photo.jpg"/><rect/>`), 'image/svg+xml');
  assert.match(linked.before.meta.SavedPath, /Users/);
  assert.match(utf8(linked.bytes), /xlink:href="photo\.jpg"/);
  const drawing = await cleaned(svg(`<rect/><i:pgf id="adobe">${LEAK}</i:pgf>`), 'image/svg+xml');
  assert.equal(drawing.before.meta.IllustratorData, 'present');

  // Inkscape breaks the data into lines with &#10;, which used to stop with an error.
  const base64 = Buffer.from(makeJpegWithMeta()).toString('base64').replace(/.{76}/g, '$&&#10;');
  const picture = svg(`<image xlink:href="data:image/jpeg;name=a;base64,${base64}"/>`);
  assert.equal((await meta.readMeta(picture, 'image/svg+xml', null)).meta.CreatorTool, SECRET);
  const { bytes } = await meta.stripBytes(picture, 'image/svg+xml');
  assert.ok(!holds(Buffer.from(utf8(bytes).match(/base64,([^"]+)/)[1], 'base64'), SECRET));
});

const DOCX = 'application/vnd.openxmlformats-officedocument.wordprocessingml.document';
const XLSX = 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet';
const PPTX = 'application/vnd.openxmlformats-officedocument.presentationml.presentation';
const partText = async (bytes, name) => utf8(await readZipEntry(parseZip(bytes).entries.find(e => e.name === name)));

/** Strips a document given as { name: xml } and checks every part for the leak. */
async function cleanedDoc(parts, type) {
  const doc = await buildZip(Object.entries(parts).map(([name, data]) => ({ name, data: text(data), store: name === 'mimetype' })));
  assert.equal(meta.detectType(doc), type);
  const before = await meta.readMeta(doc, type, null);
  assert.equal(before.failed, false);
  const { bytes, kept } = await meta.stripBytes(doc, type);
  assert.deepEqual(kept, []);
  for (const entry of parseZip(bytes).entries) assert.ok(!holds(await readZipEntry(entry), LEAK), entry.name);
  assert.deepEqual((await meta.readMeta(bytes, type, null)).meta, {});
  return { before, bytes, names: parseZip(bytes).entries.map(e => e.name) };
}

test('meta review: author names inside Office parts are shown and removed, and the text stays', async () => {
  const word = await cleanedDoc({
    'word/document.xml': `<w:document><w:pPrChange w:id="1" w:author="${LEAK}" w:date="2026-01-01T00:00:00Z"/>` +
      `<w:t>w:author="stays"</w:t><wp:docPr id="1" descr="C:\\Users\\${LEAK}\\photo.jpg"/>` +
      `<w:instrText>INCLUDEPICTURE "C:\\\\Users\\\\${LEAK}\\\\a.png"</w:instrText></w:document>`,
    'word/comments.xml': `<w:comments><w:comment w:id="0" w:author="${LEAK}" w:initials="JL"><w:t>note</w:t></w:comment></w:comments>`,
    'word/settings.xml': `<w:settings><w:mailMerge><w:query w:val="${LEAK}"/></w:mailMerge></w:settings>`,
    'package/services/metadata/core-properties/a1.psmdcp': `<coreProperties><dc:creator>${LEAK}</dc:creator></coreProperties>`,
    'customXml/item1.xml': `<p:properties xmlns:p="http://schemas.microsoft.com/office/2006/metadata/properties"><documentManagement><DisplayName>${LEAK}</DisplayName></documentManagement></p:properties>`,
  }, DOCX);
  assert.equal(word.before.meta.TrackedChangeAuthors, LEAK);
  assert.equal(word.before.meta.CommentAuthors, LEAK);
  assert.equal(word.before.meta.Author, LEAK);
  assert.match(word.before.meta.SavedPath, /photo\.jpg.*a\.png/);
  const body = await partText(word.bytes, 'word/document.xml');
  assert.ok(body.includes('w:author="Author"/>') && body.includes('<w:t>w:author="stays"</w:t>') && body.includes('descr="photo.jpg"') && body.includes('INCLUDEPICTURE "a.png"'));

  const slides = await cleanedDoc({
    '[Content_Types].xml': '<Types><Override PartName="/ppt/changesInfos/changesInfo1.xml" ContentType="x"/></Types>',
    'ppt/presentation.xml': '<p:presentation/>',
    'ppt/_rels/presentation.xml.rels': '<Relationships><Relationship Id="r1" Target="changesInfos/changesInfo1.xml"/><Relationship Id="r2" Target="authors.xml"/></Relationships>',
    'ppt/changesInfos/changesInfo1.xml': `<pc:chgInfo><pc:chgData name="${LEAK}" userId="x@example.com" providerId="AD"/></pc:chgInfo>`,
    'ppt/authors.xml': `<p188:authorLst><p188:author id="{1}" name="${LEAK}" initials="JL" userId="S::${LEAK}" providerId="AD"/></p188:authorLst>`,
  }, PPTX);
  assert.equal(slides.before.meta.TrackedChangeAuthors, LEAK);
  assert.ok(!slides.names.some(n => n.includes('changesInfo')));
  assert.equal(await partText(slides.bytes, 'ppt/_rels/presentation.xml.rels'), '<Relationships><Relationship Id="r2" Target="authors.xml"/></Relationships>');

  const sheet = await cleanedDoc({
    'xl/workbook.xml': `<workbook><fileSharing userName="${LEAK}"/></workbook>`,
    'xl/worksheets/sheet1.xml': '<worksheet><pageSetup orientation="portrait" r:id="rId1"/></worksheet>',
    'xl/worksheets/_rels/sheet1.xml.rels': '<Relationships><Relationship Id="rId1" Target="../printerSettings/printerSettings1.bin"/></Relationships>',
    'xl/printerSettings/printerSettings1.bin': LEAK,
    'xl/comments1.xml': `<comments><authors><author>${LEAK}</author></authors></comments>`,
    'xl/pivotCache/pivotCacheDefinition1.xml': `<pivotCacheDefinition refreshedBy="${LEAK}" refreshedDate="46000" recordCount="1"/>`,
    'xl/externalLinks/_rels/externalLink1.xml.rels': `<Relationships><Relationship Id="r1" Target="file:///C:\\Users\\${LEAK}\\Book2.xlsx" TargetMode="External"/></Relationships>`,
  }, XLSX);
  assert.equal(sheet.before.meta.RefreshedBy, LEAK);
  assert.match(sheet.before.meta.SavedPath, /Book2/);
  assert.equal(await partText(sheet.bytes, 'xl/worksheets/sheet1.xml'), '<worksheet><pageSetup orientation="portrait"/></worksheet>');
  assert.match(await partText(sheet.bytes, 'xl/externalLinks/_rels/externalLink1.xml.rels'), /Target="Book2\.xlsx"/);
});

test('meta review: a data source is named, not passed as clean', async () => {
  const doc = await buildZip([{ name: 'xl/workbook.xml', data: text('<workbook/>') },
    { name: 'xl/connections.xml', data: text('<connections><connection connection="User ID=jane"/></connections>') }]);
  assert.ok((await meta.readMeta(doc, XLSX, null)).warnings.some(w => /could not be checked.*connections/.test(w)));
  assert.deepEqual((await meta.stripBytes(doc, XLSX)).kept, ['xl/connections.xml']);
});

test('meta review: names in OpenDocument comments, printer settings and e-book extras are removed', async () => {
  const odt = await cleanedDoc({
    mimetype: 'application/vnd.oasis.opendocument.text',
    'content.xml': `<office:document-content><office:annotation><dc:creator>${LEAK}</dc:creator><dc:date>2026-01-01T10:00:00</dc:date><text:p>note</text:p></office:annotation></office:document-content>`,
    'settings.xml': `<s><config:config-item config:name="PrinterName" config:type="string">${LEAK}</config:config-item></s>`,
  }, 'application/vnd.oasis.opendocument.text');
  assert.equal(odt.before.meta.Reviewers, LEAK);
  assert.equal(odt.before.meta.PrinterSettings, LEAK);
  assert.ok((await partText(odt.bytes, 'content.xml')).includes('<text:p>note</text:p>'));

  const book = await cleanedDoc({
    mimetype: 'application/epub+zip',
    'META-INF/container.xml': '<container><rootfile full-path="a.opf"/></container>',
    'a.opf': `<package><metadata><dc:creator id="c">${LEAK}</dc:creator><meta refines="#c" property="file-as">${LEAK}</meta>` +
      `<meta name='calibre:user' content='${LEAK}'/><meta name="cover" content="img"/><meta property="rendition:layout">reflowable</meta></metadata></package>`,
    'fixed/b.opf': `<package><metadata><dc:creator>${LEAK}</dc:creator></metadata></package>`,
    'toc.ncx': `<ncx><docAuthor><text>${LEAK}</text></docAuthor><navMap/></ncx>`,
    'iTunesMetadata.plist': `<plist><dict><key>appleId</key><string>${LEAK}</string></dict></plist>`,
  }, 'application/epub+zip');
  assert.equal(book.before.meta.AppleID, LEAK);
  assert.equal(await partText(book.bytes, 'a.opf'),
    '<package><metadata><meta name="cover" content="img"/><meta property="rendition:layout">reflowable</meta></metadata></package>');
});

test('meta review: encrypted archives are refused, and old file names survive', async () => {
  const zip = await buildZip([{ name: 'note.txt', data: text('hello') }]);
  const locked = zip.slice();
  locked[6] |= 1;
  locked[Buffer.from(zip).indexOf('PK\x01\x02') + 8] |= 1;
  assert.equal((await meta.readMeta(locked, 'application/zip', null)).encrypted, true);
  // Copying it across with the encryption mark cleared made a file nothing could open.
  await assert.rejects(meta.stripBytes(locked, 'application/zip'), /encrypted/);

  const damaged = await buildZip([{ name: 'word/document.xml', data: text('<w:document/>') }, { name: 'docProps/core.xml', data: text('<a><dc:creator>A</dc:creator></a>') }]);
  damaged[Buffer.from(damaged).indexOf('<w:doc') + 1] ^= 1;
  assert.equal((await meta.readMeta(damaged, DOCX, null)).failed, true);
  assert.deepEqual((await meta.stripBytes(damaged, DOCX)).kept, ['word/document.xml']);

  const old = zip.slice();
  for (const at of [Buffer.from(zip).indexOf('note.txt'), Buffer.from(zip).lastIndexOf('note.txt')]) old[at + 1] = 0x82; // an accented e in the old DOS code page
  old[7] = 0;
  old[Buffer.from(zip).indexOf('PK\x01\x02') + 9] = 0;
  const { bytes } = await meta.stripBytes(old, 'application/zip');
  assert.equal(Buffer.from(bytes).indexOf(Buffer.from([0x6e, 0x82, 0x74, 0x65])), 30);
  assert.equal(bytes[7], 0);
});

test('meta review: PDF bookmarks and form fields survive, while comment authors and signers do not', async () => {
  const pdf = text('%PDF-1.7\n' +
    '1 0 obj << /Type /Catalog /Outlines 2 0 R >> endobj\n' +
    '2 0 obj << /Type /Outlines /First 3 0 R /Last 3 0 R /Count 1 >> endobj\n' +
    '3 0 obj << /Title (Chapter One) /Parent 2 0 R /Dest [ 5 0 R /Fit ] >> endobj\n' +
    `4 0 obj << /Author (${LEAK}) >> endobj\n` +
    `5 0 obj << /Type /Page /Annots [ << /Subtype /Highlight /T (${LEAK}) /Contents (a note) >> << /Subtype /Widget /T (field1) >> ] >> endobj\n` +
    `6 0 obj << /Type /Sig /Name (${LEAK}) /ByteRange [ 0 1 2 3 ] /Contents <4a616e65> >> endobj\n` +
    'trailer << /Root 1 0 R /Info 4 0 R >>\n%%EOF\n');
  const { before, bytes } = await cleanedPdf(pdf);
  assert.equal(before.meta.Title, undefined);
  assert.equal(before.meta.CommentAuthors, LEAK);
  assert.equal(before.meta.Signer, LEAK);
  for (const kept of ['(Chapter One)', '/Dest [ 5 0 R /Fit ]', '(a note)', '/T (field1)']) assert.ok(holds(bytes, kept), kept);
  assert.ok(!holds(bytes, '4a616e65'));

  // Viewers still show the author here, because they find the object through the cross-reference table.
  const broken = text(`%PDF-1.7\n1 0 obj << /Type /Catalog >>\nendXbj\n2 0 obj << /Author (${LEAK}) >> endobj\ntrailer << /Root 1 0 R /Info 2 0 R >>\n%%EOF\n`);
  assert.equal((await meta.readMeta(broken, 'application/pdf', null)).failed, true);
  await assert.rejects(meta.stripBytes(broken, 'application/pdf'), /damaged/);

  const attached = text('%PDF-1.7\n1 0 obj << /Type /Catalog >> endobj\n2 0 obj << /Type /Filespec /F (a.txt) /EF << /F 3 0 R >> >> endobj\n%%EOF\n');
  assert.deepEqual((await meta.stripBytes(attached, 'application/pdf')).kept, ['attached file in object 2']);
});

async function cleanedPdf(pdf) {
  const before = await meta.readMeta(pdf, 'application/pdf', null);
  const { bytes } = await meta.stripBytes(pdf, 'application/pdf');
  assert.equal(bytes.length, pdf.length);
  assert.ok(!holds(bytes, LEAK));
  return { before, bytes };
}
