import assert from 'node:assert/strict';
import test from 'node:test';

import { classifyBytes, imageFits, outputName } from '../public/js/tools/redact.js';
import { boxToPixels, findAnnotationBoxes, findPdfTextBoxes, hitTestBox, normalizeRect, pdfItemRect } from '../public/js/tools/redact/boxes.js';
import { buildFlattenedPdf } from '../public/js/tools/redact/pdf-write.js';
import {
  decodeTextBytes, detectMatches, findCustomMatches, luhnValid, maskPreview, mergeMatches, redactText, replacementFor,
} from '../public/js/tools/redact/text.js';

test('redact text: detects emails, phones, SSNs, Luhn cards, IPs, and secrets', () => {
  const sample = [
    'Contact: alice.smith@example.com or +1 (312) 555-0199',
    'SSN: 123-45-6789 and date 2026-01-01',
    'Card: 4111-1111-1111-1111 and invalid 4111-1111-1111-1112',
    'Host: 198.51.100.42, ipv6 2001:db8::1, version v1.2.3.4, time 12:34:56',
    'AWS: AKIAIOSFODNN7EXAMPLE',
    'Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c',
    'db_password = "super-secret-value"',
    '-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEF\n-----END PRIVATE KEY-----',
  ].join('\n');

  const all = mergeMatches(detectMatches(sample));
  const byCat = cat => all.filter(m => m.category === cat).map(m => m.value);

  assert.deepEqual(byCat('email'), ['alice.smith@example.com']);
  assert.deepEqual(byCat('phone'), ['+1 (312) 555-0199']);
  assert.deepEqual(byCat('ssn'), ['123-45-6789']);
  assert.deepEqual(byCat('card'), ['4111-1111-1111-1111']);
  assert.deepEqual(byCat('ip'), ['198.51.100.42', '2001:db8::1']);
  assert.ok(byCat('secret').includes('AKIAIOSFODNN7EXAMPLE'));
  assert.ok(byCat('secret').includes('super-secret-value'));
  assert.ok(byCat('secret').some(v => v.startsWith('-----BEGIN PRIVATE KEY-----')));
  assert.ok(byCat('secret').some(v => v.startsWith('eyJhbGciOiJIUzI1NiJ9.')));

  const redacted = redactText(sample, all, { style: 'redacted' });
  assert.equal(redacted.count, all.length);
  for (const sensitive of [
    'alice.smith@example.com', '555-0199', '123-45-6789', '4111-1111-1111-1111',
    '198.51.100.42', '2001:db8::1', 'AKIAIOSFODNN7EXAMPLE', 'super-secret-value', 'MIIEvQIBADANBgkqhkiG9w0BAQEF',
  ]) {
    assert.ok(!redacted.text.includes(sensitive), `leaked ${sensitive}`);
  }
  // Non-sensitive values remain intact.
  assert.ok(redacted.text.includes('2026-01-01'));
  assert.ok(redacted.text.includes('4111-1111-1111-1112'));
  assert.ok(redacted.text.includes('v1.2.3.4'));
  assert.ok(redacted.text.includes('12:34:56'));
  assert.ok(redacted.text.includes('db_password = "[REDACTED]"'));
});

test('redact text: custom terms, regex guard, styles, and per-match exclusions', () => {
  const input = 'Owner: Jane Doe (jane doe) works on Project Apollo.';
  const ci = findCustomMatches(input, 'Jane Doe\nApollo');
  assert.equal(ci.length, 3);
  const cs = findCustomMatches(input, 'Jane Doe', { caseSensitive: true });
  assert.equal(cs.length, 1);

  const merged = mergeMatches(ci);
  const excluded = new Set([merged[1].id]);
  const labeled = redactText(input, merged, { style: 'label', excluded });
  assert.equal(labeled.text, 'Owner: [CUSTOM] (jane doe) works on Project [CUSTOM].');

  // Fixed-width block replacement never leaks secret length.
  assert.equal(replacementFor('secret', 'blocks'), replacementFor('email', 'blocks'));
  assert.equal(replacementFor('secret', 'blocks').length, 8);
  assert.equal(maskPreview('alice@example.com'), 'ali***com');

  // Unsafe catastrophic regex is rejected cleanly.
  assert.throws(() => findCustomMatches(input, '(a+)+b', { useRegex: true }), /unsafe/);
  assert.throws(() => findCustomMatches(input, '[unterminated', { useRegex: true }), /invalid/);
  assert.equal(luhnValid('4111111111111111'), true);
  assert.equal(luhnValid('4111111111111112'), false);
  assert.equal(luhnValid('0000000000000000'), false);
});

test('redact files: classifies images, pdfs, text, and rejects binaries', () => {
  assert.equal(classifyBytes(Uint8Array.from([0x25, 0x50, 0x44, 0x46, 0x2d, 0x31, 0x2e, 0x37])).kind, 'pdf');
  assert.equal(classifyBytes(Uint8Array.from([0xff, 0xd8, 0xff, 0xe0])).kind, 'image');
  assert.equal(classifyBytes(Uint8Array.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a])).kind, 'image');
  assert.equal(classifyBytes(new TextEncoder().encode('hello world\n')).kind, 'text');
  assert.equal(classifyBytes(Uint8Array.from([0x50, 0x4b, 0x03, 0x04, 0x00, 0x00])), null);
  assert.equal(decodeTextBytes(Uint8Array.from([0x61, 0x00, 0x62])), null);
  assert.equal(outputName('report (final).pdf', 'pdf'), 'redacted_report (final).pdf');
  assert.equal(outputName('photo.webp', 'png'), 'redacted_photo.png');
  assert.equal(outputName('notes.txt'), 'redacted_notes.txt');
});

test('redact boxes: normalizes drags, hit-tests, rounds outward, and maps PDF text runs', () => {
  assert.equal(normalizeRect(0.2, 0.2, 0.201, 0.201), null);
  const r = normalizeRect(0.8, 0.7, 0.2, 0.3);
  assert.ok(Math.abs(r.x - 0.2) < 1e-9 && Math.abs(r.w - 0.6) < 1e-9);
  assert.ok(Math.abs(r.y - 0.3) < 1e-9 && Math.abs(r.h - 0.4) < 1e-9);

  const px = boxToPixels({ x: 0.105, y: 0.205, w: 0.1, h: 0.1 }, 100, 100);
  assert.deepEqual(px, { x: 10, y: 20, w: 11, h: 11 });

  const boxes = [
    { id: 1, page: 0, x: 0.1, y: 0.1, w: 0.5, h: 0.5 },
    { id: 2, page: 0, x: 0.2, y: 0.2, w: 0.3, h: 0.3 },
    { id: 3, page: 1, x: 0.2, y: 0.2, w: 0.3, h: 0.3 },
  ];
  assert.equal(hitTestBox(boxes, 0, 0.25, 0.25)?.id, 2);
  assert.equal(hitTestBox(boxes, 1, 0.25, 0.25)?.id, 3);
  assert.equal(hitTestBox(boxes, 0, 0.9, 0.9), null);

  // PDF text run split across two items on the same line: "alice@" + "example.com"
  const viewport = { width: 600, height: 800, scale: 1, transform: [1, 0, 0, -1, 0, 800] };
  const items = [
    { str: 'Email: ', transform: [12, 0, 0, 12, 50, 700], width: 42, height: 12 },
    { str: 'alice@', transform: [12, 0, 0, 12, 92, 700], width: 38, height: 12 },
    { str: 'example.com', transform: [12, 0, 0, 12, 130, 700], width: 70, height: 12 },
  ];
  const found = findPdfTextBoxes(items, viewport, line => mergeMatches(detectMatches(line, new Set(['email']))), 0);
  assert.equal(found.length, 1);
  assert.equal(found[0].page, 0);
  assert.ok(found[0].x * 600 <= 92 && (found[0].x + found[0].w) * 600 >= 200);
  assert.ok(found[0].y * 800 <= 95 && (found[0].y + found[0].h) * 800 >= 100);
});

test('redact pdf writer: produces valid flattened PDF with exact xref offsets and zero metadata or text layer', () => {
  // Minimal valid JPEG SOI + EOI payload for structure verification.
  const fakeJpeg = Uint8Array.from([0xff, 0xd8, 0xff, 0xe0, 0x00, 0x02, 0xff, 0xd9]);
  const pdf = buildFlattenedPdf([
    { widthPt: 612, heightPt: 792, pixelWidth: 1224, pixelHeight: 1584, jpegBytes: fakeJpeg },
    { widthPt: 595.28, heightPt: 841.89, pixelWidth: 1190, pixelHeight: 1684, jpegBytes: fakeJpeg },
  ]);
  const text = new TextDecoder('latin1').decode(pdf);

  assert.ok(text.startsWith('%PDF-1.4\n'));
  assert.ok(text.endsWith('%%EOF\n'));
  assert.ok(text.includes('/Count 2'));
  assert.ok(text.includes('/MediaBox [0 0 612 792]'));
  assert.ok(text.includes('/MediaBox [0 0 595.28 841.89]'));
  assert.ok(text.includes('/Filter /DCTDecode'));

  // No metadata, annotations, scripts, or text operators.
  for (const forbidden of ['/Info', '/Metadata', '/Author', '/Producer', '/Creator', '/Annots', '/AcroForm', '/JavaScript', 'BT\n', ' Tj']) {
    assert.ok(!text.includes(forbidden), `unexpected ${forbidden} in flattened PDF`);
  }

  // Verify startxref and every object offset in the xref table.
  const startxref = Number(text.match(/startxref\n(\d+)\n%%EOF/)[1]);
  assert.equal(text.slice(startxref, startxref + 5), 'xref\n');
  const xrefLines = text.slice(startxref).split('\n').slice(2, 11);
  assert.equal(xrefLines[0], '0000000000 65535 f ');
  for (let id = 1; id <= 8; id++) {
    const off = Number(xrefLines[id].slice(0, 10));
    assert.ok(text.slice(off).startsWith(`${id} 0 obj\n`), `bad xref offset for obj ${id}`);
  }

  assert.throws(() => buildFlattenedPdf([]), /at least one page/);
  assert.throws(() => buildFlattenedPdf([{ widthPt: 100, heightPt: 100, pixelWidth: 100, pixelHeight: 100, jpegBytes: new Uint8Array([1, 2, 3, 4]) }]), /jpeg/);
});


const redactAll = (input, custom = '') => redactText(
  input, mergeMatches([...detectMatches(input), ...findCustomMatches(input, custom)]),
).text;

test('redact text: covers JSON, .env, and URL secrets', () => {
  const input = [
    '{"password": "hunter2hunter2", "api_key": "abc123def456", "client_secret": "s3cr3tvalue"}',
    'POSTGRES_PASSWORD=pgpass-1234',
    'AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG',
    'JWT_SECRET=jwt-signing-value',
    'STRIPE_API_KEY=stripe-value-123',
    'DATABASE_URL=postgres://admin:db-p4ss@db.internal:5432/prod',
    'url=https://host.test/?token=query-token-value',
    'max_tokens: 5000 and compass=north-east',
  ].join('\n');
  const out = redactAll(input);
  for (const s of ['hunter2', 'abc123def456', 's3cr3tvalue', 'pgpass-1234', 'wJalrXUtnFEMI', 'jwt-signing', 'stripe-value', 'db-p4ss', 'query-token']) {
    assert.ok(!out.includes(s), `leaked ${s}`);
  }
  assert.ok(out.includes('max_tokens: 5000'));
  assert.ok(out.includes('compass=north-east'));
});

test('redact text: overlaps, many matches, Unicode, and wrapped phrases leave nothing behind', () => {
  const overlap = 'call 555-123-4567 or email: alice@example.com or John Smith-Jones';
  assert.equal(
    redactAll(overlap, 'call 555\nemail: alice\nJohn Smith\nSmith-Jones'),
    '[REDACTED] or [REDACTED] or [REDACTED]',
  );

  const many = `${Array.from({ length: 5005 }, (_, i) => `u${i}@example.com`).join('\n')}\nSSN: 123-45-6789`;
  const out = redactAll(many);
  assert.ok(!out.includes('@example.com') && !out.includes('123-45-6789'));

  assert.equal(redactAll('İİİİİ Secret note Alice Smith', 'alice smith'), 'İİİİİ Secret note [REDACTED]');
  assert.equal(redactAll('by Jane\nDoe today', 'Jane Doe'), 'by [REDACTED] today');
});

test('redact text: private key blocks, whole or cut short', () => {
  const body = 'MIIEvQIBADANBgkqhkiG9w0BAQEF';
  for (const input of [
    `a\n-----BEGIN PRIVATE KEY-----\n${body}\n-----END PRIVATE KEY-----\nkeep me.`,
    `-----BEGIN RSA PRIVATE KEY-----\n${body}\n${body}`,
    `${body}\n-----END PRIVATE KEY-----\nkeep me.`,
  ]) assert.ok(!redactAll(input).includes(body), input);
});

test('redact text: long hostile input stays fast', () => {
  for (const input of [
    `${'a.'.repeat(100000)}!`, `${'a+'.repeat(100000)}!`, '-----BEGIN PRIVATE KEY-----\n'.repeat(8000),
    'a'.repeat(200000), 'key='.repeat(50000), 'token='.repeat(50000), 'password="\\'.repeat(20000), `x://${'a:'.repeat(100000)}`,
  ]) {
    const started = performance.now();
    detectMatches(input);
    assert.ok(performance.now() - started < 1500, input.slice(0, 20));
  }
});

const viewport = (rotated = false) => ({
  width: rotated ? 800 : 600,
  height: rotated ? 600 : 800,
  scale: 1,
  transform: rotated ? [0, 1, 1, 0, 0, 0] : [1, 0, 0, -1, 0, 800],
  convertToViewportRectangle([a, b, c, d]) { return rotated ? [b, a, d, c] : [a, 800 - b, c, 800 - d]; },
});
const run = (str, x, y, width) => ({ str, transform: [12, 0, 0, 12, x, y], width, height: 12 });
const secrets = line => mergeMatches(detectMatches(line));

test('redact pdf: boxes the whole run, on rotated pages and across lines', () => {
  const [box] = findPdfTextBoxes([run('iiiiiiiiii bob@example.com', 50, 700, 150)], viewport(), secrets);
  assert.ok(box.x * 600 <= 50 && (box.x + box.w) * 600 >= 200);

  const rect = pdfItemRect(run('rot@example.com', 80, 700, 100), viewport(true));
  assert.ok(rect.h >= 100 && rect.w < 20 && rect.x < 700 && rect.x + rect.w > 700);
  assert.equal(findPdfTextBoxes([run('rot@example.com', 80, 700, 100)], viewport(true), secrets).length, 1);

  const key = ['-----BEGIN PRIVATE KEY-----', 'MIIEvQIBADANBgkqhkiG9w0BAQEF', '-----END PRIVATE KEY-----'];
  assert.equal(findPdfTextBoxes(key.map((s, i) => run(s, 50, 700 - i * 18, 200)), viewport(), secrets).length, 3);
});

test('redact pdf: boxes notes and form fields that match, and skips links', () => {
  const notes = [
    { subtype: 'FreeText', contentsObj: { str: 'SSN 123-45-6789' }, rect: [50, 400, 250, 430] },
    { subtype: 'Widget', fieldName: 'password', fieldValue: 'hunter2hunter2', rect: [50, 300, 250, 320] },
    { subtype: 'Link', contentsObj: { str: 'a@example.com' }, rect: [0, 0, 10, 10] },
    { subtype: 'Text', contentsObj: { str: 'nothing here' }, rect: [0, 0, 10, 10] },
  ];
  assert.equal(findAnnotationBoxes(notes, viewport(), secrets).length, 2);
});

test('redact files: text starting with BM, image limits, and bad page sizes', () => {
  assert.equal(classifyBytes(new TextEncoder().encode('BMW invoice for Alice, due in May')).kind, 'text');
  const bmp = new Uint8Array(54);
  bmp.set([0x42, 0x4d]);
  bmp[14] = 40;
  assert.equal(classifyBytes(bmp).mime, 'image/bmp');
  assert.equal(imageFits(8064, 6048), true);
  assert.equal(imageFits(18000, 18000), false);
  const jpegBytes = Uint8Array.from([0xff, 0xd8, 0xff, 0xd9]);
  for (const bad of [Infinity, NaN, 0]) {
    assert.throws(() => buildFlattenedPdf([{ widthPt: bad, heightPt: 1, pixelWidth: 1, pixelHeight: 1, jpegBytes }]), /dimensions/);
  }
});

const clean = (input, ...gone) => {
  const out = redactAll(input);
  for (const s of gone) assert.ok(!out.includes(s), `${JSON.stringify(input)} leaked ${s}: ${out}`);
};

test('redact text: cards next to other digits', () => {
  for (const input of [
    '4111 1111 1111 1111 12/27', '4111111111111111 123', '4111 1111 1111 1111 123', 'Order 12 4111 1111 1111 1111',
    'row 7 4111111111111111', '4111\t1111\t1111\t1111', '4111\u00a01111\u00a01111\u00a01111', '4111  1111  1111  1111',
  ]) clean(input, '4111');
});

test('redact text: passwords with punctuation, spaces, and other common forms', () => {
  clean('DB_PASSWORD=Tr0ub4dor;x9!kQ', 'x9!kQ');
  clean('DB_PASSWORD=Zk9,Qm27vLp', 'Qm27');
  clean('PASSWORD=Ab<9fjQ2x7', '9fjQ');
  clean("password=ab'cdefghij", 'cdefg');
  clean('password: correct horse battery staple', 'horse', 'staple');
  clean('Authorization: Basic dXNlcjpodW50ZXIyMg==', 'dXNlcjpo');
  clean('Cookie: session=abc123def; theme=x', 'abc123def');
  clean('<password>s3cretValue</password>', 's3cretValue');
  clean('tool --password s3cretValue run', 's3cretValue');
  clean('log {\\"password\\":\\"s3cretValue\\"} end', 's3cretValue');
  clean('api_key = `s3cretValue`', 's3cretValue');
  clean('postgres://u:pa/ss-word@host/db', 'ss-word');
  clean('jane@münchen.de and josé.garcía@example.com', 'jane@', 'garc');
  assert.equal(redactAll('{"password":null,"name":"x"}'), '{"password":null,"name":"x"}');
});

test('redact text: more hostile input stays fast and does not overflow', () => {
  for (const input of [
    '-eyJaaaaaaaa'.repeat(16000), `-----BEGIN PRIVATE KEY-----\n${' '.repeat(80000)}!`, `password="${'a'.repeat(9_000_000)}"`,
    '1 '.repeat(200000), '<a'.repeat(100000), '--password '.repeat(20000), 'password: x\n'.repeat(20000),
    `a@${'a.'.repeat(3_000_000)}`, 'cookie:'.repeat(30000), '://a:'.repeat(40000),
  ]) {
    const started = performance.now();
    detectMatches(input);
    assert.ok(performance.now() - started < 2000, input.slice(0, 30));
  }
});

test('redact text: compact JSON, number tables, and long header lines', () => {
  const json = '{"user":"bob","password_age":90,"city":"Austin","max_tokens":4096,"password":"hunter2hunter2","n":1}';
  assert.equal(redactAll(json), '{"user":"bob","password_age":90,"city":"Austin","max_tokens":4096,"password":"[REDACTED]","n":1}');
  for (const row of ['2024\t3693\t5880\t988\t70496\t52', '12 345678 9012 34 5678 901']) assert.equal(redactAll(row), row);
  clean('Cookie: a="x"; session=s3cretValue', 's3cretValue');
  clean('Authorization: Digest username="bob", response="s3cretValue"', 's3cretValue');
  clean('DB password: correct horse battery', 'horse', 'battery');
  clean(`${' '.repeat(40)}password: correct horse battery`, 'battery');
  clean(`jane@example.com${'あ'.repeat(40)}`, 'jane@');
  for (const input of ['{"password":null},'.repeat(60000), 'password=null,'.repeat(80000)]) {
    const started = performance.now();
    detectMatches(input);
    assert.ok(performance.now() - started < 2000, input.slice(0, 30));
  }
});

test('redact pdf: a tilted stamp, spaced names, and indented columns', () => {
  const find = (items, term) => findPdfTextBoxes(items, viewport(), line => mergeMatches(findCustomMatches(line, term)));
  const stamp = { str: 'DRAFT', width: 60, height: 12, transform: [12 * Math.cos(-0.035), 12 * Math.sin(-0.035), 12 * Math.sin(0.035), 12 * Math.cos(0.035), 300, 400] };
  assert.ok(find([run('Patient name:', 50, 700, 80), run('Jonathan Appleseed', 300, 700, 110), stamp], 'name: Jonathan').length);
  assert.ok(find([run('N a m e', 50, 700, 60), run('J a n e', 130, 700, 60), run('D o e', 210, 700, 40)], 'Jane Doe').length);
  assert.equal(find([
    run('Jonathan', 86, 700, 60), run('left column', 170, 700, 60),
    run('Appleseed', 50, 684, 60), run('more words', 170, 684, 60),
  ], 'Jonathan Appleseed').length, 2);
});

test('redact: JSON lists, headers inside JSON, and justified columns', () => {
  clean('{"refresh_tokens":["first-value-1","second-value-2"]}', 'first-value', 'second-value');
  assert.ok(redactAll('{"msg":"Cookie: a=b1234","status":200,"path":"/x"}').includes('"status":200,"path":"/x"'));

  const find = (items, term) => findPdfTextBoxes(items, viewport(), line => mergeMatches(findCustomMatches(line, term)));
  assert.equal(find([
    run('the', 50, 700, 20), run('Jonathan', 82, 700, 60), run('other column', 300, 700, 60),
    run('Appleseed', 50, 684, 60), run('more words', 300, 684, 60),
  ], 'Jonathan Appleseed').length, 2);
});

test('redact pdf: page units, spaced letters, columns, and tilted text', () => {
  const scaled = { width: 1200, height: 1600, scale: 1, transform: [2, 0, 0, -2, 0, 1600] };
  const rect = pdfItemRect(run('bob@example.com', 50, 700, 100), scaled);
  assert.ok(rect.x + rect.w >= 300);

  const find = (items, term) => findPdfTextBoxes(items, viewport(), line => mergeMatches(findCustomMatches(line, term)));
  assert.equal(findPdfTextBoxes([run('j a n e @ e x a m p l e . c o m', 50, 700, 200)], viewport(), secrets).length, 1);
  assert.equal(find([
    run('Jonathan', 50, 700, 60), run('left column', 350, 700, 60),
    run('Appleseed', 50, 684, 60), run('more words', 350, 684, 60),
  ], 'Jonathan Appleseed').length, 2);
  const tilted = (str, x, y) => ({
    str, width: 60, height: 12,
    transform: [12 * Math.cos(0.025), 12 * Math.sin(0.025), -12 * Math.sin(0.025), 12 * Math.cos(0.025), x, y],
  });
  assert.ok(find([tilted('Jonathan', 50, 700), tilted('Appleseed', 120, 701.75)], 'Jonathan Appleseed').length);
});
