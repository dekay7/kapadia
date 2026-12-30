import { $, copyValue, el, kv, onArg, onFiles, verdictCard } from '../lib.js';

const MAX_FILE_SIZE = 2 * 1024 * 1024 * 1024;
const NAMES = { md5: 'md5', sha1: 'sha-1', sha256: 'sha-256', sha512: 'sha-512' };

const toHex = buffer => Array.from(new Uint8Array(buffer), b => b.toString(16).padStart(2, '0')).join('');

/** "5 B", "1.50 KB", "2.00 GB". */
export function formatSize(bytes) {
  if (bytes < 1024) return `${bytes} B`;
  const unit = bytes < 1024 ** 2 ? 1 : bytes < 1024 ** 3 ? 2 : 3;
  return `${(bytes / 1024 ** unit).toFixed(2)} ${['KB', 'MB', 'GB'][unit - 1]}`;
}

/**
 * Each call to the returned function starts a new job and makes older ones stale.
 * It returns a check that says whether that job is still the newest.
 */
export function jobs() {
  let newest = 0;
  return () => {
    const mine = ++newest;
    return () => mine === newest;
  };
}

/** Hash an ArrayBuffer. md5 is null if SparkMD5 is missing or fails; the SHA hashes still run. */
export async function digest(buffer, spark = globalThis.SparkMD5) {
  let md5 = null;
  try { md5 = spark.ArrayBuffer.hash(buffer); } catch { /* reported as unavailable */ }
  const [sha1, sha256, sha512] = await Promise.all(
    ['SHA-1', 'SHA-256', 'SHA-512'].map(async name => toHex(await crypto.subtle.digest(name, buffer))));
  return { md5, sha1, sha256, sha512 };
}

/** Compare a pasted hash with the results. Returns [message, class]. */
export function compare(expected, hashes) {
  const want = expected.trim().toLowerCase();
  if (!want || !hashes) return ['', ''];
  const found = Object.keys(NAMES).find(key => hashes[key] === want);
  if (found) return [`matches ${NAMES[found]}`, 'ok'];
  if (hashes.md5 === null && /^[0-9a-f]{32}$/.test(want)) return ['cannot compare: md5 is unavailable', 'warn'];
  return ['does not match any hash above', 'bad'];
}

const MATCH_TAGS = { ok: 'MATCH', warn: 'WARN', bad: 'FAIL' };
const begin = jobs();
let hashes = null;
let fromFile = false;

function say(message, cls = 'dim') {
  $('status').className = cls;
  $('status').textContent = message;
}

function match() {
  const [message, cls] = compare($('expected').value, hashes);
  const box = $('match');
  box.className = '';
  if (!message) return box.replaceChildren();
  box.replaceChildren(verdictCard({
    badge: MATCH_TAGS[cls] || 'INFO',
    tone: cls,
    headline: message,
    detail: cls === 'ok'
      ? 'this fingerprint matches your expected hash.'
      : cls === 'bad'
        ? 'the file or text does not match the hash you pasted.'
        : null,
  }));
}

function reset() {
  hashes = null;
  fromFile = false;
  $('out').replaceChildren();
  say('');
  match();
}

/** read() gives the ArrayBuffer to hash. file is set when hashing a file. */
async function run(read, file) {
  const current = begin();
  // Old results must not stay on screen, or be compared, while a file is read.
  if (file || fromFile) reset();
  fromFile = Boolean(file);
  if (file) say('processing...');
  try {
    const buffer = await read();
    if (!current()) return;
    const result = await digest(buffer);
    if (!current()) return;
    hashes = result;
    $('out').replaceChildren(kv([
      file && ['file', `${file.name} (${formatSize(file.size)})`],
      ...Object.entries(NAMES).map(([key, name]) =>
        [name, hashes[key] ? copyValue(hashes[key]) : 'unavailable: the md5 library did not load or failed', hashes[key] ? '' : 'err']),
    ]));
    say('');
    match();
  } catch (err) {
    if (!current()) return;
    reset();
    say(`error: could not ${file ? `read or hash ${file.name}` : 'hash the text'}: ${err.message}`, 'err');
  }
}

/** Drop any running job and clear the results. */
function stop() {
  begin();
  reset();
}

function hashText() {
  const text = $('text').value;
  if (!text) return stop();
  run(() => new TextEncoder().encode(text).buffer);
}

function hashFile([file]) {
  $('text').value = '';
  if (file.size > MAX_FILE_SIZE) {
    stop();
    say('error: file too large (max 2 GB)', 'err');
    return;
  }
  run(() => file.arrayBuffer(), file);
}

if (typeof document !== 'undefined') {
  $('text').addEventListener('input', hashText);
  $('expected').addEventListener('input', match);
  $('clear').addEventListener('click', () => {
    $('form').reset();
    stop();
  });
  $('form').addEventListener('submit', e => e.preventDefault());
  onFiles($('drop'), hashFile);
  onArg(arg => { $('text').value = arg; hashText(); });
  if ($('text').value) hashText();
}
