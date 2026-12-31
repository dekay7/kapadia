import assert from 'node:assert/strict';
import test from 'node:test';
import { readdirSync, readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('../public/', import.meta.url));
const scripts = readdirSync(`${root}js`, { recursive: true })
  .filter(f => f.endsWith('.js') && !f.startsWith('vendor'));

const FORBIDDEN = /\b(innerHTML|outerHTML|insertAdjacentHTML|localStorage|sessionStorage)\b|\bdocument\s*\.\s*(write|writeln|cookie)\b|\beval\s*\(|\bnew\s+Function\b|\bconsole\s*\.\s*log\b/;

test('no unsafe DOM, evaluation, storage or logging in our scripts', () => {
  assert.ok(scripts.length);
  const offenders = scripts.flatMap(file => readFileSync(`${root}js/${file}`, 'utf8')
    .replace(/\/\*[\s\S]*?\*\/|^\s*\/\/.*$/gm, '') // comments may name what is avoided
    .split('\n')
    .filter(line => FORBIDDEN.test(line))
    .map(line => `${file}: ${line.trim()}`));
  assert.deepEqual(offenders, []);
});

test('only file drop may use browser file storage, and nothing uses IndexedDB', () => {
  const using = pattern => scripts.filter(f => !f.startsWith('v/') && pattern.test(readFileSync(`${root}js/${f}`, 'utf8'))).sort();
  assert.deepEqual(using(/\bgetDirectory\b|\bcreateSyncAccessHandle\b|\bshowSaveFilePicker\b/), ['tools/drop/store-worker.js', 'tools/drop/store.js']);
  assert.deepEqual(using(/\bindexedDB\b|\bcaches\s*\.\s*open\b/), []);
});

test('content security policy allows only our own scripts', () => {
  const policy = readFileSync(`${root}_headers`, 'utf8').match(/Content-Security-Policy:(.*)/)[1];
  const directives = Object.fromEntries(policy.split(';').map(d => d.trim().split(/\s+/)).map(([name, ...v]) => [name, v]));
  assert.doesNotMatch(policy, /unsafe-inline|unsafe-eval/);
  assert.deepEqual(directives['default-src'], ["'none'"]);
  assert.deepEqual(directives['script-src'], ["'self'"]);
  assert.equal(directives['script-src-elem'], undefined);
});
