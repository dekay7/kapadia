import assert from 'node:assert/strict';
import { existsSync, readdirSync, statSync } from 'node:fs';
import { join } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

import { manuals, pages, tools } from '../public/js/commands.js';
import { complete, parse } from '../public/js/shell.js';

const root = fileURLToPath(new URL('../public/', import.meta.url));

test('suggestions always start with what was typed', () => {
  const dirs = [...tools, ...pages, 'docs'];
  const commands = [...tools, 'docs', 'man', 'ls', 'cd', ...pages, 'help', 'clear',
    ...manuals.map(m => `man ${m}`), ...manuals.map(m => `docs ${m}`), ...dirs.map(d => `cd ${d}`),
    ...manuals.map(m => `cd docs/${m}`), ...manuals.map(m => `cd man/${m}`)];
  for (const command of commands) {
    for (let length = 1; length <= command.length; length++) {
      const typed = command.slice(0, length);
      for (const hit of complete(typed)) assert.ok(hit.startsWith(typed), `${typed} -> ${hit}`);
    }
  }
  assert.deepEqual(complete(''), []);
  assert.deepEqual(complete('zzz'), []);
});

test('completion offers the right words', () => {
  assert.deepEqual(complete('s').sort(), ['scan', 'speed', 'subnet']);
  assert.deepEqual(complete('w'), ['webcam']);
  assert.deepEqual(complete('man '), manuals.map(m => `man ${m}`));
  assert.deepEqual(complete('docs '), manuals.map(m => `docs ${m}`));
  assert.deepEqual(complete('cd docs/'), manuals.map(m => `cd docs/${m}`));
  assert.deepEqual(complete('cd man/'), manuals.map(m => `cd man/${m}`));
  assert.deepEqual(complete('ma'), ['man']); // not "man dns" before the space
});

test('every generated page, tool and doc is reachable and autocompleted', () => {
  const topDirs = readdirSync(root)
    .filter(name => statSync(join(root, name)).isDirectory() && existsSync(join(root, name, 'index.html')));
  const cdHits = complete('cd ');
  for (const dir of topDirs) {
    assert.deepEqual(parse(dir), { go: `/${dir}/` }, `direct: ${dir}`);
    assert.deepEqual(parse(`cd ${dir}`), { go: `/${dir}/` }, `cd: ${dir}`);
    assert.ok(cdHits.includes(`cd ${dir}`), `cd completion missing: ${dir}`);
  }
  for (const name of manuals) {
    assert.deepEqual(parse(`man ${name}`), { go: `/docs/${name}/` });
    assert.deepEqual(parse(`docs ${name}`), { go: `/docs/${name}/` });
    assert.deepEqual(parse(`cd docs/${name}`), { go: `/docs/${name}/` });
    assert.deepEqual(parse(`cd man/${name}`), { go: `/docs/${name}/` });
  }
  assert.deepEqual(parse('man'), { go: '/docs/' });
  assert.deepEqual(parse('cd man'), { go: '/docs/' });
});

test('input is passed to the tool in the fragment', () => {
  assert.deepEqual(parse('dns example.com'), { go: '/dns/#example.com' });
  for (const tool of ['encode', 'hash', 'jwt', 'quarantine', 'redact']) {
    assert.deepEqual(parse(`${tool} a secret`), { go: `/${tool}/` }, tool);
  }
  const url = 'https://a.example/?q=1#x';
  assert.deepEqual(parse(`link ${url}`), { go: `/link/#${encodeURIComponent(url)}` });
});

test('v1 paths and aliases still work', () => {
  for (const line of ['cd tools/dns', 'tools/dns', '/tools/dns/', '~/tools/dns', 'cd ~/tools/dns']) {
    assert.deepEqual(parse(line), { go: '/dns/' }, line);
  }
  assert.deepEqual(parse('exif'), { go: '/meta/' });
  assert.deepEqual(parse('cd exif'), { go: '/meta/' });
  assert.deepEqual(parse('man exif'), { go: '/docs/meta/' });
  assert.deepEqual(parse('cd man/exif'), { go: '/docs/meta/' });
  assert.deepEqual(parse('stream'), { go: '/webcam/' });
  assert.deepEqual(parse('cd stream'), { go: '/webcam/' });
  assert.deepEqual(parse('man stream'), { go: '/docs/webcam/' });
  assert.deepEqual(parse('cd man/stream'), { go: '/docs/webcam/' });
});

test('unknown input prints an error and goes nowhere', () => {
  for (const line of ['nope', 'cd nope', 'man nope', 'constructor']) {
    const result = parse(line);
    assert.equal(result.go, undefined, line);
    assert.match(result.print[0], /not found|no such|no manual/, line);
  }
  assert.deepEqual(parse('   '), {});
});
