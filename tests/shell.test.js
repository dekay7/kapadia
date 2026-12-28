import assert from 'node:assert/strict';
import test from 'node:test';

import { manuals, tools } from '../public/js/commands.js';
import { complete, parse } from '../public/js/shell.js';

test('suggestions always start with what was typed', () => {
  const commands = [...tools, 'man', 'ls', 'cd', 'api', 'about', 'privacy', 'help', 'clear',
    ...manuals.map(m => `man ${m}`), ...tools.map(t => `cd ${t}`)];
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
  assert.deepEqual(complete('s').sort(), ['speed', 'subnet']);
  assert.deepEqual(complete('man '), manuals.map(m => `man ${m}`));
  assert.deepEqual(complete('ma'), ['man']); // not "man dns" before the space
});

test('every tool and manual is reachable', () => {
  for (const name of tools) {
    assert.deepEqual(parse(name), { go: `/${name}/` });
    assert.deepEqual(parse(`cd ${name}`), { go: `/${name}/` });
  }
  for (const name of manuals) assert.deepEqual(parse(`man ${name}`), { go: `/man/${name}/` });
  for (const dir of ['man', 'api', 'about', 'privacy']) {
    assert.deepEqual(parse(`cd ${dir}`), { go: `/${dir}/` });
    assert.ok(complete('cd ').includes(`cd ${dir}`), dir);
  }
  assert.deepEqual(parse('cd man/dns'), { go: '/man/dns/' });
  assert.deepEqual(parse('cd docs'), { go: '/man/' });
});

test('input is passed to the tool in the fragment', () => {
  assert.deepEqual(parse('dns example.com'), { go: '/dns/#example.com' });
  const url = 'https://a.example/?q=1#x';
  assert.deepEqual(parse(`link ${url}`), { go: `/link/#${encodeURIComponent(url)}` });
});

test('v1 paths still work', () => {
  for (const line of ['cd tools/dns', 'tools/dns', '/tools/dns/', '~/tools/dns', 'cd ~/tools/dns']) {
    assert.deepEqual(parse(line), { go: '/dns/' }, line);
  }
});

test('unknown input prints an error and goes nowhere', () => {
  for (const line of ['nope', 'cd nope', 'man nope', 'constructor']) {
    const result = parse(line);
    assert.equal(result.go, undefined, line);
    assert.match(result.print[0], /not found|no such|no manual/, line);
  }
  assert.deepEqual(parse('   '), {});
});
