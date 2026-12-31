import assert from 'node:assert/strict';
import { readdirSync, readFileSync } from 'node:fs';
import test from 'node:test';

const dir = new URL('../content/man/', import.meta.url);
const MAX_WORDS = 130;
// These need steps on two devices. Do not add to this list to make a manual fit: cut the manual.
const LONGER = { drop: 190, webcam: 140 };

test('manuals stay short: one intro, how to use it, privacy', () => {
  for (const file of readdirSync(dir).filter(name => name.endsWith('.md'))) {
    const name = file.replace('.md', '');
    const body = readFileSync(new URL(file, dir), 'utf8').replace(/^---\r?\n[\s\S]*?\r?\n---\r?\n/, '');
    const words = body.split(/\s+/).filter(Boolean).length;
    const max = LONGER[name] ?? MAX_WORDS;
    assert.ok(words <= max, `${file} has ${words} words, the limit is ${max}. See "Manuals" in AGENTS.md`);
    const headings = body.match(/^#+ .*$/gm) ?? [];
    assert.equal(headings.length, 2, `${file} needs exactly two headings. See "Manuals" in AGENTS.md`);
    if (['api', 'curl'].includes(name)) continue; // not tools
    assert.match(headings[0], /^## How (to use it|it works)$/, file);
    assert.equal(headings[1], '## Privacy', file);
  }
});

test('no em dashes, en dashes, or middle dots in our text', () => {
  const at = path => new URL(`../${path}`, import.meta.url);
  const files = ['content', 'functions', 'public/js', 'scripts', 'src', 'workers/drop']
    .flatMap(top => readdirSync(at(top), { recursive: true }).map(name => `${top}/${name}`))
    .concat('AGENTS.md', 'README.md', 'SECURITY.md', 'drop-signaling.js', 'http-handler.js')
    .filter(path => /\.(html|js|mjs|md|ts)$/.test(path) && !/(^|\/)(vendor|node_modules|\.wrangler|\.cloudflare)\/|public\/js\/commands\.js/.test(path));
  const banned = /[\u2013\u2014\u00b7]|&(mdash|ndash|middot);/;
  for (const path of files) {
    const line = readFileSync(at(path), 'utf8').split('\n').findIndex(text => banned.test(text));
    assert.equal(line, -1, `${path}:${line + 1} has a banned dash or dot. See "Writing" in AGENTS.md`);
  }
});
