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
