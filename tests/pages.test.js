import { visitorRows } from '../functions/_middleware.js';
import assert from 'node:assert/strict';
import test from 'node:test';
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('../public/', import.meta.url));
const pages = readdirSync(root, { recursive: true })
  .filter(f => f.endsWith('.html'))
  .map(file => ({ file, html: readFileSync(join(root, file), 'utf8') }));
const tools = readdirSync(new URL('../src/tools/', import.meta.url)).map(f => f.replace(/\.html$/, ''));

const tags = html => html.match(/<[a-zA-Z][^>]*>/g) ?? [];
const attr = (tag, name) => tag.match(new RegExp(`\\s${name}="([^"]*)"`))?.[1];
const ownPath = url => /^\/(?!\/)/.test(url ?? '');

/** Run check on every page and report all offenders at once. check returns a list of problems. */
function everyPage(check) {
  assert.deepEqual(pages.flatMap(page => check(page).map(problem => `${page.file}: ${problem}`)), []);
}

test('every tool has a generated page', () => {
  assert.ok(tools.length);
  for (const name of tools) assert.ok(existsSync(join(root, name, 'index.html')), name);
});

test('exactly one h1', () => {
  everyPage(({ html }) => {
    const count = tags(html).filter(t => /^<h1[\s>]/i.test(t)).length;
    return count === 1 ? [] : [`${count} h1 elements`];
  });
});

test('nothing the content security policy would block', () => {
  everyPage(({ html }) => tags(html).filter(tag => {
    const names = tag.replace(/"[^"]*"|'[^']*'/g, '""'); // attribute names only
    if (/\s(style|on[a-z]+)\s*=/i.test(names) || /^<style[\s>]/i.test(tag)) return true;
    if (/^<script[\s>]/i.test(tag)) return !ownPath(attr(tag, 'src'));
    // Stylesheets and preloaded fonts must be our own. canonical links are not loaded.
    if (/^<link[\s>]/i.test(tag) && attr(tag, 'rel') !== 'canonical') return !ownPath(attr(tag, 'href'));
    return false;
  }));
});

test('scripts and styles load from the versioned copy, so a cached old version is never used', () => {
  const versions = readdirSync(join(root, 'v'));
  assert.equal(versions.length, 1);
  everyPage(({ html }) => tags(html)
    .filter(tag => /^<script[\s>]/i.test(tag) || attr(tag, 'rel') === 'stylesheet')
    .map(tag => attr(tag, 'src') ?? attr(tag, 'href'))
    .filter(url => !url.startsWith(`/v/${versions[0]}/`)));
  const copied = join(root, 'v', versions[0]);
  for (const file of readdirSync(join(root, 'js'), { recursive: true }).filter(f => f.endsWith('.js'))) {
    const source = readFileSync(join(root, 'js', file), 'utf8');
    assert.equal(readFileSync(join(copied, 'js', file), 'utf8'), source, file);
    if (!file.startsWith('vendor')) assert.doesNotMatch(source, /(from\s*|import\s*\(?\s*)['"]\//, `${file} imports by absolute path`);
  }
});

test('internal links and sources resolve', () => {
  everyPage(({ html }) => tags(html).flatMap(tag => [attr(tag, 'href'), attr(tag, 'src')]).filter(url => {
    if (!url || url.startsWith('#') || /^([a-z][a-z0-9+.-]*:|\/\/)/i.test(url)) return false;
    const path = url.split(/[?#]/)[0];
    if (!path.startsWith('/')) return true; // relative links break under the 404 page
    const target = join(root, path);
    if (!existsSync(target)) return true;
    return statSync(target).isDirectory() && !existsSync(join(target, 'index.html'));
  }));
});

test('every form control has a label', () => {
  everyPage(({ html }) => {
    const labelled = new Set(tags(html).filter(t => /^<label\s/i.test(t)).map(t => attr(t, 'for')));
    const wrapped = (html.match(/<label[\s>][\s\S]*?<\/label>/g) ?? []).flatMap(tags);
    return tags(html).filter(tag => /^<(input|select|textarea)[\s>]/i.test(tag)
      && attr(tag, 'type') !== 'hidden'
      && !attr(tag, 'aria-label')
      && !labelled.has(attr(tag, 'id') ?? '')
      && !wrapped.includes(tag));
  });
});

test('tool pages say they need javascript and link their docs', () => {
  for (const name of tools) {
    const html = readFileSync(join(root, name, 'index.html'), 'utf8');
    assert.match(html, /<noscript>[\s\S]*needs javascript[\s\S]*<\/noscript>/, name);
    assert.ok(html.includes(`href="/docs/${name}/"`), `${name}: no docs link`);
  }
});

test('the home page lists every tool once, under a heading', () => {
  const html = readFileSync(join(root, 'index.html'), 'utf8');
  for (const name of tools) assert.equal(html.split(`<li><a href="/${name}/">`).length, 2, name);
  assert.equal(html.match(/<section class="sec">/g).length, 4);
});

test('the terminal prompt appears only on the home page', () => {
  const home = readFileSync(join(root, 'index.html'), 'utf8');
  assert.ok(home.includes('id="prompt"'), 'home page missing terminal prompt');
  everyPage(({ file, html }) => {
    if (file === 'index.html') return [];
    return html.includes('id="prompt"') ? ['unexpected terminal prompt'] : [];
  });
});

test('no leftover todo or placeholder text', () => {
  everyPage(({ html }) => {
    const text = html.slice(html.indexOf('<body')).replace(/<[^>]*>/g, ' ');
    return text.match(/\b(todo|placeholder)\b/gi) ?? [];
  });
});

test('every page has social preview metadata and assets exist', () => {
  assert.ok(existsSync(join(root, 'assets/apple-touch-icon.png')), 'public/assets/apple-touch-icon.png');
  everyPage(({ html }) => {
    const missing = [];
    const ogMatch = html.match(/property="og:image" content="https:\/\/kapadia\.org(\/assets\/og\/[^"]+\.png)"/);
    if (!ogMatch) missing.push('og:image');
    else if (!existsSync(join(root, ogMatch[1]))) missing.push(`missing ${ogMatch[1]}`);
    if (!html.includes('name="twitter:card" content="summary_large_image"')) missing.push('twitter:card');
    if (!html.includes('rel="apple-touch-icon"')) missing.push('apple-touch-icon');
    return missing;
  });
});

test('homepage visitor block starts hidden with a reveal button next to the IP', () => {
  const home = readFileSync(join(root, 'index.html'), 'utf8');
  assert.match(home, /<dl class="kv" id="visitor" data-revealed="false" hidden><\/dl>/);

  const req = new Request('https://kapadia.org/', {
    headers: { 'CF-Connecting-IP': '198.51.100.42' },
  });
  req.cf = { city: 'Chicago', region: 'IL', country: 'US', timezone: 'America/Chicago', asOrganization: 'Example <ISP>' };
  const html = visitorRows(req);
  assert.equal((html.match(/class="reveal-btn"/g) ?? []).length, 1);
  assert.match(html, /data-reveal-target="visitor"/);
  assert.match(html, /aria-pressed="false"/);
  assert.match(html, /<span class="secret-val">198\.51\.100\.42<\/span>/);
  assert.match(html, /Example &lt;ISP&gt;/);

  const webcam = readFileSync(join(root, 'webcam', 'index.html'), 'utf8');
  assert.match(webcam, /id="qr-toggle"[^>]*data-reveal[^>]*data-revealed="false"[^>]*data-reveal-label="qr code"/);
});
