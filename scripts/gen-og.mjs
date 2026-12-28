// Generates 1200x630 Open Graph PNG cards under public/assets/og/ for every page.
// Uses local Chromium (Playwright cache or system Chrome). Run whenever pages/descriptions change:
//   node scripts/gen-og.mjs
import { execFile } from 'node:child_process';
import { existsSync, mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { basename, dirname, extname, join } from 'node:path';
import { tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';

const execFileAsync = promisify(execFile);
const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const outDir = join(root, 'public/assets/og');
const fontUrl = `file://${join(root, 'public/fonts/jetbrains-mono.woff2')}`;

const esc = s => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');

export function ogSlug(url) {
  const clean = url.replace(/^\/+|\/+$/g, '');
  return clean ? clean.replace(/\//g, '-') : 'home';
}

function load(dir) {
  return readdirSync(join(root, dir)).filter(f => /\.(html|md)$/.test(f)).map(file => {
    const source = readFileSync(join(root, dir, file), 'utf8');
    const match = source.match(/^---\r?\n([\s\S]*?)\r?\n---\r?\n([\s\S]*)$/);
    if (!match) throw new Error(`${dir}/${file}: missing frontmatter`);
    const meta = {};
    for (const line of match[1].split(/\r?\n/)) {
      const colon = line.indexOf(':');
      if (colon > 0) meta[line.slice(0, colon).trim()] = line.slice(colon + 1).trim();
    }
    return { name: basename(file, extname(file)), ...meta };
  });
}

function findChrome() {
  const home = process.env.HOME || '';
  const cacheDir = join(home, '.cache/ms-playwright');
  if (existsSync(cacheDir)) {
    for (const entry of readdirSync(cacheDir).sort().reverse()) {
      const candidate = join(cacheDir, entry, 'chrome-linux64/chrome');
      if (existsSync(candidate)) return candidate;
    }
  }
  for (const bin of ['/usr/bin/chromium', '/usr/bin/chromium-browser', '/usr/bin/google-chrome']) {
    if (existsSync(bin)) return bin;
  }
  throw new Error('Chromium binary not found');
}

function splitSentences(text) {
  return Array.isArray(text) ? text : String(text).trim().split(/(?<=\.)\s+/).filter(Boolean);
}

function renderHtml({ path, cmd = '', desc }) {
  const lines = splitSentences(desc);
  const fullLen = 'kapadia.org'.length + (path ? path.length : 0) + (cmd ? cmd.length + 1 : 0) + 3;
  const promptPx = fullLen > 26 ? 48 : fullLen > 20 ? 58 : 68;
  const cursorH = Math.round(promptPx * 0.86);
  const cursorW = Math.round(promptPx * 0.42);
  const maxLine = Math.max(...lines.map(l => l.length));
  const descPx = maxLine > 48 ? 31 : maxLine > 40 ? 35 : 42;

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<style>
@font-face {
  font-family: 'JetBrains Mono';
  src: url('${fontUrl}') format('woff2');
  font-weight: 100 800;
}
* { box-sizing: border-box; margin: 0; padding: 0; }
html, body {
  width: 1200px;
  height: 630px;
  overflow: hidden;
  background: #000000;
  color: #ece7e2;
  font-family: 'JetBrains Mono', monospace;
  -webkit-font-smoothing: antialiased;
}
.wrap {
  position: relative;
  width: 100%;
  height: 100%;
  padding: 88px 88px;
  display: flex;
  flex-direction: column;
  justify-content: center;
  gap: 42px;
}
.brand {
  display: flex;
  align-items: center;
  gap: 24px;
}
.logo {
  width: 70px;
  height: 70px;
  flex: none;
}
.prompt {
  font-size: ${promptPx}px;
  font-weight: 700;
  letter-spacing: -0.02em;
  line-height: 1.05;
  display: flex;
  align-items: center;
  white-space: nowrap;
}
.host {
  background: linear-gradient(95deg, #ec8617 0%, #e2611a 60%, #e8452f 100%);
  -webkit-background-clip: text;
  -webkit-text-fill-color: transparent;
}
.trail {
  color: #ece7e2;
  font-weight: 600;
}
.sigil {
  color: #9b938c;
  font-weight: 400;
  margin: 0 20px;
}
.cmd {
  color: #ece7e2;
  font-weight: 500;
  margin-right: 16px;
}
.cursor {
  display: inline-block;
  width: ${cursorW}px;
  height: ${cursorH}px;
  background: #ec8617;
}
.desc {
  display: flex;
  flex-direction: column;
  gap: 10px;
  font-size: ${descPx}px;
  font-weight: 450;
  line-height: 1.4;
  color: #dad3cc;
  max-width: 1024px;
}
.desc .hash {
  color: #9b938c;
}
</style>
</head>
<body>
<div class="wrap">
  <div class="brand">
    <svg class="logo" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32">
      <linearGradient id="g" x1="0" y1="0" x2="1" y2="1">
        <stop stop-color="#ec8617"/><stop offset=".5" stop-color="#d6550c"/><stop offset="1" stop-color="#b00019"/>
      </linearGradient>
      <rect width="32" height="32" rx="7" fill="#16120f" stroke="#4a413a" stroke-width="1.3"/>
      <path d="M7 9l7 7-7 7M17 23h8" fill="none" stroke="url(#g)" stroke-width="3.6" stroke-linecap="round" stroke-linejoin="round"/>
    </svg>
    <div class="prompt">
      <span class="host">kapadia.org</span>${path ? `<span class="trail">${esc(path)}</span>` : ''}<span class="sigil">$</span>${cmd ? `<span class="cmd">${esc(cmd)}</span>` : ''}<span class="cursor"></span>
    </div>
  </div>
  <div class="desc">${lines.map(l => `<p><span class="hash">#</span> ${esc(l)}</p>`).join('')}</div>
</div>
</body>
</html>`;
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const chrome = findChrome();
  const tools = load('src/tools');
  const pages = load('src/pages').filter(p => p.name !== '404');
  const manuals = load('content/man');

  const cards = [
    {
      url: '/',
      path: '',
      cmd: 'ls',
      desc: 'privacy-first security and network tools. most run in your browser; nothing is logged by me.',
    },
    {
      url: '/man/',
      path: '/man',
      desc: 'manuals for every tool, the json api, and curl kapadia.org.',
    },
    ...tools.map(t => ({ url: `/${t.name}/`, path: `/${t.name}`, desc: t.desc })),
    ...pages.map(p => ({ url: `/${p.name}/`, path: `/${p.name}`, desc: p.desc })),
    ...manuals.map(m => ({ url: `/man/${m.name}/`, path: `/man/${m.name}`, desc: m.desc })),
  ];

  rmSync(outDir, { recursive: true, force: true });
  mkdirSync(outDir, { recursive: true });
  const workDir = join(tmpdir(), `kapadia-og-${Date.now()}`);
  mkdirSync(workDir, { recursive: true });

  const CONCURRENCY = 6;
  let idx = 0;

  async function worker() {
    while (idx < cards.length) {
      const card = cards[idx++];
      const slug = ogSlug(card.url);
      const htmlPath = join(workDir, `${slug}.html`);
      const pngPath = join(outDir, `${slug}.png`);
      writeFileSync(htmlPath, renderHtml(card));
      await execFileAsync(chrome, [
        '--headless=new',
        '--disable-gpu',
        '--no-sandbox',
        '--hide-scrollbars',
        '--window-size=1200,630',
        `--screenshot=${pngPath}`,
        `file://${htmlPath}`,
      ]);
    }
  }

  try {
    await Promise.all(Array.from({ length: CONCURRENCY }, worker));
    console.log(`generated ${cards.length} OG cards in public/assets/og/`);
  } finally {
    rmSync(workDir, { recursive: true, force: true });
  }
}
