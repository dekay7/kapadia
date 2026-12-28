// Builds every HTML page from one template. Run with: npm run render
//   src/tools/<name>.html   -> /<name>/
//   src/pages/<name>.html   -> /<name>/   (404 -> /404.html)
//   content/man/<name>.md   -> /man/<name>/
// Also writes public/js/commands.js, the word list the prompt completes from.
import { marked } from 'marked';
import { mkdirSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { basename, dirname, extname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const SITE = 'https://kapadia.org';

const esc = s => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');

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
    for (const key of ['title', 'desc']) if (!meta[key]) throw new Error(`${dir}/${file}: missing "${key}"`);
    return { name: basename(file, extname(file)), order: 99, ...meta, body: match[2].trim() };
  }).sort((a, b) => a.order - b.order || a.name.localeCompare(b.name));
}

function prompt(path, focus) {
  const parts = path ? path.split('/').filter(Boolean) : [];
  const trail = parts[0] === 'man' && parts[1]
    ? `/<a href="/man/">man</a>/${esc(parts.slice(1).join('/'))}`
    : esc(path);
  return `<form class="prompt" id="prompt"${focus ? ' data-focus' : ''}>
  <h1><a href="/" aria-label="home">kapadia.org</a>${trail}</h1><span aria-hidden="true"> $ </span>
  <div class="prompt-line">
    <div class="prompt-ghost" aria-hidden="true"><span></span><i></i></div>
    <input type="text" aria-label="command" aria-describedby="prompt-menu" autocomplete="off" autocorrect="off" autocapitalize="none" spellcheck="false" enterkeyhint="go" maxlength="2048">
  </div>
</form>
<div class="prompt-menu" id="prompt-menu"></div>`;
}

const log = '<output class="prompt-log" id="prompt-log"></output>';

function page({ url, path, title, desc, body, scripts = [], home = false, noindex = false }) {
  const main = `<main>\n${body}\n</main>`;
  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<title>${esc(home ? 'kapadia.org' : `${title} - kapadia.org`)}</title>
<meta name="description" content="${esc(desc)}">
${noindex ? '<meta name="robots" content="noindex">' : `<link rel="canonical" href="${SITE}${url}">`}
<meta property="og:title" content="${esc(home ? 'kapadia.org' : title)}">
<meta property="og:description" content="${esc(desc)}">
<meta name="theme-color" content="#ffffff" media="(prefers-color-scheme: light)">
<meta name="theme-color" content="#000000" media="(prefers-color-scheme: dark)">
<link rel="icon" href="/assets/favicon.svg" type="image/svg+xml">
<link rel="preload" href="/fonts/jetbrains-mono.woff2" as="font" type="font/woff2" crossorigin>
<link rel="stylesheet" href="/css/site.css">
<script type="module" src="/js/shell.js"></script>
${scripts.map(s => `${s}\n`).join('')}</head>
<body>
${home ? `${main}\n${log}\n<div class="dock">\n${prompt('', true)}\n</div>` : `${prompt(path)}\n${log}\n${main}`}
</body>
</html>
`;
}

function write(file, text) {
  const target = join(root, 'public', file);
  mkdirSync(dirname(target), { recursive: true });
  writeFileSync(target, text);
}

const ls = rows => `<ul class="ls">\n${rows.map(([href, name, desc, id]) =>
  `<li${id ? ` id="${id}"` : ''}><a href="${href}">${esc(name)}<span>${esc(desc)}</span></a></li>`).join('\n')}\n</ul>`;

const tools = load('src/tools');
const pages = load('src/pages');
const manuals = load('content/man');

for (const t of tools) {
  if (!t.note) throw new Error(`src/tools/${t.name}.html: missing "note" (say where the data goes)`);
  write(`${t.name}/index.html`, page({
    url: `/${t.name}/`, path: `/${t.name}`, title: t.title, desc: t.desc,
    body: `<p class="note"># ${t.note} <a href="/man/${t.name}/">man ${t.name}</a></p>
<noscript><p class="err">this tool needs javascript.</p></noscript>
${t.body}`,
    scripts: [
      ...(t.vendor ? [`<script defer src="/js/vendor/${t.vendor}"></script>`] : []),
      `<script type="module" src="/js/tools/${t.name}.js"></script>`,
    ],
  }));
}

for (const m of manuals) {
  const html = marked.parse(m.body.replace(/^> \[!\w+\]\r?\n/gm, ''), { gfm: true })
    .replace(/<table>/g, '<div class="scroll" tabindex="0"><table>').replace(/<\/table>/g, '</table></div>')
    .replace(/<pre><code([^>]*)>([\s\S]*?)<\/code><\/pre>/g, (block, attrs, inner) => {
      const raw = inner.replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&#39;/g, "'").replace(/&amp;/g, '&').trim();
      return `<div class="code">${block}<button type="button" class="copy-btn" data-copy="${esc(raw)}">copy</button></div>`;
    });
  const open = tools.some(t => t.name === m.name) ? `<p class="note"><a href="/${m.name}/">open ${m.name}</a></p>\n` : '';
  write(`man/${m.name}/index.html`, page({
    url: `/man/${m.name}/`, path: `/man/${m.name}`, title: `${m.title} manual`, desc: m.desc,
    body: `${open}<article class="man">\n${html}</article>`,
  }));
}

// v1 linked to /docs/#tool-dns (which redirects to /man/#tool-dns). Those ids still land on the right row.
write('man/index.html', page({
  url: '/man/', path: '/man', title: 'Manuals', desc: 'Manuals for every tool, the JSON API and curl kapadia.org.',
  body: ls(manuals.map(m => [`/man/${m.name}/`, m.name, m.desc, m.was || `tool-${m.name}`])),
}));

for (const p of pages) {
  const is404 = p.name === '404';
  write(is404 ? '404.html' : `${p.name}/index.html`, page({
    url: `/${p.name}/`, path: `/${p.name}`, title: p.title, desc: p.desc, noindex: is404,
    body: is404 ? p.body : `<article class="man">\n${p.body}\n</article>`,
  }));
}

write('index.html', page({
  home: true, url: '/', title: 'kapadia.org', desc: 'Small security and network tools that run in your browser or at the edge.',
  // functions/_middleware.js fills #visitor in before the page is sent.
  body: `<dl class="kv" id="visitor" hidden></dl>\n<p class="note"># privacy-first security and network tools. most run in your browser; nothing is logged by me. click a tool or type a command below.</p>\n<p class="cmd" aria-hidden="true"><span>kapadia.org</span> <i>$</i> ls</p>\n${ls([
    ...tools.map(t => [`/${t.name}/`, t.name, t.desc]),
    ['/man/curl/', 'curl', 'print your ip: curl kapadia.org'],
    ['/api/', 'api', 'json api cheatsheet and examples'],
    ['/man/', 'man', 'guides and api reference'],
    ['/about/', 'about', 'about this site and me'],
    ['/privacy/', 'privacy', 'what happens to your data'],
  ])}`,
}));

const sitePages = pages.filter(p => p.name !== '404');
write('js/commands.js', `// Generated by scripts/render.js
export const tools = ${JSON.stringify(tools.map(t => t.name))};
export const pages = ${JSON.stringify(sitePages.map(p => p.name))};
export const manuals = ${JSON.stringify(manuals.map(m => m.name))};
`);

console.log(`rendered ${tools.length} tools, ${manuals.length} manuals, ${pages.length} pages`);
