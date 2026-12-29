// Builds every HTML page from one template. Run with: npm run render
//   src/tools/<name>.html   -> /<name>/
//   src/pages/<name>.html   -> /<name>/   (404 -> /404.html)
//   content/man/<name>.md   -> /man/<name>/
// Also writes public/js/commands.js, the word list the prompt completes from, and public/v/.
import { marked } from 'marked';
import { createHash } from 'node:crypto';
import { cpSync, mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { basename, dirname, extname, join, relative } from 'node:path';
import { fileURLToPath } from 'node:url';
import { API_ENDPOINTS } from '../functions/lib/api-registry.js';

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

function ogImageFor(url, noindex) {
  if (noindex) return `${SITE}/assets/og/home.png`;
  const slug = url.replace(/^\/+|\/+$/g, '').replace(/\//g, '-') || 'home';
  return `${SITE}/assets/og/${slug}.png`;
}

function page({ url, path, title, desc, body, scripts = [], home = false, noindex = false }) {
  const main = `<main>\n${body}\n</main>`;
  const ogImage = ogImageFor(url, noindex);
  const ogAlt = home ? 'kapadia.org' : `${title} - kapadia.org`;
  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<title>${esc(home ? 'kapadia.org' : `${title} - kapadia.org`)}</title>
<meta name="description" content="${esc(desc)}">
${noindex ? '<meta name="robots" content="noindex">' : `<link rel="canonical" href="${SITE}${url}">`}
<meta property="og:type" content="website">
<meta property="og:site_name" content="kapadia.org">
<meta property="og:url" content="${SITE}${url}">
<meta property="og:title" content="${esc(home ? 'kapadia.org' : title)}">
<meta property="og:description" content="${esc(desc)}">
<meta property="og:image" content="${ogImage}">
<meta property="og:image:type" content="image/png">
<meta property="og:image:width" content="1200">
<meta property="og:image:height" content="630">
<meta property="og:image:alt" content="${esc(ogAlt)}">
<meta name="twitter:card" content="summary_large_image">
<meta name="twitter:title" content="${esc(home ? 'kapadia.org' : title)}">
<meta name="twitter:description" content="${esc(desc)}">
<meta name="twitter:image" content="${ogImage}">
<meta name="theme-color" content="#ffffff" media="(prefers-color-scheme: light)">
<meta name="theme-color" content="#000000" media="(prefers-color-scheme: dark)">
<link rel="icon" href="/assets/favicon.svg" type="image/svg+xml">
<link rel="apple-touch-icon" sizes="180x180" href="/assets/apple-touch-icon.png">
<link rel="alternate" type="text/markdown" href="/llms.txt">
<link rel="preload" href="/fonts/jetbrains-mono.woff2" as="font" type="font/woff2" crossorigin>
<link rel="stylesheet" href="${ASSETS}/css/site.css">
<script type="module" src="${ASSETS}/js/shell.js"></script>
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

const section = (title, rows) => `<section class="sec">\n<h2>${esc(title)}</h2>\n${ls(rows)}\n</section>`;

const noteBlock = (text, extraLine = '') => {
  const lines = text.trim().split(/(?<=\.)\s+/).filter(Boolean);
  if (extraLine) lines.push(extraLine);
  return `<div class="note">\n${lines.map(line => `<p># ${line}</p>`).join('\n')}\n</div>`;
};

const tools = load('src/tools');
for (const t of tools) if (!t.group) throw new Error(`src/tools/${t.name}.html: missing "group" (its heading on the home page)`);
const groups = [...new Set(tools.map(t => t.group))]; // in the order of each group's first tool
const pages = load('src/pages');
const manuals = load('content/man');

const sitePages = pages.filter(p => p.name !== '404');
write('js/commands.js', `// Generated by scripts/render.js
export const tools = ${JSON.stringify(tools.map(t => t.name))};
export const pages = ${JSON.stringify(sitePages.map(p => p.name))};
export const manuals = ${JSON.stringify(manuals.map(m => m.name))};
`);

// Browsers keep scripts and styles for hours, so pages load them from a folder named after their
// contents. A new version gets a new address, and a page never runs with older scripts. Imports
// between scripts are relative, so they stay inside the same folder.
const assetFiles = ['js', 'css'].flatMap(dir => readdirSync(join(root, 'public', dir), { recursive: true, withFileTypes: true })
  .filter(f => f.isFile()).map(f => relative(join(root, 'public'), join(f.parentPath, f.name)))).sort();
const digest = createHash('sha256');
for (const file of assetFiles) digest.update(`${file}\0`).update(readFileSync(join(root, 'public', file))).update('\0');
const ASSETS = `/v/${digest.digest('hex').slice(0, 12)}`;
rmSync(join(root, 'public/v'), { recursive: true, force: true });
for (const dir of ['js', 'css']) cpSync(join(root, 'public', dir), join(root, 'public', ASSETS, dir), { recursive: true });

for (const t of tools) {
  if (!t.note) throw new Error(`src/tools/${t.name}.html: missing "note" (say where the data goes)`);
  write(`${t.name}/index.html`, page({
    url: `/${t.name}/`, path: `/${t.name}`, title: t.title, desc: t.desc,
    body: `${noteBlock(t.note, `<a href="/man/${t.name}/">man ${t.name}</a>`)}
<noscript><p class="err">this tool needs javascript.</p></noscript>
${t.body}`,
    scripts: [
      ...(t.vendor ? [`<script defer src="${ASSETS}/js/vendor/${t.vendor}"></script>`] : []),
      `<script type="module" src="${ASSETS}/js/tools/${t.name}.js"></script>`,
    ],
  }));
}

for (const m of manuals) {
  const cleanMd = m.body.replace(/^> \[!\w+\]\r?\n/gm, '');
  write(`man/${m.name}.md`, `# ${m.title}\n\n${cleanMd}\n`);
  const html = marked.parse(cleanMd, { gfm: true })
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
  url: '/man/', path: '/man', title: 'Manuals', desc: 'Manuals for every tool, the JSON API, and curl kapadia.org.',
  body: ls(manuals.map(m => [`/man/${m.name}/`, m.name, m.desc, m.was || `tool-${m.name}`])),
}));

const apiTableRows = [
  ...API_ENDPOINTS.map(({ meta }) => {
    const params = meta.params.length ? meta.params.map(p => `<code>${esc(p.name)}</code>`).join(', ') : 'none';
    return `    <tr><td>GET</td><td><code>${esc(meta.path)}</code></td><td>${params}</td><td>${esc(meta.rateLimit)}</td><td>${esc(meta.returns)}</td></tr>`;
  }),
  '    <tr><td>GET</td><td><code>/</code> (CLI)</td><td>none</td><td>none</td><td>plain-text IP for curl, wget, HTTPie</td></tr>',
].join('\n');

for (const p of pages) {
  const is404 = p.name === '404';
  const body = p.body.replace('<!-- API_TABLE -->', apiTableRows);
  write(is404 ? '404.html' : `${p.name}/index.html`, page({
    url: `/${p.name}/`, path: `/${p.name}`, title: p.title, desc: p.desc, noindex: is404,
    body: is404 ? body : `<article class="man">\n${body}\n</article>`,
  }));
}

write('index.html', page({
  home: true, url: '/', title: 'kapadia.org', desc: 'Small security and network tools that run in your browser or at the edge.',
  // functions/_middleware.js fills #visitor in before the page is sent.
  body: `<dl class="kv" id="visitor" hidden></dl>\n${noteBlock('privacy-first security and network tools. most run in your browser; nothing is logged by me. click a tool or type a command below.')}\n${groups.map(g => section(g, tools.filter(t => t.group === g).map(t => [`/${t.name}/`, t.name, t.desc]))).join('\n')}
${section('this site', [
    ['/man/curl/', 'curl', 'print your ip: curl kapadia.org'],
    ['/api/', 'api', 'json api cheatsheet and examples'],
    ['/man/', 'man', 'guides and api reference'],
    ['/about/', 'about', 'about this site and me'],
    ['/privacy/', 'privacy', 'what happens to your data'],
  ])}`,
}));

const apiByTool = new Map(API_ENDPOINTS.filter(e => e.meta.tool).map(({ meta }) => {
  const qs = meta.params.length ? `?${meta.params.map(p => `${p.name}=<${p.enum ? p.enum.join('|') : p.name}>`).join('&')}` : '';
  return [meta.tool, `GET ${meta.path}${qs} | MCP: ${meta.mcpName}`];
}));

const llmsApiRows = API_ENDPOINTS.map(({ meta }) => {
  const params = meta.params.length ? meta.params.map(p => `\`${p.name}\``).join(', ') : 'none';
  return `| \`GET ${meta.path}\` | ${params} | ${meta.rateLimit} | \`${meta.mcpName}\` | ${meta.returns} |`;
}).join('\n');

const llmsTxt = `# kapadia.org

> Privacy-first security and network tools by Darsh Kapadia. Most tools run in the browser; server-side lookups are available via JSON API and remote MCP. Nothing is logged by kapadia.org.

## Quick agent access

- Remote MCP server (Streamable HTTP, JSON-RPC 2.0, no auth): \`${SITE}/mcp\`
- MCP discovery manifest: ${SITE}/.well-known/mcp.json
- OpenAPI 3.1 schema: ${SITE}/openapi.json
- Full documentation in one file: ${SITE}/llms-full.txt
- Token-efficient Markdown: send \`Accept: text/markdown\` to any page or manual URL, or fetch \`/man/<name>.md\` directly.
- Plain-text IP (CLI): \`curl ${SITE.replace('https://', '')}\`

## JSON API & MCP tools

| Endpoint | Params | Rate limit | MCP tool | Returns |
| --- | --- | --- | --- | --- |
${llmsApiRows}

## Tools

${groups.map(g => `### ${g}\n\n${tools.filter(t => t.group === g).map(t => `- [${t.name}](${SITE}/${t.name}/): ${t.desc}${apiByTool.has(t.name) ? ` (${apiByTool.get(t.name)})` : ' (browser-only)'}`).join('\n')}`).join('\n\n')}

## Manuals (Markdown)

${manuals.map(m => `- [${m.title}](${SITE}/man/${m.name}.md): ${m.desc}`).join('\n')}
`;

write('llms.txt', llmsTxt);
write('llms-full.txt', `${llmsTxt}\n---\n\n${manuals.map(m => `# Manual: ${m.title}\n\n${m.body.replace(/^> \[!\w+\]\r?\n/gm, '')}`).join('\n\n---\n\n')}\n`);

const openapi = {
  openapi: '3.1.0',
  info: {
    title: 'kapadia.org API',
    version: '2.0.0',
    description: 'Privacy-first security and network lookup endpoints. Uncached JSON, per-IP per-minute rate limits, nothing logged by kapadia.org.',
  },
  servers: [{ url: SITE }],
  paths: Object.fromEntries(API_ENDPOINTS.map(({ meta }) => [
    meta.path,
    {
      get: {
        operationId: meta.mcpName,
        summary: meta.rateLimit === 'none' ? meta.summary : `${meta.summary} (${meta.rateLimit})`,
        ...(meta.params.length ? {
          parameters: meta.params.map(p => ({
            name: p.name,
            in: 'query',
            required: Boolean(p.required),
            description: p.description,
            schema: { type: 'string', ...(p.enum ? { enum: p.enum } : {}), ...(p.format ? { format: p.format } : {}) },
          })),
        } : {}),
        responses: {
          200: { description: meta.returns, content: { 'application/json': { schema: { type: 'object' } } } },
          ...Object.fromEntries(Object.entries(meta.responses).map(([code, desc]) => [code, { description: desc }])),
        },
      },
    },
  ])),
};
write('openapi.json', `${JSON.stringify(openapi, null, 2)}\n`);

const mcpManifest = {
  name: 'kapadia-org',
  description: 'Privacy-first security and network lookup tools from kapadia.org.',
  endpoint: `${SITE}/mcp`,
  transport: 'streamable-http',
  protocolVersion: '2025-03-26',
  authentication: { type: 'none' },
  documentation: `${SITE}/llms.txt`,
  openapi: `${SITE}/openapi.json`,
  tools: API_ENDPOINTS.map(({ meta }) => meta.mcpName),
};
write('.well-known/mcp.json', `${JSON.stringify(mcpManifest, null, 2)}\n`);

console.log(`rendered ${tools.length} tools, ${manuals.length} manuals, ${pages.length} pages, ${API_ENDPOINTS.length} APIs`);
