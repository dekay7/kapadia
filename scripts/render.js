// Builds every HTML page from one template. Run with: npm run render
//   src/tools/<name>.html   -> /<name>/
//   src/pages/<name>.html   -> /<name>/   (404 -> /404.html)
//   content/man/<name>.md   -> /docs/<name>/
// Also writes public/js/commands.js, the word list the prompt completes from, and public/v/.
import { marked } from 'marked';
import { createHash } from 'node:crypto';
import { cpSync, mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { basename, dirname, extname, join, relative } from 'node:path';
import { fileURLToPath } from 'node:url';
import { API_ENDPOINTS } from '../functions/lib/api-registry.js';
import { API_REFERENCE } from './api-reference.js';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const SITE = 'https://kapadia.org';

const esc = s => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');

const ACRONYMS = [
  [/(?<![.\w])api(?![\w]|\.[a-z0-9])/gi, 'API'],
  [/(?<![.\w])dns(?![\w]|\.[a-z0-9])/gi, 'DNS'],
  [/(?<![.\w])ip's(?![\w]|\.[a-z0-9])/gi, "IP's"],
  [/(?<![.\w])ip(?![\w]|\.[a-z0-9])/gi, 'IP'],
  [/(?<![.\w])ipv4(?![\w]|\.[a-z0-9])/gi, 'IPv4'],
  [/(?<![.\w])ipv6(?![\w]|\.[a-z0-9])/gi, 'IPv6'],
  [/(?<![.\w])obs(?![\w]|\.[a-z0-9])/gi, 'OBS'],
  [/(?<![.\w])jwt(?![\w]|\.[a-z0-9])/gi, 'JWT'],
  [/(?<![.\w])osint(?![\w]|\.[a-z0-9])/gi, 'OSINT'],
  [/(?<![.\w])url(?![\w]|\.[a-z0-9])/gi, 'URL'],
  [/(?<![.\w])html(?![\w]|\.[a-z0-9])/gi, 'HTML'],
  [/(?<![.\w])http(?![\w]|\.[a-z0-9])/gi, 'HTTP'],
  [/(?<![.\w])https(?![\w]|\.[a-z0-9])/gi, 'HTTPS'],
  [/(?<![.\w])json(?![\w]|\.[a-z0-9])/gi, 'JSON'],
  [/(?<![.\w])qr(?![\w]|\.[a-z0-9])/gi, 'QR'],
];

function lower(text) {
  let out = text.trim().toLowerCase();
  for (const [re, word] of ACRONYMS) out = out.replace(re, word);
  return out;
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
    for (const key of ['title', 'desc']) if (!meta[key]) throw new Error(`${dir}/${file}: missing "${key}"`);
    return { name: basename(file, extname(file)), order: 99, ...meta, body: match[2].trim() };
  }).sort((a, b) => a.order - b.order || a.name.localeCompare(b.name));
}

const NAV = [
  ['/api/', 'API'],
  ['/docs/', 'docs'],
  ['/about/', 'about'],
  ['/privacy/', 'privacy'],
];

function topbar(url) {
  const links = NAV.map(([href, label]) => {
    const active = href === '/docs/' ? url.startsWith('/docs/') : url === href;
    return `<a href="${href}"${active ? ' aria-current="page"' : ''}>${label}</a>`;
  }).join('');
  return `<header class="topbar">
  <a class="brand" href="/">kapadia.org</a>
  <nav aria-label="Site">${links}</nav>
</header>`;
}

function terminalHero() {
  return `<div class="terminal" id="terminal">
  <dl class="kv" id="visitor" hidden></dl>
  <div class="terminal-body">
    <output class="prompt-log" id="prompt-log"></output>
    <form class="prompt" id="prompt" data-focus>
      <span class="prompt-ps" aria-hidden="true"><span class="prompt-host">kapadia.org </span>$ </span>
      <div class="prompt-line">
        <div class="prompt-ghost" aria-hidden="true"><span></span><i></i></div>
        <input type="text" placeholder="help" aria-label="command" aria-describedby="prompt-menu" autocomplete="off" autocorrect="off" autocapitalize="none" spellcheck="false" enterkeyhint="go" maxlength="2048">
      </div>
    </form>
    <div class="prompt-menu" id="prompt-menu"></div>
  </div>
</div>`;
}

function ogImageFor(url, noindex) {
  if (noindex) return `${SITE}/assets/og/home.png`;
  const slug = url.replace(/^\/+|\/+$/g, '').replace(/\//g, '-') || 'home';
  return `${SITE}/assets/og/${slug}.png`;
}

function page({ url, title, desc, body, scripts = [], home = false, noindex = false }) {
  const ogImage = ogImageFor(url, noindex);
  const ogAlt = home ? 'kapadia.org' : `${title} | kapadia.org`;
  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<title>${esc(home ? 'kapadia.org' : `${title} | kapadia.org`)}</title>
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
${topbar(url)}
<main>
${body}
</main>
</body>
</html>
`;
}

function write(file, text) {
  const target = join(root, 'public', file);
  mkdirSync(dirname(target), { recursive: true });
  writeFileSync(target, text);
}

const ICONS = {
  speed: '<path d="M4.93 17a9 9 0 1 1 14.14 0"/><path d="M12 14l4-4"/><circle cx="12" cy="14" r="1.25"/>',
  drop: '<path d="M12 3v12"/><path d="m7 8 5-5 5 5"/><path d="M4 15v4a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2v-4"/>',
  leak: '<path d="M2 12s3.5-6 10-6 10 6 10 6-3.5 6-10 6-10-6-10-6Z"/><circle cx="12" cy="12" r="3"/>',
  webcam: '<rect x="2" y="6" width="14" height="12" rx="2"/><path d="m16 10 6-3v10l-6-3"/>',
  subnet: '<circle cx="12" cy="5" r="2.5"/><circle cx="6" cy="19" r="2.5"/><circle cx="18" cy="19" r="2.5"/><path d="M12 7.5V12M6 16.5V14a2 2 0 0 1 2-2h8a2 2 0 0 1 2 2v2.5"/>',
  link: '<path d="M10 13a5 5 0 0 0 7.54.54l2.5-2.5a5 5 0 0 0-7.07-7.07l-1.5 1.5"/><path d="M14 11a5 5 0 0 0-7.54-.54l-2.5 2.5a5 5 0 0 0 7.07 7.07l1.5-1.5"/>',
  email: '<rect x="3" y="5" width="18" height="14" rx="2"/><path d="m3 7 9 6 9-6"/>',
  quarantine: '<path d="m4 17 6-5-6-5"/><path d="M12 19h8"/>',
  scan: '<path d="M12 3 4 6v6c0 5 3.4 8.2 8 9.5 4.6-1.3 8-4.5 8-9.5V6l-8-3Z"/><path d="m9 12 2 2 4-4"/>',
  dns: '<circle cx="12" cy="12" r="9"/><path d="M3 12h18"/><path d="M12 3a13 13 0 0 1 0 18 13 13 0 0 1 0-18Z"/>',
  chain: '<path d="m8 7-5 5 5 5"/><path d="m16 7 5 5-5 5"/><path d="m14 5-4 14"/>',
  osint: '<circle cx="10" cy="8" r="4"/><path d="M3 20a7 7 0 0 1 11-5.7"/><circle cx="17.5" cy="16.5" r="2.5"/><path d="m19.5 18.5 2 2"/>',
  meta: '<path d="M14 3H6a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V9l-6-6Z"/><path d="M14 3v6h6"/><path d="M8 13h8"/><path d="M8 17h5"/>',
  hash: '<path d="M5 9h14"/><path d="M5 15h14"/><path d="M10 4 8 20"/><path d="M16 4l-2 16"/>',
  encode: '<path d="m7 4-4 4 4 4"/><path d="M3 8h15"/><path d="m17 20 4-4-4-4"/><path d="M21 16H6"/>',
  jwt: '<circle cx="8" cy="15" r="4"/><path d="m11 12 8-8"/><path d="m16 7 2 2"/><path d="m18.5 4.5 2 2"/>',
  redact: '<path d="M14 3H6a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V9l-6-6Z"/><path d="M14 3v6h6"/><rect x="7.5" y="12.5" width="9" height="3.5" rx="0.5"/><path d="M8 19h5"/>',
};

function toolIcon(name) {
  const paths = ICONS[name];
  if (!paths) throw new Error(`scripts/render.js: missing icon for tool "${name}"`);
  return `<span class="tool-icon" aria-hidden="true"><svg viewBox="0 0 24 24">${paths}</svg></span>`;
}

const toolCards = items => `<ul class="tool-grid">
${items.map(t =>
  `<li><a href="/${t.name}/">${toolIcon(t.name)}<span class="card-body"><span class="card-head"><strong>${esc(lower(t.title))}</strong><code>${esc(t.name)}</code></span><span class="card-desc">${esc(lower(t.desc))}</span></span></a></li>`).join('\n')}
</ul>`;

const toolSection = (title, items) => `<section class="sec">
<h2>${esc(lower(title))}</h2>
${toolCards(items)}
</section>`;

const ls = rows => `<ul class="ls">
${rows.map(([href, name, desc, id]) =>
  `<li${id ? ` id="${id}"` : ''}><a href="${href}"><strong>${esc(lower(name))}</strong><span>${esc(lower(desc))}</span></a></li>`).join('\n')}
</ul>`;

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
  const title = lower(t.title);
  write(`${t.name}/index.html`, page({
    url: `/${t.name}/`, title, desc: lower(t.desc),
    body: `<header class="page-head">
  <div class="page-title">
    <div class="page-heading">
      ${toolIcon(t.name)}
      <h1>${esc(title)}</h1>
    </div>
    <a class="man-link" href="/docs/${t.name}/">docs</a>
  </div>
  <p class="page-note">${esc(lower(t.desc))}</p>
</header>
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
  write(`docs/${m.name}.md`, `# ${m.title}\n\n${cleanMd}\n`);
  const html = marked.parse(cleanMd, { gfm: true })
    .replace(/<table>/g, '<div class="scroll" tabindex="0"><table>').replace(/<\/table>/g, '</table></div>')
    .replace(/<pre><code([^>]*)>([\s\S]*?)<\/code><\/pre>/g, (block, attrs, inner) => {
      const raw = inner.replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&#39;/g, "'").replace(/&amp;/g, '&').trim();
      return `<div class="code">${block}<button type="button" class="copy-btn" data-copy="${esc(raw)}">copy</button></div>`;
    });
  const tool = tools.find(t => t.name === m.name);
  const title = lower(m.title);
  const actions = [
    tool ? `<a class="man-link" href="/${m.name}/">open tool</a>` : '',
    '<a class="man-link" href="/docs/">all docs</a>',
  ].filter(Boolean).join('');
  write(`docs/${m.name}/index.html`, page({
    url: `/docs/${m.name}/`, title: `${title} docs`, desc: lower(m.desc),
    body: `<header class="page-head">
  <div class="page-title">
    <h1>${esc(title)}</h1>
    <div class="page-actions">${actions}</div>
  </div>
  <p class="page-note">${esc(lower(m.desc))}</p>
</header>
<article class="man">
${html}</article>`,
  }));
}

// v1 linked to /docs/#tool-dns. Those ids still land on the right row.
write('docs/index.html', page({
  url: '/docs/', title: 'docs', desc: 'docs for every tool, the JSON API, and curl kapadia.org.',
  body: `<header class="page-head">
  <h1>docs</h1>
  <p class="page-note">docs for every tool, the JSON API, and curl kapadia.org.</p>
</header>
${ls(manuals.map(m => [`/docs/${m.name}/`, m.title, m.desc, m.was || `tool-${m.name}`]))}`,
}));

const anchor = path => path.slice('/api/'.length);
const rows = (head, list) => `<div class="scroll" tabindex="0">
<table>
  <thead><tr>${head.map(h => `<th>${h}</th>`).join('')}</tr></thead>
  <tbody>
${list.map(cells => `    <tr>${cells.map(c => `<td>${c}</td>`).join('')}</tr>`).join('\n')}
  </tbody>
</table>
</div>`;
const apiSections = API_ENDPOINTS.map(({ meta }) => {
  const doc = API_REFERENCE[meta.path];
  if (!doc) throw new Error(`scripts/api-reference.js: missing ${meta.path}`);
  const params = meta.params.length
    ? rows(['Parameter', 'Required', 'Description'], meta.params.map(p => [`<code>${esc(p.name)}</code>`, p.required ? 'yes' : 'no',
      esc(p.description) + (p.enum ? `. One of ${p.enum.map(v => `<code>${esc(v)}</code>`).join(', ')}` : '')]))
    : '<p>No parameters.</p>';
  const examples = doc.examples.map(query => {
    const command = `curl "${SITE}${meta.path}${query}"`;
    return `<p><button type="button" class="copy" data-copy="${esc(command)}">${esc(command)}</button></p>`;
  }).join('\n');
  return `<h2 id="${anchor(meta.path)}">${esc(doc.title)}</h2>
<p><code>GET ${esc(meta.path)}</code> (${esc(meta.rateLimit)}, MCP tool <code>${esc(meta.mcpName)}</code>)</p>
<p>${esc(doc.about)}</p>
${params}
<h3>Example request</h3>
${examples}
${(doc.samples ?? [[null, doc.sample]]).map(([label, sample]) => `<h3>Example response${label ? `, ${label}` : ''} (shortened)</h3>
<!--email_off--><pre tabindex="0"><code>${esc(JSON.stringify(sample, null, 2))}</code></pre><!--/email_off-->`).join('\n')}
<h3>Response fields</h3>
${rows(['Field', 'Meaning'], doc.fields.map(([name, text]) => [name.split(', ').map(n => `<code>${esc(n)}</code>`).join(' '), esc(text)]))}
<h3>Errors</h3>
${rows(['Status', 'Meaning'], doc.errors.map(([code, text]) => [`<code>${code}</code>`, esc(text)]))}`;
}).join('\n');
const apiContents = `<ul>
${API_ENDPOINTS.map(({ meta }) => `  <li><a href="#${anchor(meta.path)}">${esc(API_REFERENCE[meta.path].title)}</a> <code>${esc(meta.path)}</code></li>`).join('\n')}
  <li><a href="#mcp">MCP server</a> <code>/mcp</code></li>
</ul>`;

for (const p of pages) {
  const is404 = p.name === '404';
  const title = lower(p.title);
  const desc = lower(p.desc);
  const body = p.body.replace('<!-- API_CONTENTS -->', apiContents).replace('<!-- API_REFERENCE -->', () => apiSections);
  write(is404 ? '404.html' : `${p.name}/index.html`, page({
    url: `/${p.name}/`, title, desc, noindex: is404,
    body: is404
      ? `<header class="page-head"><h1>${esc(title)}</h1></header>\n${body}`
      : `<header class="page-head"><h1>${esc(title)}</h1><p class="page-note">${esc(desc)}</p></header>\n<article class="man">\n${body}\n</article>`,
  }));
}

write('index.html', page({
  home: true, url: '/', title: 'kapadia.org', desc: 'Small security and network tools that run in your browser or at the edge.',
  // functions/_middleware.js fills #visitor in before the page is sent.
  body: `<h1 class="sr-only">kapadia.org</h1>
${terminalHero()}
${groups.map(g => toolSection(g, tools.filter(t => t.group === g))).join('\n')}`,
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

> Privacy-first security and network tools by Darsh Kapadia. Many tools run in the browser; server-side lookups are available via JSON API and remote MCP. Nothing is logged by kapadia.org.

## Quick agent access

- Remote MCP server (Streamable HTTP, JSON-RPC 2.0, no auth): \`${SITE}/mcp\`
- MCP discovery manifest: ${SITE}/.well-known/mcp.json
- OpenAPI 3.1 schema: ${SITE}/openapi.json
- Full documentation in one file: ${SITE}/llms-full.txt
- Token-efficient Markdown: send \`Accept: text/markdown\` to the home page, /api/, or any tool or doc URL, or fetch \`/docs/<name>.md\` directly.
- Plain-text IP (CLI): \`curl ${SITE.replace('https://', '')}\`

## JSON API & MCP tools

| Endpoint | Params | Rate limit | MCP tool | Returns |
| --- | --- | --- | --- | --- |
${llmsApiRows}

## Tools

${groups.map(g => `### ${g}\n\n${tools.filter(t => t.group === g).map(t => `- [${t.name}](${SITE}/${t.name}/): ${t.desc}${apiByTool.has(t.name) ? ` (${apiByTool.get(t.name)})` : ' (browser-only)'}`).join('\n')}`).join('\n\n')}

## Docs (Markdown)

${manuals.map(m => `- [${m.title}](${SITE}/docs/${m.name}.md): ${m.desc}`).join('\n')}
`;

write('llms.txt', llmsTxt);
write('llms-full.txt', `${llmsTxt}\n---\n\n${manuals.map(m => `# Doc: ${m.title}\n\n${m.body.replace(/^> \[!\w+\]\r?\n/gm, '')}`).join('\n\n---\n\n')}\n`);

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
