# kapadia.org

Small security and network tools that run in your browser or at Cloudflare's edge. The home page has a shell-style prompt. No frameworks, cookies, or analytics.

`curl kapadia.org` prints your IP address.

## Tools

Speed test, file drop, phone webcam for OBS, link inspector, email header analyzer, Command Quarantine, supply chain auditor, DNS lookup, encoder, metadata inspector, file redactor, hash generator, JWT decoder, browser fingerprint, OSINT lookup, subnet calculator, and security scan. Each lives at `/<name>/` with a manual at `/docs/<name>/`. The JSON API reference is at `/api/`. Add an entry to `scripts/api-reference.js` for every new endpoint.

The home page prompt supports `Tab` autocomplete, `↑`/`↓` history, `Ctrl+A`/`E`/`U` to edit the line, and `/` to focus it. `Esc`/`Ctrl+C` to stop or clear, `Ctrl+L` to clear output, and `Ctrl+Enter` to submit a form also work on tool pages.

## Agent & MCP access

- **Remote MCP server:** `https://kapadia.org/mcp` (stateless Streamable HTTP, JSON-RPC 2.0, no auth; exposes `my_ip`, `dns_lookup`, `inspect_link`, `audit_chain`, `osint_lookup`, `connection_info`, `security_scan`).
- **Discovery:** `/llms.txt` (compact index), `/llms-full.txt` (all manuals), `/openapi.json` (OpenAPI 3.1), `/.well-known/mcp.json`.
- **Markdown negotiation:** send `Accept: text/markdown` to `/`, `/api/`, `/docs/`, `/docs/<name>/`, or any `/<tool>/` page (or fetch `/docs/<name>.md` directly).

## Structure

```
src/tools/          one file per tool: frontmatter and body
src/pages/          other pages (api, about, privacy, 404)
content/man/        manual pages in markdown
public/             what is served: css, js, fonts, headers, redirects
public/js/tools/    tool code
workers/drop/       config for the file drop and phone webcam signaling Worker (cf)
functions/          Pages Functions: /api/*, /mcp, lib/api-registry.js, middleware
scripts/            render.js builds pages, commands.js, llms.txt, openapi.json, mcp.json
http-handler.js     Worker for plain HTTP curl requests
tests/              node tests
```

Generated files under `public/` (`**/*.html`, `**/*.md`, `js/commands.js`, `v/`, `llms.txt`, `llms-full.txt`, `openapi.json`, `.well-known/mcp.json`) are built by `npm run render` and not committed.

## Run locally

Needs Node.js 22.19 or newer.

```bash
npm install
npm run dev     # http://localhost:8788
npm test
```

`npm run dev` renders once. Run `npm run render` again after editing `src/`, `content/`, `functions/api/`, `scripts/api-reference.js`, or anything in `public/js` or `public/css`.

## Add a tool

1. `src/tools/<name>.html` with `title`, `desc`, `group` (its heading on the home page), `order`, and `note` (where the data goes), then the body.
2. `public/js/tools/<name>.js`, and an icon in `ICONS` in `scripts/render.js`.
3. `content/man/<name>.md` with `title`, `desc`, and `order`.
4. If it needs the edge: add `functions/api/<name>.js` with an exported `meta` object, register it in `functions/lib/api-registry.js`, add a limit in `functions/lib/rate-limit.js`, add an entry in `scripts/api-reference.js`, and update `src/pages/privacy.html` if it contacts a new service.
5. `node scripts/gen-og.mjs` for the preview images, then `npm test`.

The home list, prompt completion, manual index, `/api/` reference, `/mcp` tools, `/openapi.json`, `/.well-known/mcp.json`, and `/llms.txt` all update automatically. Read [AGENTS.md](AGENTS.md) first.

## Deploy

The site is a Cloudflare Pages project. Pushing to `master` deploys it. The Pages build command must be `npm run build` with output directory `public`, because the HTML is generated. Rate limiting runs in edge memory and Cache API; the `RATE_LIMIT` KV namespace in `wrangler.toml` holds the 6-hour threat-intel cache (security scan and link inspector) and daily provider budgets.

The signaling Worker for file drop and phone webcam uses the Cloudflare CLI (`cf`), configured in `workers/drop/cloudflare.config.ts`. Pushing does not deploy it:

```bash
npx cf auth login        # once per machine
npm run deploy:drop
```

This deploys at once, and adding `-- --dry-run` does not stop it. For a dry run, use `npm run check --prefix workers/drop`.

The plain HTTP Worker is built by Workers Builds on push. To deploy it by hand:

```bash
npx wrangler deploy --config wrangler-http.toml
```

The site and the HTTP Worker still use Wrangler. `cf migrate` does not support Pages projects yet, and the HTTP Worker's build command is set in the Cloudflare dashboard, so its config file has to stay until that changes.
