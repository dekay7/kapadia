# kapadia.org

Small security and network tools that run in your browser or at Cloudflare's edge. The whole interface is a shell prompt. No frameworks, cookies or analytics.

`curl kapadia.org` prints your IP address.

## Tools

Speed test, link inspector, email header analyzer, Command Quarantine, supply chain auditor, DNS lookup, encoder, EXIF inspector, hash generator, JWT decoder, browser fingerprint, OSINT lookup and subnet calculator. Each has a manual at `/docs/<name>/`. The JSON API is described at `/docs/api/`.

## Structure

```
src/tools/          one file per tool: frontmatter and body
src/pages/          other pages (privacy, 404)
content/man/        manual pages in markdown
public/             what is served: css, js, fonts, headers, curl-ip templates
public/js/tools/    tool code
functions/          Pages Functions: /api/*, shared lib, curl middleware
scripts/            render.js builds every page from one template
http-handler.js     Worker for plain HTTP curl requests
tests/              node tests
```

HTML files under `public/` and `public/js/commands.js` are generated and not committed.

## Run locally

Needs Node.js.

```bash
npm install
npm run dev     # http://localhost:8788
npm test
```

`npm run dev` renders once. Run `npm run render` again after editing `src/` or `content/`.

## Add a tool

1. `src/tools/<name>.html` with `title`, `desc`, `order` and `note` (where the data goes), then the body.
2. `public/js/tools/<name>.js`.
3. `content/man/<name>.md` with `title`, `desc` and `order`.
4. If it needs the edge: `functions/api/<name>.js`, a limit in `functions/lib/rate-limit.js`, and `src/pages/privacy.html` if it contacts a new service.
5. `npm test`.

The home list, the prompt's completion and the manual index update themselves. Read [AGENTS.md](AGENTS.md) first.

## Deploy

The site is a Cloudflare Pages project. Pushing to `master` deploys it. The Pages build command must be `npm run build` with output directory `public`, because the HTML is generated. Rate limiting uses the `RATE_LIMIT` KV namespace in `wrangler.toml`.

The plain HTTP Worker is deployed separately:

```bash
npx wrangler deploy --config wrangler-http.toml
```
