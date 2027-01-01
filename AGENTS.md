# Development manual

Rules for anyone, human or agent, changing kapadia.org. `README.md` has the layout and commands.

## Principles

- Same tools and URLs under `/<name>/` and `/api/`. `curl kapadia.org` keeps working.
- Only necessary content. No headings that repeat the tool name, no intros, icons, emoji, or animations.
- One question per tool. `link`: is it safe to open. `scan`: how well is it secured, including email DNS records. `osint`: where a person, username, or address appears, and how to opt out. Names stay in the browser. `email`: is this message genuine. Do not repeat another tool's check or show its grade. Point to it with `related()`.
- JavaScript only where a tool or the prompt needs it. No frameworks or bundler. `marked` is build time only.
- Branch `master` is the live site. Do not push to it without the owner's approval.

## Build

- `scripts/render.js` wraps `src/tools`, `src/pages`, and `content/man` in one template and writes `public/**/*.html` and `public/js/commands.js`. Never edit generated files.
- `scripts/check-sync.js` runs first. The IP helpers are copied between `functions/_middleware.js` and `http-handler.js`, which cannot share modules. Change them together.
- Pages load scripts and styles from `public/v/<hash>/`, a generated copy of `public/js` and `public/css`, so browsers never mix versions. Keep imports between scripts relative.
- Frontmatter: `title`, `desc` (under 45 characters, lower case, no full stop). Tools also need `group`, `order`, and `note`, and may set `vendor`.

## Writing

These apply to all text: pages, tool messages, manuals, API descriptions, docs, and code comments.

- Be brief, clear, and simple. Say it once and cut what the reader does not need.
- Write the way you would explain it out loud: everyday words, direct sentences, and one idea at a time. A non-technical reader should understand it on first read.
- If a technical term is unavoidable, say what it means.
- Use the Oxford comma: "names, dates, and places", not "names, dates and places".
- No em dashes, en dashes, or middle dots. Rewrite as a sentence, or use a comma, colon, or plain hyphen. `tests/docs.test.js` checks this.

## Design

- Lower-case labels and messages in tools. Sentence case headings in manuals.
- Results are stated in words. Colour only reinforces them.
- One stylesheet, `public/css/site.css`. Use its classes. Add to it only when nothing fits, and keep text contrast at 4.5:1 in both themes.
- Works from 320px wide with no horizontal scrolling. Wide tables go in `<div class="scroll" tabindex="0">`.
- Every input has a `<label>`. Everything works by keyboard. Clickable things are `<button>`, `<a>`, `<summary>`, or `<label>`.

## Manuals

Rules for every page in `content/man/`, new or revised. `tests/docs.test.js` enforces the first two.

- 130 words at most, not counting frontmatter. Aim for 70 to 110. Only `drop` and `webcam`, which need two devices, may be longer.
- Exactly two headings: `## How to use it` (or `## How it works`), then `## Privacy`. `api` and `curl` are not tools, so their headings differ. One or two sentences come first, saying what the tool does.
- Write for someone who is not technical. Say what to type, what to click, and what they get back.
- Leave out how it is built, edge cases, lists of sites or checks, credits, and anything the page already shows. Credits go in a code comment.
- When revising, replace text instead of adding to it. Read `dns.md` and `link.md` first and match them.
- Do not raise a limit to make a manual fit. Cut the manual.

## Tool code

- ES modules using the helpers in `public/js/lib.js`. Copy `dns` (calls the API) or `subnet` (browser only).
- Export pure logic and guard page wiring with `if (typeof document !== 'undefined')` so node can test it.
- A stale async result must never overwrite a newer one.
- Errors say what is wrong. A check that failed or did not run is never shown as a pass.
- No `console.log`.

## Security

These are not negotiable.

### Output

- Never `innerHTML`, `outerHTML`, or `insertAdjacentHTML`. Untrusted text (input, API data, file metadata, URL fragments) goes in through `textContent`, `el()`, or `kv()`.
- Links from data go through `link()`, which allows only http and https.
- `functions/_middleware.js` writes visitor data into HTML, so it must stay escaped.

### No storage

No cookies, `localStorage`, `sessionStorage`, IndexedDB, or analytics. Do not log what users enter.

One exception: file drop may hold a received file over 64 MB in the origin private file system, because Safari and Firefox cannot stream to disk. Only `public/js/tools/drop/store.js` and `store-worker.js` may use it. The file is deleted when the user closes it, on cancel, and on failure. A complete file survives a reload for one hour so it can still be saved. Anything else is deleted on the next visit.

### Content Security Policy

Set in `public/_headers`: nothing is allowed by default. Scripts, styles, fonts, images, and connections are `'self'`, plus `data:` images and `connect-src https://speed.cloudflare.com`. `form-action`, `base-uri`, and `frame-ancestors` are `'none'`.

- No inline scripts, `style` attributes, `unsafe-inline`, or third-party requests.
- Vendor libraries live in `public/js/vendor/`, pinned to a version (`spark-md5.min.js` is 3.0.2). No CDN tags.
- `blob:` images are blocked. Decode image files with `createImageBitmap(file)` and call `close()` in `finally`.
- Data from elsewhere comes through a function under `/api/`, not the browser.
- Do not weaken `Referrer-Policy` or `Permissions-Policy`. The one exception is the camera on `/webcam/`, which cannot work without it. The speed test needs the origin referrer.

### Fetching URLs a user supplied (SSRF)

- Use `safeFetch` from `functions/lib/safe-fetch.js`, or `ssrfCheck` before each request.
- That means http and https only, no private or reserved addresses or internal names, and every address a hostname resolves to over DoH is checked.
- Always `redirect: 'manual'`, check every hop again and cap the number of hops.
- Cap how many bytes you read and how many resources you fetch.
- For hosts you hardcode, still validate the input and pass it through `encodeURIComponent`.

### API functions

- Answer with `cors()` from `functions/lib/cors.js`: `Access-Control-Allow-Origin: https://kapadia.org` (never `*`) and `Cache-Control: no-store`.
- Export `corsOptions as onRequestOptions`.
- Call `enforceRateLimit` and add the limit to `LIMITS`.
- Validate every parameter and reject early.
- Every outbound `fetch` has `signal: AbortSignal.timeout(ms)`.
- Never return `authorization`, `cookie`, or Cloudflare Access headers.

### Command Quarantine

`quarantine-core.js` and `quarantine.js` never execute, fetch, store, or send the command, and the copied report never contains it.

## Before you finish

- `npm test` passes and `node --check` is clean.
- Try the change in a browser: no console or CSP errors, narrow and wide, and light and dark.
- Manual and privacy page still match the code. A new third party needs an entry in `src/pages/privacy.html`.
