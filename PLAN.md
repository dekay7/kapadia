# kapadia.org v2

Lives on branch `v2`. `master` (the live site) is not touched until Darsh approves.

## Goals

1. Same tools and services. Same URLs under `/tools/`, `/api/`, `/curl-ip/`, and `curl kapadia.org`.
2. The whole interface is a shell: a prompt on every page, no window chrome, flush left, 80 columns.
3. Colours from the old profile picture: black, amber `#ec8617`, orange `#d6550c`, vermilion `#c42a18`, crimson `#b00019`.
4. Only necessary content. No titles, no about, no portfolio, no essays, no animations.
5. JavaScript only where a tool or the prompt needs it.
6. Automatic light and dark. Phone, tablet, desktop.
7. Fix the bugs found on the way.

## Decisions

| Topic | v1 | v2 |
|---|---|---|
| Home | JS types out a fake terminal, then fetches visitor data | Static HTML. The edge fills in IP and location before the page is sent |
| Autocomplete | Hidden input mirrored into five spans, so the suggestion drifts from the text | One real input. The suggestion is layered under it on the same character grid |
| Docs | JS app + DOMPurify + a content bundle | Static HTML manual pages, `man <tool>` |
| Fonts | 3 families from Google | 1 family, self-hosted |
| Page chrome | Copied into every HTML file | One template in `scripts/render.js` |
| CSS | 14 files | 1 file |
| Third parties in the browser | Google Fonts, cdnjs, speed.cloudflare.com | speed.cloudflare.com only (it is the speed test) |
| About, CV, essays | Pages | Removed. Old URLs redirect home. Still on `master` |

## Tasks

Orchestrator (Opus): audit triage, design system, shell, template, shared helpers, two example tools, review.
Execution agents (Sonnet), each owning separate files:

| # | Task | Owns |
|---|---|---|
| 0 | Four read-only bug audits of v1 | nothing |
| 1 | encode, jwt, hash | those three `src/tools` + `public/js/tools` files |
| 2 | link, chain | same |
| 3 | osint | same |
| 4 | email | same |
| 5 | exif | same |
| 6 | speed, leak, quarantine | same |
| 7 | API and edge fixes | `functions/`, `http-handler.js`, `public/curl-ip/` |
| 8 | Manual pages, privacy, README, AGENTS | `content/`, `src/pages/privacy.html` |
| 9 | Automated tests | `tests/` |
| 10 | Independent browser QA: every tool, 4 screen sizes, both themes | nothing |

## Done When

- Every tool returns correct results in a real browser with no console or CSP errors.
- No horizontal scrolling from 320px up.
- Text contrast is at least 4.5:1 in both themes.
- `npm test` passes and a preview URL is available for Darsh.
