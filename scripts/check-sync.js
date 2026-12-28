/**
 * Build-time check: verifies intentionally-duplicated code stays in sync.
 *
 * Check 1 — CLI helpers:
 *   isCliClient, ipVersion, getConnectingIP must be identical between
 *   functions/_middleware.js and http-handler.js.
 *
 * Standalone Workers cannot import Pages Function lib files, so these
 * are intentionally duplicated. This script fails the build if they drift.
 */

import { readFileSync } from 'fs';
import { createHash } from 'crypto';
import { fileURLToPath } from 'url';
import { dirname, join } from 'path';

const __dirname = dirname(fileURLToPath(import.meta.url));
const root = join(__dirname, '..');

function extractFunction(src, name) {
  // Match `function name(...) { ... }` handling nested braces
  const start = src.indexOf(`function ${name}(`);
  if (start === -1) throw new Error(`Function "${name}" not found`);
  let depth = 0;
  let i = start;
  while (i < src.length) {
    if (src[i] === '{') depth++;
    else if (src[i] === '}') {
      depth--;
      if (depth === 0) return src.slice(start, i + 1).replace(/\s+/g, ' ').trim();
    }
    i++;
  }
  throw new Error(`Could not extract function "${name}"`);
}

function hash(str) {
  return createHash('sha256').update(str).digest('hex');
}

let failed = false;

// ── Check 1: CLI helpers ─────────────────────────────────────────────────────

const middlewareSrc = readFileSync(join(root, 'functions/_middleware.js'), 'utf-8');
const handlerSrc    = readFileSync(join(root, 'http-handler.js'),           'utf-8');

for (const name of ['isCliClient', 'ipVersion', 'getConnectingIP']) {
  const a = extractFunction(middlewareSrc, name);
  const b = extractFunction(handlerSrc,    name);
  if (hash(a) !== hash(b)) {
    console.error(`\n[check-sync] FAIL: "${name}" differs between functions/_middleware.js and http-handler.js`);
    console.error(`  _middleware.js : ${a}`);
    console.error(`  http-handler.js: ${b}\n`);
    failed = true;
  }
}

// ────────────────────────────────────────────────────────────────────────────

if (failed) {
  process.exit(1);
} else {
  console.log('[check-sync] OK: isCliClient, ipVersion, and getConnectingIP are in sync.');
}
