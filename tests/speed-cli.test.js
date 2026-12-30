import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { rateClass, rateTag } from '../public/js/tools/speed.js';

const scriptPath = fileURLToPath(new URL('../public/tools/speed/kapadia-speed.sh', import.meta.url));
const scriptSrc = readFileSync(scriptPath, 'utf8');

function extractFn(name) {
  const re = new RegExp(`^${name}\\(\\) \\{[\\s\\S]*?^\\}`, 'm');
  const match = scriptSrc.match(re);
  assert.ok(match, `expected ${name}() in kapadia-speed.sh`);
  return match[0];
}

const CONSTANTS = scriptSrc
  .match(/^(?:WARMUP|CONVERGE_WINDOW|CONVERGE_TOLERANCE)=.*$/gm)
  .join('\n');

const HARNESS = [
  'set -u',
  CONSTANTS,
  extractFn('rate_info'),
  extractFn('calc_rate'),
  extractFn('has_converged'),
  extractFn('ping_stats'),
].join('\n\n');

function runSh(snippet, args = [], env = {}) {
  return spawnSync('sh', ['-c', `${HARNESS}\n${snippet}`, 'sh', ...args], {
    encoding: 'utf8',
    env: { ...process.env, ...env },
  });
}

function withTempFile(content, fn) {
  const dir = mkdtempSync(join(tmpdir(), 'kapadia-speed-cli-'));
  const file = join(dir, 'fixture.txt');
  writeFileSync(file, content, 'utf8');
  try {
    return fn(file);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

test('kapadia-speed.sh passes POSIX sh syntax check', () => {
  const out = execFileSync('sh', ['-n', scriptPath], { encoding: 'utf8' });
  assert.equal(out, '');
});

test('calc_rate sums 6 steady workers accurately', () => {
  // 6 workers each transferring 12.5 MB per 1000 ms (100 Mbps each) over 0..10000 ms.
  const rows = [];
  for (let w = 0; w < 6; w++) {
    for (let t = 0; t < 10000; t += 1000) {
      rows.push(`${w} ${t} ${t + 1000} 12500000`);
    }
  }
  const res = withTempFile(`${rows.join('\n')}\n`, file => runSh('calc_rate "$1"', [file]));
  assert.equal(res.status, 0);
  const rate = Number(res.stdout.trim());
  assert.ok(Math.abs(rate - 600) < 0.01, `expected ~600 Mbps, got ${rate}`);
});

test('calc_rate falls back to full span on slow links', () => {
  // Span < 3000 ms drops no warmup: 187500 bytes in 1500 ms = 1.0 Mbps.
  const res = withTempFile('0 0 1500 187500\n', file => runSh('calc_rate "$1"', [file]));
  assert.equal(res.status, 0);
  const rate = Number(res.stdout.trim());
  assert.ok(Math.abs(rate - 1) < 0.01, `expected ~1 Mbps, got ${rate}`);
});

test('calc_rate prevents a stalled worker burst from inflating total speed', () => {
  // 5 steady workers at 100 Mbps each over 0..10000 ms (steady window 2000..10000 = 8000 ms) => 500 Mbps.
  // Worker 5 does one 500 ms burst of 12.5 MB (200 Mbps instantaneous) then stalls.
  // Spread over steady_span (8000 ms), worker 5 contributes 12.5 Mbps -> total ~512.5 Mbps, not 700 Mbps.
  const rows = [];
  for (let w = 0; w < 5; w++) {
    for (let t = 0; t < 10000; t += 1000) {
      rows.push(`${w} ${t} ${t + 1000} 12500000`);
    }
  }
  rows.push('5 2000 2500 12500000');

  const res = withTempFile(`${rows.join('\n')}\n`, file => runSh('calc_rate "$1"', [file]));
  assert.equal(res.status, 0);
  const rate = Number(res.stdout.trim());
  assert.ok(Math.abs(rate - 512.5) < 0.01, `expected ~512.5 Mbps, got ${rate}`);
});

test('calc_rate counts sub-200ms burst over steady_span without inflating', () => {
  // 5 steady workers at 100 Mbps each over 0..10000 ms (steady_span = 8000 ms) => 500 Mbps.
  // Worker 5 does a 100 ms burst of 2.5 MB (200 Mbps instantaneous) then stalls.
  // Divided by steady_span (8000 ms), worker 5 contributes 2.5 Mbps -> total ~502.5 Mbps.
  const rows = [];
  for (let w = 0; w < 5; w++) {
    for (let t = 0; t < 10000; t += 1000) {
      rows.push(`${w} ${t} ${t + 1000} 12500000`);
    }
  }
  rows.push('5 2000 2100 2500000');

  const res = withTempFile(`${rows.join('\n')}\n`, file => runSh('calc_rate "$1"', [file]));
  assert.equal(res.status, 0);
  const rate = Number(res.stdout.trim());
  assert.ok(Math.abs(rate - 502.5) < 0.01, `expected ~502.5 Mbps, got ${rate}`);
});

test('has_converged requires 4 positive samples within 4% spread', () => {
  const tooFew = withTempFile('100\n100\n100\n', file => runSh('has_converged "$1"', [file]));
  assert.notEqual(tooFew.status, 0, 'fewer than 4 samples should not converge');

  const unstable = withTempFile('100\n120\n90\n115\n', file => runSh('has_converged "$1"', [file]));
  assert.notEqual(unstable.status, 0, 'spread > 4% should not converge');

  const nonPositive = withTempFile('100\n100\n0\n100\n', file => runSh('has_converged "$1"', [file]));
  assert.notEqual(nonPositive.status, 0, 'non-positive sample should not converge');

  const stable = withTempFile('80\n100\n101\n102\n103\n', file => runSh('has_converged "$1"', [file]));
  assert.equal(stable.status, 0, 'last 4 samples within 4% spread should converge');
});

test('ping_stats drops 3 warmup samples and computes median ping, jitter, and loss', () => {
  // 3 high warmup samples followed by 5 steady samples: [10, 14, 12, 16, 18] with 2 lost.
  // Median = 14, jitter = (4 + 2 + 4 + 2) / 4 = 3, loss = 2 / (8 + 2) * 100 = 20%.
  const rtts = '500\n400\n300\n10\n14\n12\n16\n18\n';
  const res = withTempFile(rtts, file => runSh('rtt_file="$1"; lost=2; ping_stats', [file]));
  assert.equal(res.status, 0);
  const [ping, jitter, loss] = res.stdout.trim().split(/\s+/).map(Number);
  assert.ok(Math.abs(ping - 14) < 0.001, `expected ping 14, got ${ping}`);
  assert.ok(Math.abs(jitter - 3) < 0.001, `expected jitter 3, got ${jitter}`);
  assert.ok(Math.abs(loss - 20) < 0.001, `expected loss 20, got ${loss}`);

  // Even count after warmup: [10, 20, 14, 16] -> sorted [10, 14, 16, 20] -> median 15.
  const evenRtts = '999\n888\n777\n10\n20\n14\n16\n';
  const evenRes = withTempFile(evenRtts, file => runSh('rtt_file="$1"; lost=0; ping_stats', [file]));
  assert.equal(evenRes.status, 0);
  const [evenPing, evenJitter, evenLoss] = evenRes.stdout.trim().split(/\s+/).map(Number);
  assert.ok(Math.abs(evenPing - 15) < 0.001, `expected ping 15, got ${evenPing}`);
  assert.ok(Math.abs(evenJitter - 6) < 0.001, `expected jitter 6, got ${evenJitter}`);
  assert.equal(evenLoss, 0);
});

test('rate_info matches rateClass and rateTag from speed.js', () => {
  const cases = [
    ['download', 0],
    ['download', 24.9],
    ['download', 25],
    ['download', 99.9],
    ['download', 100],
    ['download', 499.9],
    ['download', 500],
    ['upload', 0],
    ['upload', 9.9],
    ['upload', 10],
    ['upload', 49.9],
    ['upload', 50],
    ['upload', 249.9],
    ['upload', 250],
    ['ping', 5],
    ['ping', 15],
    ['ping', 15.1],
    ['ping', 30],
    ['ping', 30.1],
    ['ping', 80],
    ['ping', 80.1],
    ['jitter', 0],
    ['jitter', 10],
    ['jitter', 10.1],
    ['jitter', 30],
    ['jitter', 30.1],
    ['loss', 0],
    ['loss', 0.5],
    ['loss', 2],
    ['loss', 2.1],
  ];

  const commands = cases.map(([kind, val]) => `rate_info "${kind}" "${val}"`).join('\n');
  const res = runSh(commands);
  assert.equal(res.status, 0);
  const lines = res.stdout.trim().split('\n');
  assert.equal(lines.length, cases.length);

  for (let i = 0; i < cases.length; i++) {
    const [kind, val] = cases[i];
    const expected = `${rateClass(kind, val)} ${rateTag(kind, val)}`;
    assert.equal(lines[i].trim(), expected, `mismatch for ${kind}=${val}`);
  }
});
