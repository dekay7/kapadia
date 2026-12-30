import assert from 'node:assert/strict';
import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

import { onRequest as middleware } from '../functions/_middleware.js';
import { API_ENDPOINTS } from '../functions/lib/api-registry.js';
import { resetRateLimitState } from '../functions/lib/rate-limit.js';
import { MCP_TOOLS, onRequestGet as mcpGet, onRequestOptions as mcpOptions, onRequestPost as mcpPost } from '../functions/mcp.js';
import { manuals, tools } from '../public/js/commands.js';

const root = fileURLToPath(new URL('../public/', import.meta.url));
const apiDir = fileURLToPath(new URL('../functions/api/', import.meta.url));

test('every functions/api/*.js endpoint is registered in api-registry and MCP', () => {
  const apiFiles = readdirSync(apiDir).filter(f => f.endsWith('.js')).map(f => `/api/${f.replace(/\.js$/, '')}`).sort();
  const registered = API_ENDPOINTS.map(e => e.meta?.path).sort();
  assert.deepEqual(registered, apiFiles);
  assert.deepEqual(MCP_TOOLS.map(t => t.name), API_ENDPOINTS.map(e => e.meta.mcpName));
});

test('agent discovery files exist and cover every tool and manual', () => {
  const llms = readFileSync(join(root, 'llms.txt'), 'utf8');
  const full = readFileSync(join(root, 'llms-full.txt'), 'utf8');
  assert.ok(llms.includes('https://kapadia.org/mcp'));
  assert.ok(llms.includes('https://kapadia.org/openapi.json'));
  assert.ok(full.length > llms.length);

  for (const name of tools) assert.ok(llms.includes(`[${name}]`), `llms.txt missing tool ${name}`);
  for (const name of manuals) {
    assert.ok(existsSync(join(root, 'docs', `${name}.md`)), `missing /docs/${name}.md`);
    assert.ok(llms.includes(`/docs/${name}.md`), `llms.txt missing doc ${name}`);
  }

  const openapi = JSON.parse(readFileSync(join(root, 'openapi.json'), 'utf8'));
  assert.equal(openapi.openapi, '3.1.0');
  for (const path of ['/api/info', '/api/dns', '/api/link', '/api/chain', '/api/osint', '/api/leak', '/api/scan']) {
    assert.ok(openapi.paths[path]?.get, `openapi missing ${path}`);
  }

  const manifest = JSON.parse(readFileSync(join(root, '.well-known', 'mcp.json'), 'utf8'));
  assert.equal(manifest.endpoint, 'https://kapadia.org/mcp');
  assert.deepEqual(manifest.tools, MCP_TOOLS.map(t => t.name));
});

test('middleware serves markdown for Accept: text/markdown without breaking curl IP', async () => {
  const assets = {
    async fetch(req) {
      const p = new URL(req.url).pathname;
      const target = join(root, p.replace(/^\//, ''));
      if (!existsSync(target)) return new Response('not found', { status: 404 });
      return new Response(readFileSync(target, 'utf8'), { status: 200 });
    },
  };

  const mdHome = await middleware({
    request: new Request('https://kapadia.org/', { headers: { Accept: 'text/markdown', 'User-Agent': 'curl/8.0' } }),
    env: { ASSETS: assets },
    next: () => { throw new Error('should not call next'); },
  });
  assert.equal(mdHome.status, 200);
  assert.match(mdHome.headers.get('Content-Type'), /text\/markdown/);
  assert.equal(mdHome.headers.get('Vary'), 'Accept');
  assert.match(await mdHome.text(), /# kapadia\.org/);

  const mdTool = await middleware({
    request: new Request('https://kapadia.org/dns/', { headers: { Accept: 'text/markdown, text/html;q=0.5' } }),
    env: { ASSETS: assets },
    next: () => { throw new Error('should not call next'); },
  });
  assert.equal(mdTool.status, 200);
  assert.match(await mdTool.text(), /^# /);

  const curlIp = await middleware({
    request: new Request('https://kapadia.org/', { headers: { 'User-Agent': 'curl/8.0', 'CF-Connecting-IP': '1.2.3.4' } }),
    env: { ASSETS: assets },
    next: () => { throw new Error('should not call next'); },
  });
  assert.equal(curlIp.status, 200);
  assert.equal(await curlIp.text(), '1.2.3.4\n');
  assert.equal(curlIp.headers.get('X-Content-Type-Options'), 'nosniff');
  assert.match(curlIp.headers.get('Strict-Transport-Security'), /max-age=/);
  assert.equal(mdHome.headers.get('X-Content-Type-Options'), 'nosniff');
});

async function rpc(body, headers = {}) {
  const res = await mcpPost({
    request: new Request('https://kapadia.org/mcp', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'CF-Connecting-IP': '1.2.3.4', ...headers },
      body: typeof body === 'string' ? body : JSON.stringify(body),
    }),
    env: {},
  });
  return { status: res.status, headers: res.headers, json: res.status === 202 ? null : await res.json() };
}

test('mcp: initialize, ping, notifications, tools/list, GET discovery and OPTIONS', async () => {
  const init = await rpc({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-03-26' } });
  assert.equal(init.status, 200);
  assert.equal(init.json.result.serverInfo.name, 'kapadia-org');
  assert.equal(init.json.result.protocolVersion, '2025-03-26');

  const notif = await rpc({ jsonrpc: '2.0', method: 'notifications/initialized' });
  assert.equal(notif.status, 202);

  const ping = await rpc({ jsonrpc: '2.0', id: 2, method: 'ping' });
  assert.deepEqual(ping.json.result, {});

  const list = await rpc({ jsonrpc: '2.0', id: 3, method: 'tools/list' });
  assert.equal(list.json.result.tools.length, 7);

  const badJson = await rpc('{nope');
  assert.equal(badJson.status, 400);
  assert.equal(badJson.json.error.code, -32700);

  const unknownTool = await rpc({ jsonrpc: '2.0', id: 4, method: 'tools/call', params: { name: 'nope', arguments: {} } });
  assert.equal(unknownTool.json.error.code, -32602);

  const opt = await mcpOptions();
  assert.equal(opt.status, 204);
  assert.equal(opt.headers.get('Access-Control-Allow-Origin'), 'https://kapadia.org');
  assert.equal(opt.headers.get('X-Content-Type-Options'), 'nosniff');
  assert.equal(opt.headers.get('X-Frame-Options'), 'DENY');
  assert.match(opt.headers.get('Strict-Transport-Security'), /max-age=/);

  const getInfo = await mcpGet({ request: new Request('https://kapadia.org/mcp') });
  assert.equal(getInfo.status, 200);
  assert.equal((await getInfo.json()).transport, 'streamable-http');

  const getSse = await mcpGet({ request: new Request('https://kapadia.org/mcp', { headers: { Accept: 'text/event-stream' } }) });
  assert.equal(getSse.status, 405);
});

test('mcp: enforces origin, content-type, size, batch caps, prototype safety, and rate limits', async () => {
  resetRateLimitState();

  const evilOrigin = await rpc({ jsonrpc: '2.0', id: 1, method: 'ping' }, { Origin: 'https://evil.example' });
  assert.equal(evilOrigin.status, 403);

  const wrongType = await rpc({ jsonrpc: '2.0', id: 1, method: 'ping' }, { 'Content-Type': 'text/plain' });
  assert.equal(wrongType.status, 415);

  const tooBig = await rpc({ jsonrpc: '2.0', id: 1, method: 'ping', params: { pad: 'x'.repeat(17000) } });
  assert.equal(tooBig.status, 413);

  const tooManyBatch = await rpc(Array.from({ length: 6 }, (_, i) => ({ jsonrpc: '2.0', id: i, method: 'ping' })));
  assert.equal(tooManyBatch.status, 400);

  const twoToolCalls = await rpc([
    { jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'my_ip', arguments: {} } },
    { jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: 'my_ip', arguments: {} } },
  ]);
  assert.equal(twoToolCalls.status, 400);

  for (const badName of ['toString', 'constructor', '__proto__']) {
    const res = await rpc({ jsonrpc: '2.0', id: 9, method: 'tools/call', params: { name: badName, arguments: {} } });
    assert.equal(res.status, 200, badName);
    assert.equal(res.json.error.code, -32602, badName);
  }

  // Rate limit on /mcp (30/min) uses zero KV writes and returns 429 on #31.
  let kvWrites = 0;
  const env = { RATE_LIMIT: { async get() { return null; }, async put() { kvWrites++; } } };
  let blocked = 0;
  for (let i = 0; i < 35; i++) {
    const res = await mcpPost({
      request: new Request('https://kapadia.org/mcp', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'CF-Connecting-IP': '198.51.100.10' },
        body: JSON.stringify({ jsonrpc: '2.0', id: i, method: 'ping' }),
      }),
      env,
    });
    if (res.status === 429) blocked++;
  }
  assert.equal(blocked, 5);
  assert.equal(kvWrites, 0);
  resetRateLimitState();
});

test('mcp: tools/call runs my_ip, dns_lookup (mocked), and blocks SSRF in inspect_link', async () => {
  const ipCall = await rpc({ jsonrpc: '2.0', id: 10, method: 'tools/call', params: { name: 'my_ip', arguments: {} } });
  assert.equal(ipCall.status, 200);
  assert.equal(ipCall.json.result.isError, undefined);
  assert.equal(ipCall.json.result.structuredContent.ipv4, '1.2.3.4');

  const ssrf = await rpc({
    jsonrpc: '2.0',
    id: 11,
    method: 'tools/call',
    params: { name: 'inspect_link', arguments: { url: 'http://127.0.0.1/admin' } },
  });
  assert.equal(ssrf.status, 200);
  assert.equal(ssrf.json.result.isError, true);
  assert.match(ssrf.json.result.content[0].text, /private|reserved|internal/i);

  const realFetch = globalThis.fetch;
  globalThis.fetch = async (url) => {
    const type = new URL(url).searchParams.get('type');
    return new Response(JSON.stringify({
      Status: 0,
      Answer: type === 'A' ? [{ type: 1, TTL: 60, data: '93.184.216.34' }] : [],
    }), { status: 200, headers: { 'Content-Type': 'application/dns-json' } });
  };
  try {
    const dns = await rpc({
      jsonrpc: '2.0',
      id: 12,
      method: 'tools/call',
      params: { name: 'dns_lookup', arguments: { domain: 'example.com' } },
    });
    assert.equal(dns.status, 200);
    assert.equal(dns.json.result.isError, undefined);
    assert.equal(dns.json.result.structuredContent.A[0].data, '93.184.216.34');
  } finally {
    globalThis.fetch = realFetch;
  }
});

test('mcp: arguments that are not plain text are refused, not a crash', async () => {
  for (const domain of [{ toString: 1, valueOf: 1 }, ['a.example'], {}]) {
    const res = await mcpPost({
      request: new Request('https://kapadia.org/mcp', {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'dns_lookup', arguments: { domain } } }),
      }),
      env: {},
    });
    assert.equal((await res.json()).error.code, -32602);
  }
});
