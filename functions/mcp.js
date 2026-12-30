/**
 * Stateless Streamable HTTP MCP server at /mcp (JSON-RPC 2.0).
 * Reuses the existing /api/* handlers directly so SSRF checks, validation,
 * and per-IP rate limits stay identical across web, REST, and MCP.
 */
import { API_ENDPOINTS } from './lib/api-registry.js';
import { SECURITY_HEADERS } from './lib/cors.js';
import { enforceRateLimit } from './lib/rate-limit.js';

const PROTOCOL_VERSION = '2025-03-26';
const SERVER_INFO = { name: 'kapadia-org', version: '2.0.0' };
const INSTRUCTIONS =
  'Security and network lookup tools from kapadia.org. All tools are read-only and nothing is logged by kapadia.org.';

const ALLOWED_ORIGIN = 'https://kapadia.org';
const MAX_BODY_BYTES = 16384;
const MAX_BATCH_SIZE = 5;
const MAX_BATCH_TOOL_CALLS = 1;

const CORS_HEADERS = {
  'Access-Control-Allow-Origin': ALLOWED_ORIGIN,
  'Access-Control-Allow-Methods': 'POST, GET, OPTIONS',
  'Access-Control-Allow-Headers': 'Content-Type, Accept, Mcp-Session-Id, MCP-Protocol-Version',
  'Access-Control-Max-Age': '86400',
  ...SECURITY_HEADERS,
};

const READ_ONLY = {
  readOnlyHint: true,
  destructiveHint: false,
  idempotentHint: true,
  openWorldHint: true,
};

function schemaFor(params) {
  const properties = {};
  const required = [];
  for (const p of params) {
    properties[p.name] = {
      type: 'string',
      description: p.description,
      ...(p.enum ? { enum: p.enum } : {}),
    };
    if (p.required) required.push(p.name);
  }
  return {
    type: 'object',
    properties,
    ...(required.length ? { required } : {}),
    additionalProperties: false,
  };
}

export const MCP_TOOLS = API_ENDPOINTS.map(({ meta }) => ({
  name: meta.mcpName,
  description: meta.summary,
  inputSchema: schemaFor(meta.params),
  annotations: READ_ONLY,
}));

const DISPATCH = new Map(API_ENDPOINTS.map(({ meta, onRequestGet }) => [
  meta.mcpName,
  (args) => ({
    handler: onRequestGet,
    path: meta.path,
    params: Object.fromEntries(meta.params.map(p => [p.name, String(args[p.name] ?? '')])),
  }),
]));

function jsonResponse(body, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store',
      ...CORS_HEADERS,
    },
  });
}

function rpcOk(id, result) {
  return { jsonrpc: '2.0', id, result };
}

function rpcErr(id, code, message) {
  return { jsonrpc: '2.0', id: id ?? null, error: { code, message } };
}

function buildSubRequest(request, path, params) {
  const url = new URL(path, request.url);
  for (const [k, v] of Object.entries(params)) {
    if (v !== '') url.searchParams.set(k, v);
  }
  const headers = new Headers();
  for (const name of ['cf-connecting-ip', 'cf-connecting-ipv6', 'user-agent', 'accept-language']) {
    const val = request.headers.get(name);
    if (val) headers.set(name, val);
  }
  const sub = new Request(url.toString(), { method: 'GET', headers });
  if (request.cf) Object.defineProperty(sub, 'cf', { value: request.cf });
  return sub;
}

async function handleOne(msg, context) {
  if (!msg || typeof msg !== 'object' || msg.jsonrpc !== '2.0' || typeof msg.method !== 'string') {
    return rpcErr(msg?.id, -32600, 'Invalid JSON-RPC 2.0 request');
  }
  const hasId = Object.prototype.hasOwnProperty.call(msg, 'id');
  const { id, method, params = {} } = msg;

  // Notifications have no id and require no JSON-RPC response body.
  if (!hasId || method.startsWith('notifications/')) return null;

  if (method === 'initialize') {
    return rpcOk(id, {
      protocolVersion: PROTOCOL_VERSION,
      capabilities: { tools: { listChanged: false } },
      serverInfo: SERVER_INFO,
      instructions: INSTRUCTIONS,
    });
  }

  if (method === 'ping') return rpcOk(id, {});

  if (method === 'tools/list') return rpcOk(id, { tools: MCP_TOOLS });

  if (method === 'tools/call') {
    const name = params?.name;
    const args = params?.arguments && typeof params.arguments === 'object' ? params.arguments : {};
    const entry = typeof name === 'string' ? DISPATCH.get(name) : null;
    if (!entry) return rpcErr(id, -32602, `Unknown tool: ${String(name)}`);

    const wrong = Object.keys(args).find(k => args[k] !== null && typeof args[k] === 'object');
    if (wrong !== undefined) return rpcErr(id, -32602, 'Tool arguments must be plain text');

    const { handler, path, params: query } = entry(args);
    const subReq = buildSubRequest(context.request, path, query);
    const res = await handler({ request: subReq, env: context.env });
    const data = await res.json().catch(() => null);

    if (!res.ok) {
      return rpcOk(id, {
        content: [{ type: 'text', text: data?.error || `HTTP ${res.status}` }],
        isError: true,
      });
    }
    return rpcOk(id, {
      content: [{ type: 'text', text: JSON.stringify(data, null, 2) }],
      structuredContent: data,
    });
  }

  return rpcErr(id, -32601, `Method not found: ${method}`);
}

export async function onRequestOptions() {
  return new Response(null, { status: 204, headers: CORS_HEADERS });
}

export async function onRequestGet({ request }) {
  const accept = (request.headers.get('Accept') || '').toLowerCase();
  if (accept.includes('text/event-stream')) {
    return new Response('Method Not Allowed: stateless server does not open GET SSE streams.', {
      status: 405,
      headers: { Allow: 'POST, OPTIONS', ...CORS_HEADERS },
    });
  }
  return jsonResponse({
    ...SERVER_INFO,
    protocolVersion: PROTOCOL_VERSION,
    transport: 'streamable-http',
    endpoint: 'https://kapadia.org/mcp',
    tools: MCP_TOOLS.map(t => t.name),
    docs: 'https://kapadia.org/llms.txt',
  });
}

async function readCappedJson(request, maxBytes) {
  const len = Number(request.headers.get('Content-Length'));
  if (Number.isFinite(len) && len > maxBytes) return { tooLarge: true };
  if (!request.body) return { text: '' };
  const reader = request.body.getReader();
  const chunks = [];
  let total = 0;
  try {
    while (total <= maxBytes) {
      const { done, value } = await reader.read();
      if (done) break;
      chunks.push(value);
      total += value.byteLength;
    }
  } finally {
    await reader.cancel().catch(() => {});
  }
  if (total > maxBytes) return { tooLarge: true };
  const buf = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) { buf.set(c, off); off += c.byteLength; }
  return { text: new TextDecoder('utf-8', { fatal: false }).decode(buf) };
}

export async function onRequestPost(context) {
  const { request, env } = context;

  const origin = request.headers.get('Origin');
  if (origin && origin !== ALLOWED_ORIGIN) {
    return jsonResponse(rpcErr(null, -32600, 'Forbidden origin'), 403);
  }

  const contentType = (request.headers.get('Content-Type') || '').split(';')[0].trim().toLowerCase();
  if (contentType !== 'application/json') {
    return jsonResponse(rpcErr(null, -32600, 'Unsupported Media Type: expected application/json'), 415);
  }

  const ip = request.headers.get('CF-Connecting-IP') || 'unknown';
  const limited = await enforceRateLimit(env, 'mcp', ip);
  if (limited) {
    return jsonResponse(rpcErr(null, -32000, 'Too many requests. Please wait before trying again.'), 429);
  }

  const body = await readCappedJson(request, MAX_BODY_BYTES);
  if (body.tooLarge) {
    return jsonResponse(rpcErr(null, -32600, `Payload too large (max ${MAX_BODY_BYTES} bytes)`), 413);
  }

  let payload;
  try {
    payload = JSON.parse(body.text);
  } catch {
    return jsonResponse(rpcErr(null, -32700, 'Parse error: invalid JSON'), 400);
  }

  if (Array.isArray(payload)) {
    if (!payload.length) return jsonResponse(rpcErr(null, -32600, 'Empty batch'), 400);
    if (payload.length > MAX_BATCH_SIZE) {
      return jsonResponse(rpcErr(null, -32600, `Batch too large (max ${MAX_BATCH_SIZE} requests)`), 400);
    }
    const toolCalls = payload.filter(m => m && typeof m === 'object' && m.method === 'tools/call').length;
    if (toolCalls > MAX_BATCH_TOOL_CALLS) {
      return jsonResponse(rpcErr(null, -32600, `At most ${MAX_BATCH_TOOL_CALLS} tools/call per batch`), 400);
    }
    const results = [];
    for (const m of payload) {
      const r = await handleOne(m, context);
      if (r) results.push(r);
    }
    if (!results.length) return new Response(null, { status: 202, headers: CORS_HEADERS });
    return jsonResponse(results);
  }

  const result = await handleOne(payload, context);
  if (!result) return new Response(null, { status: 202, headers: CORS_HEADERS });
  return jsonResponse(result);
}
