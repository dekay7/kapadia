/**
 * Stateless Streamable HTTP MCP server at /mcp (JSON-RPC 2.0).
 * Reuses the existing /api/* handlers directly so SSRF checks, validation,
 * and per-IP rate limits stay identical across web, REST, and MCP.
 */
import { onRequestGet as auditChain } from './api/chain.js';
import { onRequestGet as dnsLookup } from './api/dns.js';
import { onRequestGet as myIp } from './api/info.js';
import { onRequestGet as connectionInfo } from './api/leak.js';
import { onRequestGet as inspectLink } from './api/link.js';
import { onRequestGet as osintLookup } from './api/osint.js';

const PROTOCOL_VERSION = '2025-03-26';
const SERVER_INFO = { name: 'kapadia-org', version: '2.0.0' };
const INSTRUCTIONS =
  'Security and network lookup tools from kapadia.org. All tools are read-only and nothing is logged by kapadia.org.';

const CORS_HEADERS = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'POST, GET, OPTIONS',
  'Access-Control-Allow-Headers': 'Content-Type, Accept, Mcp-Session-Id, MCP-Protocol-Version',
  'Access-Control-Max-Age': '86400',
};

const READ_ONLY = {
  readOnlyHint: true,
  destructiveHint: false,
  idempotentHint: true,
  openWorldHint: true,
};

export const MCP_TOOLS = [
  {
    name: 'dns_lookup',
    description: 'Look up A, AAAA, CNAME, MX, NS, TXT, and SOA DNS records for a domain.',
    inputSchema: {
      type: 'object',
      properties: {
        domain: { type: 'string', description: 'Domain name to query, e.g. example.com' },
      },
      required: ['domain'],
      additionalProperties: false,
    },
    annotations: READ_ONLY,
  },
  {
    name: 'inspect_link',
    description: 'Safely trace a public URL from the server and return redirects, safety score/grade, RDAP registration, and security headers.',
    inputSchema: {
      type: 'object',
      properties: {
        url: { type: 'string', description: 'Public http(s) URL to inspect' },
      },
      required: ['url'],
      additionalProperties: false,
    },
    annotations: READ_ONLY,
  },
  {
    name: 'audit_chain',
    description: 'Audit external scripts and stylesheets loaded by a public web page for SRI hashes, npm matches, and supply-chain risk.',
    inputSchema: {
      type: 'object',
      properties: {
        url: { type: 'string', description: 'Public http(s) web page URL to audit' },
      },
      required: ['url'],
      additionalProperties: false,
    },
    annotations: READ_ONLY,
  },
  {
    name: 'osint_lookup',
    description: 'Look up public intelligence for an IP (or "self"), domain (RDAP, DNS, SPF/DMARC, crt.sh), username, or email domain security.',
    inputSchema: {
      type: 'object',
      properties: {
        mode: { type: 'string', enum: ['ip', 'domain', 'username', 'email'], description: 'Lookup type' },
        target: { type: 'string', description: 'IP address (or "self"), domain name, username, or email address' },
      },
      required: ['mode', 'target'],
      additionalProperties: false,
    },
    annotations: READ_ONLY,
  },
  {
    name: 'my_ip',
    description: 'Return the caller IPv4/IPv6 address, approximate geolocation, ASN, and Cloudflare edge location.',
    inputSchema: {
      type: 'object',
      properties: {},
      additionalProperties: false,
    },
    annotations: READ_ONLY,
  },
  {
    name: 'connection_info',
    description: 'Return the caller IP, HTTP/TLS connection properties, and non-sensitive request headers.',
    inputSchema: {
      type: 'object',
      properties: {},
      additionalProperties: false,
    },
    annotations: READ_ONLY,
  },
];

const DISPATCH = {
  dns_lookup: (args) => ({ handler: dnsLookup, path: '/api/dns', params: { domain: String(args.domain ?? '') } }),
  inspect_link: (args) => ({ handler: inspectLink, path: '/api/link', params: { url: String(args.url ?? '') } }),
  audit_chain: (args) => ({ handler: auditChain, path: '/api/chain', params: { url: String(args.url ?? '') } }),
  osint_lookup: (args) => ({
    handler: osintLookup,
    path: '/api/osint',
    params: { mode: String(args.mode ?? ''), target: String(args.target ?? '') },
  }),
  my_ip: () => ({ handler: myIp, path: '/api/info', params: {} }),
  connection_info: () => ({ handler: connectionInfo, path: '/api/leak', params: {} }),
};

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
    const entry = typeof name === 'string' ? DISPATCH[name] : null;
    if (!entry) return rpcErr(id, -32602, `Unknown tool: ${String(name)}`);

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

export async function onRequestPost(context) {
  let payload;
  try {
    payload = await context.request.json();
  } catch {
    return jsonResponse(rpcErr(null, -32700, 'Parse error: invalid JSON'), 400);
  }

  if (Array.isArray(payload)) {
    if (!payload.length) return jsonResponse(rpcErr(null, -32600, 'Empty batch'), 400);
    const results = (await Promise.all(payload.map(m => handleOne(m, context)))).filter(Boolean);
    if (!results.length) return new Response(null, { status: 202, headers: CORS_HEADERS });
    return jsonResponse(results);
  }

  const result = await handleOne(payload, context);
  if (!result) return new Response(null, { status: 202, headers: CORS_HEADERS });
  return jsonResponse(result);
}
