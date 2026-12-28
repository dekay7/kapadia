/**
 * Single registry of every /api/* endpoint.
 * Used by functions/mcp.js (at runtime) and scripts/render.js (at build time)
 * to generate MCP tools, /openapi.json, /.well-known/mcp.json, /llms.txt, and /api/.
 * tests/agent.test.js fails if any file in functions/api/ is missing here.
 */
import * as info from '../api/info.js';
import * as dns from '../api/dns.js';
import * as link from '../api/link.js';
import * as chain from '../api/chain.js';
import * as osint from '../api/osint.js';
import * as leak from '../api/leak.js';
import * as scan from '../api/scan.js';

export const API_ENDPOINTS = [info, dns, link, chain, osint, leak, scan];
