import { $, el, kv, onArg, sec, tag } from '../lib.js';

const MAX_INDENT_DEPTH = 32;

/** Indent valid JSON text without converting numbers, so long ids keep every digit. */
export function pretty(json) {
  const tokens = json.match(/"[^"\\]*(?:\\.[^"\\]*)*"|[{}[\]:,]|[^\s{}[\]:,"]+/g);
  let depth = 0;
  let out = '';
  const line = () => `\n${'  '.repeat(Math.min(depth, MAX_INDENT_DEPTH))}`;
  tokens.forEach((t, i) => {
    if (t === '{' || t === '[') {
      out += t;
      depth++;
      if (tokens[i + 1] !== '}' && tokens[i + 1] !== ']') out += line();
    } else if (t === '}' || t === ']') {
      depth--;
      if (tokens[i - 1] !== '{' && tokens[i - 1] !== '[') out += line();
      out += t;
    } else if (t === ',') out += `,${line()}`;
    else if (t === ':') out += ': ';
    else out += t[0] === '"' ? JSON.stringify(JSON.parse(t)) : t; // readable form of \u escapes
  });
  return out;
}

/** Decode one base64url part holding JSON. Returns { text, value } or { error }. */
function jsonPart(part) {
  if (!part) return { error: 'missing' };
  let bytes;
  try {
    bytes = Uint8Array.from(atob(part.replace(/-/g, '+').replace(/_/g, '/')), c => c.charCodeAt(0));
  } catch {
    return { error: 'invalid: not base64url' };
  }
  let text;
  try {
    text = new TextDecoder('utf-8', { fatal: true }).decode(bytes);
  } catch {
    return { error: 'invalid: not utf-8 text' };
  }
  try {
    const value = JSON.parse(text);
    return { text: pretty(text), value };
  } catch {
    return { error: 'invalid: not json' };
  }
}

/** Readable exp, iat and nbf claims as [claim, text, class]. now is in milliseconds. */
export function times(payload, now = Date.now()) {
  if (!payload || typeof payload !== 'object' || Array.isArray(payload)) return [];
  const rows = ['exp', 'iat', 'nbf'].filter(name => Object.hasOwn(payload, name)).map(name => {
    const seconds = payload[name];
    const date = new Date(typeof seconds === 'number' ? seconds * 1000 : NaN);
    if (Number.isNaN(date.getTime())) return [name, 'invalid: not a unix time in seconds', 'bad'];
    const when = date.toUTCString();
    if (name === 'exp') return date <= now ? [name, `${when} (expired)`, 'bad'] : [name, `${when} (not expired)`, 'ok'];
    if (name === 'nbf' && date > now) return [name, `${when} (not valid yet)`, 'warn'];
    return [name, when];
  });
  if (!Object.hasOwn(payload, 'exp')) rows.unshift(['exp', 'not set, so no expiry date']);
  return rows;
}

export function decode(token) {
  const parts = token.replace(/\s+/g, '').split('.');
  const encrypted = parts.length === 5;
  let problem = '';
  if (encrypted) problem = 'this is an encrypted token (jwe). only its header can be read';
  else if (parts.length !== 3) problem = `not a jwt: expected 3 parts separated by dots, found ${parts.length}`;
  const [header, payload = '', signature] = parts;
  let sig;
  if (signature === undefined) sig = { error: 'missing' };
  else if (!signature) sig = { error: 'empty: the token is unsigned' };
  else if (!/^[\w+/-]+={0,2}$/.test(signature) || signature.replace(/=+$/, '').length % 4 === 1) sig = { error: 'invalid: not base64url' };
  else sig = { text: signature };
  return {
    problem,
    header: jsonPart(header),
    payload: encrypted ? { error: 'encrypted' } : jsonPart(payload),
    signature: encrypted ? { error: 'encrypted' } : sig,
  };
}

const block = part => (part.error ? el('p', 'err', part.error) : el('pre', '', part.text));

const CLAIM_LABELS = { exp: 'expires (exp)', iat: 'issued (iat)', nbf: 'valid from (nbf)' };
const CLAIM_TAGS = { bad: 'FAIL', ok: 'OK', warn: 'WARN' };

function show() {
  const token = $('token').value.trim();
  $('status').className = 'err';
  $('status').textContent = '';
  if (!token) return $('out').replaceChildren();
  const jwt = decode(token);
  if (jwt.problem) $('status').textContent = `error: ${jwt.problem}`;
  const claims = times(jwt.payload.value).map(([k, text, cls]) => [
    CLAIM_LABELS[k] || k,
    cls && CLAIM_TAGS[cls] ? el('span', '', tag(CLAIM_TAGS[cls], cls), ' ', text) : text,
    cls,
  ]);
  $('out').replaceChildren(
    sec('header (token type & algorithm)', block(jwt.header)),
    sec('payload (data inside)', block(jwt.payload), claims.length ? kv(claims) : ''),
    sec('signature (not verified)', block(jwt.signature)),
  );
}

if (typeof document !== 'undefined') {
  $('token').addEventListener('input', show);
  $('form').addEventListener('submit', e => e.preventDefault());
  onArg(arg => { $('token').value = arg; show(); });
  show();
}
