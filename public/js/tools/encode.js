import { $, onArg } from '../lib.js';

const utf8 = text => new TextEncoder().encode(text);
const fromUtf8 = bytes => new TextDecoder().decode(bytes);

const BASIC = { amp: '&', lt: '<', gt: '>', quot: '"', apos: "'", nbsp: '\u00a0' };
const ESCAPES = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '\u00a0': '&nbsp;' };

function character(code) {
  // Browsers read these as Windows-1252, so &#150; is a dash.
  if (code >= 0x80 && code <= 0x9f) return new TextDecoder('windows-1252').decode(Uint8Array.of(code));
  const valid = code > 0 && code <= 0x10ffff && !(code >= 0xd800 && code <= 0xdfff);
  return valid ? String.fromCodePoint(code) : '\ufffd';
}

let parser;
function defaultNamedEntity(entity, name) {
  if (typeof DOMParser !== 'undefined') {
    parser ??= new DOMParser();
    // The letter in front keeps the parser from dropping &Tab; and &NewLine; as leading space.
    return parser.parseFromString(`x${entity}`, 'text/html').documentElement.textContent.slice(1);
  }
  const key = name.toLowerCase();
  return Object.hasOwn(BASIC, key) ? BASIC[key] : entity;
}

/** Decode HTML entities in a single pass. No surrounding markup is ever parsed. */
export function decodeHtml(text, decodeNamed = defaultNamedEntity) {
  return text.replace(/&(#x[0-9a-f]+|#\d+|[a-z][a-z0-9]*);/gi, (match, name) => {
    if (name[0] === '#') return character(Number(name[1].toLowerCase() === 'x' ? `0${name.slice(1)}` : name.slice(1)));
    return decodeNamed(match, name);
  });
}

export const operations = {
  'b64-encode': text => {
    let binary = '';
    for (const byte of utf8(text)) binary += String.fromCharCode(byte);
    return btoa(binary);
  },
  // Accepts the url-safe alphabet, line wrapping and missing padding.
  'b64-decode': text => {
    let binary;
    try {
      binary = atob(text.replace(/\s+/g, '').replace(/-/g, '+').replace(/_/g, '/'));
    } catch {
      throw new Error('not valid base64');
    }
    return fromUtf8(Uint8Array.from(binary, c => c.charCodeAt(0)));
  },
  'url-encode': text => {
    try { return encodeURIComponent(text); } catch { throw new Error('the input has an unpaired surrogate character'); }
  },
  'url-decode': text => {
    try { return decodeURIComponent(text); } catch { throw new Error('not valid url encoding'); }
  },
  'hex-encode': text => Array.from(utf8(text), byte => byte.toString(16).padStart(2, '0')).join(''),
  // Accepts "4869", "48 69", "48:69", "0x48, 0x69" and "\x48\x69".
  'hex-decode': text => {
    const groups = text.replace(/\\x/gi, ' ').split(/[\s:,;-]+/).filter(Boolean).map(g => g.replace(/^0x/i, ''));
    if (groups.some(g => /[^0-9a-f]/i.test(g))) throw new Error('not hex: only 0-9 and a-f are allowed');
    if (groups.some(g => g.length % 2)) throw new Error('odd number of hex digits: every byte needs two');
    return fromUtf8(Uint8Array.from(groups.join('').match(/../g) ?? [], pair => parseInt(pair, 16)));
  },
  'html-encode': text => text.replace(/[&<>\u00a0]/g, c => ESCAPES[c]),
  // One pass, so "&#38;lt;" becomes "&lt;" and stops there.
  'html-decode': (text, decodeNamed) => decodeHtml(text, decodeNamed),
};

function currentOp() {
  const fmt = document.querySelector('input[name="fmt"]:checked')?.value || 'b64';
  const dir = document.querySelector('input[name="dir"]:checked')?.value || 'encode';
  return `${fmt}-${dir}`;
}

function show() {
  const op = currentOp();
  const raw = $('input').value;
  let result = '';
  let message = '';
  let cls = '';
  try {
    if (raw) result = operations[op](raw);
    if ((op === 'b64-decode' || op === 'hex-decode') && result.includes('\ufffd')) {
      message = 'warning: the bytes are not all valid utf-8 text. unreadable ones are shown as \ufffd';
      cls = 'warn';
    }
  } catch (err) {
    message = `error: ${err.message}`;
    cls = 'err';
  }
  $('output').value = result;
  $('copy-out').dataset.copy = result;
  $('in-count').textContent = `${raw.length} char${raw.length === 1 ? '' : 's'}`;
  $('out-count').textContent = `${result.length} char${result.length === 1 ? '' : 's'}`;
  $('status').className = cls;
  $('status').textContent = message;
}

if (typeof document !== 'undefined') {
  $('input').addEventListener('input', show);
  for (const r of document.querySelectorAll('input[name="fmt"], input[name="dir"]')) {
    r.addEventListener('change', show);
  }
  $('swap').addEventListener('click', () => {
    const out = $('output').value;
    const dir = document.querySelector('input[name="dir"]:checked')?.value === 'encode' ? 'decode' : 'encode';
    const next = document.querySelector(`input[name="dir"][value="${dir}"]`);
    if (next) next.checked = true;
    if (out) $('input').value = out;
    show();
  });
  $('clear').addEventListener('click', () => {
    $('input').value = '';
    show();
    $('input').focus();
  });
  $('form').addEventListener('submit', e => e.preventDefault());
  onArg(arg => { $('input').value = arg; show(); });
  show();
}
