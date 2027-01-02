// Pure text sensitivity detection and permanent text redaction.

export const CATEGORIES = [
  { id: 'email', label: 'emails', tag: 'EMAIL' },
  { id: 'phone', label: 'phone numbers', tag: 'PHONE' },
  { id: 'ssn', label: 'SSNs', tag: 'SSN' },
  { id: 'card', label: 'payment cards', tag: 'CARD' },
  { id: 'ip', label: 'IP addresses', tag: 'IP' },
  { id: 'secret', label: 'keys and secrets', tag: 'SECRET' },
];

const TAG_BY_ID = Object.fromEntries([
  ...CATEGORIES.map(c => [c.id, c.tag]),
  ['custom', 'CUSTOM'],
]);

const MAX_REGEX_LEN = 200;

/** Luhn check for 13 to 19 digit payment card numbers. */
export function luhnValid(digits) {
  if (!/^\d{13,19}$/.test(digits)) return false;
  if (/^(\d)\1+$/.test(digits)) return false;
  let sum = 0;
  let alt = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let n = digits.charCodeAt(i) - 48;
    if (alt) {
      n *= 2;
      if (n > 9) n -= 9;
    }
    sum += n;
    alt = !alt;
  }
  return sum % 10 === 0;
}

/** Validate dotted IPv4 octets (0 to 255, no leading zeros unless "0"). */
function isValidIpv4(str) {
  const parts = str.split('.');
  if (parts.length !== 4) return false;
  for (const p of parts) {
    if (!/^(?:0|[1-9]\d{0,2})$/.test(p)) return false;
    if (Number(p) > 255) return false;
  }
  return true;
}

/** Validate compressed or full IPv6 address (must contain at least two colons). */
function isValidIpv6(str) {
  if (!str.includes(':') || str.split(':').length < 3) return false;
  if (str.includes(':::')) return false;
  const halves = str.split('::');
  if (halves.length > 2) return false;
  const left = halves[0] ? halves[0].split(':') : [];
  const right = halves[1] ? halves[1].split(':') : [];
  const all = [...left, ...right];
  if (!all.length) return false;
  if (halves.length === 1 && all.length !== 8) return false;
  if (halves.length === 2 && all.length >= 8) return false;
  return all.every(g => /^[0-9a-fA-F]{1,4}$/.test(g));
}

function collectRegex(text, re, category, out, filter) {
  re.lastIndex = 0;
  let m;
  while ((m = re.exec(text)) !== null) {
    let start = m.index;
    let val = m[0];
    if (filter) {
      const res = filter(m, text);
      if (!res) {
        if (m[0].length === 0) re.lastIndex++;
        continue;
      }
      if (typeof res === 'object') {
        start = res.start;
        val = res.value;
      }
    }
    if (val.length > 0) {
      out.push({ start, end: start + val.length, category, value: val });
    }
    if (m[0].length === 0) re.lastIndex++;
  }
}

// The look-behind allows one attempt per run of address characters, which keeps long input fast.
// Letters from any language count, and the domain is bounded so a huge one cannot overflow.
const RE_EMAIL = /(?<![\p{L}\p{M}\p{N}._%+-])[\p{L}\p{M}\p{N}._%+-]+@[\p{L}\p{M}\p{N}-]{1,63}(?:\.[\p{L}\p{M}\p{N}-]{1,63}){0,20}\.(?:[a-zA-Z]{2,24}(?![\p{Script=Latin}\p{N}_])|\p{L}[\p{L}\p{M}]{1,23}(?![\p{L}\p{N}_]))/gu;

// Phone numbers: either +country code with groups, (area) local, or 3-3-4 separated digits.
// Avoids matching ISO dates (2026-01-01) and dotted version/IP strings.
const RE_PHONE = /(?<![\w.+/-])(?:\+\d{1,3}[\s.-]?(?:\(\d{1,4}\)[\s.-]?)?(?:\d[\s.-]?){6,13}\d|\(\d{3}\)[\s.-]?\d{3}[\s.-]?\d{4}|\d{3}[-.\s]\d{3}[-.\s]\d{4})(?![\w/-])/g;

const RE_SSN = /(?<!\d)(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}(?!\d)/g;

// A whole run of digit groups. Card numbers are looked for inside it, since a CVV, an expiry date,
// or a row number often sits right beside one.
const RE_DIGIT_RUN = /(?<![\w-])\d+(?:(?:-|[ \t\u00a0]{1,2})\d+)*/g;

function collectCards(text, out) {
  for (const run of text.matchAll(RE_DIGIT_RUN)) {
    const groups = [...run[0].matchAll(/\d+/g)];
    for (let i = 0; i < groups.length; i++) {
      let digits = '';
      for (let j = i; j < groups.length; j++) {
        const group = groups[j][0];
        digits += group;
        // No card layout has more than five groups.
        if (j - i > 4 || digits.length > 19) break;
        if (!luhnValid(digits)) continue;
        // Split numbers must be laid out as cards are printed, or tables of figures would match.
        if (j > i) {
          const window = groups.slice(i, j + 1);
          const shape = window.map(g => g[0].length).join(' ');
          const gaps = new Set(window.slice(1).map((g, n) => run[0].slice(window[n].index + window[n][0].length, g.index)));
          if (gaps.size > 1 || !/^[2-6]/.test(digits) || !/^(4 4 4 [1-7]( \d)?|4 4 4 4 3|4 6 [45])$/.test(shape)) continue;
        }
        const start = run.index + groups[i].index;
        const end = run.index + groups[j].index + group.length;
        out.push({ start, end, category: 'card', value: text.slice(start, end) });
      }
    }
  }
}

const RE_IPV4 = /(?<![\w.])\d{1,3}(?:\.\d{1,3}){3}(?![\w.])/g;

const RE_IPV6 = /(?<![\w:])(?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}(?![\w:])/g;

const RE_PEM_MARK = /-----(BEGIN|END) [A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?-----/g;
const RE_KEY_LINE = /^[ \t]*(?:\r|[A-Za-z0-9+/=]+[ \t\r]*|(?:Proc-Type|DEK-Info|Version|Comment):.*)?$/;

const RE_JWT = /(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g;

const RE_PREFIX_SECRET = /\b(?:(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{24,}|github_pat_[A-Za-z0-9_]{20,}|(?:sk|pk|rk)_(?:live|test)_[A-Za-z0-9]{16,}|xox[baprs]-[A-Za-z0-9-]{10,}|sk-(?:ant-|proj-)?[A-Za-z0-9_-]{20,}|AIza[0-9A-Za-z_-]{35}|npm_[A-Za-z0-9]{30,}|glpat-[A-Za-z0-9_-]{20,})\b/g;

const RE_BEARER = /\bBearer\s+([A-Za-z0-9._~+/=-]{16,})/gi;

// Any "name =" or "name:". The name is checked first, which covers .env and JSON keys, and the value
// is read only for a secret name, which keeps long input fast.
const RE_NAME = /(?<![A-Za-z0-9_.-])([A-Za-z0-9_.-]{1,200})(?:\\?["'])?\s*(?:=>|[:=])\s*/g;
// Escaped quotes (JSON inside a string), then plain quotes, then a bare value up to white space.
const RE_VALUE = /\\"([^"\\\r\n]*)\\"|"([^"\\\r\n]*(?:\\.[^"\\\r\n]*)*)"|'([^'\r\n]*)'|`([^`\r\n]*)`|([^\s"'`][^\s]*)/y;
// What may come before a name that has a line to itself, as in .env and YAML files.
const RE_LINE_LEAD = /\n[ \t]*(?:- )?(?:[A-Za-z0-9_-]+[ \t]+){0,3}["']?$/;
// These two headers carry quotes, so their secret runs to the end of the line.
const RE_QUOTED_HEADER = /(?:\bCookie:|\bAuthorization:[ \t]*Digest\b)[ \t]*([^\r\n]{4,}?)(?=["'](?:\s*[}\]]|\s*,\s*["'])|[\r\n]|$)/gi;
const RE_FLAG = /(?<![\w-])--([A-Za-z0-9_-]{1,100})[ \t]+(?:"([^"\r\n]*)"|'([^'\r\n]*)'|([^\s"'-][^\s]*))/g;
const RE_ELEMENT = /<([\w.:-]{1,80})(?:\s[^<>]{0,200})?>([^<\r\n]{4,})<\//g;
const RE_HEADER = /\b(?:(?:Proxy-)?Authorization:[ \t]*(?:(?:Basic|Bearer|Token|ApiKey)[ \t]+)?|(?:Set-)?Cookie:[ \t]*)([^\r\n"']{4,})/gi;

const RE_SECRET_NAME = /password|passwd|passphrase|pwd|secret|api[_.-]?key|access[_.-]?key|token|private[_.-]?key|credential|(?:^|[_.-])pass(?:$|[_.-])/i;

const RE_URL_PASSWORD = /:\/\/[^\s/:@"']{0,100}:([^\s"']{1,200})@/g;

function collectAssignments(text, out) {
  RE_NAME.lastIndex = 0;
  let m;
  let runEnd = 0;
  const endOf = (re, from) => {
    re.lastIndex = from;
    return re.exec(text)?.index ?? text.length;
  };
  while ((m = RE_NAME.exec(text)) !== null) {
    const name = m[1];
    if (!RE_SECRET_NAME.test(name)) continue;
    const at = m.index + m[0].length;
    let found;
    if (at < text.length && !/[\s"'`\\]/.test(text[at])) {
      // A bare value after a quoted name is JSON, which ends it at a comma or bracket. Otherwise it
      // runs to white space, and that point is found once so a long line is never reread.
      const json = /["']\s*:/.test(m[0]);
      if (!json && at >= runEnd) runEnd = endOf(/\s/g, at);
      // A JSON list is covered up to its closing bracket, so that no item is left showing.
      const end = json ? endOf(text[at] === '[' ? /[\]\r\n]/g : /[\s,}\]]/g, at) : runEnd;
      found = Object.assign([], { index: at, 5: text.slice(at, end) });
    } else {
      RE_VALUE.lastIndex = at;
      found = RE_VALUE.exec(text);
    }
    if (!found) continue;
    const bare = found[5] !== undefined;
    let val = found[1] ?? found[2] ?? found[3] ?? found[4] ?? found[5];
    let start = found.index + (bare ? 0 : found[1] !== undefined ? 2 : 1);

    // A password with spaces in it runs to the end of its own line.
    const lead = text.slice(Math.max(0, m.index - 200), m.index);
    const ownLine = !m[0].includes('\n') && RE_LINE_LEAD.test(m.index > 200 ? lead : `\n${lead}`);
    if (bare && ownLine && /pass|pwd/i.test(name)) {
      const stop = text.indexOf('\n', start);
      val = text.slice(start, stop === -1 ? text.length : stop).trimEnd();
    }
    if (!isSecretValue(name, val)) continue;
    out.push({ start, end: start + val.length, category: 'secret', value: val });
    // What is inside the value is covered already, and rereading it would be slow.
    RE_NAME.lastIndex = Math.max(at, start + val.length);
  }

  for (const f of text.matchAll(RE_FLAG)) {
    const val = f[2] ?? f[3] ?? f[4];
    if (!RE_SECRET_NAME.test(f[1]) || !isSecretValue(f[1], val)) continue;
    const start = f.index + f[0].lastIndexOf(val);
    out.push({ start, end: start + val.length, category: 'secret', value: val });
  }
  for (const e of text.matchAll(RE_ELEMENT)) {
    if (!RE_SECRET_NAME.test(e[1]) || !isSecretValue(e[1], e[2])) continue;
    const start = e.index + e[0].length - 2 - e[2].length;
    out.push({ start, end: start + e[2].length, category: 'secret', value: e[2] });
  }
  for (const h of [...text.matchAll(RE_HEADER), ...text.matchAll(RE_QUOTED_HEADER)]) {
    const start = h.index + h[0].length - h[1].length;
    out.push({ start, end: start + h[1].length, category: 'secret', value: h[1] });
  }
}

function isSecretValue(name, val) {
  if (!val || val.length < 4) return false;
  if (/^(?:true|false|null|none|undefined|placeholder|changeme|example)(?=$|[,;}\]])/i.test(val)) return false;
  return !(/token/i.test(name) && /^\d+[,;}\]]*$/.test(val));
}

// Private key blocks, found in one pass. A block cut short (for example by a page break) still
// has its key lines covered.
function collectPrivateKeys(text, out) {
  const add = (start, end) => out.push({ start, end, category: 'secret', value: text.slice(start, end) });
  let open = null;
  const closeOpen = () => {
    if (!open) return;
    let end = open.end;
    while (end < text.length) {
      const next = text.indexOf('\n', end + 1);
      const stop = next === -1 ? text.length : next;
      if (!RE_KEY_LINE.test(text.slice(end + 1, stop))) break;
      end = stop;
    }
    add(open.start, end);
    open = null;
  };

  for (const m of text.matchAll(RE_PEM_MARK)) {
    const end = m.index + m[0].length;
    if (m[1] === 'BEGIN') {
      closeOpen();
      open = { start: m.index, end };
    } else if (open) {
      add(open.start, end);
      open = null;
    } else {
      let start = m.index;
      while (start > 0) {
        const prev = text.lastIndexOf('\n', start - 2) + 1;
        const line = text.slice(prev, start).replace(/\r?\n$/, '');
        if (!line || !RE_KEY_LINE.test(line)) break;
        start = prev;
      }
      add(start, end);
    }
  }
  closeOpen();
}

/** Reject regex patterns with obvious catastrophic backtracking shapes. */
function isSafeRegex(pattern) {
  if (!pattern || pattern.length > MAX_REGEX_LEN) return false;
  // Reject nested quantifiers like (a+)+, (a*)*, (a+)*, (.+){2,}
  if (/\([^()]*[+*][^()]*\)[+*{]/.test(pattern)) return false;
  if (/\(\?:[^()]*[+*][^()]*\)[+*{]/.test(pattern)) return false;
  return true;
}

/** Find built-in sensitive matches in text for the enabled category IDs. */
export function detectMatches(text, enabled = new Set(CATEGORIES.map(c => c.id))) {
  if (!text) return [];
  const raw = [];
  const has = id => (enabled instanceof Set ? enabled.has(id) : enabled.includes(id));

  if (has('secret')) {
    collectPrivateKeys(text, raw);
    collectRegex(text, RE_JWT, 'secret', raw);
    collectRegex(text, RE_PREFIX_SECRET, 'secret', raw);
    collectRegex(text, RE_BEARER, 'secret', raw, m => {
      const val = m[1];
      const offset = m[0].length - val.length;
      return { start: m.index + offset, value: val };
    });
    collectAssignments(text, raw);
    collectRegex(text, RE_URL_PASSWORD, 'secret', raw, m => (
      { start: m.index + m[0].length - m[1].length - 1, value: m[1] }
    ));
  }

  if (has('email')) {
    collectRegex(text, RE_EMAIL, 'email', raw);
  }

  if (has('ssn')) {
    collectRegex(text, RE_SSN, 'ssn', raw);
  }

  if (has('card')) {
    collectCards(text, raw);
  }

  if (has('phone')) {
    collectRegex(text, RE_PHONE, 'phone', raw, (m, src) => {
      const s = m[0];
      const digits = s.replace(/\D/g, '');
      if (digits.length < 7 || digits.length > 15) return false;
      // Avoid ISO dates like 2026-01-01 or 2026-01-01 12:34
      if (/^\d{4}[-./]\d{2}[-./]\d{2}/.test(s)) return false;
      // Avoid matching a slice inside an IPv4 address.
      if (s.includes('.') && src.slice(Math.max(0, m.index - 4), m.index + s.length + 4).match(/\d+\.\d+\.\d+\.\d+/)) {
        return false;
      }
      return true;
    });
  }

  if (has('ip')) {
    collectRegex(text, RE_IPV4, 'ip', raw, (m, src) => {
      if (m.index > 0 && /[vV]/.test(src[m.index - 1])) return false;
      return isValidIpv4(m[0]);
    });
    collectRegex(text, RE_IPV6, 'ip', raw, m => {
      // Avoid timestamps like 12:34:56
      if (/^\d{1,2}:\d{2}:\d{2}$/.test(m[0])) return false;
      return isValidIpv6(m[0]);
    });
  }

  return raw;
}

/** Find custom literal terms or regex patterns (one per line). */
export function findCustomMatches(text, customLines, { caseSensitive = false, useRegex = false } = {}) {
  if (!text || !customLines) return [];
  const terms = String(customLines)
    .split(/\r?\n/)
    .map(line => line.trim())
    .filter(Boolean);
  if (!terms.length) return [];

  const raw = [];
  for (const term of terms) {
    if (useRegex) {
      if (!isSafeRegex(term)) {
        throw new Error(`unsafe or overly long pattern: ${term.slice(0, 40)}`);
      }
      let re;
      try {
        re = new RegExp(term, caseSensitive ? 'g' : 'gi');
      } catch (err) {
        throw new Error(`invalid regular expression "${term}": ${err.message}`);
      }
      collectRegex(text, re, 'custom', raw);
    } else {
      // Search the original string, so offsets stay right where lower-casing would change lengths.
      // Any run of white space matches any other, so a phrase wrapped onto two lines is still found.
      const source = term.replace(/[\\^$.*+?()[\]{}|]/g, '\\$&').replace(/\s+/g, '\\s+');
      collectRegex(text, new RegExp(source, caseSensitive ? 'gu' : 'giu'), 'custom', raw);
    }
  }
  return raw;
}

const PRIORITY = { secret: 6, custom: 5, card: 4, ssn: 3, email: 2, ip: 1, phone: 0 };

/** Sort matches and join any that overlap, so no part of any match is left uncovered. */
export function mergeMatches(matches) {
  if (!matches.length) return [];
  const sorted = [...matches].sort((a, b) =>
    a.start - b.start ||
    (b.end - b.start) - (a.end - a.start) ||
    (PRIORITY[b.category] ?? 0) - (PRIORITY[a.category] ?? 0),
  );
  const out = [];
  for (const m of sorted) {
    const prev = out[out.length - 1];
    if (!prev || m.start >= prev.end) {
      out.push({ ...m });
      continue;
    }
    if ((PRIORITY[m.category] ?? 0) > (PRIORITY[prev.category] ?? 0)) prev.category = m.category;
    if (m.end > prev.end) {
      prev.value += m.value.slice(prev.end - m.start);
      prev.end = m.end;
    }
  }
  for (const m of out) m.id = `${m.start}:${m.end}:${m.category}`;
  return out;
}

/** Produce a compact masked preview of a matched value for the review list. */
export function maskPreview(value) {
  const clean = String(value).replace(/\s+/g, ' ').trim();
  if (clean.length <= 4) return '****';
  if (clean.length <= 10) return `${clean.slice(0, 1)}***${clean.slice(-1)}`;
  return `${clean.slice(0, 3)}***${clean.slice(-3)}`;
}

/** Fixed-width replacements so output never leaks the original secret length. */
export function replacementFor(category, style = 'redacted') {
  if (style === 'blocks') return '\u2588'.repeat(8);
  if (style === 'label') return `[${TAG_BY_ID[category] || 'REDACTED'}]`;
  return '[REDACTED]';
}

/** Permanently replace all non-excluded matches in text. */
export function redactText(text, matches, { style = 'redacted', excluded = new Set() } = {}) {
  const active = mergeMatches(matches).filter(m => !excluded.has(m.id));
  if (!active.length) return { text, count: 0, active };
  let out = '';
  let cursor = 0;
  for (const m of active) {
    out += text.slice(cursor, m.start);
    out += replacementFor(m.category, style);
    cursor = m.end;
  }
  out += text.slice(cursor);
  return { text: out, count: active.length, active };
}

/** Check whether bytes look like valid UTF-8 plain text (not a binary file). */
export function decodeTextBytes(bytes) {
  if (!bytes) return null;
  if (bytes.length === 0) return '';
  const sample = Math.min(bytes.length, 65536);
  let ctrl = 0;
  for (let i = 0; i < sample; i++) {
    const b = bytes[i];
    if (b === 0) return null;
    if (b < 0x20 && b !== 0x09 && b !== 0x0a && b !== 0x0d && b !== 0x0c) ctrl++;
  }
  if (ctrl / sample > 0.05) return null;
  try {
    return new TextDecoder('utf-8', { fatal: true }).decode(bytes);
  } catch {
    return null;
  }
}
