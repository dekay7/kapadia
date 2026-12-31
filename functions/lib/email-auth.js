/**
 * SPF, DMARC, and DKIM helpers for /api/scan, the one place that judges a domain's email security.
 */

import { dohLookup, txtValue } from './doh.js';

const spfTerms = spf => spf.trim().split(/\s+/).slice(1);
const spfAll = spf => spfTerms(spf).map(t => t.match(/^([+?~-]?)all$/i)).find(Boolean);

export function analyzeSPF(spf) {
  if (!spf) return { present: false, strong: false, detail: 'Missing' };
  // Only a term of its own counts: "-all" can also be part of a domain name. A bare "all" means "+all".
  const all = spfAll(spf);
  const detail = {
    '+': 'Permissive (+all)', '': 'Permissive (+all)', '?': 'Neutral (?all)', '~': 'Softfail (~all)', '-': 'Hardfail (-all)',
  }[all?.[1]] ?? 'Present';
  return { present: true, strong: all?.[1] === '-' || all?.[1] === '~', detail };
}

/**
 * The record that decides: "v=spf1 redirect=other.example" hands the decision to another domain.
 * Returns { record } or { failed: true } when a lookup on the way did not work.
 */
export async function followSPF(spf) {
  let record = spf;
  for (let hop = 0; hop < 3; hop++) {
    const target = record && !spfAll(record) && spfTerms(record).map(t => t.match(/^redirect=([^%]+)$/i)?.[1]).find(Boolean);
    if (!target) return { record };
    const { ok, records } = await dohLookup(target, 'TXT');
    if (!ok) return { failed: true };
    record = records.map(r => txtValue(r.data)).find(isSPF) ?? null;
    if (!record) return { failed: true };
  }
  return { record };
}

export const isSPF = txt => /^v=spf1(\s|$)/i.test(txt);
export const isDMARC = txt => /^v=dmarc1(\s|;|$)/i.test(txt);

/**
 * Parse all DMARC tags from a DMARC TXT record string.
 * All values treated as untrusted text, never executed or fetched.
 */
export function parseDMARC(record) {
  if (!record) return null;

  const tag = name => {
    const m = record.match(new RegExp(`(?:^|;)\\s*${name}\\s*=([^;]+)`, 'i'));
    return m ? m[1].trim() : null;
  };

  const policy = (tag('p') || 'none').toLowerCase();
  const sp = tag('sp');
  const pct = parseInt(tag('pct') || '100', 10);
  const aspf = (tag('aspf') || 'r').toLowerCase();
  const adkim = (tag('adkim') || 'r').toLowerCase();
  const ri = parseInt(tag('ri') || '86400', 10);
  const fo = tag('fo') || '0';

  const parseUris = raw => (raw ? raw.split(',').map(u => u.trim()) : []);
  const rua = parseUris(tag('rua'));
  const ruf = parseUris(tag('ruf'));

  return {
    policy,
    subdomainPolicy: sp ? sp.toLowerCase() : null,
    pct: Number.isNaN(pct) ? 100 : Math.min(100, Math.max(0, pct)),
    aspf,
    adkim,
    ri: Number.isNaN(ri) ? 86400 : ri,
    fo,
    rua,
    ruf,
  };
}

/** inherited: the record was found on the parent domain, so its subdomain policy is the one that counts. */
export function analyzeDMARC(dmarc, inherited = false) {
  if (!dmarc) return { present: false, strong: false, policy: 'none (missing)', detail: 'Missing' };
  const parsed = parseDMARC(dmarc);
  const policy = (inherited && parsed.subdomainPolicy) || parsed.policy;
  // Under pct=, mail left out of "reject" is still quarantined, but mail left out of "quarantine" gets through.
  const strong = policy === 'reject' || (policy === 'quarantine' && parsed.pct === 100);
  return {
    present: true,
    strong,
    policy,
    detail: `Policy: ${policy}`,
  };
}

/** spf and dmarc as analyzeSPF and analyzeDMARC return them. */
export function isSpoofable(spf, dmarc) {
  return !dmarc.strong || spf.detail.includes('+all');
}

/**
 * Count SPF mechanisms that consume a DNS lookup (RFC 7208 §4.6.4).
 * Top-level only (does not recursively follow includes).
 */
export function countSPFLookups(spf) {
  if (!spf) return { count: 0, warning: null };
  const count = spf.split(/\s+/)
    .filter(term => /^[+?~-]?(include:|exists:|redirect=|(a|mx|ptr)([:/]|$))/i.test(term))
    .length;
  const warning = count > 10 ? 'exceeded' : count >= 8 ? 'approaching' : null;
  return { count, warning };
}

/**
 * Probe common DKIM selectors for a domain.
 * Selector names are hardcoded constants, so no user input involved.
 * atob() is wrapped in try/catch to handle malformed base64 in p= values.
 */
export async function probeDKIM(domain) {
  const SELECTORS = [
    'default', 'google', 'k1', 'selector1', 'selector2',
    'mail', 'dkim', 'mandrill', 'mailjet', 'pm', 'sendgrid', 'sparkpost',
  ];

  const results = await Promise.allSettled(
    SELECTORS.map(async (selector) => {
      const { ok, records } = await dohLookup(`${selector}._domainkey.${domain}`, 'TXT');
      if (!ok) return { selector, found: false, failed: true };
      const record = records.map(r => txtValue(r.data)).find(t => /(?:^|;)\s*(?:v\s*=\s*DKIM1|p\s*=)/i.test(t)); // v= is optional
      if (!record) return { selector, found: false };

      // Extract key length from p= value using SubtleCrypto to get the true modulus size,
      // bypassing the ~38-byte ASN.1 DER overhead that raw byte-counting includes.
      let keyBits = null;
      const pMatch = record.match(/(?:^|;)\s*p\s*=([A-Za-z0-9+/=\s]+)/i);
      if (pMatch) {
        const b64 = pMatch[1].replace(/\s/g, '');
        try {
          const keyData = Uint8Array.from(atob(b64), c => c.charCodeAt(0));
          const cryptoKey = await crypto.subtle.importKey(
            'spki',
            keyData,
            { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' },
            true,
            ['verify'],
          );
          keyBits = cryptoKey.algorithm.modulusLength ?? null;
        } catch {}
      }

      // An empty p= means the key was revoked (RFC 6376).
      const revoked = /(?:^|;)\s*p\s*=\s*(;|$)/i.test(record);
      return { selector, found: true, keyBits, ...(revoked ? { revoked } : {}) };
    })
  );

  const found = [];
  let failedCount = 0;
  results.forEach((r) => {
    if (r.status !== 'fulfilled' || r.value.failed) failedCount++;
    else if (r.value.found) found.push(r.value);
  });

  return { found, checkedCount: SELECTORS.length, failedCount };
}
