/**
 * SPF, DMARC, and DKIM helpers for /api/scan, the one place that judges a domain's email security.
 */

import { dohLookup, txtValue } from './doh.js';

export function analyzeSPF(spf) {
  if (!spf) return { present: false, strong: false, detail: 'Missing' };
  const isPermissive = spf.includes('+all');
  const isNeutral = spf.includes('?all');
  const isSoftfail = spf.includes('~all');
  const isFail = spf.includes('-all');

  let detail = 'Present';
  if (isPermissive) detail = 'Permissive (+all)';
  else if (isNeutral) detail = 'Neutral (?all)';
  else if (isSoftfail) detail = 'Softfail (~all)';
  else if (isFail) detail = 'Hardfail (-all)';

  return {
    present: true,
    strong: isFail || isSoftfail,
    detail,
  };
}

/**
 * Parse all DMARC tags from a DMARC TXT record string.
 * All values treated as untrusted text — never executed or fetched.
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

export function analyzeDMARC(dmarc) {
  if (!dmarc) return { present: false, strong: false, policy: 'none (missing)', detail: 'Missing' };
  const { policy } = parseDMARC(dmarc);
  const strong = policy === 'reject' || policy === 'quarantine';
  return {
    present: true,
    strong,
    policy,
    detail: `Policy: ${policy}`,
  };
}

export function getSpoofingVerdict(spf, dmarc) {
  const s = analyzeSPF(spf);
  const d = analyzeDMARC(dmarc);
  const isSpoofable = !d.strong || (s.present && s.detail.includes('+all'));
  return { isSpoofable, spf: s, dmarc: d };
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
 * Selector names are hardcoded constants — no user input involved.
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
      const record = records.map(r => txtValue(r.data)).find(t => t.includes('v=DKIM1'));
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
