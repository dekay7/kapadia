/**
 * Shared SPF and DMARC analysis helpers used by /api/scan and /api/osint.
 */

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
