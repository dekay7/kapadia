/**
 * Keyed threat-intelligence lookups: hashed KV cache, daily budgets, and
 * VirusTotal, which /api/scan and /api/link share.
 */

const SERVICE_UA = 'kapadia.org/1.0 (https://kapadia.org/)';
const INTEL_TIMEOUT_MS = 6000;
const INTEL_CACHE_TTL_S = 21600; // 6 hours, which protects free-tier daily API quotas

// Daily global budgets per keyed provider to protect free-tier quotas.
const INTEL_DAILY_BUDGETS = {
  virustotal: 200, // free tier: 500/day, 4/min. shared by /api/scan and /api/link
  abuseipdb: 150,  // free tier: 1,000/day
  greynoise: 6,    // free Community tier: 50/week (6/day <= 42/week)
  urlscan: 50,     // free tier: ~100/day
};
const VT_PER_MIN_BUDGET = 4;

const intelDailyMem = new Map();
const vtMinuteMem = new Map();

export function resetIntelBudgetState() {
  intelDailyMem.clear();
  vtMinuteMem.clear();
}

async function sha256Short(text) {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(String(text)));
  return Array.from(new Uint8Array(digest).slice(0, 16), b => b.toString(16).padStart(2, '0')).join('');
}

async function consumeProviderBudget(env, budgetProvider, nowMs = Date.now()) {
  const limit = INTEL_DAILY_BUDGETS[budgetProvider];
  if (!limit) return true;

  if (budgetProvider === 'virustotal') {
    const minKey = String(Math.floor(nowMs / 60000));
    const minCount = vtMinuteMem.get(minKey) || 0;
    if (minCount >= VT_PER_MIN_BUDGET) return false;
    vtMinuteMem.clear();
    vtMinuteMem.set(minKey, minCount + 1);
  }

  const day = new Date(nowMs).toISOString().slice(0, 10);
  const memKey = `${budgetProvider}:${day}`;
  let count = intelDailyMem.get(memKey) || 0;
  if (count >= limit) return false;

  const kvKey = `scan-budget:${budgetProvider}:${day}`;
  if (env?.RATE_LIMIT) {
    try {
      const stored = parseInt(await env.RATE_LIMIT.get(kvKey), 10) || 0;
      if (stored > count) count = stored;
    } catch { /* ignore KV read errors */ }
  }
  if (count >= limit) {
    intelDailyMem.set(memKey, count);
    return false;
  }

  const next = count + 1;
  if (intelDailyMem.size > 32) intelDailyMem.clear();
  intelDailyMem.set(memKey, next);

  if (env?.RATE_LIMIT) {
    try {
      await env.RATE_LIMIT.put(kvKey, String(next), { expirationTtl: 86400 });
    } catch { /* ignore KV write errors */ }
  }
  return true;
}

/** Read/write hashed JSON entries in RATE_LIMIT KV with daily provider budget caps. */
export async function cachedIntel(env, cacheNamespace, budgetProvider, keyPart, fetcher, { skipCache = false, reattachIp = null } = {}) {
  let kvKey = null;
  if (!skipCache && env?.RATE_LIMIT) {
    kvKey = `scan-cache:${cacheNamespace}:${await sha256Short(keyPart)}`;
    try {
      const hit = await env.RATE_LIMIT.get(kvKey);
      if (hit) {
        const parsed = JSON.parse(hit);
        return { ...(reattachIp ? { ip: reattachIp } : {}), ...parsed, cached: true };
      }
    } catch { /* ignore cache read errors */ }
  }

  const allowed = await consumeProviderBudget(env, budgetProvider);
  if (!allowed) {
    return { ok: false, error: 'provider quota limit reached' };
  }

  const result = await fetcher();
  if (result?.ok && kvKey && env?.RATE_LIMIT) {
    try {
      const toStore = { ...result };
      if (reattachIp) delete toStore.ip;
      await env.RATE_LIMIT.put(kvKey, JSON.stringify(toStore), { expirationTtl: INTEL_CACHE_TTL_S });
    } catch { /* ignore cache write errors */ }
  }
  return result;
}

/** Query VirusTotal v3 reputation for an IP or domain (requires VT_API_KEY). */
export async function queryVirusTotal(kind, target, apiKey, env, skipCache = false) {
  return cachedIntel(env, `vt-${kind}`, 'virustotal', target, async () => {
    try {
      const segment = kind === 'ip' ? 'ip_addresses' : 'domains';
      const res = await fetch(`https://www.virustotal.com/api/v3/${segment}/${encodeURIComponent(target)}`, {
        headers: { 'x-apikey': apiKey, Accept: 'application/json', 'User-Agent': SERVICE_UA },
        signal: AbortSignal.timeout(INTEL_TIMEOUT_MS),
      });
      if (res.status === 404) {
        return { ok: true, found: false, malicious: 0, suspicious: 0, harmless: 0, undetected: 0, total: 0 };
      }
      if (!res.ok) return { ok: false, error: `virustotal returned ${res.status}` };
      const json = await res.json();
      const stats = json?.data?.attributes?.last_analysis_stats;
      if (!stats) return { ok: false, error: 'unexpected response' };
      const malicious = Number(stats.malicious ?? 0);
      const suspicious = Number(stats.suspicious ?? 0);
      const harmless = Number(stats.harmless ?? 0);
      const undetected = Number(stats.undetected ?? 0);
      const total = malicious + suspicious + harmless + undetected;
      const guiKind = kind === 'ip' ? 'ip-address' : 'domain';
      return {
        ok: true,
        found: true,
        malicious,
        suspicious,
        harmless,
        undetected,
        total,
        reputation: json?.data?.attributes?.reputation ?? null,
        link: `https://www.virustotal.com/gui/${guiKind}/${encodeURIComponent(target)}`,
      };
    } catch (err) {
      const timedOut = err?.name === 'TimeoutError' || err?.name === 'AbortError';
      return { ok: false, timedOut, error: timedOut ? 'timed out' : 'lookup failed' };
    }
  }, { skipCache });
}

/** 'malicious' | 'flagged' | 'suspicious' | 'clean', or null when VirusTotal gave no answer. */
export function virusTotalLevel(vt) {
  if (!vt?.ok || !vt.found || !vt.total) return null;
  if (vt.malicious >= 3) return 'malicious';
  if (vt.malicious >= 1) return 'flagged';
  return vt.suspicious >= 2 ? 'suspicious' : 'clean';
}
