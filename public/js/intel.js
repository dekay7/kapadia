// Rows for VirusTotal, AbuseIPDB, GreyNoise and urlscan.io results. Used by scan, link and email.
import { el, link } from './lib.js';

/** Label/value rows for whichever threat-intelligence services answered. */
export function intelRows(intel) {
  if (!intel) return [];
  const rows = [];

  if (intel.virustotal) {
    const vt = intel.virustotal;
    if (!vt.ok) {
      rows.push(['virustotal', `could not check (${vt.error || 'lookup failed'})`, 'warn']);
    } else if (!vt.found || !vt.total) {
      rows.push(['virustotal', 'no record found', 'dim']);
    } else {
      const cls = vt.malicious >= 3 ? 'critical' : vt.malicious >= 1 ? 'high' : vt.suspicious >= 2 ? 'warn' : 'ok';
      const summaryText = `${vt.malicious} malicious, ${vt.suspicious} suspicious, ${vt.harmless} harmless (${vt.total} engines)`;
      rows.push([
        'virustotal',
        vt.link ? el('span', '', `${summaryText} `, link(vt.link, 'report')) : summaryText,
        cls,
      ]);
    }
  }

  if (intel.abuseipdb) {
    const ab = intel.abuseipdb;
    if (!ab.ok) {
      rows.push(['abuseipdb', `could not check (${ab.error || 'lookup failed'})`, 'warn']);
    } else {
      const cls = ab.confidence >= 50 ? 'high' : ab.confidence >= 20 ? 'warn' : 'ok';
      const parts = [
        `${ab.confidence}% confidence`,
        `${ab.totalReports} report${ab.totalReports === 1 ? '' : 's'}`,
        ab.isTor ? 'tor exit' : null,
        ab.isp || null,
      ].filter(Boolean);
      rows.push(['abuseipdb', parts.join(' - '), cls]);
    }
  }

  if (intel.greynoise) {
    const gn = intel.greynoise;
    if (!gn.ok) {
      rows.push(['greynoise', `could not check (${gn.error || 'lookup failed'})`, 'warn']);
    } else {
      const cls = gn.classification === 'malicious' ? 'high' : (gn.noise && gn.classification !== 'benign') ? 'warn' : 'ok';
      const label = gn.riot
        ? `benign service${gn.name ? ` (${gn.name})` : ''}`
        : gn.observed
          ? `${gn.classification}${gn.noise ? ', internet scanner' : ''}${gn.name ? ` (${gn.name})` : ''}`
          : 'not observed in internet scanning';
      rows.push([
        'greynoise',
        gn.link ? el('span', '', `${label} `, link(gn.link, 'report')) : label,
        cls,
      ]);
    }
  }

  if (intel.urlscan) {
    const us = intel.urlscan;
    if (!us.ok) {
      rows.push(['urlscan.io', `could not check (${us.error || 'lookup failed'})`, 'warn']);
    } else if (!us.found) {
      rows.push(['urlscan.io', 'no recent public scans', 'dim']);
    } else {
      const cls = us.malicious ? 'critical' : us.malicious === false ? 'ok' : 'dim';
      const text = `${us.malicious ? 'flagged malicious' : us.malicious === false ? 'clean' : 'no verdict'} (${us.total} archived scan${us.total === 1 ? '' : 's'})`;
      rows.push([
        'urlscan.io',
        us.reportUrl ? el('span', '', `${text} `, link(us.reportUrl, 'latest report')) : text,
        cls,
      ]);
    }
  }

  return rows;
}
