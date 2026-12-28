import { $, el, findings, onArg, onRun, sec, tag } from '../lib.js';
import { analyzeCommand } from './quarantine-core.js';

const EXAMPLE = 'curl -fsSL https://example.com/install.sh | sh';
const count = (n, word) => `${n} ${word}${n === 1 ? '' : 's'}`;

/** The copyable report. Built only from the analyzer's fixed strings, never from the command. */
export function report(result) {
  const lines = result.findings.map(f => `${f.ruleId} | ${f.severity} | ${f.title}`);
  return [
    'command quarantine report',
    ...(lines.length ? lines : ['nothing found. this is not a safety verdict.']),
    '',
    'limitations:',
    ...result.limitations,
  ].join('\n');
}

const STAGE_LABELS = {
  network: 'downloads from internet',
  interpreter: 'runs code',
  privilege: 'asks for admin access',
  transform: 'decodes or unpacks',
  write: 'writes to file',
  read: 'reads file',
  execute: 'runs program',
};

function view(input, result) {
  const { highestSeverity, findingCount, stageCount } = result.summary;
  const sevLabel = { critical: 'RISK', high: 'RISK', medium: 'WARN', low: 'WARN' }[highestSeverity] || 'INFO';
  const summary = findingCount
    ? el('p', '', tag(sevLabel, highestSeverity), ' highest risk: ', el('span', `big ${highestSeverity}`, highestSeverity),
      `. ${count(findingCount, 'warning')} across ${count(stageCount, 'step')}. no tool can guarantee a command is safe.`)
    : el('p', '', tag('INFO'), ' no warnings found. this does not guarantee the command is safe.');

  const stages = result.stages.map(s => el('li', '', el('span', 'dim', STAGE_LABELS[s.kind] || s.kind), ': ', s.label));

  const items = result.findings.map(f => {
    const { start, end } = f.evidence[0];
    return {
      level: f.severity,
      text: `${f.ruleId} ${f.title.toLowerCase()}`,
      detail: el('div', '',
        el('div', '', f.explanation),
        el('pre', 'fg', input.slice(start, Math.min(end, start + 180))),
        ...f.guidance.map(line => el('div', '', line)),
        el('div', '', `confidence: ${f.confidence}`)),
    };
  });

  const copy = el('button', '', 'copy report');
  copy.type = 'button';
  copy.addEventListener('click', async () => {
    let failed = false;
    try { await navigator.clipboard.writeText(report(result)); } catch { failed = true; }
    $('status').className = failed ? 'err' : 'dim';
    $('status').textContent = failed ? 'error: could not copy to the clipboard' : 'report copied';
  });

  return [
    summary,
    result.truncated ? el('p', 'warn', 'the command is over the limit. only the first part was checked.') : null,
    // .man gives the list numbers room inside the page.
    stages.length ? sec('what this command does (step by step)', el('div', 'man', el('ol', '', ...stages))) : null,
    items.length ? sec('warnings', findings(items)) : null,
    el('details', '', el('summary', '', 'what this tool cannot check'), ...result.limitations.map(line => el('p', 'dim', line))),
    copy,
  ];
}

if (typeof document !== 'undefined') {
  const form = $('form');
  const input = $('command');
  const clear = () => { $('out').replaceChildren(); $('status').textContent = ''; };

  onRun(form, () => {
    if (!input.value.trim()) throw new Error('enter a command first');
    return view(input.value, analyzeCommand(input.value));
  });
  // Old results must not sit next to a changed command.
  input.addEventListener('input', clear);
  form.addEventListener('reset', clear);
  $('example').addEventListener('click', () => { input.value = EXAMPLE; clear(); });
  onArg(arg => { input.value = arg; form.requestSubmit(); });
}
