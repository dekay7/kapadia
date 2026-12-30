// Shared helpers for tool pages. Everything is built with textContent, never innerHTML.

export const $ = id => document.getElementById(id);

/** el('p', 'dim', 'text', childNode, ...) - null and undefined children are skipped. */
export function el(tag, cls, ...kids) {
  const node = document.createElement(tag);
  if (cls) node.className = cls;
  node.append(...kids.filter(k => k !== null && k !== undefined).map(k => (k instanceof Node ? k : String(k))));
  return node;
}

const SVG_NS = 'http://www.w3.org/2000/svg';
const EYE_SHOW = [
  ['path', { d: 'M2 12s3.5-6 10-6 10 6 10 6-3.5 6-10 6-10-6-10-6Z' }],
  ['circle', { cx: '12', cy: '12', r: '3' }],
];
const EYE_HIDE = [
  ['path', { d: 'M9.88 9.88a3 3 0 1 0 4.24 4.24' }],
  ['path', { d: 'M10.73 5.08A10.43 10.43 0 0 1 12 5c7 0 10 7 10 7a13.16 13.16 0 0 1-1.67 2.68' }],
  ['path', { d: 'M6.61 6.61A13.53 13.53 0 0 0 2 12s3 7 10 7a9.74 9.74 0 0 0 5.39-1.61' }],
  ['line', { x1: '2', y1: '2', x2: '22', y2: '22' }],
];

function svgIcon(cls, shapes) {
  const svg = document.createElementNS(SVG_NS, 'svg');
  svg.setAttribute('viewBox', '0 0 24 24');
  svg.setAttribute('aria-hidden', 'true');
  svg.setAttribute('class', cls);
  for (const [name, attrs] of shapes) {
    const node = document.createElementNS(SVG_NS, name);
    for (const [k, v] of Object.entries(attrs)) node.setAttribute(k, v);
    svg.append(node);
  }
  return svg;
}

/** Set the revealed state of any [data-reveal] button and its controlled target. */
export function setRevealed(btn, shown) {
  const target = btn.dataset.revealTarget
    ? document.getElementById(btn.dataset.revealTarget)
    : btn.closest('[data-revealed]') || btn;
  if (!target) return;
  const next = Boolean(shown);
  target.dataset.revealed = String(next);
  btn.setAttribute('aria-pressed', String(next));
  const label = btn.dataset.revealLabel || 'value';
  btn.setAttribute('aria-label', next ? `hide ${label}` : `show ${label}`);
  target.dispatchEvent(new CustomEvent('kapadia:reveal', { detail: { revealed: next } }));
}

/** Sensitive value hidden by default with an inline eye-icon toggle button. */
export function secret(value, label, { revealed = false, onToggle } = {}) {
  if (value === null || value === undefined || value === '') return null;
  const wrap = el('span', 'reveal');
  wrap.dataset.revealed = String(Boolean(revealed));
  const mask = el('span', 'secret-mask reveal-mask', '••••••••');
  mask.setAttribute('aria-hidden', 'true');
  const val = el('span', 'secret-val', value);
  const btn = el('button', 'reveal-btn');
  btn.type = 'button';
  btn.dataset.reveal = '';
  btn.dataset.revealLabel = label;
  btn.setAttribute('aria-pressed', String(Boolean(revealed)));
  btn.setAttribute('aria-label', revealed ? `hide ${label}` : `show ${label}`);
  btn.append(svgIcon('icon-show', EYE_SHOW), svgIcon('icon-hide', EYE_HIDE));
  if (onToggle) wrap.addEventListener('kapadia:reveal', e => onToggle(e.detail.revealed));
  wrap.append(mask, val, btn);
  return wrap;
}

/** Inverted ANSI-style badge: tag('PASS', 'ok'). */
export const tag = (text, cls = '') => el('span', `tag ${cls}`.trim(), text);

/** Compact one-click copy button wired by shell.js's global [data-copy] handler. */
export function copyBtn(value, label = 'copy') {
  const btn = el('button', 'copy-btn inline-copy', label);
  btn.type = 'button';
  btn.dataset.copy = String(value ?? '');
  return btn;
}

/** A value paired with a compact copy button for easy one-click copying. */
export function copyValue(value, cls = '') {
  if (value === null || value === undefined || value === '') return null;
  const text = String(value);
  return el('div', 'copy-row', el('span', `copy-val ${cls}`.trim(), text), copyBtn(text));
}

/** Prominent scannable verdict banner for inspection/security tools. */
export function verdictCard({ badge, tone = '', grade, headline, detail, meta } = {}) {
  const card = el('div', `verdict-card ${tone ? `tone-${tone}` : ''}`.trim());
  const content = el('div', 'verdict-content',
    el('div', 'verdict-head',
      badge ? tag(badge, tone) : null,
      el('span', `verdict-title ${tone}`.trim(), headline),
    ),
    detail ? el('p', 'verdict-detail', detail) : null,
    meta ? el('p', 'verdict-meta', meta) : null,
  );
  if (grade) {
    card.classList.add('has-grade');
    card.append(el('div', `grade-tile ${tone}`.trim(), grade), content);
  } else {
    card.append(content);
  }
  return card;
}

/** Responsive grid of scannable metric cards. Supports optional native <progress> and copy button. */
export function metricGrid(items) {
  const grid = el('div', 'metric-grid');
  for (const item of items) {
    if (!item) continue;
    const tone = item.tone || '';
    const card = el('div', `metric-card ${tone ? `tone-${tone}` : ''}`.trim());
    const top = el('div', 'metric-top',
      el('span', 'metric-label', item.label),
      item.badge ? tag(item.badge, tone) : null,
      item.copy ? copyBtn(item.copy) : null,
    );
    const val = el('div', `metric-value ${tone}`.trim(), item.value ?? '...');
    card.append(top, val);
    if (item.sub) card.append(el('div', 'metric-sub', item.sub));
    if (typeof item.progress === 'number') {
      const pct = Math.max(0, Math.min(100, Math.round(item.progress * 100)));
      const p = document.createElement('progress');
      p.className = `meter ${item.meterClass || ''}`.trim();
      p.max = 100;
      p.value = pct;
      p.setAttribute('aria-label', `${item.label} progress`);
      card.append(p);
    }
    grid.append(card);
  }
  return grid;
}

/** Numbered step cards for flows, redirect trails, and step-by-step explanations. */
export function stepList(items) {
  return el('ol', 'step-list', ...items.filter(Boolean).map((item, i) =>
    el('li', 'step-item',
      el('span', 'step-num', String(i + 1)),
      el('div', 'step-body', ...(Array.isArray(item) ? item : [item])),
    ),
  ));
}

/** Label/value rows. rows: [label, value] or [label, value, className]. Empty values are skipped. */
export function kv(rows) {
  const dl = el('dl', 'kv');
  for (const row of rows) {
    if (!row) continue;
    const [label, value, cls] = row;
    if (value === null || value === undefined || value === '') continue;
    dl.append(el('dt', '', label), el('dd', cls, value));
  }
  return dl;
}

/** A labelled section: "# network" followed by content. */
export function sec(title, ...kids) {
  return el('section', 'sec', el('h2', '', title), ...kids);
}

/** Findings list. items: { level, text, detail? }. level: critical | high | medium | low | info | ok */
export function findings(items) {
  return el('ul', 'findings', ...items.map(({ level, text, detail }) =>
    el('li', '', el('span', level, level), el('div', '', text, detail ? el('div', 'dim', detail) : null))));
}

/** External link. Only http(s) URLs become links, anything else stays text. */
export function link(url, text = url) {
  if (!/^https?:\/\//i.test(url)) return el('span', '', text);
  const a = el('a', '', text);
  a.href = url;
  a.target = '_blank';
  a.rel = 'noopener noreferrer';
  return a;
}

/** "related tools" section. links: [tool, label, input?]. The input is handed over in the fragment. */
export function related(...links) {
  return sec('related tools', el('ul', 'dim', ...links.filter(Boolean).map(([tool, label, input]) => {
    const a = el('a', '', tool);
    a.href = `/${tool}/${input ? `#${encodeURIComponent(input)}` : ''}`;
    return el('li', '', a, `: ${label}`);
  })));
}

/** GET a JSON endpoint. Throws an Error with a message fit for the user. */
export async function api(path, params = {}, timeout = 45000) {
  let res;
  try {
    res = await fetch(`${path}?${new URLSearchParams(params)}`, { signal: AbortSignal.timeout(timeout) });
  } catch (err) {
    throw new Error(err.name === 'TimeoutError' ? 'timed out. try again' : 'could not reach the server');
  }
  const body = await res.json().catch(() => null);
  if (!res.ok || !body) throw new Error(body?.error || `server returned ${res.status}`);
  return body;
}

/**
 * Wire a form to #status and #out.
 * work() returns nodes to show, or throws an Error whose message is shown.
 */
export function onRun(form, work) {
  const status = $('status');
  const out = $('out');
  let newest = 0;
  let running = false;

  addEventListener('kapadia:cancel', e => {
    if (!running) return;
    e.preventDefault();
    newest++;
    running = false;
    status.className = 'dim';
    status.textContent = 'stopped';
  });
  addEventListener('kapadia:clear', () => {
    if (running) return;
    out.replaceChildren();
    status.textContent = '';
  });

  form.addEventListener('submit', async e => {
    e.preventDefault();
    const mine = ++newest; // a later run replaces this one
    running = true;
    status.className = 'dim';
    status.textContent = 'running...';
    out.replaceChildren();
    try {
      const nodes = [await work()].flat().filter(Boolean);
      if (mine !== newest) return;
      running = false;
      out.replaceChildren(...nodes);
      status.className = 'sr-only';
      status.textContent = 'results ready';
    } catch (err) {
      if (mine !== newest) return;
      running = false;
      status.className = 'err';
      status.textContent = `error: ${err.message}`;
    }
  });
}

/** Input passed from the prompt: "dns example.com" opens /tools/dns/#example.com */
export function onArg(use) {
  const read = () => {
    if (location.hash.length < 2) return;
    let arg = location.hash.slice(1);
    try { arg = decodeURIComponent(arg); } catch { /* use it as typed */ }
    use(arg);
  };
  addEventListener('hashchange', read);
  read();
}

/** File drop + picker on <label class="drop"><input type="file"></label>. */
export function onFiles(drop, use) {
  const input = drop.querySelector('input');
  input.addEventListener('change', () => { if (input.files.length) use([...input.files]); input.value = ''; });
  for (const type of ['dragenter', 'dragover', 'dragleave', 'drop']) {
    drop.addEventListener(type, e => {
      e.preventDefault();
      drop.classList.toggle('over', type === 'dragenter' || type === 'dragover');
      if (type === 'drop' && e.dataTransfer.files.length) use([...e.dataTransfer.files]);
    });
  }
}
