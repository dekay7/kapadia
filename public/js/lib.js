// Shared helpers for tool pages. Everything is built with textContent, never innerHTML.

export const $ = id => document.getElementById(id);

/** el('p', 'dim', 'text', childNode, ...) — null and undefined children are skipped. */
export function el(tag, cls, ...kids) {
  const node = document.createElement(tag);
  if (cls) node.className = cls;
  node.append(...kids.filter(k => k !== null && k !== undefined).map(k => (k instanceof Node ? k : String(k))));
  return node;
}

/** Inverted ANSI-style badge: tag('PASS', 'ok'). */
export const tag = (text, cls = '') => el('span', `tag ${cls}`.trim(), text);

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
