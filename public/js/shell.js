// Homepage terminal hero + site-wide copy buttons and tool shortcuts. Links still work without it.
import { tools, pages, manuals } from './commands.js';
import { setRevealed } from './lib.js';

const dirs = [...pages, 'docs'];
const builtins = ['docs', 'man', 'ls', 'cd', ...pages, 'help', 'clear'];
const HELP_COMMANDS = [
  ['<tool> [input]', 'open a tool, e.g. dns example.com'],
  ['man <tool>', 'read its docs (or docs <tool>)'],
  ['api', 'json api cheatsheet'],
  ['about', 'about this site and me'],
  ['ls, cd', 'go back to kapadia.org'],
  ['privacy', 'what this site does with your data'],
  ['clear', 'clear this output'],
];
const HELP_SHORTCUTS = [
  ['esc / ctrl+c', 'stop running test or clear prompt'],
  ['ctrl+l', 'clear output'],
  ['ctrl+a / ctrl+e', 'start / end of prompt line'],
  ['ctrl+u', 'clear prompt before cursor'],
  ['/', 'focus prompt on home page'],
  ['ctrl+enter', 'run current tool form'],
];
const usage = [
  ...HELP_COMMANDS.map(([k, v]) => `${k.padEnd(17)}${v}`),
  '',
  'shortcuts:',
  ...HELP_SHORTCUTS.map(([k, v]) => `${k.padEnd(17)}${v}`),
];

/** Every full line that could follow what has been typed. */
export function complete(line) {
  const text = line.replace(/^\s+/, '').toLowerCase();
  if (!text) return [];
  const all = [
    ...tools, ...builtins,
    ...manuals.map(name => `man ${name}`),
    ...manuals.map(name => `docs ${name}`),
    ...[...tools, ...dirs].map(name => `cd ${name}`),
    ...(text.startsWith('cd docs/') ? manuals.map(name => `cd docs/${name}`) : []),
    ...(text.startsWith('cd man/') ? manuals.map(name => `cd man/${name}`) : []),
  ];
  const hits = all.filter(c => c.startsWith(text) && c !== text);
  // Offer "man", not "man dns", until the space has been typed.
  return text.includes(' ') ? hits : hits.filter(c => !c.includes(' '));
}

/** Turn a line into { go: url }, { print: lines } or { clear: true }. */
const ALIASES = { exif: 'meta', stream: 'webcam' };
// Their input can be secret, so it never goes into the address, where browser history would keep it.
const NO_ARG = ['encode', 'hash', 'jwt', 'quarantine', 'redact'];

export function parse(line) {
  const [, word = '', arg = ''] = line.trim().match(/^(\S+)\s*([\s\S]*)$/) ?? [];
  // Paths still work: cd ~/tools/dns, /tools/dns/, tools/dns
  const clean = s => {
    const c = s.toLowerCase().replace(/^~?\/+/, '').replace(/^tools\//, '').replace(/\/+$/, '');
    return Object.hasOwn(ALIASES, c) ? ALIASES[c] : c;
  };
  const name = clean(word);

  if (!word) return {};
  if (tools.includes(name)) return { go: `/${name}/${arg && !NO_ARG.includes(name) ? '#' + encodeURIComponent(arg) : ''}` };
  if (name === 'help') return { print: usage, help: true };
  if (name === 'clear') return { clear: true };
  if (pages.includes(name)) return { go: `/${name}/` };
  if (['ls', '~', '', '..', 'tools'].includes(name)) return { go: '/' };
  if (name === 'cd') {
    const to = clean(arg);
    if (['', '~', '..', 'tools'].includes(to)) return { go: '/' };
    if (tools.includes(to) || dirs.includes(to)) return { go: `/${to}/` };
    if (to === 'man') return { go: '/docs/' };
    const sub = clean(to.replace(/^(?:man|docs)\//, ''));
    if (to.startsWith('man/') || to.startsWith('docs/')) {
      if (manuals.includes(sub)) return { go: `/docs/${sub}/` };
    }
    return { print: [`cd: no such directory: ${arg}`] };
  }
  if (name === 'man' || name === 'docs') {
    const page = clean(arg);
    if (!page) return { go: '/docs/' };
    if (manuals.includes(page)) return { go: `/docs/${page}/` };
    return { print: [`man: no manual for ${arg}`] };
  }
  return { print: [`${word}: command not found. try help`] };
}

function wireSite(form) {
  const input = form?.querySelector('input') ?? null;
  const log = document.getElementById('prompt-log');

  // Global shortcuts: Esc / Ctrl+C to cancel, Ctrl+L to clear, / to focus home terminal, Ctrl+Enter to submit a tool.
  document.addEventListener('keydown', e => {
    const k = e.key.toLowerCase();
    const editing = Boolean(e.target?.closest?.('input, textarea, select, [contenteditable="true"]'));
    const hasSelection = Boolean(getSelection()?.toString());

    if (e.key === 'Escape' && e.target !== input) {
      if (!dispatchEvent(new CustomEvent('kapadia:cancel', { cancelable: true }))) e.preventDefault();
    } else if (e.ctrlKey && !e.metaKey && !e.altKey && !e.shiftKey && k === 'c' && !hasSelection) {
      const cancelled = !dispatchEvent(new CustomEvent('kapadia:cancel', { cancelable: true }));
      if (cancelled) {
        e.preventDefault();
      } else if (input && e.target === input && input.value) {
        e.preventDefault();
        form.dispatchEvent(new CustomEvent('kapadia:clear-prompt'));
      }
    } else if (e.ctrlKey && !e.metaKey && !e.altKey && !e.shiftKey && k === 'l') {
      e.preventDefault();
      if (log) log.replaceChildren();
      dispatchEvent(new CustomEvent('kapadia:clear'));
    } else if (input && e.key === '/' && !e.ctrlKey && !e.metaKey && !e.altKey && !editing) {
      e.preventDefault();
      input.focus();
      input.scrollIntoView({ block: 'nearest' });
    } else if ((e.ctrlKey || e.metaKey) && !e.altKey && e.key === 'Enter' && e.target?.form && e.target.form !== form) {
      e.preventDefault();
      e.target.form.requestSubmit();
    }
  });

  // Unified reveal/hide toggle for all [data-reveal] controls (homepage, speed, leak, webcam QR).
  document.addEventListener('click', e => {
    const btn = e.target.closest('button[data-reveal]');
    if (!btn) return;
    setRevealed(btn, btn.getAttribute('aria-pressed') !== 'true');
  });

  // One-click copy for any [data-copy] button (curl commands, manual code blocks, share links).
  document.addEventListener('click', async e => {
    const btn = e.target.closest('button[data-copy]');
    if (!btn) return;
    let ok = true;
    try { await navigator.clipboard.writeText(btn.dataset.copy); } catch { ok = false; }
    clearTimeout(btn._t);
    if (btn.classList.contains('copy-btn')) {
      btn._label ??= btn.textContent;
      btn.textContent = ok ? 'copied' : 'copy failed';
      btn._t = setTimeout(() => { btn.textContent = btn._label; }, 1500);
    } else {
      btn.setAttribute('data-copied', ok ? 'copied' : 'copy failed');
      btn._t = setTimeout(() => btn.removeAttribute('data-copied'), 1500);
    }
  });
}

function startPrompt(form) {
  const input = form.querySelector('input');
  const [typed, rest] = form.querySelectorAll('.prompt-ghost span, .prompt-ghost i');
  const menu = document.getElementById('prompt-menu');
  const log = document.getElementById('prompt-log');
  const terminal = form.closest('.terminal');
  const history = [];
  let at = 0;
  let draft = ''; // what was typed before stepping into history
  let cycle = null; // { list, i } while Tab steps through the matches

  function paint() {
    const { value, selectionStart } = input;
    const hits = cycle?.list ?? complete(value);
    // Hide the suggestion while editing mid-line or once the text overflows.
    const fits = selectionStart === value.length && input.scrollWidth <= input.clientWidth;
    typed.textContent = value;
    rest.textContent = !cycle && fits && hits[0] ? hits[0].slice(value.trimStart().length) : '';

    menu.replaceChildren(...hits.map(hit => {
      const b = document.createElement('button');
      b.type = 'button';
      b.tabIndex = -1;
      b.textContent = hit.split(' ').pop();
      if (cycle && hit === value) b.setAttribute('aria-current', 'true');
      b.addEventListener('click', () => {
        if (hit === 'man' || hit === 'docs' || hit === 'cd') { set(hit + ' '); input.focus(); } else run(hit);
      });
      return b;
    }));
    menu.querySelector('[aria-current]')?.scrollIntoView({ block: 'nearest', inline: 'nearest' });
  }

  function set(value) {
    input.value = value;
    input.setSelectionRange(value.length, value.length);
    paint();
  }

  function node(tag, cls, text) {
    const el = document.createElement(tag);
    if (cls) el.className = cls;
    if (text !== undefined) el.textContent = text;
    return el;
  }

  function helpList(rows) {
    const dl = node('dl', 'help-grid');
    for (const [cmd, desc] of rows) dl.append(node('dt', '', cmd), node('dd', '', desc));
    return dl;
  }

  function run(line) {
    if (line.trim()) history.push(line);
    at = history.length;
    draft = '';
    cycle = null;
    const { go, print: lines, clear, help } = parse(line);
    if (go) {
      set('');
      // The same address twice is not a navigation, so tell the tool to run again.
      if (go.includes('#') && new URL(go, location).href === location.href) dispatchEvent(new Event('hashchange'));
      else location.href = go;
      return;
    }
    if (clear) log.replaceChildren();
    if (help) {
      log.append(
        node('div', 'log-cmd', `$ ${line.trim()}`),
        helpList(HELP_COMMANDS),
        node('div', 'log-head', 'shortcuts:'),
        helpList(HELP_SHORTCUTS),
      );
    } else if (lines) {
      log.append(node('div', 'log-cmd', `$ ${line.trim()}`), ...lines.map(l => node('div', 'log-line', l)));
    }
    set('');
    form.scrollIntoView({ block: 'nearest' });
  }

  form.addEventListener('kapadia:clear-prompt', () => { cycle = null; set(''); });

  form.addEventListener('submit', e => {
    e.preventDefault();
    const line = input.value;
    const hits = complete(line);
    // "sub" + Enter runs subnet when nothing else matches. Handy on phones.
    run(parse(line).print && hits.length === 1 ? hits[0] : line);
  });

  input.addEventListener('input', () => { cycle = null; paint(); });
  input.addEventListener('blur', () => { rest.textContent = ''; });
  input.addEventListener('focus', paint);
  document.addEventListener('selectionchange', () => {
    if (document.activeElement === input) paint();
  });

  input.addEventListener('keydown', e => {
    const end = input.selectionStart === input.value.length;
    if (e.key === 'Tab') {
      if (!cycle) {
        const list = complete(input.value);
        if (!list.length || e.shiftKey) return; // nothing to complete: Tab moves focus as usual
        cycle = { list, i: 0 };
      } else {
        cycle.i += e.shiftKey ? -1 : 1;
        // Past either end, Tab goes back to moving focus so nobody gets stuck here.
        if (!cycle.list[cycle.i]) { cycle = null; paint(); return; }
      }
      e.preventDefault();
      set(cycle.list[cycle.i]);
    } else if ((e.key === 'ArrowRight' || e.key === 'End') && end && rest.textContent) {
      e.preventDefault();
      set(input.value + rest.textContent);
    } else if (e.key === 'ArrowUp' || e.key === 'ArrowDown') {
      e.preventDefault();
      if (at === history.length) draft = input.value;
      at = Math.min(history.length, Math.max(0, at + (e.key === 'ArrowUp' ? -1 : 1)));
      cycle = null;
      set(history[at] ?? draft);
    } else if (e.key === 'Escape') {
      if (!dispatchEvent(new CustomEvent('kapadia:cancel', { cancelable: true }))) return;
      cycle = null;
      set('');
    } else if (e.ctrlKey && !e.metaKey && !e.altKey) {
      const k = e.key.toLowerCase();
      if (k === 'a') {
        e.preventDefault();
        input.setSelectionRange(0, 0);
        paint();
      } else if (k === 'e') {
        e.preventDefault();
        input.setSelectionRange(input.value.length, input.value.length);
        paint();
      } else if (k === 'u') {
        e.preventDefault();
        cycle = null;
        input.value = input.value.slice(input.selectionEnd);
        input.setSelectionRange(0, 0);
        paint();
      }
    }
  });

  // Clicking empty space inside the terminal hero focuses the prompt.
  terminal?.addEventListener('click', e => {
    if (e.defaultPrevented || getSelection()?.toString()) return;
    if (e.target.closest('a, button, input, select, textarea, label, summary, pre, code')) return;
    input.focus({ preventScroll: true });
  });

  // Coming back with the back button can restore old text.
  addEventListener('pageshow', () => set(''));
  if (form.hasAttribute('data-focus') && !matchMedia('(pointer: coarse)').matches) input.focus({ preventScroll: true });
}

if (typeof document !== 'undefined') {
  // v1 links such as /docs/#tool-dns open the doc page directly.
  const id = location.pathname === '/docs/' ? location.hash.slice(1) : '';
  const target = id ? document.getElementById(id) : null;
  const old = target?.closest('.ls') ? target.querySelector('a') : null;
  if (old) location.replace(old.href);

  const form = document.getElementById('prompt');
  wireSite(form);
  if (form) startPrompt(form);
}
