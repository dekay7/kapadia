// Where a received file goes. Small files stay in memory. Larger ones are written to disk as they
// arrive: straight to a place the user picks, or to the browser's private storage until saved.
// Every store has write(bytes), finish(info) and discard(). finish() gives a Blob to save, or null
// when the file is already where the user wanted it.

import { KEEP_UNSAVED_MS, MEMORY_LIMIT, needsShareSheet, SMALL_FILE } from './proto.js';

const DIR = 'drop'; // also in store-worker.js
const TYPE = 'application/octet-stream'; // never let the browser open a received file as a page
const lockName = file => `kapadia-drop:${file}`;

async function hasPrivateStorage(scope) {
  if (!scope.Worker || !scope.navigator?.locks || !scope.navigator.storage?.getDirectory) return false;
  try {
    await scope.navigator.storage.getDirectory(); // private windows can have the function but refuse
    return true;
  } catch {
    return false;
  }
}

/** 'memory', 'picker', 'private', or null when this browser has nowhere to put a file this large. */
export async function chooseStore(size, scope = globalThis) {
  if (size <= SMALL_FILE) return 'memory';
  // The share sheet copies the whole file into memory, so a larger file would arrive but never save.
  if (size > MEMORY_LIMIT && needsShareSheet(scope.navigator)) return null;
  if (typeof scope.showSaveFilePicker === 'function') return size <= MEMORY_LIMIT ? 'memory' : 'picker';
  if (await hasPrivateStorage(scope)) return 'private';
  return size <= MEMORY_LIMIT ? 'memory' : null;
}

export function memoryStore() {
  let blocks = [];
  return {
    async write(bytes) { blocks.push(bytes); },
    async finish() {
      const blob = new Blob(blocks, { type: TYPE });
      blocks = [];
      return blob;
    },
    async discard() { blocks = []; },
  };
}

/** Must be called directly from a click. Nothing appears under the chosen name until finish(). */
export async function pickerStore(name) {
  const handle = await globalThis.showSaveFilePicker({ suggestedName: name });
  const discardEmpty = async () => {
    // Picking a place creates an empty file there. Never remove one that has contents.
    try { if ((await handle.getFile()).size === 0) await handle.remove(); } catch { /* best effort */ }
  };
  let out;
  try {
    out = await handle.createWritable();
  } catch (err) {
    await discardEmpty();
    throw err;
  }
  return {
    name: handle.name,
    write: bytes => out.write(bytes),
    async finish() { await out.close(); return null; },
    async discard() {
      try { await out.abort(); } catch { /* already closed */ }
      await discardEmpty();
    },
  };
}

/** Hold a named lock until release() is called or the page goes away, so other tabs leave the file alone. */
function holdLock(name, options = {}) {
  return new Promise((resolve, reject) => {
    navigator.locks.request(name, options, () => new Promise(release => resolve(release))).catch(reject);
  });
}

export async function privateStore(size) {
  const file = `${crypto.randomUUID()}.part`;
  const release = await holdLock(lockName(file));
  const worker = new Worker(new URL('./store-worker.js', import.meta.url));
  const waiting = new Map();
  let lastId = 0;
  let broken = null;
  worker.addEventListener('message', ({ data: { id, error } }) => {
    const job = waiting.get(id);
    waiting.delete(id);
    if (error) job?.reject(new DOMException(error.message, error.name));
    else job?.resolve();
  });
  worker.addEventListener('error', () => {
    broken = new Error('could not use browser storage');
    for (const job of waiting.values()) job.reject(broken);
    waiting.clear();
  });
  const ask = (op, data, transfer = []) => new Promise((resolve, reject) => {
    if (broken) { reject(broken); return; }
    waiting.set(++lastId, { resolve, reject });
    worker.postMessage({ id: lastId, op, data }, transfer);
  });

  let discarding = null;
  const store = {
    write: bytes => ask('write', bytes.buffer, [bytes.buffer]),
    async finish(info) {
      await ask('finish', { ...info, size, at: Date.now() });
      const dir = await (await navigator.storage.getDirectory()).getDirectoryHandle(DIR);
      const saved = await (await dir.getFileHandle(file)).getFile();
      return saved.slice(0, saved.size, TYPE);
    },
    discard() {
      discarding ??= ask('discard').catch(() => {}).then(() => { worker.terminate(); release(); });
      return discarding;
    },
  };
  try {
    // Reserves the full size, so a browser that will not allow it says so before anything is sent.
    await ask('open', { name: file, size });
  } catch {
    await store.discard();
    throw new Error('this browser does not allow that much storage'); // each browser words this differently
  }
  return store;
}

/**
 * Clean up after a closed, reloaded or crashed page. Unfinished files are deleted. A file that had
 * arrived in full within the last hour is returned, so it can still be saved. A file another tab
 * still uses is locked, so it is left alone.
 */
export async function recoverPrivateFile() {
  if (!(await hasPrivateStorage(globalThis))) return null;
  let found = null;
  try {
    const dir = await (await navigator.storage.getDirectory()).getDirectoryHandle(DIR);
    const names = [];
    for await (const name of dir.keys()) if (name.endsWith('.part')) names.push(name);
    const remove = async name => { for (const entry of [name, `${name}.json`]) await dir.removeEntry(entry).catch(() => {}); };
    await Promise.all(names.map(async name => {
      let release;
      try {
        // After a reload the old page can hold its lock for a moment longer.
        release = await holdLock(lockName(name), { signal: AbortSignal.timeout(3000) });
      } catch { return; }
      const [file, info] = await Promise.all([
        dir.getFileHandle(name).then(h => h.getFile()),
        dir.getFileHandle(`${name}.json`).then(h => h.getFile()).then(f => f.text()).then(JSON.parse),
      ]).catch(() => []);
      const age = Date.now() - info?.at;
      if (!found && file && info?.size === file.size && age >= 0 && age < KEEP_UNSAVED_MS) {
        found = {
          info,
          blob: file.slice(0, file.size, TYPE),
          release,
          async discard() { await remove(name); release(); },
        };
        return;
      }
      await remove(name);
      release();
    }));
  } catch { /* nothing was ever stored */ }
  return found;
}
