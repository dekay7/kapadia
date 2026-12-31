// Writes an incoming file to the browser's private storage. Runs in a worker because Safari
// only offers fast file access there. Requests are handled one at a time, in order.

const DIR = 'drop';
let name = '';
let file = null;
let offset = 0;

const folder = async () => (await navigator.storage.getDirectory()).getDirectoryHandle(DIR, { create: true });

const ops = new Map(Object.entries({
  async open(data) {
    name = data.name;
    file = await (await (await folder()).getFileHandle(name, { create: true })).createSyncAccessHandle();
    await file.truncate(data.size);
  },
  write(data) {
    let bytes = new Uint8Array(data);
    while (bytes.length) {
      const wrote = file.write(bytes, { at: offset });
      if (!(wrote > 0)) throw new DOMException('storage is full', 'QuotaExceededError');
      offset += wrote;
      bytes = bytes.subarray(wrote);
    }
  },
  /** Close the file and note what it is, so a page that reloads can still offer it. */
  async finish(info) {
    await file.flush();
    await file.close();
    file = null;
    const note = await (await (await folder()).getFileHandle(`${name}.json`, { create: true })).createSyncAccessHandle();
    note.write(new TextEncoder().encode(JSON.stringify(info)), { at: 0 });
    await note.flush();
    await note.close();
  },
  async discard() {
    try { await file?.close(); } catch { /* already closed */ }
    file = null;
    for (const entry of name ? [name, `${name}.json`] : []) {
      try { await (await folder()).removeEntry(entry); } catch { /* not there */ }
    }
  },
}));

let tail = Promise.resolve();
addEventListener('message', ({ data: { id, op, data } }) => {
  const run = ops.get(op);
  if (typeof run !== 'function') return;
  tail = tail.then(() => run(data)).then(
    () => postMessage({ id }),
    err => postMessage({ id, error: { name: err.name, message: err.message } }),
  );
});
