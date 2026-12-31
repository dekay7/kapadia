// Writes an incoming file to the browser's private storage. Runs in a worker because Safari
// only offers fast file access there. Requests are handled one at a time, in order.

const DIR = 'drop';
let name = '';
let file = null;
let offset = 0;

const folder = async () => (await navigator.storage.getDirectory()).getDirectoryHandle(DIR, { create: true });

const ops = {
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
  async finish() {
    await file.flush();
    await file.close();
    file = null;
  },
  async discard() {
    try { await file?.close(); } catch { /* already closed */ }
    file = null;
    if (name) await (await folder()).removeEntry(name);
  },
};

let tail = Promise.resolve();
addEventListener('message', ({ data: { id, op, data } }) => {
  tail = tail.then(() => ops[op](data)).then(
    () => postMessage({ id }),
    err => postMessage({ id, error: { name: err.name, message: err.message } }),
  );
});
