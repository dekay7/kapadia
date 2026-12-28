import { $, el, kv, sec, findings, link, onFiles, tag } from '../lib.js';

export const MAX_FILES = 10;
export const MAX_SIZE = 50 * 1024 * 1024;

const OPTIONS = { gps: true, xmp: true, iptc: true, icc: false, jfif: false, thumbnail: false, userComment: true };

const ascii = (bytes, from, to) => String.fromCharCode(...bytes.subarray(from, to));
const norm = key => key.toLowerCase().replace(/[^a-z]/g, '');

/** The real format, from the first bytes. null if it is not one we accept. */
export function detectType(b) {
  if (b[0] === 0xff && b[1] === 0xd8 && b[2] === 0xff) return 'image/jpeg';
  if (b[0] === 0x89 && ascii(b, 1, 4) === 'PNG') return 'image/png';
  if (ascii(b, 0, 4) === 'RIFF' && ascii(b, 8, 12) === 'WEBP') return 'image/webp';
  if (['II*\0', 'MM\0*'].includes(ascii(b, 0, 4))) return 'image/tiff';
  if (ascii(b, 4, 8) === 'ftyp') return ascii(b, 8, 12) === 'avif' ? 'image/avif' : 'image/heic';
  return null;
}

/** EXIF UserComment: 8 bytes naming the character set, then the text. */
function userComment(bytes) {
  const code = ascii(bytes, 0, 8);
  let body = bytes;
  let charset = 'utf-8';
  if (/^(ASCII|UNICODE|JIS|\0{8})/.test(code)) body = bytes.subarray(8);
  if (code.startsWith('UNICODE')) charset = body[0] === 0 ? 'utf-16be' : 'utf-16le';
  if (code.startsWith('JIS')) charset = 'iso-2022-jp';
  return new TextDecoder(charset).decode(body).replace(/\0/g, '').trim();
}

/** exifr cannot read WebP, so pull its EXIF and XMP chunks out by hand. */
async function readWebp(bytes, exifr) {
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const meta = {};
  const errors = [];
  for (let at = 12; at + 8 <= bytes.length;) {
    const id = ascii(bytes, at, at + 4);
    const size = view.getUint32(at + 4, true);
    if (at + 8 + size > bytes.length) errors.push('the file is cut short');
    let data = bytes.subarray(at + 8, at + 8 + size);
    try {
      if (id === 'EXIF') {
        if (ascii(data, 0, 4) === 'Exif') data = data.subarray(6);
        const { errors: bad, ...tags } = await exifr.parse(data, OPTIONS) || {};
        if (bad) errors.push(...bad);
        Object.assign(meta, tags);
      } else if (id === 'XMP ') {
        Object.assign(meta, await readXmp(data, exifr));
      }
    } catch (err) {
      errors.push(err);
    }
    at += 8 + size + (size % 2);
  }
  return errors.length ? { ...meta, errors } : meta;
}

async function readXmp(data, exifr) {
  const { xmlns, errors, ...spaces } = await exifr.sidecar(data, OPTIONS, 'xmp') || {};
  if (errors) throw errors[0];
  const meta = {};
  for (const [name, value] of Object.entries(spaces)) {
    if (value && typeof value === 'object' && !Array.isArray(value)) Object.assign(meta, value);
    else meta[name] = value;
  }
  return meta;
}

/** Every tag in the file. failed means the list may be incomplete, so it must not be scored. */
export async function readMeta(bytes, type, exifr) {
  let raw = {};
  let failed = false;
  try {
    if (type === 'image/webp') {
      raw = await readWebp(bytes, exifr);
    } else {
      raw = await exifr.parse(bytes, OPTIONS) || {};
      // exifr skips the XMP packet in these two containers.
      if (type === 'image/heic' || type === 'image/avif') {
        const text = new TextDecoder('latin1').decode(bytes);
        const from = text.indexOf('<x:xmpmeta');
        const to = text.indexOf('</x:xmpmeta>', from);
        if (from >= 0 && to >= 0) Object.assign(raw, await readXmp(bytes.subarray(from, to + 12), exifr));
      }
    }
  } catch {
    failed = true;
  }
  const { errors, ...meta } = raw;
  if (errors?.length) failed = true;
  if (meta.userComment instanceof Uint8Array) meta.userComment = userComment(meta.userComment);
  for (const [key, value] of Object.entries(meta)) {
    if (value === null || value === undefined || value === '') delete meta[key];
  }
  return { meta, failed };
}

const AUTHOR = ['artist', 'author', 'byline', 'cameraownername', 'copyright', 'creator', 'credit', 'ownername', 'rights', 'xpauthor'];
const DEVICE = ['make', 'model', 'lensmake', 'lensmodel'];

export function scoreMetadata(meta) {
  const keys = Object.keys(meta).map(norm);
  if (!keys.length) return { score: 100, grade: 'A', level: 'ok', verdict: 'no metadata found' };
  const any = test => keys.some(test);
  let score = 100;
  if (any(k => ['latitude', 'longitude', 'gpslatitude', 'gpslongitude'].includes(k))) score -= 40;
  if (any(k => k.includes('serialnumber') || k.includes('lensserial'))) score -= 20;
  if (any(k => AUTHOR.includes(k))) score -= 15;
  if (any(k => k === 'datetimeoriginal')) score -= 10;
  if (any(k => DEVICE.includes(k))) score -= 10;
  if (any(k => k.includes('software') || k === 'creatortool')) score -= 5;
  score = Math.max(0, score);

  const [, grade, level, verdict] = [
    [90, 'A', 'ok', 'minimal exposure: few or no sensitive fields'],
    [75, 'B', 'low', 'minor exposure: nothing highly sensitive'],
    [60, 'C', 'medium', 'moderate exposure: identifying data, strip before sharing'],
    [40, 'D', 'high', 'significant exposure: sensitive data, strip before sharing'],
    [0, 'F', 'critical', 'high exposure: highly identifying data'],
  ].find(([min]) => score >= min);
  return { score, grade, level, verdict };
}

const RULES = {};
const rule = (level, why, ...keys) => { for (const key of keys) RULES[key] = { level, why }; };
rule('critical', 'exact place the photo was taken', 'latitude', 'longitude', 'gpslatitude', 'gpslongitude');
rule('critical', 'identifies this camera or lens', 'serialnumber', 'bodyserialnumber', 'lensserialnumber', 'internalserialnumber');
rule('high', 'names a person or organisation', ...AUTHOR);
rule('high', 'identifies your hardware', ...DEVICE);
rule('high', 'when the photo was taken', 'datetimeoriginal', 'gpsdatestamp', 'gpstimestamp', 'datecreated');
rule('high', 'refines the location', 'gpsaltitude', 'altitude');
rule('high', 'movement speed at capture', 'gpsspeed');
rule('medium', 'direction the camera pointed', 'gpsimgdirection');
rule('medium', 'names a place', 'city', 'state', 'country', 'sublocation', 'location');
rule('medium', 'may contain personal notes', 'usercomment', 'comment', 'imagedescription', 'description', 'caption',
  'captionabstract', 'keywords', 'subject', 'xpcomment', 'xptitle', 'xpsubject', 'xpkeywords');
rule('medium', 'software or operating system fingerprint', 'software', 'creatortool');
rule('medium', 'computer name', 'hostcomputer');
rule('medium', 'source of the image', 'source');
rule('medium', 'when the image was digitized or changed', 'createdate', 'datetimedigitized', 'modifydate', 'datetime');

const pad = n => String(n).padStart(2, '0');

export function format(value) {
  // exifr reads camera times as local time, so print them back the same way.
  if (value instanceof Date) {
    if (Number.isNaN(value.getTime())) return 'invalid date';
    return `${value.getFullYear()}-${pad(value.getMonth() + 1)}-${pad(value.getDate())} ` +
      `${pad(value.getHours())}:${pad(value.getMinutes())}:${pad(value.getSeconds())}`;
  }
  if (ArrayBuffer.isView(value)) {
    const text = new TextDecoder().decode(value).replace(/\0+$/, '');
    return /^[\x20-\x7e\r\n\t]+$/.test(text) ? text : `${value.byteLength} bytes`;
  }
  if (Array.isArray(value)) return value.map(format).join(', ');
  if (value && typeof value === 'object') return JSON.stringify(value);
  return String(value);
}

/** Degrees from a number, [d, m, s], or the XMP form "51,30.5N". */
function degrees(value) {
  if (typeof value === 'number') return value;
  if (Array.isArray(value) && value.length === 3) return value[0] + value[1] / 60 + value[2] / 3600;
  const m = typeof value === 'string' && value.match(/^(\d+),(\d+(?:\.\d+)?)(?:,(\d+(?:\.\d+)?))?([NSEW])$/);
  if (!m) return NaN;
  return (Number(m[1]) + m[2] / 60 + (m[3] || 0) / 3600) * ('SW'.includes(m[4]) ? -1 : 1);
}

export function gpsCoords(meta) {
  let lat = degrees(meta.latitude ?? meta.GPSLatitude);
  let lon = degrees(meta.longitude ?? meta.GPSLongitude);
  if (meta.GPSLatitudeRef === 'S' && lat > 0) lat = -lat;
  if (meta.GPSLongitudeRef === 'W' && lon > 0) lon = -lon;
  return Math.abs(lat) <= 90 && Math.abs(lon) <= 180 ? { lat, lon } : null;
}

/** Split tags into findings (worst first) and the rest. */
export function sortTags(meta) {
  const gps = gpsCoords(meta);
  const flagged = [];
  const rest = [];
  for (const [key, value] of Object.entries(meta)) {
    const k = norm(key);
    const hit = Object.hasOwn(RULES, k) ? RULES[k] : null;
    const coordinate = ['latitude', 'longitude', 'gpslatitude', 'gpslongitude'].includes(k);
    if (hit && !(gps && coordinate)) flagged.push({ key, value: format(value), ...hit });
    else rest.push([key, format(value)]);
  }
  const order = ['critical', 'high', 'medium'];
  flagged.sort((a, b) => order.indexOf(a.level) - order.indexOf(b.level));
  return { gps, flagged, rest };
}

/**
 * Batches run one after another, so the file limit holds however fast they arrive.
 * clear() also drops whatever is still being read.
 */
export function fileQueue(read, { add, reject, idle }) {
  let tail = Promise.resolve();
  let generation = 0;
  let count = 0;
  let pending = 0;
  return {
    push(files) {
      const mine = generation;
      pending++;
      tail = tail.then(async () => {
        for (const file of files) {
          if (mine !== generation) return;
          if (count >= MAX_FILES) { reject(file, `the limit is ${MAX_FILES} files`); continue; }
          if (file.size > MAX_SIZE) { reject(file, 'larger than 50 MB'); continue; }
          let result;
          try {
            result = await read(file);
          } catch {
            result = null;
          }
          if (mine !== generation) return;
          if (!result) { reject(file, 'not a recognised image'); continue; }
          count++;
          add(file, result);
        }
      }).finally(() => { if (mine === generation && --pending === 0) idle(); });
      return tail;
    },
    clear() {
      generation++;
      count = 0;
      pending = 0;
      tail = Promise.resolve();
    },
  };
}

const size = n => n < 1024 ? `${n} B` : n < 1024 ** 2 ? `${(n / 1024).toFixed(1)} KB` : `${(n / 1024 ** 2).toFixed(1)} MB`;
const short = type => type.slice('image/'.length);

/** Redraw through a canvas, which keeps the pixels and drops everything else. */
async function strip(file, type) {
  let bitmap;
  try {
    bitmap = await createImageBitmap(file);
  } catch {
    throw new Error(`this browser cannot decode ${short(type)} files, so it cannot strip this one`);
  }
  try {
    const canvas = document.createElement('canvas');
    canvas.width = bitmap.width;
    canvas.height = bitmap.height;
    const context = canvas.getContext('2d');
    if (!context) throw new Error('canvas is not available');
    context.drawImage(bitmap, 0, 0);
    const encode = mime => new Promise(resolve => canvas.toBlob(resolve, mime, 0.92));
    const wanted = type === 'image/png' || type === 'image/webp' ? type : 'image/jpeg';
    let blob = await encode(wanted);
    // A browser that cannot write a format hands back png instead.
    if (blob?.type !== wanted) blob = await encode('image/jpeg');
    if (!blob) throw new Error('the image could not be re-encoded. it may be too large');
    return blob;
  } finally {
    bitmap.close();
  }
}

export function outputName(name, type) {
  const stem = name.replace(/[^a-zA-Z0-9._\-() ]/g, '_').replace(/\.[^.]*$/, '');
  return `stripped_${stem}.${type === 'image/jpeg' ? 'jpg' : short(type)}`;
}

function stripper(file, type) {
  const button = el('button', '', 'remove metadata & download');
  button.type = 'button';
  const status = el('p', 'note');
  status.setAttribute('role', 'status');
  let busy = false;
  button.addEventListener('click', async () => {
    if (busy) return;
    busy = true;
    button.setAttribute('aria-busy', 'true');
    status.className = 'note';
    status.textContent = 'removing metadata...';
    try {
      const blob = await strip(file, type);
      const a = el('a');
      a.href = URL.createObjectURL(blob);
      a.download = outputName(file.name, blob.type);
      a.click();
      setTimeout(() => URL.revokeObjectURL(a.href), 1000);
      const changed = blob.type === type ? '' : ` saved as ${short(blob.type)}, not ${short(type)}.`;
      status.textContent = `saved clean copy: ${size(file.size)} to ${size(blob.size)}.${changed}`;
    } catch (err) {
      status.className = 'err';
      status.textContent = `error: ${err.message}`;
    } finally {
      busy = false;
      button.removeAttribute('aria-busy');
    }
  });
  return [button, status];
}

function report(file, { type, meta, failed }) {
  const scored = failed ? null : scoreMetadata(meta);
  const { gps, flagged, rest } = sortTags(meta);
  const items = flagged.map(f => ({ level: f.level, text: `${f.key}: ${f.value}`, detail: f.why }));
  if (gps) {
    const lat = gps.lat.toFixed(6);
    const lon = gps.lon.toFixed(6);
    items.unshift({
      level: 'critical',
      text: el('span', '', `location: ${lat}, ${lon} `,
        link(`https://www.openstreetmap.org/?mlat=${lat}&mlon=${lon}#map=15/${lat}/${lon}`, 'open in openstreetmap')),
      detail: 'exact place the photo was taken',
    });
  }
  let more = null;
  if (rest.length) {
    more = el('details', '', el('summary', '', `${items.length ? 'other hidden' : 'all'} tags (${rest.length})`), kv(rest));
  }
  const gradeTag = { A: 'PASS', B: 'WARN', C: 'WARN', D: 'RISK', F: 'RISK' };
  const lvl = scored ? scored.level : 'warn';
  const badge = scored ? (gradeTag[scored.grade] || '') : 'WARN';
  return sec(file.name,
    el('p', `big ${lvl}`, badge ? tag(badge, lvl) : null, scored
      ? ` privacy score ${scored.score}/100, grade ${scored.grade}. ${scored.verdict}`
      : ' score unknown: the metadata could not be fully read. remove metadata before sharing'),
    el('p', 'note', `${short(type)}, ${size(file.size)}`),
    items.length ? findings(items) : null,
    more,
    ...stripper(file, type));
}

if (typeof document !== 'undefined') {
  const status = $('status');
  const out = $('out');
  const clear = $('clear');
  const say = (cls, text) => status.append(el('span', cls, text), el('br'));

  const queue = fileQueue(async file => {
    const type = detectType(new Uint8Array(await file.slice(0, 12).arrayBuffer()));
    if (!type) return null;
    const bytes = new Uint8Array(await file.arrayBuffer());
    return { type, ...await readMeta(bytes, type, window.exifr) };
  }, {
    add(file, result) {
      out.append(report(file, result));
      clear.hidden = false;
    },
    reject(file, reason) {
      say('err', `error: ${file.name} skipped: ${reason}`);
      clear.hidden = false;
    },
    idle() { $('reading')?.remove(); },
  });

  onFiles($('drop'), files => {
    if (!$('reading')) {
      status.replaceChildren();
      const reading = el('span', 'dim', 'reading...');
      reading.id = 'reading';
      status.append(reading);
    }
    queue.push(files);
  });

  clear.addEventListener('click', () => {
    queue.clear();
    out.replaceChildren();
    status.replaceChildren();
    clear.hidden = true;
  });
}
