import { $, el, findings, kv, link, onFiles, sec, verdictCard } from '../lib.js';
import { copyMeta, FORMATS, detectType, parseIso6709, u32le } from './meta/util.js';
import { readImageMeta, stripImageFile } from './meta/image.js';
import { readPdfMeta, stripPdfFile } from './meta/pdf.js';
import { buildZip, readZipMeta, stripZipFile } from './meta/zip.js';
import { readMediaMeta, stripMediaFile } from './meta/media.js';

export { FORMATS, detectType };
export const MAX_FILES = 10;
export const MAX_SIZE = 50 * 1024 * 1024;
export const MAX_DISPLAY_CHARS = 500;

const norm = key => key.toLowerCase().replace(/[^a-z0-9]/g, '');

const ZIP_TYPES = new Set([
  'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
  'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
  'application/vnd.openxmlformats-officedocument.presentationml.presentation',
  'application/vnd.oasis.opendocument.text',
  'application/vnd.oasis.opendocument.spreadsheet',
  'application/vnd.oasis.opendocument.presentation',
  'application/epub+zip',
  'application/zip',
]);

/** Read every metadata tag we can find. failed means the list may be incomplete, so do not score it. */
export async function readMeta(bytes, type, exifr) {
  let result;
  try {
    if (type.startsWith('image/')) {
      result = await readImageMeta(bytes, type, exifr);
    } else if (type === 'application/pdf') {
      result = await readPdfMeta(bytes, exifr);
    } else if (ZIP_TYPES.has(type)) {
      result = await readZipMeta(bytes, type, exifr);
    } else if (type.startsWith('audio/') || type.startsWith('video/')) {
      result = readMediaMeta(bytes, type);
    } else {
      return { meta: {}, failed: true, warnings: ['unsupported file format'] };
    }
  } catch {
    return { meta: {}, failed: true, warnings: [] };
  }

  const meta = copyMeta({}, result.meta);
  return {
    meta,
    failed: Boolean(result.failed),
    encrypted: Boolean(result.encrypted),
    warnings: result.warnings || [],
  };
}

/** Strip metadata from raw bytes (returns { bytes, type, note }). */
export async function stripBytes(bytes, type, opts = {}) {
  if (type.startsWith('image/')) return stripImageFile(bytes, type, opts);
  if (type === 'application/pdf') return stripPdfFile(bytes);
  if (ZIP_TYPES.has(type)) return stripZipFile(bytes, type);
  if (type.startsWith('audio/') || type.startsWith('video/')) return stripMediaFile(bytes, type);
  throw new Error('stripping is not supported for this format');
}

const AUTHOR = [
  'artist', 'author', 'byline', 'cameraownername', 'copyright', 'creator', 'credit',
  'ownername', 'rights', 'xpauthor', 'lastmodifiedby', 'initialcreator', 'company',
  'manager', 'printedby', 'commentauthors', 'trackedchangeauthors', 'reviewers',
  'originator', 'composer', 'albumartist', 'contributor', 'engineer', 'technician',
  'unixowner', 'refreshedby', 'reservedby', 'signer',
];
const DEVICE = ['make', 'model', 'lensmake', 'lensmodel', 'hostcomputer', 'creatoros'];
const SOFTWARE = [
  'software', 'creatortool', 'producer', 'application', 'appversion',
  'generator', 'encoder', 'encodedby', 'template',
];
const CREATED = ['datetimeoriginal', 'creationdate', 'created', 'datecreated', 'originationdate'];

// A data track counts as a location: whether it holds one cannot be read here.
const LOCATION = ['latitude', 'longitude', 'gpslatitude', 'gpslongitude', 'locationiso6709', 'sensortrack'];
const IDENTIFIER = ['savedpath', 'originatorreference', 'exportfilename', 'docname', 'hyperlinkbase', 'attachedtemplate', 'appleid', 'owner'];

export function scoreMetadata(meta) {
  const keys = Object.keys(meta).map(norm);
  if (!keys.length) return { score: 100, grade: 'A', level: 'ok', verdict: 'no metadata found' };
  const any = test => keys.some(test);
  let score = 100;
  if (any(k => LOCATION.includes(k))) score -= 40;
  if (any(k => k.includes('serialnumber') || k.includes('lensserial') || IDENTIFIER.includes(k))) score -= 20;
  if (any(k => AUTHOR.includes(k))) score -= 15;
  if (any(k => CREATED.includes(k))) score -= 10;
  if (any(k => DEVICE.includes(k))) score -= 10;
  if (any(k => SOFTWARE.includes(k) || k.includes('software'))) score -= 5;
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
rule('critical', 'exact place the file was recorded', 'latitude', 'longitude', 'gpslatitude', 'gpslongitude', 'locationiso6709');
rule('critical', 'action cameras, drones, and phones often log gps here', 'sensortrack');
rule('critical', 'identifies this hardware or recorder', 'serialnumber', 'bodyserialnumber', 'lensserialnumber', 'internalserialnumber', 'originatorreference');
rule('critical', 'leaks a local file path or document link', 'savedpath', 'exportfilename', 'docname', 'hyperlinkbase', 'attachedtemplate');
rule('critical', 'account identifier embedded in media', 'appleid', 'owner');
rule('high', 'names a person or organisation', ...AUTHOR.filter(k => !['exportfilename', 'docname', 'hyperlinkbase', 'attachedtemplate', 'appleid', 'owner', 'unixowner'].includes(k)));
rule('high', 'reveals local unix user and group ids', 'unixowner');
rule('high', 'identifies your hardware or device', ...DEVICE);
rule('high', 'when the file was created or captured', ...CREATED, 'gpsdatestamp', 'gpstimestamp');
rule('high', 'refines the location', 'gpsaltitude', 'altitude');
rule('high', 'movement speed at capture', 'gpsspeed');
rule('medium', 'direction the camera pointed', 'gpsimgdirection');
rule('medium', 'names a place', 'city', 'state', 'country', 'sublocation', 'location');
rule('medium', 'may contain personal notes or titles', 'usercomment', 'comment', 'imagedescription', 'description', 'caption',
  'captionabstract', 'keywords', 'subject', 'title', 'xpcomment', 'xptitle', 'xpsubject', 'xpkeywords',
  'archivecomment', 'entrycomments', 'project');
rule('medium', 'software or operating system fingerprint', ...SOFTWARE);
rule('medium', 'data this tool removes but cannot read in full', 'othersegments', 'otherchunks', 'othertags', 'applicationdata', 'trailingdata', 'userdata', 'illustratordata', 'sharepointproperties', 'mailmerge', 'storerecord', 'editordata');
rule('medium', 'names the camera or app that made it', 'tracknames');
rule('medium', 'embedded printer configuration or device info', 'printersettings');
rule('medium', 'source or publisher of the file', 'source', 'publisher', 'artisturl', 'url');
rule('medium', 'when the file was edited, digitized, or printed', 'createdate', 'datetimedigitized', 'modifydate', 'datetime',
  'lastprinted', 'printdate', 'purchasedate', 'releasedate', 'year');
rule('medium', 'editing history or embedded preview', 'revision', 'editingminutes', 'editingduration',
  'thumbnail', 'coverart', 'documentid', 'incrementalrevisions', 'digitalsignature');

const pad = n => String(n).padStart(2, '0');

const clipDisplay = (text, maxLen) => (
  maxLen > 0 && text.length > maxLen ? `${text.slice(0, maxLen)}... (${text.length} chars)` : text
);

export function format(value, maxLen = MAX_DISPLAY_CHARS) {
  let out;
  if (value instanceof Date) {
    if (Number.isNaN(value.getTime())) return 'invalid date';
    out = `${value.getFullYear()}-${pad(value.getMonth() + 1)}-${pad(value.getDate())} ` +
      `${pad(value.getHours())}:${pad(value.getMinutes())}:${pad(value.getSeconds())}`;
  } else if (ArrayBuffer.isView(value)) {
    const text = new TextDecoder().decode(value).replace(/\0+$/, '');
    out = /^[\x20-\x7e\r\n\t]+$/.test(text) ? text : `${value.byteLength} bytes`;
  } else if (Array.isArray(value)) {
    out = value.map(v => format(v, 0)).join(', ');
  } else if (value && typeof value === 'object') {
    out = JSON.stringify(value);
  } else {
    out = String(value);
  }
  return clipDisplay(out, maxLen);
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
  if (typeof meta.LocationISO6709 === 'string') {
    const iso = parseIso6709(meta.LocationISO6709);
    if (iso) return { lat: iso.lat, lon: iso.lon };
  }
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
    const coordinate = ['latitude', 'longitude', 'gpslatitude', 'gpslongitude', 'locationiso6709'].includes(k);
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
          if (!result) { reject(file, 'unsupported or unrecognised file format'); continue; }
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
const labelOf = type => FORMATS[type]?.label || type;
const extOf = type => FORMATS[type]?.ext || 'bin';

export function outputName(name, type) {
  const stem = name.replace(/[^a-zA-Z0-9._\-() ]/g, '_').replace(/\.[^.]*$/, '');
  return `stripped_${stem}.${extOf(type)}`;
}

function downloadBlob(blob, filename) {
  const a = el('a');
  a.href = URL.createObjectURL(blob);
  a.download = filename;
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
}

function stripper(entry) {
  if (entry.encrypted) {
    return [el('p', 'note', 'encrypted files cannot be stripped here.')];
  }
  const button = el('button', 'button', 'download clean copy');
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
      const bytes = new Uint8Array(await entry.file.arrayBuffer());
      const res = await stripBytes(bytes, entry.type, { file: entry.file, meta: entry.meta });
      const blob = new Blob([res.bytes], { type: res.type });
      downloadBlob(blob, outputName(entry.file.name, res.type));
      const changed = res.type === entry.type ? '' : ` saved as ${labelOf(res.type)}, not ${labelOf(entry.type)}.`;
      const method = res.note ? ` (${res.note})` : '';
      // A copy that still holds something is never called clean.
      if (res.kept?.length) status.className = 'warn';
      status.textContent = `${res.kept?.length ? 'saved a copy that is only partly clean' : 'saved clean copy'}: ` +
        `${size(entry.file.size)} to ${size(blob.size)}${method}.${changed}`;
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

function report(entry) {
  const { file, type, meta, failed, warnings } = entry;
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
      detail: 'exact place the file was recorded',
    });
  }
  for (const warn of warnings || []) {
    items.push({ level: 'medium', text: warn });
  }
  let more = null;
  if (rest.length) {
    more = el('details', '', el('summary', '', `${items.length ? 'other hidden' : 'all'} tags (${rest.length})`), kv(rest));
  }
  const gradeTag = { A: 'PASS', B: 'WARN', C: 'WARN', D: 'RISK', F: 'RISK' };
  const lvl = scored ? scored.level : 'warn';
  const badge = scored ? (gradeTag[scored.grade] || '') : 'WARN';
  const fmt = FORMATS[type];
  const infoLine = fmt ? `${fmt.label} (${fmt.category}), ${size(file.size)}` : `${type}, ${size(file.size)}`;
  return sec(file.name,
    verdictCard({
      badge: badge || 'INFO',
      tone: lvl,
      grade: scored ? scored.grade : null,
      headline: scored ? `privacy score ${scored.score}/100` : 'metadata could not be fully read',
      detail: scored ? scored.verdict : 'remove metadata before sharing this file.',
      meta: infoLine,
    }),
    items.length ? findings(items) : null,
    more,
    ...stripper(entry));
}

if (typeof document !== 'undefined') {
  const status = $('status');
  const out = $('out');
  const actions = $('actions');
  const stripAllBtn = $('strip-all');
  const clearBtn = $('clear');
  const loaded = [];
  const say = (cls, text) => status.append(el('span', cls, text), el('br'));

  const syncActions = () => {
    const strippable = loaded.filter(e => !e.encrypted);
    actions.hidden = loaded.length === 0 && !status.childNodes.length;
    stripAllBtn.hidden = strippable.length < 2;
  };

  const maybeSupported = async file => {
    if (file.size <= 65536) return true;
    const head = new Uint8Array(await file.slice(0, 8192).arrayBuffer());
    if (detectType(head)) return true;
    // ZIP subtypes and headerless MP3 with trailing ID3v1 may need the tail bytes.
    if (head.length >= 4 && (u32le(head, 0) === 0x04034b50 || u32le(head, 0) === 0x06054b50)) return true;
    if (head.length >= 2 && head[0] === 0xff && (head[1] & 0xe0) === 0xe0) return true;
    return false;
  };

  const queue = fileQueue(async file => {
    if (!await maybeSupported(file)) return null;
    const bytes = new Uint8Array(await file.arrayBuffer());
    const type = detectType(bytes);
    if (!type) return null;
    const { meta, failed, encrypted, warnings } = await readMeta(bytes, type, window.exifr);
    return { file, type, meta, failed, encrypted, warnings };
  }, {
    add(_file, entry) {
      loaded.push(entry);
      out.append(report(entry));
      syncActions();
    },
    reject(file, reason) {
      say('err', `error: ${file.name} skipped: ${reason}`);
      actions.hidden = false;
    },
    idle() { $('reading')?.remove(); syncActions(); },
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

  let batchBusy = false;
  stripAllBtn.addEventListener('click', async () => {
    if (batchBusy) return;
    batchBusy = true;
    stripAllBtn.setAttribute('aria-busy', 'true');
    status.replaceChildren();
    say('dim', 'stripping all files...');
    try {
      const items = [];
      const seenNames = new Map();
      const skipped = [];
      const partly = [];
      for (const entry of loaded) {
        if (entry.encrypted) { skipped.push(entry.file.name); continue; }
        try {
          const bytes = new Uint8Array(await entry.file.arrayBuffer());
          const res = await stripBytes(bytes, entry.type, { file: entry.file, meta: entry.meta });
          let name = outputName(entry.file.name, res.type);
          const count = seenNames.get(name) || 0;
          seenNames.set(name, count + 1);
          if (count > 0) {
            const dot = name.lastIndexOf('.');
            name = dot > 0 ? `${name.slice(0, dot)}_${count + 1}${name.slice(dot)}` : `${name}_${count + 1}`;
          }
          items.push({ name, data: res.bytes });
          if (res.kept?.length) partly.push(entry.file.name);
        } catch (err) {
          skipped.push(`${entry.file.name} (${err.message})`);
        }
      }
      if (!items.length) throw new Error('no files could be stripped');
      const archive = await buildZip(items);
      downloadBlob(new Blob([archive], { type: 'application/zip' }), 'stripped_files.zip');
      status.replaceChildren();
      const note = (skipped.length ? ` skipped: ${skipped.join(', ')}.` : '') +
        (partly.length ? ` only partly clean: ${partly.join(', ')}.` : '');
      say(partly.length ? 'warn' : 'ok', `saved stripped_files.zip (${items.length} file${items.length === 1 ? '' : 's'}, ${size(archive.length)}).${note}`);
    } catch (err) {
      status.replaceChildren();
      say('err', `error: ${err.message}`);
    } finally {
      batchBusy = false;
      stripAllBtn.removeAttribute('aria-busy');
    }
  });

  const clearAll = () => {
    queue.clear();
    loaded.length = 0;
    out.replaceChildren();
    status.replaceChildren();
    actions.hidden = true;
    stripAllBtn.hidden = true;
  };

  clearBtn.addEventListener('click', clearAll);
  addEventListener('kapadia:clear', clearAll);
}
