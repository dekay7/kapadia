// Pictures and clips stored inside documents. Each one carries its own metadata, such as GPS.
import {
  JPEG_KEEP_ORIENTATION, readImageMeta, stripGifLossless, stripJpegLossless,
  stripPngLossless, stripSvgLossless, stripWebpLossless,
} from './image.js';
import { readMediaMeta, stripMediaFile } from './media.js';
import { copyMeta, detectType, newMeta } from './util.js';

const MEDIA_FILE = /\.(?:jpe?g|jpe|jfif|png|gif|webp|svg|tiff?|heic|heif|avif|mp4|m4v|mov|m4a|mp3|wav|avi|flac|ogg)$/i;
const OTHER_FILE = /(?:\/embeddings\/|^Versions\/|^Object \d+$|vbaProject\.bin$|\.(?:pdf|docx|xlsx|pptx|odt|ods|odp)$)/i;

/** 'media' can be cleaned here, 'other' (attached documents, OLE objects) cannot, null is part of the document. */
export function embeddedKind(name) {
  if (MEDIA_FILE.test(name)) return 'media';
  return OTHER_FILE.test(name) && !name.endsWith('/') ? 'other' : null;
}

const STRIP_IMAGE = {
  // Documents and browsers turn a photo by its Orientation tag, so that one tag stays.
  'image/jpeg': bytes => stripJpegLossless(bytes, JPEG_KEEP_ORIENTATION),
  'image/png': stripPngLossless,
  'image/webp': stripWebpLossless,
  'image/gif': stripGifLossless,
  'image/svg+xml': stripSvgLossless,
};

/** A clean copy of one embedded file. Throws when it cannot be cleaned without redrawing it. */
export function stripEmbedded(bytes) {
  const type = detectType(bytes);
  if (Object.hasOwn(STRIP_IMAGE, type ?? '')) return STRIP_IMAGE[type](bytes);
  if (type?.startsWith('audio/') || type?.startsWith('video/')) return stripMediaFile(bytes, type).bytes;
  throw new Error('this embedded file cannot be cleaned here');
}

/** Metadata of one embedded file, without the harmless tags a clean copy may still have. */
export async function readEmbedded(bytes, exifr) {
  const type = detectType(bytes);
  let result;
  if (type?.startsWith('image/')) result = await readImageMeta(bytes, type, exifr);
  else if (type?.startsWith('audio/') || type?.startsWith('video/')) result = readMediaMeta(bytes, type);
  else return { meta: newMeta(), failed: true };
  const meta = copyMeta(newMeta(), result.meta);
  delete meta.Orientation;
  delete meta.ColorProfile;
  return { meta, failed: result.failed };
}

/** Collects what embedded files reveal and adds it to the document's own tags. */
export function embeddedReport() {
  const holding = [];
  const unread = [];
  const tags = newMeta();
  return {
    add(name, { meta, failed }) {
      if (failed) unread.push(name);
      const keys = Object.keys(meta);
      if (!keys.length) return;
      const located = keys.some(k => /^(?:GPS)?(?:latitude|longitude)$/i.test(k));
      holding.push(located ? `${name} (location)` : name);
      for (const key of keys) if (!Object.hasOwn(tags, key)) copyMeta(tags, { [key]: meta[key] });
    },
    unread(name) { unread.push(name); },
    finish(meta, warnings) {
      for (const key of Object.keys(tags)) if (!Object.hasOwn(meta, key)) copyMeta(meta, { [key]: tags[key] });
      if (holding.length) warnings.push(`embedded files with their own metadata: ${listNames(holding)}`);
      if (unread.length) warnings.push(`embedded files that could not be checked: ${listNames(unread)}`);
    },
  };
}

/** "a, b, c, and 4 more" */
export function listNames(names, max = 5) {
  return names.length > max ? `${names.slice(0, max).join(', ')}, and ${names.length - max} more` : names.join(', ');
}
