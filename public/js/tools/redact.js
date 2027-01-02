// Offline file redactor for images, PDFs, and plain text files.
// PDF rendering uses vendored Mozilla pdfjs-dist 4.10.38 (Apache-2.0) loaded lazily on demand.
import { $, el, onFiles, secret, tag } from '../lib.js';
import { boxToPixels, drawnAnnotations, findAnnotationBoxes, findPdfTextBoxes, hitTestBox, normalizeRect } from './redact/boxes.js';
import { buildFlattenedPdf } from './redact/pdf-write.js';
import { decodeTextBytes, detectMatches, findCustomMatches, maskPreview, mergeMatches, redactText } from './redact/text.js';

export const MAX_FILE_SIZE = 50 * 1024 * 1024;
export const MAX_TEXT_SIZE = 10 * 1024 * 1024;
export const MAX_PDF_PAGES = 100;
export const MAX_IMAGE_PIXELS = 64_000_000;
const MAX_IMAGE_SIDE = 16384;
const REGEX_TIMEOUT_MS = 3000;

/** Whether an image is small enough for a browser canvas to draw and save. */
export const imageFits = (width, height) => (
  width <= MAX_IMAGE_SIDE && height <= MAX_IMAGE_SIDE && width * height <= MAX_IMAGE_PIXELS
);

// A BMP starts with "BM", which ordinary text can too, so check the rest of the header.
function isBmp(bytes) {
  if (bytes.length < 26 || bytes[0] !== 0x42 || bytes[1] !== 0x4d) return false;
  const header = new DataView(bytes.buffer, bytes.byteOffset).getUint32(14, true);
  return bytes.subarray(6, 10).every(b => b === 0) && [12, 40, 52, 56, 64, 108, 124].includes(header);
}

const IMAGE_TYPES = {
  'image/jpeg': { label: 'JPEG', ext: 'jpg' },
  'image/png': { label: 'PNG', ext: 'png' },
  'image/webp': { label: 'WebP', ext: 'png' },
  'image/gif': { label: 'GIF', ext: 'png' },
  'image/bmp': { label: 'BMP', ext: 'png' },
  'image/avif': { label: 'AVIF', ext: 'png' },
};

function ascii(bytes, from, to) {
  const end = Math.min(to, bytes.length);
  let out = '';
  for (let i = from; i < end; i++) out += String.fromCharCode(bytes[i]);
  return out;
}

/** Detect whether bytes are an image, PDF, plain text, or unsupported binary. */
export function classifyBytes(bytes) {
  if (!bytes || bytes.length === 0) return { kind: 'text', mime: 'text/plain', text: '' };
  if (bytes.length >= 5 && ascii(bytes, 0, 5) === '%PDF-') {
    return { kind: 'pdf', mime: 'application/pdf' };
  }
  if (bytes.length >= 3 && bytes[0] === 0xff && bytes[1] === 0xd8 && bytes[2] === 0xff) {
    return { kind: 'image', mime: 'image/jpeg' };
  }
  if (bytes.length >= 8 && bytes[0] === 0x89 && ascii(bytes, 1, 4) === 'PNG' && bytes[4] === 0x0d && bytes[5] === 0x0a) {
    return { kind: 'image', mime: 'image/png' };
  }
  if (bytes.length >= 6 && (ascii(bytes, 0, 6) === 'GIF87a' || ascii(bytes, 0, 6) === 'GIF89a')) {
    return { kind: 'image', mime: 'image/gif' };
  }
  if (bytes.length >= 12 && ascii(bytes, 0, 4) === 'RIFF' && ascii(bytes, 8, 12) === 'WEBP') {
    return { kind: 'image', mime: 'image/webp' };
  }
  if (isBmp(bytes)) {
    return { kind: 'image', mime: 'image/bmp' };
  }
  if (bytes.length >= 12 && ascii(bytes, 4, 8) === 'ftyp') {
    const major = ascii(bytes, 8, 12);
    if (major === 'avif' || major === 'avis') return { kind: 'image', mime: 'image/avif' };
  }
  const text = decodeTextBytes(bytes);
  if (text !== null) return { kind: 'text', mime: 'text/plain', text };
  return null;
}

/** Build a safe output filename prefixed with redacted_. */
export function outputName(name, extOverride = null) {
  const safe = String(name || 'file').replace(/[^a-zA-Z0-9._\-() ]/g, '_').replace(/^\.+/, '') || 'file';
  if (!extOverride) return `redacted_${safe}`;
  const stem = safe.replace(/\.[^.]*$/, '') || 'file';
  return `redacted_${stem}.${extOverride}`;
}

const fmtSize = n => n < 1024 ? `${n} B` : n < 1024 ** 2 ? `${(n / 1024).toFixed(1)} KB` : `${(n / 1024 ** 2).toFixed(1)} MB`;

let pdfjsPromise = null;
async function loadPdfJs() {
  if (!pdfjsPromise) {
    pdfjsPromise = import('../vendor/pdf.min.js').then(mod => {
      mod.GlobalWorkerOptions.workerSrc = new URL('../vendor/pdf.worker.min.js', import.meta.url).href;
      return mod;
    });
  }
  return pdfjsPromise;
}

function canvasToBlob(canvas, type, quality) {
  return new Promise((resolve, reject) => {
    canvas.toBlob(blob => {
      if (blob) resolve(blob);
      else reject(new Error('browser could not encode the image'));
    }, type, quality);
  });
}

function downloadBlob(blob, filename) {
  const a = el('a');
  a.href = URL.createObjectURL(blob);
  a.download = filename;
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
}

// Free a canvas's memory now rather than whenever it is collected.
const release = canvas => {
  if (canvas) canvas.width = canvas.height = 0;
};

// The preview and the download both draw pages here, so the file never shows anything unseen.
async function paintPage(page, maxSide) {
  const base = page.getViewport({ scale: 1 });
  const viewport = page.getViewport({ scale: Math.min(2, maxSide / Math.max(base.width, base.height)) });
  const canvas = document.createElement('canvas');
  canvas.width = Math.max(1, Math.round(viewport.width));
  canvas.height = Math.max(1, Math.round(viewport.height));
  const ctx = canvas.getContext('2d');
  ctx.fillStyle = '#ffffff';
  ctx.fillRect(0, 0, canvas.width, canvas.height);
  await page.render({ canvasContext: ctx, viewport, intent: 'print' }).promise;
  page.cleanup();
  return { canvas, widthPt: base.width, heightPt: base.height };
}

if (typeof document !== 'undefined') {
  const drop = $('drop');
  const status = $('status');
  const visualPanel = $('visual-panel');
  const visualMeta = $('visual-meta');
  const boxCount = $('box-count');
  const pdfBar = $('pdf-bar');
  const prevPageBtn = $('prev-page');
  const nextPageBtn = $('next-page');
  const pageInfo = $('page-info');
  const pdfQuery = $('pdf-query');
  const pdfSearchBtn = $('pdf-search-btn');
  const pdfAutoBtn = $('pdf-auto-btn');
  const imgFormatWrap = $('img-format-wrap');
  const undoBoxBtn = $('undo-box');
  const delBoxBtn = $('del-box');
  const clearPageBtn = $('clear-page');
  const stage = $('stage');
  const visualExportBtn = $('visual-export');
  const visualClearBtn = $('visual-clear');
  const visualStatus = $('visual-status');

  const textPanel = $('text-panel');
  const textMeta = $('text-meta');
  const textCount = $('text-count');
  const textCats = $('text-cats');
  const customTerms = $('custom-terms');
  const optCase = $('opt-case');
  const optRegex = $('opt-regex');
  const textErr = $('text-err');
  const matchDetails = $('match-details');
  const matchSummary = $('match-summary');
  const matchList = $('match-list');
  const textPreview = $('text-preview');
  const textExportBtn = $('text-export');
  const textCopyBtn = $('text-copy');
  const textClearBtn = $('text-clear');
  const textStatus = $('text-status');

  let generation = 0;
  let nextBoxId = 1;
  let state = null;

  const setStatus = (cls, msg) => {
    status.className = cls;
    status.textContent = msg;
  };

  const setVisualStatus = (cls, msg) => {
    visualStatus.className = cls;
    visualStatus.textContent = msg;
  };

  const setTextStatus = (cls, msg) => {
    textStatus.className = cls;
    textStatus.textContent = msg;
  };

  function selectedFill() {
    return document.querySelector('input[name="fill-color"]:checked')?.value || '#000000';
  }

  function selectedImgFormat() {
    return document.querySelector('input[name="img-format"]:checked')?.value || 'image/png';
  }

  function selectedTextStyle() {
    return document.querySelector('input[name="text-style"]:checked')?.value || 'redacted';
  }

  function enabledCategories() {
    const set = new Set();
    for (const input of textCats.querySelectorAll('input[name="cat"]:checked')) {
      set.add(input.value);
    }
    return set;
  }

  function clearWorkspace() {
    generation++;
    textSeq++;
    regexJob?.cancel();
    if (state?.pdfDoc) {
      state.pdfDoc.destroy().catch(() => {});
    }
    release(state?.sourceCanvas);
    release(state?.baseCanvas);
    release(stage);
    state = null;
    visualPanel.hidden = true;
    textPanel.hidden = true;
    pdfBar.hidden = true;
    imgFormatWrap.hidden = true;
    setStatus('', '');
    setVisualStatus('note', '');
    setTextStatus('note', '');
    textErr.hidden = true;
    textErr.textContent = '';
    textCount.textContent = '';
    visualExportBtn.removeAttribute('aria-busy');
    customTerms.value = '';
    pdfQuery.value = '';
    matchList.replaceChildren();
    matchDetails.hidden = true;
    textPreview.textContent = '';
  }

  // ── Visual (image + PDF) editor ────────────────────────────────────────────

  function pageBoxes(page) {
    return state?.boxes ? state.boxes.filter(b => b.page === page) : [];
  }

  function syncVisualControls() {
    if (!state || (state.kind !== 'image' && state.kind !== 'pdf')) return;
    const total = state.boxes.length;
    const onPage = pageBoxes(state.page).length;
    if (state.kind === 'pdf') {
      boxCount.textContent = `${onPage} on this page, ${total} total`;
      pageInfo.textContent = `page ${state.page + 1} of ${state.numPages}`;
      prevPageBtn.disabled = state.page <= 0 || state.busy;
      nextPageBtn.disabled = state.page >= state.numPages - 1 || state.busy;
      clearPageBtn.textContent = 'clear page';
    } else {
      boxCount.textContent = `${total} redaction box${total === 1 ? '' : 'es'}`;
      clearPageBtn.textContent = 'clear boxes';
    }
    undoBoxBtn.disabled = total === 0 || state.busy;
    delBoxBtn.disabled = !state.selectedId || state.busy;
    clearPageBtn.disabled = onPage === 0 || state.busy;
    visualExportBtn.disabled = Boolean(state.busy);
  }

  function drawStage() {
    if (!state?.baseCanvas) return;
    const base = state.baseCanvas;
    if (stage.width !== base.width || stage.height !== base.height) {
      stage.width = base.width;
      stage.height = base.height;
    }
    const ctx = stage.getContext('2d');
    ctx.clearRect(0, 0, stage.width, stage.height);
    ctx.drawImage(base, 0, 0);

    const fill = selectedFill();
    const borderColor = fill === '#ffffff' ? '#1c1512' : '#ece7e2';

    for (const box of pageBoxes(state.page)) {
      const px = boxToPixels(box, stage.width, stage.height);
      ctx.fillStyle = fill;
      ctx.fillRect(px.x, px.y, px.w, px.h);
      if (box.id === state.selectedId) {
        ctx.save();
        ctx.strokeStyle = '#e8452f';
        ctx.lineWidth = Math.max(2, Math.round(stage.width / 350));
        ctx.setLineDash([6, 4]);
        ctx.strokeRect(px.x + 1, px.y + 1, Math.max(0, px.w - 2), Math.max(0, px.h - 2));
        ctx.restore();
      } else if (fill === '#ffffff') {
        ctx.save();
        ctx.strokeStyle = borderColor;
        ctx.lineWidth = 1;
        ctx.strokeRect(px.x + 0.5, px.y + 0.5, Math.max(0, px.w - 1), Math.max(0, px.h - 1));
        ctx.restore();
      }
    }

    if (state.draft) {
      const px = boxToPixels(state.draft, stage.width, stage.height);
      ctx.save();
      ctx.fillStyle = fill === '#ffffff' ? 'rgba(255, 255, 255, 0.78)' : 'rgba(0, 0, 0, 0.75)';
      ctx.fillRect(px.x, px.y, px.w, px.h);
      ctx.strokeStyle = '#e8452f';
      ctx.lineWidth = Math.max(2, Math.round(stage.width / 400));
      ctx.strokeRect(px.x + 1, px.y + 1, Math.max(0, px.w - 2), Math.max(0, px.h - 2));
      ctx.restore();
    }
    syncVisualControls();
  }

  function pointerToNorm(e) {
    const rect = stage.getBoundingClientRect();
    if (!rect.width || !rect.height) return { x: 0, y: 0 };
    return {
      x: (e.clientX - rect.left) / rect.width,
      y: (e.clientY - rect.top) / rect.height,
    };
  }

  let dragStart = null;
  let dragPointerId = null;

  stage.addEventListener('pointerdown', e => {
    if (!state || state.busy || e.button > 0) return;
    e.preventDefault();
    const pt = pointerToNorm(e);
    dragStart = pt;
    dragPointerId = e.pointerId;
    stage.setPointerCapture(e.pointerId);
    state.draft = null;
  });

  stage.addEventListener('pointermove', e => {
    if (!state || dragStart === null || e.pointerId !== dragPointerId) return;
    const pt = pointerToNorm(e);
    state.draft = normalizeRect(dragStart.x, dragStart.y, pt.x, pt.y);
    drawStage();
  });

  const finishDrag = e => {
    if (!state || dragStart === null || e.pointerId !== dragPointerId) return;
    const pt = pointerToNorm(e);
    const rect = normalizeRect(dragStart.x, dragStart.y, pt.x, pt.y);
    dragStart = null;
    dragPointerId = null;
    state.draft = null;

    if (rect) {
      const box = { id: nextBoxId++, page: state.page, ...rect, source: 'manual' };
      state.boxes.push(box);
      state.selectedId = box.id;
      setVisualStatus('note', '');
    } else {
      const hit = hitTestBox(state.boxes, state.page, pt.x, pt.y);
      state.selectedId = hit ? hit.id : null;
    }
    drawStage();
  };

  stage.addEventListener('pointerup', finishDrag);
  stage.addEventListener('pointercancel', () => {
    dragStart = null;
    dragPointerId = null;
    if (state) {
      state.draft = null;
      drawStage();
    }
  });

  for (const radio of document.querySelectorAll('input[name="fill-color"]')) {
    radio.addEventListener('change', drawStage);
  }

  undoBoxBtn.addEventListener('click', () => {
    if (!state?.boxes.length || state.busy) return;
    const popped = state.boxes.pop();
    if (state.selectedId === popped.id) state.selectedId = null;
    if (state.kind === 'pdf' && popped.page !== state.page) {
      renderPdfPage(popped.page);
      return;
    }
    drawStage();
  });

  delBoxBtn.addEventListener('click', () => {
    if (!state?.selectedId || state.busy) return;
    state.boxes = state.boxes.filter(b => b.id !== state.selectedId);
    state.selectedId = null;
    drawStage();
  });

  clearPageBtn.addEventListener('click', () => {
    if (!state || state.busy) return;
    state.boxes = state.boxes.filter(b => b.page !== state.page);
    state.selectedId = null;
    drawStage();
  });

  async function renderPdfPage(pageIndex) {
    if (!state || state.kind !== 'pdf') return;
    const mine = generation;
    state.page = pageIndex;
    state.selectedId = null;
    state.busy = true;
    syncVisualControls();
    setVisualStatus('dim', `rendering page ${pageIndex + 1} of ${state.numPages}...`);

    try {
      const page = await state.pdfDoc.getPage(pageIndex + 1);
      if (mine !== generation) return;
      const { canvas: offscreen } = await paintPage(page, 1600);
      if (mine !== generation) return;
      release(state.baseCanvas);
      state.baseCanvas = offscreen;
      state.busy = false;
      setVisualStatus('note', '');
      drawStage();
    } catch (err) {
      if (mine !== generation) return;
      state.busy = false;
      syncVisualControls();
      setVisualStatus('err', `error: could not render page (${err.message})`);
    }
  }

  prevPageBtn.addEventListener('click', () => {
    if (state?.kind === 'pdf' && state.page > 0 && !state.busy) renderPdfPage(state.page - 1);
  });

  nextPageBtn.addEventListener('click', () => {
    if (state?.kind === 'pdf' && state.page < state.numPages - 1 && !state.busy) renderPdfPage(state.page + 1);
  });

  async function scanPdfForBoxes(matcher, label) {
    if (!state || state.kind !== 'pdf' || state.busy) return;
    const mine = generation;
    state.busy = true;
    syncVisualControls();
    setVisualStatus('dim', `scanning ${state.numPages} page${state.numPages === 1 ? '' : 's'} for ${label}...`);

    let added = 0;
    let matched = 0;
    let firstHitPage = null;
    let notes = 0;
    const checkNotes = () => (notes
      ? ` this pdf has ${notes} note${notes === 1 ? '' : 's'} or form field${notes === 1 ? '' : 's'} that search may not read, so check them yourself.`
      : '');
    try {
      for (let i = 0; i < state.numPages; i++) {
        if (mine !== generation) return;
        const page = await state.pdfDoc.getPage(i + 1);
        const viewport = page.getViewport({ scale: 1 });
        const content = await page.getTextContent();
        const annotations = await page.getAnnotations({ intent: 'print' });
        notes += drawnAnnotations(annotations).length;
        const found = [
          ...findPdfTextBoxes(content.items, viewport, matcher, i, content.styles),
          ...findAnnotationBoxes(annotations, viewport, matcher, i),
        ];
        page.cleanup();
        if (mine !== generation) return;
        matched += found.length;
        for (const box of found) {
          // Skip near-duplicate boxes already placed on the same area.
          const dup = state.boxes.some(existing =>
            existing.page === box.page &&
            Math.abs(existing.x - box.x) < 0.005 &&
            Math.abs(existing.y - box.y) < 0.005 &&
            Math.abs(existing.w - box.w) < 0.008 &&
            Math.abs(existing.h - box.h) < 0.008,
          );
          if (!dup) {
            state.boxes.push({ id: nextBoxId++, ...box });
            added++;
            if (firstHitPage === null) firstHitPage = i;
          }
        }
      }
      if (mine !== generation) return;
      state.busy = false;
      if (added === 0) {
        setVisualStatus('note', matched
          ? `no new boxes for ${label}: every match is already boxed.${checkNotes()}`
          : `no matching text found for ${label}. scanned PDFs without a text layer need manual boxes.${checkNotes()}`);
        drawStage();
      } else {
        setVisualStatus('ok', `added ${added} redaction box${added === 1 ? '' : 'es'} for ${label}. review each page before downloading.${checkNotes()}`);
        if (firstHitPage !== null && firstHitPage !== state.page) {
          await renderPdfPage(firstHitPage);
          setVisualStatus('ok', `added ${added} redaction box${added === 1 ? '' : 'es'} for ${label}. showing page ${firstHitPage + 1}.${checkNotes()}`);
        } else {
          drawStage();
        }
      }
    } catch (err) {
      if (mine !== generation) return;
      state.busy = false;
      syncVisualControls();
      setVisualStatus('err', `error: ${err.message}`);
    }
  }

  pdfSearchBtn.addEventListener('click', () => {
    const query = pdfQuery.value.trim();
    if (!query) {
      setVisualStatus('err', 'enter a word or phrase to search');
      return;
    }
    scanPdfForBoxes(line => mergeMatches(findCustomMatches(line, query)), `"${query}"`);
  });

  pdfQuery.addEventListener('keydown', e => {
    if (e.key === 'Enter') {
      e.preventDefault();
      pdfSearchBtn.click();
    }
  });

  pdfAutoBtn.addEventListener('click', () => {
    const autoCats = new Set(['email', 'phone', 'ssn', 'card', 'secret']);
    scanPdfForBoxes(line => mergeMatches(detectMatches(line, autoCats)), 'sensitive text');
  });

  visualExportBtn.addEventListener('click', async () => {
    if (!state || state.busy) return;
    const mine = generation;
    const fill = selectedFill();
    state.busy = true;
    visualExportBtn.setAttribute('aria-busy', 'true');
    syncVisualControls();

    try {
      if (state.kind === 'image') {
        setVisualStatus('dim', 'burning redactions into a clean image...');
        const format = selectedImgFormat();
        const outCanvas = document.createElement('canvas');
        outCanvas.width = state.sourceCanvas.width;
        outCanvas.height = state.sourceCanvas.height;
        const ctx = outCanvas.getContext('2d');
        if (format === 'image/jpeg') {
          ctx.fillStyle = '#ffffff';
          ctx.fillRect(0, 0, outCanvas.width, outCanvas.height);
        }
        ctx.drawImage(state.sourceCanvas, 0, 0);
        ctx.fillStyle = fill;
        for (const box of state.boxes) {
          const px = boxToPixels(box, outCanvas.width, outCanvas.height);
          ctx.fillRect(px.x, px.y, px.w, px.h);
        }
        const blob = await canvasToBlob(outCanvas, format, format === 'image/jpeg' ? 0.92 : undefined);
        release(outCanvas);
        if (mine !== generation) return;
        const ext = format === 'image/jpeg' ? 'jpg' : 'png';
        const outName = outputName(state.file.name, ext);
        downloadBlob(blob, outName);
        const boxNote = state.boxes.length
          ? `${state.boxes.length} box${state.boxes.length === 1 ? '' : 'es'} burned into pixels`
          : 'no boxes drawn';
        setVisualStatus('ok', `saved ${outName} (${boxNote}, metadata stripped, ${fmtSize(blob.size)}).`);
      } else if (state.kind === 'pdf') {
        const renderedPages = [];
        for (let i = 0; i < state.numPages; i++) {
          if (mine !== generation) return;
          setVisualStatus('dim', `flattening page ${i + 1} of ${state.numPages}...`);
          const page = await state.pdfDoc.getPage(i + 1);
          const { canvas: pageCanvas, widthPt, heightPt } = await paintPage(page, 2400);
          if (mine !== generation) return;
          const ctx = pageCanvas.getContext('2d');

          ctx.fillStyle = fill;
          for (const box of state.boxes) {
            if (box.page !== i) continue;
            const px = boxToPixels(box, pageCanvas.width, pageCanvas.height);
            ctx.fillRect(px.x, px.y, px.w, px.h);
          }

          const jpegBlob = await canvasToBlob(pageCanvas, 'image/jpeg', 0.92);
          const jpegBytes = new Uint8Array(await jpegBlob.arrayBuffer());
          renderedPages.push({
            widthPt,
            heightPt,
            pixelWidth: pageCanvas.width,
            pixelHeight: pageCanvas.height,
            jpegBytes,
          });
          release(pageCanvas);
        }

        if (mine !== generation) return;
        const pdfBytes = buildFlattenedPdf(renderedPages);
        const blob = new Blob([pdfBytes], { type: 'application/pdf' });
        const outName = outputName(state.file.name, 'pdf');
        downloadBlob(blob, outName);
        const boxNote = state.boxes.length
          ? `${state.boxes.length} box${state.boxes.length === 1 ? '' : 'es'} burned in`
          : 'no boxes drawn';
        setVisualStatus(
          'ok',
          `saved ${outName} (${state.numPages} page${state.numPages === 1 ? '' : 's'}, ${boxNote}, flattened with no hidden text or metadata, ${fmtSize(blob.size)}).`,
        );
      }
    } catch (err) {
      if (mine !== generation) return;
      setVisualStatus('err', `error: ${err.message}`);
    } finally {
      if (state && mine === generation) {
        state.busy = false;
        visualExportBtn.removeAttribute('aria-busy');
        syncVisualControls();
      }
    }
  });

  visualClearBtn.addEventListener('click', clearWorkspace);

  // ── Text editor ────────────────────────────────────────────────────────────

  let textSeq = 0;
  let regexJob = null;

  // Resolves to the matches, or null if a newer run replaced this one.
  function runRegex(text, terms, options) {
    regexJob?.cancel();
    return new Promise((resolve, reject) => {
      const worker = new Worker(new URL('./redact/regex-worker.js', import.meta.url), { type: 'module' });
      const finish = (settle, value) => {
        clearTimeout(timer);
        worker.terminate();
        regexJob = null;
        settle(value);
      };
      const timer = setTimeout(
        () => finish(reject, new Error('pattern took too long to run. try a simpler one')),
        REGEX_TIMEOUT_MS,
      );
      worker.onmessage = ({ data }) => (
        data.error ? finish(reject, new Error(data.error)) : finish(resolve, data.matches)
      );
      worker.onerror = () => finish(reject, new Error('could not run the pattern'));
      regexJob = { cancel: () => finish(resolve, null) };
      worker.postMessage({ text, terms, options });
    });
  }

  // Download and copy stay off until the output reflects every current choice.
  const setTextReady = ready => {
    textExportBtn.disabled = !ready;
    textCopyBtn.disabled = !ready;
  };

  async function refreshTextRedaction() {
    if (!state || state.kind !== 'text') return;
    const seq = ++textSeq;
    regexJob?.cancel();
    setTextReady(false);
    setTextStatus('note', '');
    textErr.hidden = true;
    textErr.textContent = '';

    const cats = enabledCategories();
    const options = { caseSensitive: optCase.checked };
    let detected = [];
    let custom = [];
    try {
      detected = detectMatches(state.sourceText, cats);
      if (optRegex.checked && customTerms.value.trim()) {
        setTextStatus('dim', 'running pattern...');
        custom = await runRegex(state.sourceText, customTerms.value, options);
        if (seq !== textSeq || !custom) return;
        setTextStatus('note', '');
      } else {
        custom = findCustomMatches(state.sourceText, customTerms.value, options);
      }
    } catch (err) {
      if (seq !== textSeq) return;
      textErr.hidden = false;
      textErr.textContent = `error: ${err.message}`;
      setTextStatus('note', 'download and copy are off until this is fixed.');
      textCount.textContent = '';
      textPreview.textContent = '';
      matchDetails.hidden = true;
      matchList.replaceChildren();
      return;
    }

    const merged = mergeMatches([...detected, ...custom]);
    const validIds = new Set(merged.map(m => m.id));
    for (const id of [...state.excluded]) {
      if (!validIds.has(id)) state.excluded.delete(id);
    }

    const result = redactText(state.sourceText, merged, {
      style: selectedTextStyle(),
      excluded: state.excluded,
    });
    state.redactedText = result.text;
    state.redactedCount = result.count;
    setTextReady(true);

    const totalFound = merged.length;
    textCount.textContent = `${result.count} of ${totalFound} match${totalFound === 1 ? '' : 'es'} redacted`;

    const PREVIEW_CAP = 120000;
    textPreview.textContent = result.text.length > PREVIEW_CAP
      ? `${result.text.slice(0, PREVIEW_CAP)}\n\n[preview truncated at 120,000 characters; the full file is included when you download or copy]`
      : result.text;

    if (totalFound > 0) {
      matchDetails.hidden = false;
      matchSummary.textContent = `review matched items (${totalFound})`;
      const frag = document.createDocumentFragment();
      const shown = merged.slice(0, 200);
      for (const m of shown) {
        const cb = el('input');
        cb.type = 'checkbox';
        cb.checked = !state.excluded.has(m.id);
        cb.setAttribute('aria-label', `redact ${m.category} match`);
        cb.addEventListener('change', () => {
          if (cb.checked) state.excluded.delete(m.id);
          else state.excluded.add(m.id);
          refreshTextRedaction();
        });
        const row = el('li', 'redact-match-item',
          el('label', 'redact-match-toggle', cb, tag(m.category.toUpperCase(), m.category === 'secret' ? 'high' : '')),
          el('span', 'redact-match-val', secret(m.value, `${m.category} match`)),
          el('span', 'dim redact-match-hint', maskPreview(m.value)),
        );
        frag.append(row);
      }
      if (totalFound > shown.length) {
        const kept = merged.slice(shown.length).filter(m => state.excluded.has(m.id)).length;
        const rest = totalFound - shown.length - kept;
        frag.append(el('li', 'dim', `showing first ${shown.length} of ${totalFound} matches. of the others, ${rest} are redacted in the output${kept ? ` and ${kept} you unticked are not` : ''}.`));
      }
      matchList.replaceChildren(frag);
    } else {
      matchDetails.hidden = true;
      matchList.replaceChildren();
    }
  }

  for (const input of textCats.querySelectorAll('input[name="cat"]')) {
    input.addEventListener('change', refreshTextRedaction);
  }
  customTerms.addEventListener('input', refreshTextRedaction);
  optCase.addEventListener('change', refreshTextRedaction);
  optRegex.addEventListener('change', refreshTextRedaction);
  for (const radio of document.querySelectorAll('input[name="text-style"]')) {
    radio.addEventListener('change', refreshTextRedaction);
  }

  textExportBtn.addEventListener('click', () => {
    if (!state || state.kind !== 'text') return;
    const blob = new Blob([state.redactedText], { type: 'text/plain;charset=utf-8' });
    const outName = outputName(state.file.name);
    downloadBlob(blob, outName);
    setTextStatus('ok', `saved ${outName} (${state.redactedCount} redaction${state.redactedCount === 1 ? '' : 's'}, ${fmtSize(blob.size)}).`);
  });

  textCopyBtn.addEventListener('click', async () => {
    if (!state || state.kind !== 'text') return;
    try {
      await navigator.clipboard.writeText(state.redactedText);
      setTextStatus('ok', `copied redacted text (${state.redactedCount} redaction${state.redactedCount === 1 ? '' : 's'}).`);
    } catch {
      setTextStatus('err', 'could not copy to clipboard. use download instead.');
    }
  });

  textClearBtn.addEventListener('click', clearWorkspace);

  // ── File loading ───────────────────────────────────────────────────────────

  async function openFile(file) {
    clearWorkspace();
    const mine = generation;

    if (!file) return;
    if (file.size > MAX_FILE_SIZE) {
      setStatus('err', `error: ${file.name} is larger than 50 MB.`);
      return;
    }

    setStatus('dim', `reading ${file.name}...`);
    let bytes;
    try {
      bytes = new Uint8Array(await file.arrayBuffer());
    } catch {
      if (mine !== generation) return;
      setStatus('err', `error: could not read ${file.name}.`);
      return;
    }
    if (mine !== generation) return;

    const info = classifyBytes(bytes);
    if (!info) {
      setStatus('err', `error: ${file.name} is not a supported format. drop an image (png, jpeg, webp, gif, avif, bmp), a pdf, or a plain text file.`);
      return;
    }

    if (info.kind === 'image') {
      let bitmap;
      try {
        bitmap = await createImageBitmap(file);
        if (mine !== generation) return;
        const sourceCanvas = document.createElement('canvas');
        if (!imageFits(bitmap.width, bitmap.height)) {
          setStatus('err', `error: ${file.name} is ${bitmap.width}x${bitmap.height}. images are limited to 64 megapixels.`);
          return;
        }
        sourceCanvas.width = bitmap.width;
        sourceCanvas.height = bitmap.height;
        sourceCanvas.getContext('2d').drawImage(bitmap, 0, 0);

        const maxPreview = 1400;
        const scale = Math.min(1, maxPreview / Math.max(bitmap.width, bitmap.height));
        const previewCanvas = document.createElement('canvas');
        previewCanvas.width = Math.max(1, Math.round(bitmap.width * scale));
        previewCanvas.height = Math.max(1, Math.round(bitmap.height * scale));
        previewCanvas.getContext('2d').drawImage(sourceCanvas, 0, 0, previewCanvas.width, previewCanvas.height);

        state = {
          kind: 'image',
          file,
          mime: info.mime,
          sourceCanvas,
          baseCanvas: previewCanvas,
          page: 0,
          boxes: [],
          selectedId: null,
          draft: null,
          busy: false,
        };
      } catch {
        if (mine !== generation) return;
        setStatus('err', `error: browser could not decode ${file.name}.`);
        return;
      } finally {
        bitmap?.close();
      }

      const defaultFormat = info.mime === 'image/jpeg' ? 'image/jpeg' : 'image/png';
      const fmtRadio = document.querySelector(`input[name="img-format"][value="${defaultFormat}"]`);
      if (fmtRadio) fmtRadio.checked = true;
      imgFormatWrap.hidden = false;
      pdfBar.hidden = true;
      visualMeta.textContent = `${file.name} (${IMAGE_TYPES[info.mime]?.label || 'image'}, ${state.sourceCanvas.width}x${state.sourceCanvas.height}, ${fmtSize(file.size)})`;
      visualPanel.hidden = false;
      setStatus('', '');
      drawStage();
      return;
    }

    if (info.kind === 'pdf') {
      setStatus('dim', 'loading pdf engine locally...');
      let pdfDoc;
      try {
        const pdfjs = await loadPdfJs();
        if (mine !== generation) return;
        const task = pdfjs.getDocument({
          data: bytes,
          isEvalSupported: false,
          useSystemFonts: true,
        });
        pdfDoc = await task.promise;
        if (mine !== generation) {
          pdfDoc.destroy().catch(() => {});
          return;
        }
        if (pdfDoc.numPages > MAX_PDF_PAGES) {
          pdfDoc.destroy().catch(() => {});
          setStatus('err', `error: ${file.name} has ${pdfDoc.numPages} pages (limit is ${MAX_PDF_PAGES} pages).`);
          return;
        }
      } catch (err) {
        if (mine !== generation) return;
        const msg = err?.name === 'PasswordException'
          ? 'password-protected pdfs cannot be opened here'
          : 'could not open pdf (file may be damaged or encrypted)';
        setStatus('err', `error: ${msg}.`);
        return;
      }

      state = {
        kind: 'pdf',
        file,
        pdfDoc,
        numPages: pdfDoc.numPages,
        page: 0,
        baseCanvas: null,
        boxes: [],
        selectedId: null,
        draft: null,
        busy: false,
      };
      imgFormatWrap.hidden = true;
      pdfBar.hidden = false;
      visualMeta.textContent = `${file.name} (PDF, ${pdfDoc.numPages} page${pdfDoc.numPages === 1 ? '' : 's'}, ${fmtSize(file.size)})`;
      visualPanel.hidden = false;
      setStatus('', '');
      await renderPdfPage(0);
      return;
    }

    if (info.kind === 'text') {
      if (file.size > MAX_TEXT_SIZE) {
        setStatus('err', `error: text files are limited to 10 MB (${file.name} is ${fmtSize(file.size)}).`);
        return;
      }
      state = {
        kind: 'text',
        file,
        sourceText: info.text,
        redactedText: info.text,
        redactedCount: 0,
        excluded: new Set(),
      };
      textMeta.textContent = `${file.name} (text, ${fmtSize(file.size)})`;
      textPanel.hidden = false;
      setStatus('', '');
      refreshTextRedaction();
    }
  }

  onFiles(drop, files => {
    if (files.length) openFile(files[0]);
  });

  // Keyboard shortcuts for visual editing.
  document.addEventListener('keydown', e => {
    if (!state || (state.kind !== 'image' && state.kind !== 'pdf')) return;
    const editing = Boolean(e.target?.closest?.('input, textarea, select, [contenteditable="true"]'));
    if (editing) return;
    if ((e.key === 'Delete' || e.key === 'Backspace') && state.selectedId && !state.busy) {
      e.preventDefault();
      delBoxBtn.click();
    } else if ((e.ctrlKey || e.metaKey) && !e.shiftKey && e.key.toLowerCase() === 'z' && state.boxes.length && !state.busy) {
      e.preventDefault();
      undoBoxBtn.click();
    } else if (state.kind === 'pdf' && e.key === 'ArrowLeft' && state.page > 0 && !state.busy) {
      e.preventDefault();
      renderPdfPage(state.page - 1);
    } else if (state.kind === 'pdf' && e.key === 'ArrowRight' && state.page < state.numPages - 1 && !state.busy) {
      e.preventDefault();
      renderPdfPage(state.page + 1);
    }
  });

  addEventListener('kapadia:cancel', e => {
    if (!state) return;
    if (state.draft || state.selectedId) {
      e.preventDefault();
      dragStart = null;
      dragPointerId = null;
      state.draft = null;
      state.selectedId = null;
      drawStage();
    }
  });

  addEventListener('kapadia:clear', clearWorkspace);
}
