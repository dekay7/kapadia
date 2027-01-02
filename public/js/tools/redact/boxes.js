// Normalized redaction box geometry and PDF text-to-box mapping.

const MIN_BOX = 0.004;

const clamp01 = n => (n < 0 ? 0 : n > 1 ? 1 : n);

/** Turn two normalized corner points into a clamped box, or null if too small. */
export function normalizeRect(x1, y1, x2, y2) {
  const left = clamp01(Math.min(x1, x2));
  const top = clamp01(Math.min(y1, y2));
  const right = clamp01(Math.max(x1, x2));
  const bottom = clamp01(Math.max(y1, y2));
  const w = right - left;
  const h = bottom - top;
  if (w < MIN_BOX && h < MIN_BOX) return null;
  if (w < 0.001 || h < 0.001) return null;
  return { x: left, y: top, w, h };
}

/** Return the topmost box on a page containing normalized point (nx, ny), or null. */
export function hitTestBox(boxes, page, nx, ny) {
  for (let i = boxes.length - 1; i >= 0; i--) {
    const b = boxes[i];
    if (b.page !== page) continue;
    if (nx >= b.x && nx <= b.x + b.w && ny >= b.y && ny <= b.y + b.h) return b;
  }
  return null;
}

/** Convert a normalized box to integer pixel coordinates, rounding outward so edges never leak. */
export function boxToPixels(box, width, height) {
  const x0 = Math.max(0, Math.floor(box.x * width));
  const y0 = Math.max(0, Math.floor(box.y * height));
  const x1 = Math.min(width, Math.ceil((box.x + box.w) * width));
  const y1 = Math.min(height, Math.ceil((box.y + box.h) * height));
  return { x: x0, y: y0, w: Math.max(0, x1 - x0), h: Math.max(0, y1 - y0) };
}

/** Multiply two 6-element 2D affine matrices [a, b, c, d, e, f]. */
function mulTransform(m1, m2) {
  return [
    m1[0] * m2[0] + m1[2] * m2[1],
    m1[1] * m2[0] + m1[3] * m2[1],
    m1[0] * m2[2] + m1[2] * m2[3],
    m1[1] * m2[2] + m1[3] * m2[3],
    m1[0] * m2[4] + m1[2] * m2[5] + m1[4],
    m1[1] * m2[4] + m1[3] * m2[5] + m1[5],
  ];
}

/** Bounding box of points. */
function bounds(points) {
  const xs = points.map(p => p[0]);
  const ys = points.map(p => p[1]);
  const x = Math.min(...xs);
  const y = Math.min(...ys);
  return { x, y, w: Math.max(...xs) - x, h: Math.max(...ys) - y };
}

/** Convert a PDF.js text item into a viewport pixel rectangle { x, y, w, h }, at any rotation. */
export function pdfItemRect(item, viewport, vertical = false) {
  if (!item?.str || !item.transform || !viewport?.transform) return null;
  const tx = mulTransform(viewport.transform, item.transform);
  // Taken from the transform, because viewport.scale leaves out a page's own unit size (UserUnit).
  const scale = Math.hypot(viewport.transform[0], viewport.transform[1]) || 1;
  const size = Math.hypot(tx[2], tx[3]) || Math.hypot(tx[0], tx[1]) || 10;
  const height = item.height > 0 ? item.height * scale : size;
  const width = item.width > 0 ? item.width * scale : size * item.str.length * 0.55;

  // Unit vectors along the text and up from its baseline, in viewport pixels.
  const len = Math.hypot(tx[0], tx[1]) || 1;
  const along = [tx[0] / len, tx[1] / len];
  const up = [tx[2] / size, tx[3] / size];
  const at = (a, u) => [tx[4] + along[0] * a + up[0] * u, tx[5] + along[1] * a + up[1] * u];

  // Vertical writing runs downwards from the origin, centred on it.
  const [a0, a1, u0, u1] = vertical
    ? [-size * 0.6, size * 0.6, -height, size]
    : [0, width, -height * 0.3, height * 0.95];
  return bounds([at(a0, u0), at(a1, u0), at(a0, u1), at(a1, u1)]);
}

// Order text runs the way they read, using page coordinates so a rotated page changes nothing.
function textLines(items) {
  const runs = items.filter(item => item?.str?.trim() && item.transform)
    .map(item => ({ item, angle: Math.atan2(item.transform[1], item.transform[0]) }))
    .sort((p, q) => p.angle - q.angle);

  // Runs tilted by nearly the same amount, as on a scanned page, share one direction: that of most
  // of the text, so that one slanted stamp cannot tip the rest.
  const weight = new Map();
  for (const run of runs) {
    const key = run.angle.toFixed(3);
    weight.set(key, (weight.get(key) || 0) + run.item.str.length);
  }
  const common = [...weight].sort((p, q) => q[1] - p[1]).map(([key]) => Number(key));
  for (const run of runs) {
    const shared = common.find(angle => Math.abs(angle - run.angle) <= 0.015);
    const [, , c, d, e, f] = run.item.transform;
    run.angle = shared;
    run.along = Math.cos(shared) * e + Math.sin(shared) * f;
    run.across = -Math.sin(shared) * e + Math.cos(shared) * f;
    run.size = Math.hypot(c, d) || 10;
  }
  runs.sort((p, q) => p.angle - q.angle || q.across - p.across || p.along - q.along);

  const lines = [];
  for (const run of runs) {
    const line = lines[lines.length - 1];
    if (line && line.angle === run.angle && Math.abs(line.across - run.across) <= Math.max(line.size, run.size) * 0.55) {
      line.runs.push(run);
      line.size = Math.max(line.size, run.size);
    } else {
      lines.push({ angle: run.angle, across: run.across, size: run.size, runs: [run] });
    }
  }
  for (const line of lines) line.runs.sort((p, q) => p.along - q.along);
  return lines;
}

function toBox(rect, viewport, page, hit) {
  const padX = 2.5;
  const padY = 2;
  const norm = normalizeRect(
    (rect.x - padX) / viewport.width,
    (rect.y - padY) / viewport.height,
    (rect.x + rect.w + padX) / viewport.width,
    (rect.y + rect.h + padY) / viewport.height,
  );
  return norm && { ...norm, page, source: hit.category === 'custom' ? 'search' : 'auto', label: hit.category || 'match' };
}

const gapBetween = (prev, run) => run.along - (prev.along + prev.item.width);

// Join lines of runs into one string, remembering which part of it each run became.
function layout(lines, read = str => str) {
  let text = '';
  const spans = [];
  lines.forEach((line, index) => {
    if (index) text += '\n';
    line.forEach((run, i) => {
      if (i && gapBetween(line[i - 1], run) > run.size * 0.18) text += ' ';
      const start = text.length;
      text += read(run.item.str);
      spans.push({ start, end: text.length, line: index, item: run.item });
    });
  });
  return { text, spans };
}

// The same lines read one column at a time: split at wide gaps, then group by where each part starts.
function columns(lines, split, indent) {
  const parts = [];
  for (const line of lines) {
    let part = [];
    for (const run of line.runs) {
      if (part.length && gapBetween(part[part.length - 1], run) > run.size * split) {
        parts.push(part);
        part = [];
      }
      part.push(run);
    }
    parts.push(part);
  }
  const groups = [];
  for (const part of [...parts].sort((p, q) => p[0].along - q[0].along)) {
    const group = groups[groups.length - 1];
    // Wide enough to keep an indented first line in its column.
    if (group && part[0].along - group.along <= part[0].size * indent) group.parts.push(part);
    else groups.push({ along: part[0].along, parts: [part] });
  }
  return groups.flatMap(group => group.parts.sort((p, q) => q[0].across - p[0].across));
}

// Letter-spaced text arrives as "j a n e". Drop the gaps between single characters, keeping track
// of where each span moved to.
function unspaced({ text, spans }) {
  const moved = [];
  let out = '';
  for (let i = 0; i < text.length; i++) {
    moved[i] = out.length;
    const between = text[i] === ' ' && /^\S$/.test(text[i - 1] || '') && /^\S$/.test(text[i + 1] || '')
      && !/\S/.test(text[i - 2] || '') && !/\S/.test(text[i + 2] || '');
    if (!between) out += text[i];
  }
  moved[text.length] = out.length;
  return { text: out, spans: spans.map(s => ({ ...s, start: moved[s.start], end: moved[s.end] })) };
}

/**
 * Run matcher(pageText) -> [{ start, end, category }] over the page, one line per text line, and
 * return normalized [0..1] boxes. A box covers every whole text run that a match touches: PDF.js
 * does not say where single letters sit, and a guess can leave some showing.
 */
export function findPdfTextBoxes(items, viewport, matcher, page = 0, styles = {}) {
  if (!items?.length || !viewport?.width || !viewport?.height) return [];

  // A page can be read more than one way, and a match in any reading counts.
  const lines = textLines(items);
  const rows = layout(lines.map(line => line.runs));
  const boxes = new Map();
  // Spaced letters are closed up within each run first, which keeps the gaps between words.
  const words = layout(lines.map(line => line.runs), str => unspaced({ text: str, spans: [] }).text);
  for (const { text, spans } of [rows, layout(columns(lines, 0.7, 3.5)), layout(columns(lines, 1.5, 1.5)), unspaced(rows), words]) {
    for (const hit of matcher(text)) {
      const byLine = new Map();
      for (const span of spans) {
        if (hit.start >= span.end || hit.end <= span.start) continue;
        const rect = pdfItemRect(span.item, viewport, styles[span.item.fontName]?.vertical);
        if (!rect) continue;
        const corners = byLine.get(span.line) || [];
        corners.push([rect.x, rect.y], [rect.x + rect.w, rect.y + rect.h]);
        byLine.set(span.line, corners);
      }
      for (const corners of byLine.values()) {
        const box = toBox(bounds(corners), viewport, page, hit);
        if (box) boxes.set([box.x, box.y, box.w, box.h].map(n => n.toFixed(4)).join(), box);
      }
    }
  }
  return [...boxes.values()];
}

/** Notes and form fields are drawn on the page but are not part of its text. */
export const drawnAnnotations = annotations => annotations.filter(a => a.subtype !== 'Link' && a.subtype !== 'Popup');

/** Box each note or form field whose readable contents match. */
export function findAnnotationBoxes(annotations, viewport, matcher, page = 0) {
  const boxes = [];
  for (const note of drawnAnnotations(annotations)) {
    const values = [note.fieldValue, note.buttonValue].flat().filter(v => typeof v === 'string' && v);
    const text = [
      note.contentsObj?.str,
      ...(note.textContent || []),
      ...values.map(v => (note.fieldName ? `${note.fieldName}: ${v}` : v)),
      ...values,
    ].filter(Boolean).join('\n');
    const [hit] = text ? matcher(text) : [];
    if (!hit || !note.rect) continue;
    const [x1, y1, x2, y2] = viewport.convertToViewportRectangle(note.rect);
    const box = toBox(bounds([[x1, y1], [x2, y2]]), viewport, page, hit);
    if (box) boxes.push(box);
  }
  return boxes;
}
