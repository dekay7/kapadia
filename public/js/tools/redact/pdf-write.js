// Pure-JS flattened PDF 1.4 writer.
// Emits rasterized page images only: zero text layer, annotations, forms, scripts, or metadata.

const ENC = new TextEncoder();

function concatBytes(chunks) {
  let total = 0;
  for (const c of chunks) total += c.length;
  const out = new Uint8Array(total);
  let at = 0;
  for (const c of chunks) {
    out.set(c, at);
    at += c.length;
  }
  return out;
}

const asciiBytes = str => ENC.encode(str);
const fmtNum = n => (Number.isInteger(n) ? String(n) : Number(n.toFixed(2)).toString());

/**
 * Build a clean, flattened PDF 1.4 document from rasterized JPEG pages.
 * @param {Array<{widthPt: number, heightPt: number, pixelWidth: number, pixelHeight: number, jpegBytes: Uint8Array}>} pages
 * @returns {Uint8Array}
 */
export function buildFlattenedPdf(pages) {
  if (!Array.isArray(pages) || !pages.length) {
    throw new Error('at least one page is required');
  }

  for (let i = 0; i < pages.length; i++) {
    const p = pages[i];
    if (!(p?.jpegBytes instanceof Uint8Array) || p.jpegBytes.length < 4 || p.jpegBytes[0] !== 0xff || p.jpegBytes[1] !== 0xd8) {
      throw new Error(`page ${i + 1} is not a valid jpeg image`);
    }
    if (![p.widthPt, p.heightPt, p.pixelWidth, p.pixelHeight].every(n => Number.isFinite(n) && n > 0)) {
      throw new Error(`page ${i + 1} has invalid dimensions`);
    }
  }

  const chunks = [];
  let offset = 0;
  const push = bytes => {
    chunks.push(bytes);
    offset += bytes.length;
  };

  // Header + standard binary marker comment.
  push(Uint8Array.from([0x25, 0x50, 0x44, 0x46, 0x2d, 0x31, 0x2e, 0x34, 0x0a, 0x25, 0xe2, 0xe3, 0xcf, 0xd3, 0x0a]));

  // Object numbering:
  // 1 = Catalog
  // 2 = Pages
  // For page i (0-based):
  //   3 + i*3 = Image XObject
  //   4 + i*3 = Page content stream
  //   5 + i*3 = Page dictionary
  const totalObjects = 2 + pages.length * 3;
  const offsets = new Array(totalObjects + 1).fill(0);

  const writeObj = (id, bodyChunks) => {
    offsets[id] = offset;
    push(asciiBytes(`${id} 0 obj\n`));
    for (const c of bodyChunks) push(c);
    push(asciiBytes('\nendobj\n'));
  };

  const kids = pages.map((_, i) => `${5 + i * 3} 0 R`).join(' ');
  writeObj(1, [asciiBytes('<< /Type /Catalog /Pages 2 0 R >>')]);
  writeObj(2, [asciiBytes(`<< /Type /Pages /Count ${pages.length} /Kids [ ${kids} ] >>`)]);

  for (let i = 0; i < pages.length; i++) {
    const p = pages[i];
    const imgId = 3 + i * 3;
    const contentId = 4 + i * 3;
    const pageId = 5 + i * 3;
    const wPt = fmtNum(p.widthPt);
    const hPt = fmtNum(p.heightPt);

    writeObj(imgId, [
      asciiBytes(
        `<< /Type /XObject /Subtype /Image /Width ${Math.round(p.pixelWidth)} /Height ${Math.round(p.pixelHeight)} ` +
        `/ColorSpace /DeviceRGB /BitsPerComponent 8 /Filter /DCTDecode /Length ${p.jpegBytes.length} >>\nstream\n`,
      ),
      p.jpegBytes,
      asciiBytes('\nendstream'),
    ]);

    const drawCmd = asciiBytes(`q\n${wPt} 0 0 ${hPt} 0 0 cm\n/Im0 Do\nQ\n`);
    writeObj(contentId, [
      asciiBytes(`<< /Length ${drawCmd.length} >>\nstream\n`),
      drawCmd,
      asciiBytes('endstream'),
    ]);

    writeObj(pageId, [
      asciiBytes(
        `<< /Type /Page /Parent 2 0 R /MediaBox [0 0 ${wPt} ${hPt}] ` +
        `/Resources << /ProcSet [/PDF /ImageC] /XObject << /Im0 ${imgId} 0 R >> >> ` +
        `/Contents ${contentId} 0 R >>`,
      ),
    ]);
  }

  const xrefOffset = offset;
  let xref = `xref\n0 ${totalObjects + 1}\n0000000000 65535 f \n`;
  for (let id = 1; id <= totalObjects; id++) {
    xref += `${String(offsets[id]).padStart(10, '0')} 00000 n \n`;
  }
  xref += `trailer\n<< /Size ${totalObjects + 1} /Root 1 0 R >>\nstartxref\n${xrefOffset}\n%%EOF\n`;
  push(asciiBytes(xref));

  return concatBytes(chunks);
}
