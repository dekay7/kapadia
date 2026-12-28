---
title: EXIF inspector
desc: read and strip photo metadata
order: 8
---
Reads the metadata in JPEG, PNG, WebP, HEIC, TIFF, and AVIF files. The format is taken from the file's contents, not its name. Up to 10 files, 50 MB each.

## Privacy score

The score starts at 100. Each row counts once.

| Metadata | Points |
|---|---|
| GPS coordinates | -40 |
| camera or lens serial number | -20 |
| artist, author, owner, creator, credit, or copyright | -15 |
| time the photo was taken | -10 |
| camera or lens make and model | -10 |
| software | -5 |

| Score | Grade |
|---|---|
| 90 to 100 | A |
| 75 to 89 | B |
| 60 to 74 | C |
| 40 to 59 | D |
| 0 to 39 | F |

The score covers only these fields. Read the other tags too: comments, captions, and place names can give you away. If the metadata cannot be fully read, no score is given.

## Stripping

Stripping redraws the image and saves a new copy without the metadata. Your original is not changed.

- PNG stays PNG and WebP stays WebP where your browser can write it. Everything else is saved as JPEG.
- JPEG and WebP copies are recompressed, so there is a small loss of quality. Animation is not kept.
- The browser must be able to open the image. Most browsers other than Safari cannot open HEIC or TIFF, so those cannot be stripped there.
- What is visible in the picture stays visible.

## Privacy

Files are read in your browser and never uploaded. The map link opens OpenStreetMap, which gets the coordinates and your IP address only if you click it.
