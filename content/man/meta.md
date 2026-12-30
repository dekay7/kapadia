---
title: Metadata inspector
desc: read and strip metadata from files
order: 12
was: tool-exif
---
Reads and removes hidden metadata across images, documents, audio, video, and archives. File formats are detected from the file's bytes, not its name. Up to 10 files, 50 MB each.

## Supported formats

| Category | Formats | What is inspected | How stripping works |
|---|---|---|---|
| Images | JPEG, PNG, WebP, GIF, SVG | EXIF, XMP, IPTC, GPS, comments, other camera and editor data, data after the picture, PNG text/time/ICC chunks, SVG RDF/XMP, Illustrator data, editor and local file paths | Lossless binary stripping (rotated JPEGs re-encode to keep orientation) |
| Images (re-encoded) | HEIC, TIFF, AVIF | EXIF, XMP, IPTC, GPS | Redrawn via canvas where your browser can decode the format |
| Documents | PDF | Info dictionary, XMP metadata (compressed or plain), document ID, revisions, signatures, comment authors, photos inside | Offset-preserving binary scrub across all revisions |
| Office & ebooks | DOCX, XLSX, PPTX, ODT, ODS, ODP, EPUB | Author, reviewers (`people.xml`), last editor, company, manager, timestamps, custom properties, attached templates, printer settings, thumbnails, authors of comments and tracked changes, PowerPoint change history, local folders in links and picture descriptions, signatures, e-book store records, photos and clips inside | Rewrites metadata XML, replaces author names with `Author`, removes custom properties, reviewers, change history, printer settings, templates, and thumbnails, cleans ZIP headers |
| Audio | MP3, FLAC, WAV, OGG/Opus, M4A | ID3v1/v2, APE, lyrics, Vorbis/Opus tags, RIFF INFO, Broadcast Wave (`bext`), iXML, iTunes/QuickTime atoms, Apple ID, cover art | Lossless container stripping |
| Video | MP4, MOV, AVI | QuickTime/iTunes tags, ISO-6709 GPS, camera make/model/software, container timestamps, XMP, RIFF INFO, track and encoder names, sensor tracks, dashcam GPS logs | Tags are overwritten in place, so nothing in the file moves |
| Archives | ZIP | Archive and entry comments, creator OS, Unix UID/GID extra fields, macOS resource forks, timestamps | Rebuilds archive without comments, OS tags, Unix ownership fields, or `__MACOSX` forks |

## Privacy score

The score starts at 100. Each row counts once.

| Metadata | Points |
|---|---|
| GPS coordinates or a sensor track | -40 |
| serial number, Apple ID, or local file path | -20 |
| author, owner, editor, or company | -15 |
| creation or capture time | -10 |
| device make, model, or computer name | -10 |
| software, producer, encoder, or template | -5 |

| Score | Grade |
|---|---|
| 90 to 100 | A |
| 75 to 89 | B |
| 60 to 74 | C |
| 40 to 59 | D |
| 0 to 39 | F |

The score covers only these fields. Read the other tags too: comments, titles, and custom properties can give you away. If metadata cannot be fully read, no score is given.

## Stripping caveats

Stripping always downloads a new copy. Your original file is never changed.

- When two or more strippable files are loaded, you can download all clean copies together as `stripped_files.zip`.
- Encrypted PDFs and encrypted ZIP entries cannot be read or stripped here.
- Photos and clips inside Office, OpenDocument, EPUB, PDF, and SVG files are checked and cleaned too. Only the tag that turns a photo the right way up stays. Attached documents, TIFF, HEIC, and JPEG 2000 pictures inside a file cannot be cleaned here. The result names each one, so you can remove it first.
- Files inside a ZIP archive are not opened. Check them one by one.
- A sensor track in a video, where action cameras, drones, and phones log GPS, is removed and its data erased. Subtitles are kept, and some drones write their location there.
- Digitally signed PDFs and documents are flagged: stripping removes metadata and invalidates or removes the signature.
- Comments and tracked changes are part of the document, so they stay, without their authors and dates. The tool flags them so you can remove or accept them in your editor before sharing.
- Attached files and editor data in a PDF, macros, and an Excel file's data connections stay as they are. The result names each one.
- An Ogg file with more than one stream, or a damaged file, is refused rather than half cleaned.
- Most browsers other than Safari cannot decode HEIC or TIFF images, so those cannot be stripped there.
- What is visible or audible in the file stays intact.

## Privacy

Files are read and stripped in your browser and never uploaded. The map link opens OpenStreetMap, which gets the coordinates and your IP address only if you click it.
