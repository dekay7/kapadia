// Names, dates and folder paths that Office, OpenDocument and EPUB files keep inside their parts.
// Inspecting and stripping share one pass, so whatever is reported is also what gets removed.
import {
  decodeXmlEntities, extractXmlBlocks, mapXmlTags, stripXmlBlocks, stripXmlComments, stripXmlTags,
} from './util.js';

const NOBODY = 'Author'; // what Word itself writes when it removes personal information
const NO_DATE = '1970-01-01T00:00:00';

const LOCAL_PATH = /^(?:file:|[a-z]:[\\/]|\\\\|\/(?:users|home)\/)/i;
const PATH_IN_FIELD = /"((?:file:|[a-z]:[\\/]|\\\\|\/(?:users|home)\/)[^"]*)"/gi;

/** The file name at the end of a path. */
const lastPart = path => path.split(/[\\/]+/).filter(Boolean).pop() ?? '';

// The parts a workbook's own cells live in. They are large, and hold only what the reader sees.
const CELLS = /^xl\/(?:worksheets\/|sharedStrings|styles|calcChain|charts\/|tables\/)/i;

const PART = /^(?:(?:word|xl|ppt|customXml)\/.*\.(?:xml|rels)|_rels\/\.rels)$/i;
export const isOfficePart = name => PART.test(name) && !CELLS.test(name);

/** Parts that only record who worked on the file. A clean copy leaves them out. */
export const isOfficeRecord = name => (
  /^ppt\/(?:changesInfos\/|revisionInfo\.xml$)/i.test(name) || /^_xmlsignatures\//i.test(name) || name === 'docMetadata/LabelInfo.xml'
);

export const isCoreProperties = name => (
  /^docProps\/core\d*\.xml$/i.test(name) || /^package\/services\/metadata\/core-properties\/[^/]+\.psmdcp$/i.test(name)
);

/** Data sources. Their paths and account names are part of how the workbook refreshes, so they are named, not cleaned. */
export const isDataSource = (name, xml) => (
  /^xl\/connections\.xml$/i.test(name) || (/^customXml\/item\d+\.xml$/i.test(name) && xml.includes('schemas.microsoft.com/DataMashup'))
);

function collector() {
  const found = new Map();
  return {
    note(key, raw) {
      const val = decodeXmlEntities(raw).trim();
      if (!val || val === NOBODY) return;
      if (!found.has(key)) found.set(key, new Set());
      found.get(key).add(val);
    },
    tags() {
      return [...found].map(([key, values]) => [key, [...values]]);
    },
  };
}

/** Replaces the text of simple elements. to is the new text. */
const setText = (xml, name, to, onText) => xml.replace(
  new RegExp(`(<${name}(?:\\s[^<>]*)?>)([^<]+)(?=</${name}\\s*>)`, 'gi'),
  (_, open, text) => { onText?.(text); return open + to; },
);

/** For one attribute: [key to report it under, new value], or [key, null] to drop it, or nothing to leave it. */
function officeAttribute(part, tag, attr) {
  const local = attr.slice(attr.indexOf(':') + 1);
  if (part.startsWith('word/')) {
    if (local === 'author') return [tag.endsWith(':comment') ? 'CommentAuthors' : 'TrackedChangeAuthors', NOBODY];
    if (local === 'initials') return [null, ''];
    if (attr === 'w:date' || local === 'dateutc') return [null, null];
  }
  if (/^ppt\/(?:commentauthors|authors)\.xml$/.test(part)) {
    if (local === 'name' || local === 'userid') return ['CommentAuthors', NOBODY];
    if (local === 'initials') return [null, ''];
  }
  if (part.startsWith('xl/persons/') && (local === 'displayname' || local === 'userid')) return ['Reviewers', NOBODY];
  if (part.startsWith('xl/pivotcache/')) {
    if (local === 'refreshedby') return ['RefreshedBy', null];
    if (local === 'refresheddate' || local === 'refresheddateiso') return [null, null];
  }
  if (part === 'xl/workbook.xml' && tag === 'filesharing' && local === 'username') return ['ReservedBy', null];
  if (part.startsWith('xl/revisions/') && (local === 'username' || (tag === 'userinfo' && local === 'name'))) return ['TrackedChangeAuthors', NOBODY];
  return null;
}

/** One part of a DOCX, XLSX or PPTX, cleaned, with what was found in it as [key, values] pairs. */
export function scrubOffice(name, source) {
  const { note, tags } = collector();
  const part = name.toLowerCase();
  let xml = mapXmlTags(source, (tag, attr, value) => {
    const rule = officeAttribute(part, tag, attr);
    if (rule) {
      if (rule[0]) note(rule[0], value);
      return rule[1];
    }
    // Pictures, links and descriptions often carry the folder they came from.
    if (part !== 'word/_rels/settings.xml.rels' && !attr.startsWith('xmlns') && LOCAL_PATH.test(value)) {
      note('SavedPath', value);
      return lastPart(value);
    }
    return undefined;
  });
  if (part.startsWith('word/')) {
    xml = xml.replace(/(<w:instrText(?:\s[^<>]*)?>)([^<]+)/gi, (_, open, code) => (
      open + decodeQuotes(code).replace(PATH_IN_FIELD, (_all, path) => { note('SavedPath', path.replace(/\\\\/g, '\\')); return `"${lastPart(path)}"`; })
    ));
    if (/<w:mailMerge[\s>]/i.test(xml)) {
      note('MailMerge', 'present');
      xml = stripXmlBlocks(xml, full => full === 'w:mailmerge');
    }
  } else if (/^xl\/comments/.test(part)) {
    xml = setText(xml, 'author', NOBODY, text => note('CommentAuthors', text));
  } else if (/^customxml\/item\d+\.xml$/.test(part)) {
    if (xml.includes('office/2006/metadata/properties')) {
      for (const { inner } of extractXmlBlocks(xml, (_full, local) => local === 'documentmanagement')) note('SharePointProperties', stripXmlTags(inner));
      xml = stripXmlBlocks(xml, (_full, local) => local === 'documentmanagement');
    } else if (xml.includes('office/2006/coverPageProps')) {
      xml = xml.replace(/(<([\w:.-]+)[^<>]*>)([^<]+)(?=<\/)/g, (_, open, field, text) => { note(`CoverPage:${field.replace(/^.*:/, '')}`, text); return open; });
    }
  }
  return { xml, found: tags() };
}

/** Field codes write a quotation mark either way. */
const decodeQuotes = code => code.replace(/&quot;/g, '"');

const ODF_PART = /(?:^|\/)(?:content|styles|settings|VersionList)\.xml$/i;
export const isOdfPart = name => ODF_PART.test(name);

/** One part of an ODT, ODS or ODP, cleaned, with what was found in it. */
export function scrubOdf(name, source) {
  const { note, tags } = collector();
  let xml = mapXmlTags(source, (_tag, attr, value) => {
    if (attr === 'dc:creator') { note('Reviewers', value); return NOBODY; }
    if (LOCAL_PATH.test(value) && !attr.startsWith('xmlns')) {
      note('SavedPath', value);
      return `../${lastPart(value)}`; // a link in these files starts inside the file itself
    }
    return undefined;
  });
  xml = setText(xml, 'dc:creator', NOBODY, text => note('Reviewers', text));
  xml = setText(xml, 'dc:date', NO_DATE);
  xml = setText(xml, '(?:meta:creator|loext:sender)-initials', '');
  if (/settings\.xml$/i.test(name)) {
    xml = xml.replace(/(<config:config-item\s[^<>]*config:name="(PrinterName|PrinterSetup|CurrentDatabaseDataSource|CurrentDatabaseCommand)"[^<>]*>)([^<]+)/g,
      (_, open, item, text) => { note(item.startsWith('Printer') ? 'PrinterSettings' : 'MailMerge', item === 'PrinterSetup' ? 'printer setup' : text); return open; });
  }
  return { xml, found: tags() };
}

// What an EPUB reader needs from the package metadata, besides language, title and identifier.
const EPUB_KEEP = /^(?:cover$|rendition:|schema:access|a11y:|media:(?:duration|active-class|playback-active-class)$|identifier-type$|title-type$|fixed-layout$|original-resolution$|primary-writing-mode$)/i;
const EPUB_PERSONAL = /^dc:(?:creator|contributor|publisher|date|rights|subject|description|source|relation|coverage)$/;

/** The package file of an EPUB. A </metadata> inside a comment would cut a block match short, so all of it is read. */
export function scrubOpf(source) {
  const { note, tags } = collector();
  // A comment becomes a space so the text around it cannot join into a new one.
  let xml = stripXmlBlocks(stripXmlComments(source, ' '), full => EPUB_PERSONAL.test(full));
  xml = xml.replace(/<((?:\w+:)?meta)\s([^<>]*?)(?:\/>|>([^<]*)<\/\1\s*>|>)/gi, (tag, _name, attrs, text) => {
    const read = key => { const m = attrs.match(new RegExp(`(?:^|\\s)${key}\\s*=\\s*(?:"([^"]*)"|'([^']*)')`, 'i')); return m?.[1] ?? m?.[2]; };
    const key = read('name') ?? read('property');
    if (!key || EPUB_KEEP.test(key)) return tag;
    note(key.toLowerCase() === 'dcterms:modified' ? 'ModifyDate' : `Meta:${key}`, stripXmlTags(text ?? '') || (read('content') ?? ''));
    return '';
  });
  return { xml, found: tags() };
}

/** Files that stores and readers add to an EPUB. They name the buyer or their account. */
export const isEpubRecord = name => /^(?:iTunesMetadata(?:-original)?\.plist|META-INF\/calibre_bookmarks\.txt)$/i.test(name);

export const isEpubPart = name => /\.(?:ncx|x?html?)$/i.test(name);

/** A page or the contents list of an EPUB. */
export function scrubEpubPage(name, source) {
  const { note, tags } = collector();
  let xml = source;
  if (/\.ncx$/i.test(name)) {
    for (const { inner } of extractXmlBlocks(xml, (_full, local) => local === 'docauthor')) note('Author', stripXmlTags(inner));
    xml = stripXmlBlocks(xml, (_full, local) => local === 'docauthor');
  }
  xml = xml.replace(/<meta\s[^<>]*>/gi, tag => {
    const key = tag.match(/\sname\s*=\s*["']((?:author|creator|generator|dcterms\.|dc\.|adept\.|calibre)[^"']*)["']/i)?.[1];
    if (!key) return tag;
    note(`Meta:${key}`, tag.match(/\scontent\s*=\s*(?:"([^"]*)"|'([^']*)')/i)?.slice(1).find(Boolean) ?? '');
    return '';
  });
  return { xml, found: tags() };
}
