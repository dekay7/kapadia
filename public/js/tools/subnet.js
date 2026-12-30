import { $, copyValue, el, kv, metricGrid, onArg } from '../lib.js';

const toText = n => [24, 16, 8, 0].map(shift => (n >>> shift) & 255).join('.');

/** Parse "10.0.0.1/8", "10.0.0.1 255.0.0.0" or a bare address (/32). */
export function subnet(input) {
  const match = input.trim().match(/^([\d.]+)(?:\s*\/\s*|\s+)?([\d.]*)$/);
  const parse = text => {
    const parts = text.split('.');
    // A leading zero is octal to some programs and decimal to others, so refuse it.
    if (parts.length !== 4 || !parts.every(p => /^(0|[1-9]\d{0,2})$/.test(p) && p <= 255)) return null;
    return parts.reduce((n, p) => n * 256 + Number(p), 0);
  };
  const ip = match && parse(match[1]);
  if (ip === null) throw new Error('not an ipv4 address');

  let bits = 32;
  if (match[2].includes('.')) {
    const mask = parse(match[2]);
    bits = mask === null ? NaN : mask.toString(2).replace(/0+$/, '').length;
    if (mask !== 2 ** 32 - 2 ** (32 - bits)) throw new Error('not a valid mask');
  } else if (match[2]) {
    bits = Number(match[2]);
    if (bits > 32) throw new Error('the prefix must be 0 to 32');
  }

  const size = 2 ** (32 - bits);
  const mask = 2 ** 32 - size;
  const first = ip - (ip % size);
  const last = first + size - 1;
  const small = bits >= 31; // /31 links and /32 hosts have no network or broadcast address
  return {
    network: `${toText(first)}/${bits}`,
    hosts: size === 1 ? toText(first) : `${toText(small ? first : first + 1)} - ${toText(small ? last : last - 1)}`,
    broadcast: small ? 'none' : toText(last),
    usable: small ? size : size - 2,
    total: size,
    mask: toText(mask),
    wildcard: toText(size - 1),
    binary: mask.toString(2).padStart(32, '0').match(/.{8}/g).join('.'),
  };
}

function syncSlider(bits) {
  const slider = $('prefix-range');
  const label = $('prefix-val');
  if (slider) slider.value = String(bits);
  if (label) label.textContent = `/${bits}`;
  for (const btn of document.querySelectorAll('#presets .chip')) {
    btn.setAttribute('aria-pressed', String(Number(btn.dataset.prefix) === bits));
  }
}

function setPrefix(bits) {
  const raw = $('cidr').value.trim();
  const ip = raw.match(/^([\d.]+)/)?.[1] || '192.168.1.10';
  $('cidr').value = `${ip}/${bits}`;
  show();
}

function cidrBar(bits) {
  const ns = 'http://www.w3.org/2000/svg';
  const svg = document.createElementNS(ns, 'svg');
  svg.setAttribute('viewBox', '0 0 320 14');
  svg.setAttribute('class', 'cidr-bar-svg');
  svg.setAttribute('aria-hidden', 'true');
  const host = document.createElementNS(ns, 'rect');
  host.setAttribute('class', 'cidr-host-rect');
  host.setAttribute('x', '0');
  host.setAttribute('y', '0');
  host.setAttribute('width', '320');
  host.setAttribute('height', '14');
  const net = document.createElementNS(ns, 'rect');
  net.setAttribute('class', 'cidr-net-rect');
  net.setAttribute('x', '0');
  net.setAttribute('y', '0');
  net.setAttribute('width', String(bits * 10));
  net.setAttribute('height', '14');
  svg.append(host, net);
  return el('div', 'cidr-visual',
    svg,
    el('div', 'cidr-legend',
      el('span', '', el('strong', '', `${bits}`), ' network bits'),
      el('span', '', el('strong', '', `${32 - bits}`), ' host bits'),
    ),
  );
}

// Reused across redraws so it stays open or closed as the reader left it.
let more;

function show() {
  try {
    const r = subnet($('cidr').value);
    const bits = Number(r.network.split('/')[1]);
    syncSlider(bits);
    more ??= el('details', '');
    more.replaceChildren(
      el('summary', '', 'more technical details'),
      kv([
        ['broadcast address', r.broadcast === 'none' ? 'none' : copyValue(r.broadcast)],
        ['wildcard mask', copyValue(r.wildcard)],
        ['binary mask', copyValue(r.binary)],
      ]),
    );
    $('out').replaceChildren(
      cidrBar(bits),
      metricGrid([
        { label: 'network', value: r.network, copy: r.network },
        { label: 'usable range', value: r.hosts, copy: r.hosts },
        { label: 'usable addresses', value: r.usable.toLocaleString(), sub: `${r.total.toLocaleString()} total` },
        { label: 'subnet mask', value: r.mask, copy: r.mask },
      ]),
      more,
    );
    $('status').textContent = '';
  } catch (err) {
    $('out').replaceChildren();
    $('status').className = 'err';
    $('status').textContent = `error: ${err.message}`;
  }
}

if (typeof document !== 'undefined') {
  $('cidr').addEventListener('input', show);
  $('prefix-range').addEventListener('input', e => setPrefix(Number(e.target.value)));
  for (const btn of document.querySelectorAll('#presets .chip')) {
    btn.addEventListener('click', () => setPrefix(Number(btn.dataset.prefix)));
  }
  $('form').addEventListener('submit', e => e.preventDefault());
  onArg(arg => { $('cidr').value = arg; show(); });
  show();
}
