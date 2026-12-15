// Géolocalisation IP → pays, entièrement hors ligne.
// Données : geo/geo-country.bin.gz embarqué (tools/build-geo.mjs : DB-IP Lite, CC BY 4.0, complété par
// geo-whois-asn-country, CC0), remplacé par la version mise à jour chaque mois si elle existe
// ($DATA/geo/geo-country.bin.gz, src/geoupdate.js). Chargé à la première utilisation (~5 Mo en mémoire).
// Les corrections manuelles (Paramètres → Blocage par pays) l'emportent sur la base.
import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';
import net from 'node:net';
import { fileURLToPath } from 'node:url';

import { config } from './config.js';
import { store } from './store.js';

export const EMBEDDED_FILE = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'geo', 'geo-country.bin.gz');
export const UPDATED_FILE = () => path.join(config.dataDir, 'geo', 'geo-country.bin.gz');
export const LAN = 'LAN'; // adresse privée / locale : pas de pays

let db; // { ccs, s4: Uint32Array, c4: Uint8Array, s6: BigUint64Array, c6: Uint8Array, meta }
let failed = false;

let loadedFrom = null;

// Après une mise à jour de la base : rechargement à la prochaine recherche
export function reload() {
  db = undefined;
  failed = false;
}

function load() {
  if (db || failed) return db;
  try {
    let file = EMBEDDED_FILE;
    try {
      if (fs.statSync(UPDATED_FILE()).size > 0) file = UPDATED_FILE();
    } catch { /* pas encore de mise à jour */ }
    let buf;
    try {
      buf = zlib.gunzipSync(fs.readFileSync(file));
    } catch (e) {
      if (file === EMBEDDED_FILE) throw e;
      console.warn(`Base de pays mise à jour illisible (${e.message}) : base embarquée utilisée`);
      file = EMBEDDED_FILE;
      buf = zlib.gunzipSync(fs.readFileSync(file));
    }
    loadedFrom = file === EMBEDDED_FILE ? 'embedded' : 'updated';
    const hlen = buf.readUInt32LE(0);
    const meta = JSON.parse(buf.subarray(4, 4 + hlen).toString('utf8'));
    let o = 4 + hlen;
    const copy = (n) => {
      const b = Buffer.from(buf.subarray(o, o + n)); // copie alignée
      o += n;
      return b;
    };
    const b4 = copy(meta.v4 * 4);
    const c4 = copy(meta.v4);
    const b6 = copy(meta.v6 * 8);
    const c6 = copy(meta.v6);
    db = {
      meta,
      ccs: meta.ccs,
      s4: new Uint32Array(b4.buffer, b4.byteOffset, meta.v4),
      c4: new Uint8Array(c4),
      s6: new BigUint64Array(b6.buffer, b6.byteOffset, meta.v6),
      c6: new Uint8Array(c6),
    };
  } catch (e) {
    failed = true;
    console.warn(`Géolocalisation indisponible : ${e.message}`);
  }
  return db;
}

export function geoInfo() {
  const d = load();
  return d ? { source: d.meta.source, version: d.meta.version, license: d.meta.license, builtAt: d.meta.builtAt || null, origin: loadedFrom } : null;
}

function search(starts, x) {
  let lo = 0;
  let hi = starts.length - 1;
  if (!starts.length || x < starts[0]) return -1;
  while (lo < hi) {
    const mid = (lo + hi + 1) >> 1;
    if (starts[mid] <= x) lo = mid;
    else hi = mid - 1;
  }
  return lo;
}

function v4num(ip) {
  const p = ip.split('.');
  return ((Number(p[0]) << 24) >>> 0) + (Number(p[1]) << 16) + (Number(p[2]) << 8) + Number(p[3]);
}

function isPrivate4(n) {
  const a = n >>> 24;
  const b = (n >>> 16) & 255;
  return a === 10 || a === 127 || a === 0 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 169 && b === 254) || (a === 100 && b >= 64 && b <= 127) || a >= 224;
}

// 64 bits de poids fort d'une adresse IPv6
function v6high(ip) {
  let [head, tail = ''] = ip.split('::');
  const h = head ? head.split(':') : [];
  const t = tail ? tail.split(':') : [];
  if (!ip.includes('::') && h.length < 8) return null;
  const groups = [...h, ...Array(8 - h.length - t.length).fill('0'), ...t];
  let x = 0n;
  for (let i = 0; i < 4; i++) x = (x << 16n) | BigInt(parseInt(groups[i] || '0', 16) || 0);
  return x;
}

// ------------------------- Corrections manuelles -----------------------------
// store.settings.geoOverrides : [{ cidr: '203.0.113.0/24', country: 'BE', note }]
let ovKey = null;
let ov = { v4: [], v6: [] };
function overrides() {
  const list = store.settings?.geoOverrides || [];
  const key = JSON.stringify(list);
  if (key === ovKey) return ov;
  ovKey = key;
  ov = { v4: [], v6: [] };
  for (const o of list) {
    const [addr, bitsRaw] = String(o.cidr).split('/');
    const kind = net.isIP(addr);
    if (kind === 4) {
      const bits = bitsRaw === undefined ? 32 : Number(bitsRaw);
      const size = 2 ** (32 - bits);
      const start = Math.floor(v4num(addr) / size) * size;
      ov.v4.push({ start, end: start + size - 1, bits, o });
    } else if (kind === 6) {
      const bits = Math.min(64, bitsRaw === undefined ? 128 : Number(bitsRaw)); // précision : /64
      const x = v6high(addr.toLowerCase());
      if (x === null) continue;
      const span = 1n << BigInt(64 - bits);
      const start = (x / span) * span;
      ov.v6.push({ start, end: start + span - 1n, bits, o });
    }
  }
  // La plage la plus précise l'emporte
  ov.v4.sort((a, b) => b.bits - a.bits);
  ov.v6.sort((a, b) => b.bits - a.bits);
  return ov;
}

// Correction manuelle applicable à cette adresse, ou null
export function overrideOf(ip) {
  if (!ip) return null;
  ip = String(ip).trim().replace(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/i, '$1');
  const kind = net.isIP(ip);
  const o = overrides();
  if (kind === 4 && o.v4.length) {
    const n = v4num(ip);
    return o.v4.find((r) => n >= r.start && n <= r.end)?.o || null;
  }
  if (kind === 6 && o.v6.length) {
    const x = v6high(ip.toLowerCase());
    return x === null ? null : o.v6.find((r) => x >= r.start && x <= r.end)?.o || null;
  }
  return null;
}

// Renvoie un code pays ISO (ex. « FR »), LAN pour une adresse locale, ou null si inconnu
export function countryOf(ip) {
  const base = baseCountryOf(ip);
  if (base === LAN) return LAN;
  return overrideOf(ip)?.country || base;
}

// Pays selon la base seule (sans les corrections manuelles)
export function baseCountryOf(ip) {
  if (!ip) return null;
  ip = String(ip).trim();
  const mapped = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/i.exec(ip);
  if (mapped) ip = mapped[1];
  const kind = net.isIP(ip);
  if (kind === 4) {
    const n = v4num(ip);
    if (isPrivate4(n)) return LAN;
    // Plages réservées à la documentation (RFC 5737) : aucun pays
    if (n >>> 8 === 0xc00002 || n >>> 8 === 0xc63364 || n >>> 8 === 0xcb0071) return null;
    const d = load();
    if (!d) return null;
    const i = search(d.s4, n);
    return i < 0 || d.c4[i] === 255 ? null : d.ccs[d.c4[i]];
  }
  if (kind === 6) {
    const low = ip.toLowerCase();
    if (low === '::1' || low.startsWith('fe8') || low.startsWith('fe9') || low.startsWith('fea') || low.startsWith('feb') || /^f[cd]/.test(low)) return LAN;
    const x = v6high(low);
    const d = load();
    if (x === null || !d) return null;
    const i = search(d.s6, x);
    return i < 0 || d.c6[i] === 255 ? null : d.ccs[d.c6[i]];
  }
  return null;
}

// Liste des codes pays connus de la base
// Une règle de pays { mode: off|allow|deny, countries } refuse-t-elle ce pays ? (LAN toujours accepté)
export function geoRefuses(rule, cc) {
  if (!rule || !['allow', 'deny'].includes(rule.mode) || !rule.countries?.length || cc === LAN) return false;
  if (rule.mode === 'deny') return !!cc && rule.countries.includes(cc);
  return !cc || !rule.countries.includes(cc);
}

export function knownCountries() {
  const d = load();
  return d ? [...d.ccs].sort() : [];
}

const v4str = (n) => [n >>> 24, (n >>> 16) & 255, (n >>> 8) & 255, n & 255].join('.');
function v6str(high64) {
  const g = [];
  for (let i = 3; i >= 0; i--) g.push(((high64 >> BigInt(i * 16)) & 0xffffn).toString(16));
  return `${g.join(':')}::`;
}
// Découpe [a, b] (64 bits de poids fort) en blocs CIDR alignés
function toCidrs64(a, b) {
  const out = [];
  while (a <= b) {
    let size = 0n; // bits libres
    while (size < 64n) {
      const block = 1n << (size + 1n);
      if (a % block !== 0n || a + block - 1n > b) break;
      size += 1n;
    }
    out.push(`${v6str(a)}/${64n - size}`);
    a += 1n << size;
  }
  return out;
}

// Plages des pays demandés, pour la configuration nginx :
// IPv4 en intervalles « début-fin » (mode ranges du module geo), IPv6 en CIDR.
export function rangesForCountries(codes) {
  const d = load();
  const want = new Set(codes);
  const v4 = [];
  const v6 = [];
  if (!d || !want.size) return { v4, v6 };
  for (let i = 0; i < d.s4.length; i++) {
    const cc = d.c4[i] === 255 ? null : d.ccs[d.c4[i]];
    if (!cc || !want.has(cc)) continue;
    const start = d.s4[i];
    const end = i + 1 < d.s4.length ? d.s4[i + 1] - 1 : 0xffffffff;
    if (end < start) continue; // point de départ en double : l'entrée suivante l'emporte
    // Les plages locales sont gérées à part (« LAN ») : on ne les recouvre jamais
    if (isPrivate4(start) || isPrivate4(end)) continue;
    v4.push(`${v4str(start)}-${v4str(end)} ${cc};`);
  }
  for (let i = 0; i < d.s6.length; i++) {
    const cc = d.c6[i] === 255 ? null : d.ccs[d.c6[i]];
    if (!cc || !want.has(cc)) continue;
    const start = d.s6[i];
    const end = i + 1 < d.s6.length ? d.s6[i + 1] - 1n : 0xffffffffffffffffn;
    if (end < start) continue;
    for (const c of toCidrs64(start, end)) v6.push(`${c} ${cc};`);
  }
  return { v4, v6 };
}

// Plages locales (réseau privé, boucle locale…) : jamais bloquées par pays
export const LAN_V4_RANGES = ['10.0.0.0-10.255.255.255', '127.0.0.0-127.255.255.255', '169.254.0.0-169.254.255.255', '172.16.0.0-172.31.255.255', '192.168.0.0-192.168.255.255', '100.64.0.0-100.127.255.255'];
export const LAN_V6_CIDRS = ['::1/128', 'fc00::/7', 'fe80::/10'];
