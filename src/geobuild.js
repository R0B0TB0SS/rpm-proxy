// Construction de la base IP → pays au format de RPM (geo-country.bin.gz).
// Partagé par tools/build-geo.mjs (base embarquée) et par la mise à jour en ligne (src/geoupdate.js).
//
// Format : uint32 (taille de l'en-tête) + en-tête JSON { format, source, version, license, ccs, v4, v6 }
//          + points de départ IPv4 (uint32) + pays IPv4 (uint8) + points de départ IPv6 (64 bits de poids fort) + pays IPv6.
// Un « point de départ » couvre jusqu'au suivant ; le pays 255 signifie « inconnu ».
import zlib from 'node:zlib';
import net from 'node:net';

export const NONE = 255;
export const MAX4 = 0xffffffffn;
export const MAX6 = 0xffffffffffffffffn;

export function ip4big(s) {
  return s.split('.').reduce((a, b) => (a << 8n) + BigInt(Number(b)), 0n);
}
// 64 bits de poids fort d'une adresse IPv6 (largement suffisant pour un pays)
export function ip6hi(s) {
  let [head, tail] = s.includes('::') ? s.split('::') : [s, null];
  const h = head ? head.split(':') : [];
  const t = tail ? tail.split(':') : [];
  const groups = tail === null ? h : [...h, ...Array(8 - h.length - t.length).fill('0'), ...t];
  return groups.slice(0, 4).reduce((a, g) => (a << 16n) + BigInt(parseInt(g || '0', 16)), 0n);
}

// Trie et rend les plages disjointes (une plage qui en chevauche une précédente est rognée)
export function normalize(rows) {
  rows.sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0));
  const out = [];
  let next = -1n;
  for (let [s, e, cc] of rows) {
    if (s <= next) s = next + 1n;
    if (s > e) continue;
    out.push([s, e, cc]);
    next = e;
  }
  return out;
}

// Plages de la source principale, complétées dans ses trous par la source de secours
export function mergeRows(primary, fallback) {
  const p = normalize(primary);
  const f = normalize(fallback);
  const out = [];
  let j = 0;
  let cursor = 0n; // première adresse non encore couverte
  const fill = (upTo) => {
    // Recopie la source de secours sur [cursor, upTo]
    while (j < f.length && f[j][1] < cursor) j++;
    for (let k = j; k < f.length && f[k][0] <= upTo; k++) {
      const s = f[k][0] > cursor ? f[k][0] : cursor;
      const e = f[k][1] < upTo ? f[k][1] : upTo;
      if (s <= e) out.push([s, e, f[k][2]]);
    }
  };
  for (const r of p) {
    if (r[0] > cursor) fill(r[0] - 1n);
    out.push(r);
    cursor = r[1] + 1n;
  }
  fill(MAX6 > cursor ? MAX6 : cursor);
  return out;
}

function toBreakpoints(rows, max, ccIdx) {
  const out = [];
  let next = 0n;
  for (const [s, e, cc] of rows) {
    if (s > max) break;
    if (s > next) out.push([next, NONE]);
    const i = ccIdx(cc);
    if (!(out.length && out[out.length - 1][1] === i && s <= next)) out.push([s, i]);
    next = e + 1n;
  }
  if (next <= max) out.push([next, NONE]);
  const dedup = out.filter((x, k) => k === out.length - 1 || out[k + 1][0] !== x[0]);
  return dedup.filter((x, k) => k === 0 || x[1] !== dedup[k - 1][1]);
}

// rows4 / rows6 : [[début, fin, 'FR'], …] en BigInt (IPv6 : 64 bits de poids fort)
export function buildBinary(rows4, rows6, meta) {
  const ccs = [];
  const ccIdx = (cc) => {
    let i = ccs.indexOf(cc);
    if (i < 0) i = ccs.push(cc) - 1;
    if (i >= NONE) throw new Error('Trop de pays');
    return i;
  };
  const v4 = toBreakpoints(normalize(rows4), MAX4, ccIdx);
  const v6 = toBreakpoints(normalize(rows6), MAX6, ccIdx);
  const head = Buffer.from(JSON.stringify({ format: 1, ...meta, ccs, v4: v4.length, v6: v6.length }));
  const len = Buffer.alloc(4);
  len.writeUInt32LE(head.length);
  const b4 = Buffer.alloc(v4.length * 4);
  v4.forEach(([s], i) => b4.writeUInt32LE(Number(s), i * 4));
  const b6 = Buffer.alloc(v6.length * 8);
  v6.forEach(([s], i) => b6.writeBigUInt64LE(s, i * 8));
  const bin = Buffer.concat([len, head, b4, Buffer.from(v4.map((x) => x[1])), b6, Buffer.from(v6.map((x) => x[1]))]);
  return { gz: zlib.gzipSync(bin, { level: 9 }), stats: { v4: v4.length, v6: v6.length, countries: ccs.length, bytes: bin.length } };
}

// Lecture d'une base existante → plages (sert de source de secours lors d'une mise à jour)
export function readBinary(gz) {
  const buf = zlib.gunzipSync(gz);
  const hlen = buf.readUInt32LE(0);
  const meta = JSON.parse(buf.subarray(4, 4 + hlen).toString('utf8'));
  let o = 4 + hlen;
  const s4 = [];
  for (let i = 0; i < meta.v4; i++) s4.push(BigInt(buf.readUInt32LE(o + i * 4)));
  o += meta.v4 * 4;
  const c4 = buf.subarray(o, o + meta.v4);
  o += meta.v4;
  const s6 = [];
  for (let i = 0; i < meta.v6; i++) s6.push(buf.readBigUInt64LE(o + i * 8));
  o += meta.v6 * 8;
  const c6 = buf.subarray(o, o + meta.v6);
  const rows = (starts, cs, max) => {
    const out = [];
    for (let i = 0; i < starts.length; i++) {
      if (cs[i] === NONE) continue;
      const e = i + 1 < starts.length ? starts[i + 1] - 1n : max;
      if (e >= starts[i]) out.push([starts[i], e, meta.ccs[cs[i]]]);
    }
    return out;
  };
  return { meta, rows4: rows(s4, c4, MAX4), rows6: rows(s6, c6, MAX6) };
}

// Ligne CSV « début,fin,PAYS » (adresses texte, guillemets facultatifs) → { v: 4|6, row }
export function parseIpCsvLine(line) {
  const [a, b, c] = line.replace(/"/g, '').split(',').map((x) => x && x.trim());
  if (!a || !b || !/^[A-Za-z]{2}$/.test(c || '')) return null;
  const cc = c.toUpperCase();
  if (cc === 'ZZ' || cc === 'XX') return null; // réservé / inconnu
  const k = net.isIP(a);
  if (k === 4 && net.isIP(b) === 4) return { v: 4, row: [ip4big(a), ip4big(b), cc] };
  if (k === 6 && net.isIP(b) === 6) return { v: 6, row: [ip6hi(a), ip6hi(b), cc] };
  return null;
}
