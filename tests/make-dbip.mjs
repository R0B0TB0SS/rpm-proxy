// Fabrique une fausse base « DB-IP Lite » (CSV gzip) pour tester la mise à jour mensuelle :
// reprend la base embarquée, mais place 90.0.0.0/16 (France) en Belgique.
// Usage : node tests/make-dbip.mjs /tmp/fichier.csv.gz
import fs from 'node:fs';
import zlib from 'node:zlib';
import { readBinary, MAX4 } from '../src/geobuild.js';
import { EMBEDDED_FILE } from '../src/geoip.js';

const { rows4, rows6 } = readBinary(fs.readFileSync(EMBEDDED_FILE));
const s4 = (n) => [n >> 24n, (n >> 16n) & 255n, (n >> 8n) & 255n, n & 255n].join('.');
const s6 = (hi, low) => {
  const g = [];
  for (let i = 3n; i >= 0n; i--) g.push(((hi >> (16n * i)) & 0xffffn).toString(16));
  return `${g.join(':')}:${low}`;
};
const A = 0x5a000000n; // 90.0.0.0
const B = 0x5a00ffffn; // 90.0.255.255
const out = [];
for (const [s, e, cc] of rows4) {
  if (e < A || s > B) out.push(`${s4(s)},${s4(e)},${cc}`);
  else {
    if (s < A) out.push(`${s4(s)},${s4(A - 1n)},${cc}`);
    if (e > B) out.push(`${s4(B + 1n)},${s4(e)},${cc}`);
  }
}
out.push(`${s4(A)},${s4(B)},BE`);
out.push('"0.0.0.0","0.255.255.255","ZZ"'); // réservé : ignoré
for (const [s, e, cc] of rows6) out.push(`${s6(s, '0:0:0:0')},${s6(e, 'ffff:ffff:ffff:ffff')},${cc}`);
void MAX4;
fs.writeFileSync(process.argv[2], zlib.gzipSync(out.join('\n') + '\n'));
console.log(`${out.length} lignes`);
