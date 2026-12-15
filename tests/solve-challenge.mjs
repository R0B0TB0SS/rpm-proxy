// Résout un défi anti-robots de RPM (tests) : node tests/solve-challenge.mjs <page html> → {"c","n"}
import fs from 'node:fs'; import crypto from 'node:crypto';
const h = fs.readFileSync(process.argv[2], 'utf8');
const c = /data-c="([^"]+)"/.exec(h)[1], b = +/data-b="(\d+)"/.exec(h)[1];
const lz = (buf) => { let n = 0; for (const x of buf) { if (x === 0) { n += 8; continue; } n += Math.clz32(x) - 24; break; } return n; };
let n = 0; while (lz(crypto.createHash('sha256').update(`${c}:${n.toString(36)}`).digest()) < b) n++;
process.stdout.write(JSON.stringify({ c, n: n.toString(36) }));
