// Régénère les données géographiques embarquées par RPM (à lancer sur une machine de développement) :
//   - geo/geo-country.bin.gz : IP → pays. Source principale DB-IP Lite (pays d'utilisation réelle, CC BY 4.0),
//                              complétée par geo-whois-asn-country (pays du registre, CC0) là où DB-IP n'a rien.
//   - public/world.json      : contours des pays en chemins SVG (Natural Earth via world-atlas, domaine public)
// Usage : cd tools && npm i @ip-location-db/dbip-country @ip-location-db/geo-whois-asn-country world-atlas topojson-client d3-geo i18n-iso-countries
//         node build-geo.mjs
import fs from 'node:fs';
import path from 'node:path';
import { createRequire } from 'node:module';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { buildBinary, mergeRows } from '../src/geobuild.js';

const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(here, '..');
const require = createRequire(path.join(process.cwd(), 'noop.js'));
const pkgDir = (name) => path.dirname(require.resolve(`${name}/package.json`));
const version = (name) => JSON.parse(fs.readFileSync(path.join(pkgDir(name), 'package.json'), 'utf8')).version;

// ------------------------------- IP → pays ----------------------------------
function readCsv(file, shift) {
  return fs
    .readFileSync(file, 'utf8')
    .split('\n')
    .filter(Boolean)
    .map((l) => {
      const [s, e, cc] = l.split(',');
      return [BigInt(s) >> shift, BigInt(e) >> shift, cc.trim().toUpperCase()];
    })
    .filter((r) => /^[A-Z]{2}$/.test(r[2]) && r[2] !== 'ZZ');
}
const dbip = pkgDir('@ip-location-db/dbip-country');
const whois = pkgDir('@ip-location-db/geo-whois-asn-country');
const rows4 = mergeRows(readCsv(path.join(dbip, 'dbip-country-ipv4-num.csv'), 0n), readCsv(path.join(whois, 'geo-whois-asn-country-ipv4-num.csv'), 0n));
const rows6 = mergeRows(readCsv(path.join(dbip, 'dbip-country-ipv6-num.csv'), 64n), readCsv(path.join(whois, 'geo-whois-asn-country-ipv6-num.csv'), 64n));
const dv = version('@ip-location-db/dbip-country');
const { gz, stats } = buildBinary(rows4, rows6, {
  source: 'DB-IP Lite + geo-whois-asn-country',
  version: `${dv.split('.').pop().slice(0, 4)}-${dv.split('.').pop().slice(4, 6)}`,
  license: 'CC-BY-4.0 (DB-IP) / CC0-1.0',
  builtAt: new Date().toISOString(),
});
fs.mkdirSync(path.join(root, 'geo'), { recursive: true });
fs.writeFileSync(path.join(root, 'geo/geo-country.bin.gz'), gz);
console.log(`IP → pays : ${stats.v4} plages IPv4, ${stats.v6} plages IPv6, ${stats.countries} pays (DB-IP ${dv}), ${(stats.bytes / 1e6).toFixed(1)} Mo décompressé, ${(gz.length / 1e6).toFixed(1)} Mo compressé`);

if (process.argv.includes('--geo-only')) process.exit(0);

// --------------------------------- Carte ------------------------------------
const importPkg = (name) => import(pathToFileURL(require.resolve(name)).href);
const { feature } = await importPkg('topojson-client');
const { geoEqualEarth, geoPath } = await importPkg('d3-geo');
const countries = require('i18n-iso-countries');
const topo = JSON.parse(fs.readFileSync(path.join(pkgDir('world-atlas'), 'countries-110m.json'), 'utf8'));
const fc = feature(topo, topo.objects.countries);
fc.features = fc.features.filter((f) => f.properties.name !== 'Antarctica');
const W = 960;
const H = 470;
const projection = geoEqualEarth().fitExtent([[4, 4], [W - 4, H - 4]], fc);
const gp = geoPath(projection);
const round = (d) => d.replace(/-?\d+\.\d+/g, (n) => String(Math.round(Number(n) * 10) / 10));
// Territoires sans code numérique ISO dans Natural Earth
const EXTRA = { Kosovo: 'XK', 'N. Cyprus': 'CY', Somaliland: 'SO' };
const shapes = [];
for (const f of fc.features) {
  const cc = (f.id && countries.numericToAlpha2(f.id)) || EXTRA[f.properties.name] || null;
  const d = gp(f);
  if (!d) continue;
  shapes.push({ cc, n: f.properties.name, d: round(d) });
}
fs.writeFileSync(path.join(root, 'public/world.json'), JSON.stringify({ w: W, h: H, source: 'Natural Earth (domaine public) via world-atlas', shapes }));
console.log(`Carte : ${shapes.length} pays, ${shapes.filter((s) => !s.cc).length} sans code ISO, ${(fs.statSync(path.join(root, 'public/world.json')).size / 1e3).toFixed(0)} Ko`);
