// Mise à jour mensuelle de la base IP → pays depuis DB-IP (base gratuite « IP to Country Lite », CC BY 4.0).
// DB-IP publie une nouvelle base au début de chaque mois : https://db-ip.com/db/download/ip-to-country-lite
// Le fichier est téléchargé, converti au format de RPM puis enregistré dans $DATA/geo/geo-country.bin.gz.
// Les adresses absentes de DB-IP gardent le pays de la base embarquée.
import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';
import readline from 'node:readline';
import { Readable } from 'node:stream';
import { config } from './config.js';
import { store } from './store.js';
import { buildBinary, mergeRows, readBinary, parseIpCsvLine } from './geobuild.js';
import { EMBEDDED_FILE, UPDATED_FILE, reload, geoInfo } from './geoip.js';

const STATUS_FILE = () => path.join(config.dataDir, 'geo', 'status.json');
const MAX_BYTES = 200 * 1024 * 1024; // garde-fou sur la taille décompressée
let running = null;
let applier = null;
let status = null;

export const urlFor = (ym) => `https://download.db-ip.com/free/dbip-country-lite-${ym}.csv.gz`;
const ymOf = (d) => `${d.getUTCFullYear()}-${String(d.getUTCMonth() + 1).padStart(2, '0')}`;

export function setApplier(fn) {
  applier = fn;
}

function readStatus() {
  if (status) return status;
  try {
    status = JSON.parse(fs.readFileSync(STATUS_FILE(), 'utf8'));
  } catch {
    status = {};
  }
  return status;
}
function writeStatus(patch) {
  status = { ...readStatus(), ...patch };
  fs.mkdirSync(path.dirname(STATUS_FILE()), { recursive: true });
  fs.writeFileSync(STATUS_FILE(), JSON.stringify(status, null, 2));
}

export function getStatus() {
  return { ...readStatus(), running: !!running, autoUpdate: store.settings.geoAutoUpdate !== false, base: geoInfo() };
}

// Télécharge et convertit un CSV DB-IP (éventuellement gzip) → { rows4, rows6 }
export async function parseDbipStream(stream, gzipped = true) {
  const rows4 = [];
  const rows6 = [];
  let bytes = 0;
  let src = gzipped ? stream.pipe(zlib.createGunzip()) : stream;
  src.on('data', (c) => {
    bytes += c.length;
    if (bytes > MAX_BYTES) src.destroy(new Error('fichier trop volumineux'));
  });
  const rl = readline.createInterface({ input: src, crlfDelay: Infinity });
  for await (const line of rl) {
    const r = parseIpCsvLine(line);
    if (!r) continue;
    (r.v === 4 ? rows4 : rows6).push(r.row);
  }
  return { rows4, rows6 };
}

async function download(ym) {
  const ctl = new AbortController();
  const timer = setTimeout(() => ctl.abort(), 5 * 60 * 1000);
  try {
    const r = await fetch(config.geoUpdateUrl ? config.geoUpdateUrl.replace('{ym}', ym) : urlFor(ym), { signal: ctl.signal, headers: { 'user-agent': 'rpm-proxy (mise à jour GeoIP)' } });
    if (r.status === 404) return null; // base du mois pas encore publiée
    if (!r.ok) throw new Error(`HTTP ${r.status}`);
    try {
      return await parseDbipStream(Readable.fromWeb(r.body), true);
    } catch (e) {
      if (/header check|unexpected end|invalid/i.test(e.message)) throw new Error(`fichier reçu invalide : ce n'est pas une base DB-IP compressée (${e.message})`);
      throw e;
    }
  } finally {
    clearTimeout(timer);
  }
}

// Mise à jour : base du mois en cours, ou du mois précédent si elle n'est pas encore publiée
export function update({ force = false } = {}) {
  if (running) return running;
  running = (async () => {
    const now = new Date();
    const months = [ymOf(now), ymOf(new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth() - 1, 1)))];
    try {
      let data = null;
      let ym = null;
      for (const m of months) {
        if (!force && readStatus().version === m) return getStatus(); // déjà à jour
        data = await download(m);
        if (data) {
          ym = m;
          break;
        }
      }
      if (!data) throw new Error('base DB-IP introuvable pour ce mois et le précédent');
      if (data.rows4.length < 100000) throw new Error(`fichier incomplet (${data.rows4.length} plages IPv4)`);
      // Les trous de DB-IP sont complétés par la base embarquée
      const fb = readBinary(fs.readFileSync(EMBEDDED_FILE));
      const { gz, stats } = buildBinary(mergeRows(data.rows4, fb.rows4), mergeRows(data.rows6, fb.rows6), {
        source: 'DB-IP Lite + geo-whois-asn-country',
        version: ym,
        license: 'CC-BY-4.0 (DB-IP) / CC0-1.0',
        builtAt: new Date().toISOString(),
      });
      fs.mkdirSync(path.dirname(UPDATED_FILE()), { recursive: true });
      const tmp = `${UPDATED_FILE()}.tmp`;
      fs.writeFileSync(tmp, gz);
      fs.renameSync(tmp, UPDATED_FILE());
      reload();
      writeStatus({ version: ym, updatedAt: new Date().toISOString(), lastCheck: new Date().toISOString(), error: null, ranges: stats.v4 + stats.v6 });
      // Les règles de pays de nginx sont régénérées avec les nouvelles plages
      if (applier) await applier().catch((e) => console.warn(`GeoIP : nginx non rechargé : ${e.message}`));
      console.log(`GeoIP : base DB-IP ${ym} installée (${stats.v4} plages IPv4, ${stats.v6} IPv6)`);
    } catch (e) {
      writeStatus({ lastCheck: new Date().toISOString(), error: e.message });
      console.warn(`GeoIP : mise à jour impossible : ${e.message}`);
    }
    return getStatus();
  })().finally(() => {
    running = null;
  });
  return running;
}

// Revenir à la base embarquée (supprime la base téléchargée)
export async function resetToEmbedded() {
  try {
    fs.unlinkSync(UPDATED_FILE());
  } catch { /* déjà absente */ }
  reload();
  writeStatus({ version: null, updatedAt: null, error: null });
  if (applier) await applier().catch(() => {});
  return getStatus();
}

// Vérification quotidienne : une mise à jour par mois au plus (la base DB-IP est mensuelle)
export function start() {
  const tick = () => {
    if (store.settings.geoAutoUpdate === false) return;
    const st = readStatus();
    const ym = ymOf(new Date());
    const last = st.lastCheck ? Date.parse(st.lastCheck) : 0;
    // Déjà la base du mois, ou dernier essai il y a moins de 6 h
    if (st.version === ym || Date.now() - last < 6 * 3600e3) return;
    update().catch(() => {});
  };
  setTimeout(tick, 60e3).unref();
  setInterval(tick, 6 * 3600e3).unref();
}
