// Consultation des journaux : nginx (par hôte et global) et journal du service RPM
import fs from 'node:fs';
import path from 'node:path';
import readline from 'node:readline';
import zlib from 'node:zlib';
import { config } from './config.js';
import { store } from './store.js';

// --- Journal du service (mémoire, dernières lignes) ---
const ring = [];
const MAX_RING = 2000;

// Jour local « AAAA-MM-JJ », comme les heures écrites par nginx
const p2 = (n) => String(n).padStart(2, '0');
const dayOf = (t) => {
  const d = new Date(t);
  return `${d.getFullYear()}-${p2(d.getMonth() + 1)}-${p2(d.getDate())}`;
};

// Le journal du service est aussi gardé sur disque, un fichier par jour, autant de jours que ceux de nginx
const KEEP_DAYS = 30;
const MAX_DAY_BYTES = 20 * 1024 * 1024;
const serviceDir = () => path.join(config.dataDir, 'service-logs');
const SERVICE_FILE = /^rpm-(\d{4}-\d\d-\d\d)\.log$/;
let written = { day: '', bytes: 0 };
export function keepServiceLines(lines, now = Date.now()) {
  try {
    const day = dayOf(now);
    const file = path.join(serviceDir(), `rpm-${day}.log`);
    if (written.day !== day) {
      fs.mkdirSync(serviceDir(), { recursive: true, mode: 0o700 });
      const oldest = new Date(now);
      oldest.setDate(oldest.getDate() - KEEP_DAYS);
      for (const f of fs.readdirSync(serviceDir())) {
        const m = SERVICE_FILE.exec(f);
        if (m && m[1] < dayOf(oldest)) fs.rmSync(path.join(serviceDir(), f), { force: true });
      }
      written = { day, bytes: fs.statSync(file, { throwIfNoEntry: false })?.size || 0 };
    }
    const text = `${lines.join('\n')}\n`;
    if (written.bytes + text.length > MAX_DAY_BYTES) return;
    fs.appendFileSync(file, text, { mode: 0o600 });
    written.bytes += Buffer.byteLength(text);
  } catch { /* disque plein ou protégé : le journal reste en mémoire */ }
}
export function captureConsole() {
  for (const level of ['log', 'warn', 'error']) {
    const orig = console[level].bind(console);
    console[level] = (...args) => {
      const text = args.map((a) => (a instanceof Error ? a.stack || a.message : typeof a === 'string' ? a : JSON.stringify(a))).join(' ');
      const lines = text.split('\n').map((line) => `${new Date().toISOString()} ${level === 'log' ? 'INFO ' : level.toUpperCase().padEnd(5)} ${line}`);
      ring.push(...lines);
      keepServiceLines(lines);
      if (ring.length > MAX_RING) ring.splice(0, ring.length - MAX_RING);
      orig(...args);
    };
  }
}

const NGINX_GLOBAL = [
  { id: 'nginx-error', label: 'nginx — erreurs (global)', file: '/var/log/nginx/error.log', group: 'Système' },
  { id: 'nginx-access', label: 'nginx — accès (global)', file: '/var/log/nginx/access.log', group: 'Système' },
];

const KINDS = {
  'proxy-host': ['proxyHosts', 'Hôte proxy'],
  'redirection-host': ['redirectionHosts', 'Redirection'],
  'dead-host': ['deadHosts', 'Hôte 404'],
};

// Liste blanche des journaux consultables (aucun chemin fourni par le client n'est utilisé)
export function listSources() {
  const out = [{ id: 'rpm', label: 'Service RPM', group: 'Système', size: null }];
  for (const s of NGINX_GLOBAL) {
    try {
      out.push({ ...s, size: fs.statSync(s.file).size });
    } catch { /* absent */ }
  }
  let files = [];
  try {
    files = fs.readdirSync(config.logDir);
  } catch { /* dossier absent */ }
  for (const f of files.sort()) {
    const m = /^((proxy-host|redirection-host|dead-host)-(\d+)|default-host)_(access|error)\.log$/.exec(f);
    if (!m) continue;
    let label;
    let group = 'Hôtes';
    if (m[1] === 'default-host') {
      label = 'Site par défaut';
      group = 'Système';
    } else {
      const [key, kindLabel] = KINDS[m[2]];
      const h = store.data[key].find((x) => x.id === Number(m[3]));
      label = `${kindLabel} #${m[3]}${h ? ` — ${h.domains[0]}` : ' (supprimé)'}`;
    }
    let size = null;
    try {
      size = fs.statSync(path.join(config.logDir, f)).size;
    } catch { /* ignore */ }
    out.push({ id: f.replace(/\.log$/, ''), label: `${label} · ${m[4] === 'access' ? 'accès' : 'erreurs'}`, group, file: path.join(config.logDir, f), size, host: m[1] === 'default-host' ? null : `${m[2]}-${m[3]}`, type: m[4] });
  }
  return out;
}

function tailFile(file, maxBytes = 2 * 1024 * 1024) {
  const fd = fs.openSync(file, 'r');
  try {
    const { size } = fs.fstatSync(fd);
    const start = Math.max(0, size - maxBytes);
    const buf = Buffer.alloc(size - start);
    fs.readSync(fd, buf, 0, buf.length, start);
    const lines = buf.toString('utf8').split('\n');
    if (start > 0) lines.shift(); // première ligne probablement tronquée
    return lines.filter((l) => l.length);
  } finally {
    fs.closeSync(fd);
  }
}

// --- Jours précédents : fichiers archivés par logrotate (.1, .2.gz…) ---
const MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
// Jour d'une ligne nginx : accès « [30/Dec/2026:10:00:00 +0100] » ou erreurs « 2026/12/30 10:00:00 »
export function lineDay(line) {
  let m = /^(\d{4})\/(\d\d)\/(\d\d) /.exec(line);
  if (m) return `${m[1]}-${m[2]}-${m[3]}`;
  m = /\[(\d\d)\/([A-Z][a-z]{2})\/(\d{4}):\d\d:/.exec(line.slice(0, 400));
  const month = m ? MONTHS.indexOf(m[2]) + 1 : 0;
  return month ? `${m[3]}-${p2(month)}-${m[1]}` : null;
}

const firstDays = new Map(); // archive -> jour de sa première ligne (une archive ne change plus)
function firstDay(f) {
  const key = `${f.file}|${f.ino}|${f.mtimeMs}`;
  if (f.n > 0 && firstDays.has(key)) return firstDays.get(key);
  let day = null;
  let fd;
  try {
    fd = fs.openSync(f.file, 'r');
    let buf = Buffer.alloc(16 * 1024);
    buf = buf.subarray(0, fs.readSync(fd, buf, 0, buf.length, 0));
    if (f.gz) buf = zlib.gunzipSync(buf, { finishFlush: zlib.constants.Z_SYNC_FLUSH });
    for (const l of buf.toString('utf8').split('\n')) if ((day = lineDay(l))) break;
    if (day > dayOf(f.mtimeMs)) day = null;
  } catch { /* illisible : jour de la dernière écriture */ } finally {
    if (fd !== undefined) fs.closeSync(fd);
  }
  day ||= dayOf(f.mtimeMs);
  if (f.n > 0) {
    if (firstDays.size > 5000) firstDays.clear();
    firstDays.set(key, day);
  }
  return day;
}

// Fichiers d'un journal, du plus ancien au plus récent, avec les jours qu'ils couvrent
function logFiles(src) {
  const dir = src.id === 'rpm' ? serviceDir() : path.dirname(src.file);
  const base = src.id === 'rpm' ? null : path.basename(src.file);
  let names = [];
  try {
    names = fs.readdirSync(dir);
  } catch { /* dossier absent */ }
  const out = [];
  for (const name of names) {
    const file = path.join(dir, name);
    if (!base) {
      const m = SERVICE_FILE.exec(name);
      if (m) out.push({ file, n: 0, gz: false, from: m[1], to: m[1] });
      continue;
    }
    if (!name.startsWith(base)) continue;
    const m = /^(?:\.(\d{1,4})(\.gz)?)?$/.exec(name.slice(base.length));
    // Compression en cours : l'original est encore là, la copie .gz est incomplète
    if (!m || (m[2] && names.includes(name.slice(0, -3)))) continue;
    const st = fs.statSync(file, { throwIfNoEntry: false });
    if (!st?.isFile() || !st.size) continue;
    const f = { file, n: Number(m[1] || 0), gz: !!m[2], ino: st.ino, mtimeMs: st.mtimeMs };
    out.push({ ...f, from: firstDay(f), to: dayOf(st.mtimeMs) });
  }
  return out.sort((a, b) => b.n - a.n || (a.from < b.from ? -1 : 1));
}

// Jours consultables, du plus récent au plus ancien
function daysOf(files) {
  const days = new Set();
  for (const { from, to } of files) {
    const [y, m, d] = to.split('-').map(Number);
    for (let i = 0; i < 62; i++) {
      const day = dayOf(new Date(y, m - 1, d - i, 12));
      if (day < from) break;
      days.add(day);
    }
  }
  return [...days].sort().reverse();
}

async function readDay(files, day, q, n, gone) {
  let kept = [];
  let total = 0;
  let incomplete = false;
  for (const f of files.filter((x) => x.from <= day && x.to >= day)) {
    if (gone()) break;
    let fd;
    try {
      fd = fs.openSync(f.file, 'r');
    } catch {
      incomplete = true;
      continue;
    }
    const damaged = () => { incomplete = true; };
    const raw = fs.createReadStream(f.file, { fd }).on('error', damaged);
    const input = f.gz ? raw.pipe(zlib.createGunzip()).on('error', damaged) : raw;
    const rl = readline.createInterface({ input, crlfDelay: Infinity });
    let current = f.ino === undefined ? day : null; // journal du service : un fichier par jour
    try {
      for await (const line of rl) {
        if (gone()) break; // page fermée : lecture abandonnée
        // Une ligne sans date suit la précédente. Lecture jusqu'au bout, même après une date plus récente : nginx écrit
        // tel quel dans error.log le nom d'utilisateur reçu, et un visiteur peut y glisser une fausse ligne datée.
        if (f.ino !== undefined) current = lineDay(line) || current;
        if (!line || current !== day || (q && !line.toLowerCase().includes(q))) continue;
        total++;
        kept.push(line);
        if (kept.length > 2 * n) kept = kept.slice(-n);
      }
    } catch {
      damaged(); // archive tronquée : on garde ce qui a été lu
    } finally {
      rl.close();
      input.destroy();
      raw.destroy();
    }
  }
  return { total, lines: kept.slice(-n), incomplete };
}

let queue = Promise.resolve(); // une archive lue à la fois : la décompression occupe le processeur
export async function readLog(sourceId, { lines = 300, query = '', day = '', gone = () => false } = {}) {
  const src = listSources().find((s) => s.id === sourceId);
  if (!src) throw Object.assign(new Error('Journal introuvable'), { statusCode: 404 });
  const q = String(query || '').toLowerCase().trim();
  const n = Math.min(5000, Math.max(10, Number(lines) || 300));
  const files = logFiles(src);
  const info = { days: daysOf(files), today: dayOf(Date.now()) };
  if (day) {
    if (!/^\d{4}-\d\d-\d\d$/.test(String(day))) throw Object.assign(new Error('Jour invalide'), { statusCode: 400 });
    const run = queue.then(() => readDay(files, String(day), q, n, gone));
    queue = run.catch(() => {});
    return { source: { id: src.id, label: src.label, size: null }, day: String(day), ...info, ...(await run) };
  }
  let all = src.id === 'rpm' ? [...ring] : tailFile(src.file);
  if (q) all = all.filter((l) => l.toLowerCase().includes(q));
  return { source: { id: src.id, label: src.label, size: src.size }, day: null, ...info, total: all.length, lines: all.slice(-n), incomplete: false };
}
