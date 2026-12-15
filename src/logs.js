// Consultation des journaux : nginx (par hôte et global) et journal du service RPM
import fs from 'node:fs';
import path from 'node:path';
import { config } from './config.js';
import { store } from './store.js';

// --- Journal du service (mémoire, dernières lignes) ---
const ring = [];
const MAX_RING = 2000;
export function captureConsole() {
  for (const level of ['log', 'warn', 'error']) {
    const orig = console[level].bind(console);
    console[level] = (...args) => {
      const text = args.map((a) => (a instanceof Error ? a.stack || a.message : typeof a === 'string' ? a : JSON.stringify(a))).join(' ');
      for (const line of text.split('\n')) {
        ring.push(`${new Date().toISOString()} ${level === 'log' ? 'INFO ' : level.toUpperCase().padEnd(5)} ${line}`);
      }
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

export function readLog(sourceId, { lines = 300, query = '' } = {}) {
  const src = listSources().find((s) => s.id === sourceId);
  if (!src) throw Object.assign(new Error('Journal introuvable'), { statusCode: 404 });
  let all = src.id === 'rpm' ? [...ring] : tailFile(src.file);
  const q = String(query || '').toLowerCase().trim();
  if (q) all = all.filter((l) => l.toLowerCase().includes(q));
  const n = Math.min(5000, Math.max(10, Number(lines) || 300));
  return { source: { id: src.id, label: src.label, size: src.size }, total: all.length, lines: all.slice(-n) };
}
