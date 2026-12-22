// Alertes du pare-feu applicatif : lecture continue du journal d'audit JSON de ModSecurity
// (une ligne par requête signalée), pour la page « Pare-feu applicatif » et l'aide aux exclusions.
import fs from 'node:fs';
import { config } from './config.js';
import { store } from './store.js';
import { countryOf } from './geoip.js';

// Règles de synthèse de la CRS (score d'anomalie, corrélation) : pas affichées comme « cause »
const SUMMARY = /^(949|959|980)\d{3}$/;
const MAX = 500;
let events = [];
let offset = 0;
let inode = null;
let head = Buffer.alloc(0); // début du fichier : change quand le journal est vidé sur place (copytruncate)
const HEAD = 512;
let archive = null; // dernier journal archivé connu (.1)
let timer = null;

function hostIdFor(domain) {
  const d = String(domain || '').toLowerCase().replace(/:\d+$/, '');
  const h = store.data.proxyHosts.find((x) => x.domains.some((y) => y === d || (y.startsWith('*.') && d.endsWith(y.slice(1)))));
  return h ? h.id : null;
}

export function parseAudit(line) {
  let o;
  try {
    o = JSON.parse(line);
  } catch {
    return null;
  }
  const tx = o?.transaction;
  if (!tx) return null;
  const headers = tx.request?.headers || {};
  const host = headers.Host || headers.host || '';
  const rules = (tx.messages || [])
    .map((m) => ({ id: String(m.details?.ruleId || ''), msg: m.message || '', data: String(m.details?.data || '').slice(0, 200), severity: m.details?.severity ?? null }))
    .filter((r) => r.id && !SUMMARY.test(r.id));
  const score = /Total Score: (\d+)|Inbound Anomaly Score Exceeded \(Total Score: (\d+)/.exec(JSON.stringify(tx.messages || []));
  const t = Date.parse(tx.time_stamp) || Date.now();
  const status = Number(tx.response?.http_code) || 0;
  return {
    id: tx.unique_id || `${t}-${Math.random().toString(36).slice(2, 8)}`,
    t: new Date(t).toISOString(),
    ip: tx.client_ip,
    country: countryOf(tx.client_ip),
    host,
    hostId: hostIdFor(host),
    method: tx.request?.method || '',
    uri: String(tx.request?.uri || '').slice(0, 300),
    status,
    blocked: status === 403,
    score: score ? Number(score[1] || score[2]) : null,
    rules,
  };
}

function readAt(pos, len, file = config.wafAuditLog) {
  const fd = fs.openSync(file, 'r');
  try {
    const buf = Buffer.alloc(len);
    return buf.subarray(0, fs.readSync(fd, buf, 0, len, pos));
  } finally {
    fs.closeSync(fd);
  }
}

function add(text) {
  for (const line of text.split('\n')) {
    const e = line.trim() && parseAudit(line);
    if (e && e.rules.length && !events.some((x) => x.id === e.id)) events.unshift(e);
  }
  if (events.length > MAX) events.length = MAX;
}

const archiveFile = () => `${config.wafAuditLog}.1`;
function archiveId() {
  try {
    const st = fs.statSync(archiveFile());
    return `${st.ino}:${st.size}:${st.mtimeMs}`;
  } catch {
    return null;
  }
}

// Alertes écrites entre la dernière lecture et l'archivage : elles ne sont plus que dans l'archive
function readArchiveEnd() {
  try {
    if (head.length && !readAt(0, head.length, archiveFile()).equals(head)) return; // autre journal
    const len = Math.min(fs.statSync(archiveFile()).size - offset, 8 * 1024 * 1024);
    if (len > 0) add(readAt(offset, len, archiveFile()).toString('utf8'));
  } catch { /* pas d'archive */ }
}

function poll() {
  let st;
  try {
    st = fs.statSync(config.wafAuditLog);
  } catch {
    return;
  }
  // Rotation ou remise à zéro du journal, y compris s'il a déjà retrouvé sa taille depuis (début différent)
  const reset = st.ino !== inode || st.size < offset || (head.length > 0 && !readAt(0, head.length).equals(head));
  const known = archive;
  archive = archiveId();
  // Rien encore lu dans ce journal (head vide) : seule l'apparition d'une nouvelle archive révèle l'archivage
  if (head.length ? reset : archive !== known) readArchiveEnd();
  if (reset) {
    inode = st.ino;
    offset = 0;
    head = Buffer.alloc(0);
  }
  if (st.size === offset) return;
  const len = Math.min(st.size - offset, 8 * 1024 * 1024);
  const buf = readAt(offset, len);
  const text = buf.toString('utf8');
  const end = text.lastIndexOf('\n');
  if (end < 0) return;
  // Début repris des octets lus, et non d'une relecture : le journal a pu être vidé entre-temps
  if (offset === 0) head = Buffer.from(buf.subarray(0, Math.min(HEAD, buf.lastIndexOf(10) + 1)));
  offset += buf.lastIndexOf(10) + 1;
  add(text.slice(0, end));
}

export function start() {
  // Au démarrage, on reprend les dernières alertes du journal existant
  archive = archiveId();
  try {
    const st = fs.statSync(config.wafAuditLog);
    inode = st.ino;
    offset = Math.max(0, st.size - 2 * 1024 * 1024);
    if (offset > 0) {
      const fd = fs.openSync(config.wafAuditLog, 'r');
      const b = Buffer.alloc(1);
      // Aligner sur le début d'une ligne
      while (offset < st.size && fs.readSync(fd, b, 0, 1, offset - 1) && b[0] !== 10) offset++;
      fs.closeSync(fd);
      head = Buffer.from(readAt(0, Math.min(HEAD, offset)));
    }
  } catch { /* pas encore de journal */ }
  poll();
  timer = setInterval(() => {
    try {
      poll();
    } catch { /* journal illisible un instant (archivage) : nouvel essai dans 3 s */ }
  }, 3000);
  timer.unref?.();
}

export function list({ hostId = null, limit = 200 } = {}) {
  poll();
  const out = hostId ? events.filter((e) => e.hostId === hostId) : events;
  return out.slice(0, limit);
}

// Règles les plus déclenchées (aide à repérer les faux positifs)
export function topRules(hostId = null) {
  const m = new Map();
  for (const e of hostId ? events.filter((x) => x.hostId === hostId) : events) {
    for (const r of e.rules) {
      const k = `${e.hostId}|${r.id}`;
      const x = m.get(k) || { hostId: e.hostId, host: e.host, id: r.id, msg: r.msg, count: 0, last: e.t };
      x.count++;
      m.set(k, x);
    }
  }
  return [...m.values()].sort((a, b) => b.count - a.count).slice(0, 30);
}

export const resetForTests = () => {
  events = [];
  offset = 0;
  inode = null;
  head = Buffer.alloc(0);
  archive = null;
};
