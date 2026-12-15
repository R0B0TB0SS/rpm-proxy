// Listes de blocage communautaires : listes publiques d'adresses malveillantes, téléchargées
// régulièrement et appliquées par nginx (403 sur les hôtes, refus sur les streams).
// Les adresses locales, la liste blanche CrowdSec et les proxys de confiance ne sont jamais bloqués.
import fs from 'node:fs';
import path from 'node:path';
import net from 'node:net';
import { config } from './config.js';
import { store } from './store.js';

export const SOURCES = {
  'spamhaus-drop': {
    label: 'Spamhaus DROP',
    description: 'Réseaux détournés ou contrôlés par des criminels (« Don\'t Route Or Peer »). Très fiable, peu d\'entrées.',
    urls: ['https://www.spamhaus.org/drop/drop_v4.json', 'https://www.spamhaus.org/drop/drop_v6.json'],
    site: 'https://www.spamhaus.org/blocklists/do-not-route-or-peer/',
  },
  'firehol-level1': {
    label: 'FireHOL niveau 1',
    description: 'Agrégat de listes réputées (Spamhaus, DShield, Feodo…), conçu pour être bloqué sans faux positifs.',
    urls: ['https://iplists.firehol.org/files/firehol_level1.netset'],
    site: 'https://iplists.firehol.org/?ipset=firehol_level1',
  },
  'blocklist-de': {
    label: 'blocklist.de',
    description: 'Adresses signalées ces dernières 48 h pour des attaques (SSH, web, mail, force brute…). Mise à jour fréquente.',
    urls: ['https://lists.blocklist.de/lists/all.txt'],
    site: 'https://www.blocklist.de/',
  },
  'emerging-threats': {
    label: 'Emerging Threats',
    description: 'Liste de blocage de Proofpoint (botnets, hôtes compromis, scanners connus).',
    urls: ['https://rules.emergingthreats.net/fwrules/emerging-Block-IPs.txt'],
    site: 'https://rules.emergingthreats.net/',
  },
};

const MAX_ENTRIES = 300000;
const MAX_BYTES = 30 * 1024 * 1024;
const dir = () => path.join(config.dataDir, 'blocklists');
const cfg = () => store.settings.crowdsec;
const meta = () => (store.data.crowdsec.blocklists ||= {});

// ------------------------------- Adresses ----------------------------------
function v4num(ip) {
  return ip.split('.').reduce((a, o) => a * 256 + Number(o), 0);
}
function v6big(ip) {
  let [h, t = ''] = ip.toLowerCase().split('::');
  const hs = h ? h.split(':') : [];
  const ts = t ? t.split(':') : [];
  const g = ip.includes('::') ? [...hs, ...Array(8 - hs.length - ts.length).fill('0'), ...ts] : hs;
  return g.reduce((a, x) => (a << 16n) | BigInt(parseInt(x || '0', 16)), 0n);
}
// [début, fin] d'un CIDR (nombre pour IPv4, BigInt pour IPv6)
export function cidrRange(cidr) {
  const [ip, p] = cidr.split('/');
  const fam = net.isIP(ip);
  if (fam === 4) {
    const len = p === undefined ? 32 : Number(p);
    const n = v4num(ip);
    const size = 2 ** (32 - len);
    const start = n - (n % size);
    return { v: 4, start, end: start + size - 1, len };
  }
  if (fam === 6) {
    const len = p === undefined ? 128 : Number(p);
    const n = v6big(ip);
    const size = 1n << BigInt(128 - len);
    const start = n - (n % size);
    return { v: 6, start, end: start + size - 1n, len };
  }
  return null;
}

// Réseaux réservés ou locaux : jamais bloqués (FireHOL niveau 1 inclut par exemple 10.0.0.0/8)
const RESERVED = ['0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8', '169.254.0.0/16', '172.16.0.0/12', '192.0.0.0/24', '192.0.2.0/24', '192.168.0.0/16', '198.18.0.0/15', '198.51.100.0/24', '203.0.113.0/24', '224.0.0.0/3', '::/8', 'fc00::/7', 'fe80::/10', 'ff00::/8', '2001:db8::/32'].map(cidrRange);
const overlaps = (a, b) => a.v === b.v && a.start <= b.end && b.start <= a.end;

// Extrait les adresses / réseaux d'un fichier (texte, CSV, JSON ligne par ligne)
const TOKEN = /(?:\d{1,3}\.){3}\d{1,3}(?:\/\d{1,2})?|(?:[0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4}(?:\/\d{1,3})?/i;
export function parseList(text) {
  const out = [];
  for (let line of text.split(/\r?\n/)) {
    line = line.replace(/[#;].*$/, '').trim();
    if (!line) continue;
    const m = TOKEN.exec(line);
    if (!m) continue;
    const cidr = m[0];
    const r = cidrRange(cidr);
    if (!r) continue;
    // Réseaux trop larges : refusés par prudence
    if ((r.v === 4 && r.len < 8) || (r.v === 6 && r.len < 19)) continue;
    if (RESERVED.some((x) => overlaps(x, r))) continue;
    out.push(r.len === (r.v === 4 ? 32 : 128) ? cidr.split('/')[0] : cidr);
    if (out.length >= MAX_ENTRIES) break;
  }
  return [...new Set(out)];
}

// ----------------------------- Téléchargement -------------------------------
async function fetchText(url) {
  const ctl = new AbortController();
  const timer = setTimeout(() => ctl.abort(), 30000);
  try {
    const r = await fetch(url, { signal: ctl.signal, headers: { 'user-agent': 'rpm-proxy (listes de blocage)' } });
    if (!r.ok) throw new Error(`HTTP ${r.status}`);
    const len = Number(r.headers.get('content-length') || 0);
    if (len > MAX_BYTES) throw new Error('fichier trop volumineux');
    const text = await r.text();
    if (text.length > MAX_BYTES) throw new Error('fichier trop volumineux');
    return text;
  } finally {
    clearTimeout(timer);
  }
}

function listDefs() {
  const s = cfg();
  const defs = Object.entries(SOURCES).map(([key, src]) => ({ key, ...src, enabled: !!s.blocklists?.[key], custom: false }));
  for (const c of s.customBlocklists || []) defs.push({ key: `custom-${c.id}`, label: c.name || c.url, description: c.url, urls: [c.url], enabled: c.enabled !== false, custom: true, id: c.id });
  return defs;
}

let entries = new Map(); // clé -> [cidr]
let index = null; // structure de recherche pour le panel et le comptage
let loaded = false;
// Le cache local est chargé à la première utilisation (y compris par « rpm-proxy apply »)
const ensure = () => {
  if (!loaded) loadCache();
};
let applyFn = async () => {};
export function setApplier(fn) {
  applyFn = fn;
}

function loadCache() {
  loaded = true;
  entries = new Map();
  for (const d of listDefs()) {
    if (!d.enabled) continue;
    try {
      entries.set(d.key, JSON.parse(fs.readFileSync(path.join(dir(), `${d.key}.json`), 'utf8')));
    } catch { /* pas encore téléchargée */ }
  }
  buildIndex();
}

export async function refresh(only = null) {
  ensure();
  fs.mkdirSync(dir(), { recursive: true, mode: 0o750 });
  let changed = false;
  for (const d of listDefs()) {
    if (only && d.key !== only) continue;
    if (!d.enabled) continue;
    const m = (meta()[d.key] ||= {});
    try {
      const texts = [];
      for (const u of d.urls) texts.push(await fetchText(u));
      const list = parseList(texts.join('\n'));
      if (!list.length) throw new Error('aucune adresse valide trouvée');
      fs.writeFileSync(path.join(dir(), `${d.key}.json`), JSON.stringify(list));
      entries.set(d.key, list);
      Object.assign(m, { count: list.length, updatedAt: new Date().toISOString(), error: null });
      changed = true;
    } catch (e) {
      Object.assign(m, { error: e.name === 'AbortError' ? 'délai dépassé' : e.message, failedAt: new Date().toISOString() });
    }
  }
  store.save();
  if (changed) {
    buildIndex();
    await applyFn().catch(() => {});
  }
  return status();
}

// Liste désactivée ou supprimée : on oublie ses adresses
export function prune() {
  ensure();
  const keys = new Set(listDefs().filter((d) => d.enabled).map((d) => d.key));
  let changed = false;
  for (const k of [...entries.keys()]) {
    if (!keys.has(k)) {
      entries.delete(k);
      changed = true;
    }
  }
  if (changed) buildIndex();
  return changed;
}

// ---------------------------- Recherche rapide ------------------------------
function buildIndex() {
  const v4 = [];
  const v6 = [];
  for (const [key, list] of entries) {
    for (const c of list) {
      const r = cidrRange(c);
      if (!r) continue;
      (r.v === 4 ? v4 : v6).push([r.start, r.end, key]);
    }
  }
  v4.sort((a, b) => a[0] - b[0]);
  v6.sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0));
  index = { v4, v6 };
}

// Renvoie la clé de la liste qui contient l'adresse, ou null
export function listOf(ip) {
  ensure();
  if (!index) return null;
  const fam = net.isIP(ip);
  if (!fam) return null;
  const arr = fam === 4 ? index.v4 : index.v6;
  const x = fam === 4 ? v4num(ip) : v6big(ip);
  // Recherche du dernier début ≤ x, puis vérification des plages précédentes qui pourraient l'englober
  let lo = 0;
  let hi = arr.length - 1;
  let pos = -1;
  while (lo <= hi) {
    const mid = (lo + hi) >> 1;
    if (arr[mid][0] <= x) {
      pos = mid;
      lo = mid + 1;
    } else hi = mid - 1;
  }
  for (let i = pos; i >= 0 && i > pos - 64; i--) if (arr[i][1] >= x) return arr[i][2];
  return null;
}

// Adresses à bloquer dans nginx (toutes listes actives confondues)
export function allEntries() {
  ensure();
  const set = new Set();
  for (const list of entries.values()) for (const c of list) set.add(c);
  return [...set];
}

const blockedCounts = new Map();
export function countBlocked(key) {
  blockedCounts.set(key, (blockedCounts.get(key) || 0) + 1);
}

export function status() {
  ensure();
  return listDefs().map((d) => ({
    key: d.key,
    label: d.label,
    description: d.description,
    site: d.site || null,
    custom: d.custom,
    id: d.id,
    url: d.custom ? d.urls[0] : null,
    enabled: d.enabled,
    count: d.enabled ? entries.get(d.key)?.length || 0 : 0,
    updatedAt: meta()[d.key]?.updatedAt || null,
    error: meta()[d.key]?.error || null,
    blocked: blockedCounts.get(d.key) || 0,
  }));
}

// Mise à jour automatique (toutes les N heures)
let timer = null;
export function start() {
  loadCache();
  clearInterval(timer);
  const tick = () => {
    const hours = Math.max(1, Number(cfg().blocklistRefreshHours) || 12);
    const due = listDefs().some((d) => d.enabled && (!meta()[d.key]?.updatedAt || Date.now() - Date.parse(meta()[d.key].updatedAt) > hours * 3600e3));
    if (due) refresh().catch(() => {});
  };
  setTimeout(tick, 5000).unref?.();
  timer = setInterval(tick, 15 * 60e3);
  timer.unref?.();
}
