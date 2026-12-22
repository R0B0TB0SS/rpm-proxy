// Statistiques du reverse proxy, calculées à partir des journaux d'accès nginx (format rpm_proxy)
// écrits par hôte dans config.logDir, y compris les fichiers archivés par logrotate (.1, .2.gz…).
//
// Fonctionnement : les journaux d'une période sont lus une fois puis gardés 60 s en mémoire sous
// forme de colonnes (heure, hôte, code, IP, octets, chemin). Les filtres (hôte, IP, pays, code,
// chemin ; « égal » ou « différent ») sont ensuite appliqués en mémoire, sans relire les fichiers.
// Aucune donnée supplémentaire n'est stockée sur le disque.
import fs from 'node:fs';
import path from 'node:path';
import readline from 'node:readline';
import zlib from 'node:zlib';
import { config } from './config.js';
import { store } from './store.js';
import { countryOf, geoInfo, LAN } from './geoip.js';
import { classify } from './useragent.js';

const RANGES = {
  '24h': { buckets: 24, unit: 'hour', ms: 24 * 3600e3 },
  '7d': { buckets: 7, unit: 'day', ms: 7 * 86400e3 },
  '30d': { buckets: 30, unit: 'day', ms: 30 * 86400e3 },
};
export const STAT_RANGES = Object.keys(RANGES);
export const FILTER_FIELDS = ['host', 'ip', 'country', 'status', 'path', 'browser', 'os', 'device', 'block'];
// Causes de blocage (champ [Block …] du journal ; « nginx » = refus 403 de nginx sans cause RPM : liste d'accès, exploits…)
export const BLOCK_CAUSES = ['crowdsec', 'blocklist', 'geo', 'challenge', 'nginx', 'sensitive', 'scanner', 'unknown', 'ratelimit'];

const CACHE_MS = 60e3;
const MAX_BYTES = 512 * 1024 * 1024; // garde-fou : volume décompressé maximum relu par période
const MAX_PATHS = 20000; // au-delà, les nouveaux chemins sont regroupés
const OTHER_PATHS = '(autres chemins)';
const datasets = new Map(); // range -> { at, promise }

const MONTHS = { Jan: 0, Feb: 1, Mar: 2, Apr: 3, May: 4, Jun: 5, Jul: 6, Aug: 7, Sep: 8, Oct: 9, Nov: 10, Dec: 11 };
// [11/Dec/2026:02:10:00 +0100] 200 200 - GET https host "/uri" [Client 1.2.3.4] [Length 123] …
const LINE = /^\[(\d{2})\/(\w{3})\/(\d{4}):(\d{2}):(\d{2}):(\d{2}) ([+-])(\d{2})(\d{2})\] (\S+) (\d{3}) - (\S+) (\S+) (\S+) "((?:[^"\\]|\\.)*)" \[Client ([^\]]+)\] \[Length (\d+)\](?: \[Gzip [^\]]*\] \[Sent-to [^\]]*\] "((?:[^"\\]|\\.)*)" "(?:[^"\\]|\\.)*"(?: \[Cache ([^\]]*)\])?(?: \[Block ([^\]]*)\])?)?/;
const FILE = /^((proxy-host|redirection-host|dead-host)-(\d+)|default-host)_access\.log(?:\.(\d+))?(\.gz)?$/;
const KIND = { 'proxy-host': ['proxyHosts', 'Hôte proxy'], 'redirection-host': ['redirectionHosts', 'Redirection'], 'dead-host': ['deadHosts', 'Hôte 404'] };

export function parseLine(line) {
  const m = LINE.exec(line);
  if (!m) return null;
  const off = (m[7] === '-' ? -1 : 1) * (Number(m[8]) * 60 + Number(m[9]));
  const month = MONTHS[m[2]];
  if (month === undefined) return null;
  const t = Date.UTC(Number(m[3]), month, Number(m[1]), Number(m[4]), Number(m[5]), Number(m[6])) - off * 60e3;
  let uri = m[15];
  const q = uri.indexOf('?');
  if (q >= 0) uri = uri.slice(0, q); // chemin sans paramètres : regroupement lisible
  if (uri.length > 200) uri = `${uri.slice(0, 200)}…`;
  return { t, upstream: m[10], status: Number(m[11]), method: m[12], path: uri || '/', ip: m[16], bytes: Number(m[17]), ua: m[18] === undefined ? '' : m[18].replace(/\\x22/g, '"'), cache: m[19] && m[19] !== '-' ? m[19] : null, block: blockOf(m[20], Number(m[11]), m[10]) };
}

// Cause du blocage : celle écrite par nginx, sinon « nginx » pour un 403 rendu sans contacter l'application.
// Les journaux antérieurs à 0.5.2 n'ont pas ce champ : aucune cause n'est déduite.
function blockOf(field, status, upstream) {
  // 444 : nginx ferme la connexion sans répondre (domaine inconnu → site par défaut), aussi dans les anciens journaux
  if (status === 444 && (!field || field === '-')) return 'unknown';
  // 429 rendu par nginx lui-même (limitation de débit), sans contacter l'application
  if (status === 429 && upstream === '-' && (!field || field === '-')) return 'ratelimit';
  if (field === undefined) return null;
  if (field && field !== '-') return BLOCK_CAUSES.includes(field) ? field : null;
  return status === 403 && upstream === '-' ? 'nginx' : null;
}

// Début des tranches (heure pleine ou minuit local du serveur), la dernière contient « maintenant »
function bucketStarts(range, now) {
  const r = RANGES[range];
  const d = new Date(now);
  if (r.unit === 'hour') d.setMinutes(0, 0, 0);
  else d.setHours(0, 0, 0, 0);
  const starts = [];
  for (let i = r.buckets - 1; i >= 0; i--) {
    const x = new Date(d);
    if (r.unit === 'hour') x.setHours(x.getHours() - i);
    else x.setDate(x.getDate() - i);
    starts.push(x.getTime());
  }
  return starts;
}

export function hostInfo(key) {
  if (key === 'default-host') return { key, label: 'Site par défaut', kind: 'Système', deleted: false };
  const [, kind, id] = /^(proxy-host|redirection-host|dead-host)-(\d+)$/.exec(key);
  const [coll, kindLabel] = KIND[kind];
  const h = store.data[coll].find((x) => x.id === Number(id));
  return { key, label: h ? h.domains[0] : `${kindLabel} #${id} (supprimé)`, kind: kindLabel, deleted: !h };
}

// Journaux d'un filtre « hôte » : l'identifiant interne (proxy-host-12) ou un nom de domaine saisi à la main
// (« web-admin.exemple.fr » : tous les hôtes qui portent ce domaine). Avant, un domaine tapé dans le filtre
// ne correspondait à aucun journal et les statistiques restaient vides.
export function hostKeysFor(value) {
  const v = String(value || '').trim();
  if (FILE.test(`${v}_access.log`)) return [v];
  const d = v.toLowerCase().replace(/\.$/, '');
  if (!d) return [];
  const keys = [];
  for (const [kind, [coll]] of Object.entries(KIND)) {
    for (const h of store.data[coll] || []) if ((h.domains || []).some((x) => String(x).toLowerCase() === d)) keys.push(`${kind}-${h.id}`);
  }
  return keys;
}

// Tous les hôtes configurés (suggestions du filtre « hôte », pas seulement les 10 plus actifs)
export function hostChoices() {
  const out = [];
  for (const [kind, [coll]] of Object.entries(KIND)) for (const h of store.data[coll] || []) out.push({ key: `${kind}-${h.id}`, label: h.domains?.[0] || `#${h.id}` });
  out.push({ key: 'default-host', label: 'Site par défaut' });
  return out;
}

// Dictionnaire valeur ↔ index
function dict() {
  const map = new Map();
  const list = [];
  return {
    list,
    map,
    id(v) {
      let i = map.get(v);
      if (i === undefined) {
        i = list.length;
        list.push(v);
        map.set(v, i);
      }
      return i;
    },
  };
}

// ------------------------- Lecture des journaux -------------------------
// Archivage quotidien : un journal renommé pendant la lecture serait compté deux fois ou oublié, on recommence.
async function loadDataset(range) {
  let ds;
  for (let i = 0; i < 4; i++) {
    ds = await readDataset(range);
    if (!ds.moved) break;
    await new Promise((r) => { setTimeout(r, 300); });
  }
  if (ds.moved) ds.unreadable ||= 'moved'; // toujours perturbé : total peut-être incomplet, signalé
  return ds;
}

async function readDataset(range) {
  let unreadable = null; // 'dir' (dossier refusé), 'file' (journal illisible ou abîmé) ou 'moved' : signalé dans le panel
  let moved = false; // journaux renommés pendant la lecture
  const now = Date.now();
  const starts = bucketStarts(range, now);
  // Fenêtre glissante exacte pour les totaux et les classements (24 h, 7 ou 30 jours avant maintenant).
  // Les tranches du graphique, elles, commencent à l'heure pleine ou à minuit : avant, les totaux partaient
  // aussi de là, et une heure entière de trafic sortait d'un coup à chaque changement d'heure (courbe en
  // dents de scie dans Home Assistant ou tout outil qui suit le total). Les requêtes plus anciennes que la
  // première tranche comptent dans les totaux, pas dans le graphique (tranche -1).
  const since = Math.min(starts[0], now - RANGES[range].ms);
  const bucketOf = (t) => {
    if (t < starts[0]) return -1;
    let lo = 0;
    let hi = starts.length - 1;
    while (lo < hi) {
      const mid = (lo + hi + 1) >> 1;
      if (starts[mid] <= t) lo = mid;
      else hi = mid - 1;
    }
    return lo;
  };

  const hosts = dict();
  const ips = dict();
  const paths = dict();
  const uas = dict(); // « navigateur|système|appareil »
  const col = { bucket: [], host: [], status: [], ip: [], bytes: [], path: [], ua: [], cache: [], block: [] };
  const CACHE = { HIT: 1, STALE: 1, UPDATING: 1, REVALIDATED: 1, MISS: 2, EXPIRED: 2, BYPASS: 2 };

  let files = [];
  try {
    files = fs.readdirSync(config.logDir);
  } catch (e) {
    // Dossier absent : aucune statistique
    if (e.code !== 'ENOENT') unreadable = 'dir';
  }
  const selected = [];
  for (const f of files) {
    const m = FILE.exec(f);
    if (!m) continue;
    // Archive en cours de compression : l'original est encore là, il ne compte qu'une fois
    if (m[5] && files.includes(f.slice(0, -3))) continue;
    const file = path.join(config.logDir, f);
    let st;
    try {
      st = fs.statSync(file);
    } catch (e) {
      if (e.code === 'ENOENT') moved = true;
      else unreadable = 'file';
      continue;
    }
    // Un fichier archivé dont la dernière écriture précède la période ne contient rien d'utile
    if (st.mtimeMs < since || !st.isFile()) continue;
    selected.push({ file, key: m[1], gz: Boolean(m[5]), ino: st.ino });
  }

  let budget = MAX_BYTES;
  let truncated = false;
  for (const { file, key, gz, ino } of selected) {
    if (budget <= 0) {
      truncated = true;
      break;
    }
    const hostIdx = hosts.id(key);
    // Ouverture directe : une erreur d'accès est traitée ici (sur un fichier .gz, elle échapperait au « catch » plus bas)
    let fd;
    try {
      fd = fs.openSync(file, 'r');
    } catch (e) {
      if (e.code === 'ENOENT') moved = true;
      else unreadable = 'file';
      continue;
    }
    if (fs.fstatSync(fd).ino !== ino) {
      fs.closeSync(fd);
      moved = true;
      continue;
    }
    const damaged = () => { unreadable = 'file'; };
    const raw = fs.createReadStream(file, { fd }).on('error', damaged);
    let input = raw;
    if (gz) input = input.pipe(zlib.createGunzip()).on('error', damaged);
    const rl = readline.createInterface({ input, crlfDelay: Infinity });
    try {
      for await (const line of rl) {
        budget -= line.length + 1;
        if (budget <= 0) {
          truncated = true;
          break;
        }
        const e = parseLine(line);
        if (!e || e.t < since || e.t > now + 60e3) continue;
        col.bucket.push(bucketOf(e.t));
        col.host.push(hostIdx);
        col.status.push(e.status);
        col.ip.push(ips.id(e.ip));
        col.bytes.push(e.bytes);
        col.path.push(paths.map.has(e.path) || paths.list.length < MAX_PATHS ? paths.id(e.path) : paths.id(OTHER_PATHS));
        const c = classify(e.ua);
        col.ua.push(uas.id(`${c.browser}|${c.os}|${c.device}`));
        col.cache.push(CACHE[e.cache] || 0); // 1 = servi par le cache, 2 = demandé à l'application
        col.block.push(e.block ? BLOCK_CAUSES.indexOf(e.block) + 1 : 0); // 0 = non bloquée
      }
    } catch {
      damaged(); // fichier tronqué ou illisible : on garde ce qui a été lu
    } finally {
      rl.close();
      input.destroy();
      raw.destroy();
    }
  }
  return {
    range,
    unreadable,
    moved,
    now,
    starts,
    since,
    truncated,
    hosts: hosts.list,
    ips: ips.list,
    ipCountry: ips.list.map((ip) => countryOf(ip) || ''),
    paths: paths.list,
    uaClass: uas.list.map((k) => {
      const [browser, os, device] = k.split('|');
      return { browser, os, device };
    }),
    col,
  };
}

function getDataset(range, fresh) {
  const c = datasets.get(range);
  if (!fresh && c && Date.now() - c.at < CACHE_MS) return c.promise;
  const entry = { at: Date.now(), promise: null };
  const forget = () => { if (datasets.get(range) === entry) datasets.delete(range); };
  const promise = loadDataset(range).then((ds) => {
    if (ds.unreadable === 'dir' || ds.moved) forget(); // jamais gardé : la prochaine actualisation relit
    return ds;
  }, (err) => {
    forget();
    throw err;
  });
  entry.promise = promise;
  datasets.set(range, entry);
  return promise;
}

// ------------------------------- Filtres --------------------------------
// Entrée : [{ field, op: 'eq'|'ne', value }]. Plusieurs « égal » sur le même champ = OU ;
// tout le reste se combine en ET (comme les filtres de Cloudflare).
export function normalizeFilters(raw) {
  let list = raw;
  if (typeof raw === 'string') {
    try {
      list = JSON.parse(raw || '[]');
    } catch {
      return [];
    }
  }
  if (!Array.isArray(list)) return [];
  const out = [];
  for (const f of list.slice(0, 12)) {
    if (!f || !FILTER_FIELDS.includes(f.field)) continue;
    const op = f.op === 'ne' ? 'ne' : 'eq';
    const value = String(f.value ?? '').slice(0, 300);
    if (!value) continue;
    if (f.field === 'status' && !/^([1-5]\d\d|[1-5]xx)$/.test(value)) continue;
    if (f.field === 'block' && !['any', ...BLOCK_CAUSES].includes(value)) continue;
    if (!out.some((x) => x.field === f.field && x.op === op && x.value === value)) out.push({ field: f.field, op, value });
  }
  return out;
}

function compilePredicate(ds, filters) {
  const tests = [];
  for (const field of FILTER_FIELDS) {
    const fs_ = filters.filter((f) => f.field === field);
    if (!fs_.length) continue;
    // Pour chaque valeur filtrée, test sur l'index de la ligne i
    const matcher = (value) => {
      switch (field) {
        case 'host': {
          const idx = new Set(hostKeysFor(value).map((k) => ds.hosts.indexOf(k)).filter((x) => x >= 0));
          return (i) => idx.has(ds.col.host[i]);
        }
        case 'ip': {
          const idx = ds.ips.indexOf(value);
          return (i) => ds.col.ip[i] === idx;
        }
        case 'path': {
          const idx = ds.paths.indexOf(value);
          return (i) => ds.col.path[i] === idx;
        }
        case 'country':
          return (i) => ds.ipCountry[ds.col.ip[i]] === (value === '??' ? '' : value);
        case 'browser':
        case 'os':
        case 'device':
          return (i) => ds.uaClass[ds.col.ua[i]][field] === value;
        case 'block': {
          // « any » = toute requête bloquée, sinon une cause précise
          if (value === 'any') return (i) => ds.col.block[i] > 0;
          const code = BLOCK_CAUSES.indexOf(value) + 1;
          return (i) => ds.col.block[i] === code;
        }
        case 'status': {
          if (value.endsWith('xx')) {
            const c = Number(value[0]);
            return (i) => Math.floor(ds.col.status[i] / 100) === c;
          }
          const code = Number(value);
          return (i) => ds.col.status[i] === code;
        }
        default:
          return () => true;
      }
    };
    const eq = fs_.filter((f) => f.op === 'eq').map((f) => matcher(f.value));
    const ne = fs_.filter((f) => f.op === 'ne').map((f) => matcher(f.value));
    if (eq.length) tests.push((i) => eq.some((m) => m(i)));
    for (const m of ne) tests.push((i) => !m(i));
  }
  return tests.length ? (i) => tests.every((t) => t(i)) : null;
}

function topN(map, n, total) {
  const arr = [...map.entries()].sort((a, b) => b[1] - a[1]);
  return n ? arr.slice(0, n) : arr;
}

// ------------------------------- Calcul ---------------------------------
function compute(ds, filters) {
  const { col } = ds;
  const pass = compilePredicate(ds, filters);
  const series = ds.starts.map((t) => ({ t, s2: 0, s3: 0, s4: 0, s5: 0, bytes: 0, blocked: 0 }));
  const totals = { requests: 0, bytes: 0, s2: 0, s3: 0, s4: 0, s5: 0, upstreamErrors: 0, blocked: 0 };
  const blocks = new Map();
  const hostAgg = new Map(); // hostIdx -> { requests, bytes, s4, s5, ips:Set }
  const statuses = new Map();
  const ipCount = new Map();
  const countries = new Map();
  const pathCount = new Map();
  const browsers = new Map();
  const oses = new Map();
  const devices = new Map();
  const visitors = new Set();
  const n = col.bucket.length;
  for (let i = 0; i < n; i++) {
    if (pass && !pass(i)) continue;
    const st = col.status[i];
    const bytes = col.bytes[i];
    const cls = st >= 500 ? 's5' : st >= 400 ? 's4' : st >= 300 ? 's3' : 's2';
    const b = series[col.bucket[i]] || null; // null : avant la première tranche du graphique (totaux seulement)
    if (b) {
      b[cls]++;
      b.bytes += bytes;
    }
    totals.requests++;
    totals.bytes += bytes;
    totals[cls]++;
    if (st === 502 || st === 503 || st === 504) totals.upstreamErrors++;
    const bk = col.block[i];
    if (bk) {
      totals.blocked++;
      blocks.set(bk, (blocks.get(bk) || 0) + 1);
      if (b) b.blocked = (b.blocked || 0) + 1;
    }
    const ip = col.ip[i];
    visitors.add(ip);
    let h = hostAgg.get(col.host[i]);
    if (!h) hostAgg.set(col.host[i], (h = { requests: 0, bytes: 0, s4: 0, s5: 0, ips: new Set(), cacheHit: 0, cacheMiss: 0 }));
    if (col.cache[i] === 1) h.cacheHit++;
    else if (col.cache[i] === 2) h.cacheMiss++;
    const u = ds.uaClass[col.ua[i]];
    browsers.set(u.browser, (browsers.get(u.browser) || 0) + 1);
    oses.set(u.os, (oses.get(u.os) || 0) + 1);
    devices.set(u.device, (devices.get(u.device) || 0) + 1);
    h.requests++;
    h.bytes += bytes;
    if (cls === 's4') h.s4++;
    else if (cls === 's5') h.s5++;
    h.ips.add(ip);
    statuses.set(st, (statuses.get(st) || 0) + 1);
    ipCount.set(ip, (ipCount.get(ip) || 0) + 1);
    const cc = ds.ipCountry[ip] || '??';
    countries.set(cc, (countries.get(cc) || 0) + 1);
    const p = col.path[i];
    pathCount.set(p, (pathCount.get(p) || 0) + 1);
  }
  const hostList = [...hostAgg.entries()]
    .map(([idx, h]) => ({ ...hostInfo(ds.hosts[idx]), requests: h.requests, bytes: h.bytes, s4: h.s4, s5: h.s5, visitors: h.ips.size, cacheHit: h.cacheHit, cacheMiss: h.cacheMiss }))
    .sort((a, b) => b.requests - a.requests);
  return {
    totals: { ...totals, visitors: visitors.size, hosts: hostList.length },
    series,
    hosts: hostList.slice(0, 10),
    statuses: topN(statuses, 15).map(([code, count]) => ({ code, count })),
    clients: topN(ipCount, 10).map(([ip, count]) => ({ ip: ds.ips[ip], country: ds.ipCountry[ip] || null, count })),
    countries: topN(countries).map(([cc, count]) => ({ cc, count })),
    paths: topN(pathCount, 10).map(([p, count]) => ({ path: ds.paths[p], count })),
    browsers: topN(browsers, 10).map(([name, count]) => ({ name, count })),
    oses: topN(oses, 10).map(([name, count]) => ({ name, count })),
    devices: topN(devices, 10).map(([name, count]) => ({ name, count })),
    blocks: topN(blocks).map(([code, count]) => ({ cause: BLOCK_CAUSES[code - 1], count })),
  };
}

// Clients bloqués dans le temps, par CrowdSec et par les listes communautaires (onglet CrowdSec).
// Source : les journaux nginx ([Block crowdsec] / [Block blocklist]), comme les statistiques du tableau de
// bord. Un client = une adresse IP distincte dont au moins une requête a été refusée dans la tranche.
export async function blockedClients(range = '24h', { fresh = false } = {}) {
  if (!RANGES[range]) range = '24h';
  const ds = await getDataset(range, fresh);
  const CS = BLOCK_CAUSES.indexOf('crowdsec') + 1;
  const BL = BLOCK_CAUSES.indexOf('blocklist') + 1;
  const per = ds.starts.map(() => ({ cs: new Set(), bl: new Set() }));
  const all = { cs: new Set(), bl: new Set() };
  const requests = { cs: 0, bl: 0 };
  const { col } = ds;
  // Adresses en clair (et non en index) : les bannissements ci-dessous s'ajoutent sans doublon
  for (let i = 0; i < col.block.length; i++) {
    const k = col.block[i] === CS ? 'cs' : col.block[i] === BL ? 'bl' : null;
    if (!k) continue;
    requests[k]++;
    const ip = ds.ips[col.ip[i]];
    all[k].add(ip);
    const b = per[col.bucket[i]];
    if (b) b[k].add(ip); // tranche -1 : avant le graphique, comptée dans les totaux seulement
  }
  // Un client banni par CrowdSec compte aussi dans la tranche de son bannissement, même s'il n'est
  // jamais revenu (aucune requête refusée dans les journaux : cas fréquent des outils de scan).
  // Idem pour la première requête refusée d'une liste communautaire (journaux tournés ou tronqués).
  const bucketOf = (t) => {
    if (!(t >= ds.since) || t > Date.now()) return null; // données en cache jusqu'à 60 s : bannissements récents compris
    let k = -1;
    for (let i = 0; i < ds.starts.length && ds.starts[i] <= t; i++) k = i;
    return k;
  };
  const addEvent = (k, ip, when) => {
    const i = bucketOf(Date.parse(when));
    if (i === null || !ip) return;
    all[k].add(ip);
    if (per[i]) per[i][k].add(ip);
  };
  const cs = store.data.crowdsec || {};
  for (const a of cs.alerts || []) if (a.status !== 'simulation') addEvent('cs', a.ip, a.createdAt);
  for (const h of cs.listHits || []) addEvent('bl', h.ip, h.createdAt);
  const union = new Set([...all.cs, ...all.bl]);
  return {
    range,
    unit: RANGES[range].unit,
    generatedAt: new Date(ds.now).toISOString(),
    truncated: ds.truncated,
    unreadable: ds.unreadable,
    series: ds.starts.map((t, i) => ({ t, crowdsec: per[i].cs.size, blocklist: per[i].bl.size })),
    totals: {
      clients: union.size,
      crowdsec: { clients: all.cs.size, requests: requests.cs },
      blocklist: { clients: all.bl.size, requests: requests.bl },
    },
  };
}

// Libellé lisible d'un filtre (le nom de domaine pour un hôte, par exemple)
export const BLOCK_LABELS = { any: 'Toutes les requêtes bloquées', crowdsec: 'CrowdSec', blocklist: 'Liste communautaire', geo: 'Pays bloqué', challenge: 'Défi anti-robots', nginx: "Liste d'accès, WAF ou règle nginx", sensitive: 'Fichier sensible', scanner: "Outil d'attaque", unknown: 'Hôte inconnu (connexion fermée)', ratelimit: 'Trop de requêtes' };
function filterLabel(f) {
  if (f.field === 'block') return BLOCK_LABELS[f.value] || f.value;
  if (f.field === 'host') return FILE.test(`${f.value}_access.log`) ? hostInfo(f.value).label : f.value;
  return f.value;
}

export async function getStats(range = '24h', { fresh = false, filters = [] } = {}) {
  if (!RANGES[range]) range = '24h';
  const fl = normalizeFilters(filters);
  const ds = await getDataset(range, fresh);
  return {
    range,
    unit: RANGES[range].unit,
    generatedAt: new Date(ds.now).toISOString(),
    since: new Date(ds.since).toISOString(),
    truncated: ds.truncated,
    unreadable: ds.unreadable,
    filters: fl.map((f) => ({ ...f, label: filterLabel(f) })),
    geo: geoInfo(),
    lan: LAN,
    ...compute(ds, fl),
    hostChoices: hostChoices(),
  };
}
