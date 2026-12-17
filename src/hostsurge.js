// Pics de trafic par hôte (en plus du mode urgence global) : quand un seul hôte proxy reçoit soudain bien plus
// de requêtes ou de volume que d'habitude (multiplicateur de sa moyenne de l'heure précédente), RPM envoie une
// alerte, ou limite temporairement cet hôte seul (débit total plafonné, au-delà : 429). Le reste du proxy
// continue de fonctionner normalement, et le réseau local n'est jamais limité.
//
// Mesures en mémoire, alimentées par la lecture continue des journaux (comme le mode urgence global).
import { store } from './store.js';
import { exempt } from './lockdown.js';

const BUCKET = 10e3; // tranches de 10 s
const KEEP = 66 * 6; // 66 minutes d'historique
// Pas de décision avant 30 min de mesures (réglable pour les tests)
const MIN_HISTORY_MIN = process.env.RPM_HOST_SURGE_MIN_HISTORY ? Number(process.env.RPM_HOST_SURGE_MIN_HISTORY) : 30;
export const ACTIONS = ['alert', 'limit'];
export const HOST_SURGE_DEFAULT = { enabled: true, action: 'alert', factor: 20, minReqPerMin: 600, minMbPerMin: 1000, limitRps: 20, minutes: 30 };

let applier = null;
let startedAt = Date.now();
const hosts = new Map(); // id d'hôte -> Map(n° de tranche -> { req, bytes, limited })
const alerted = new Map(); // id d'hôte -> fin de la période sans nouvelle alerte

export function setApplier(fn) {
  applier = fn;
}
export const cfg = () => ({ ...HOST_SURGE_DEFAULT, ...(store.settings.hostSurge || {}) });
const limitsList = () => (store.data.surgeLimits ||= []);
// Limitation en cours sur un hôte (null sinon)
export function activeLimit(hostId, now = Date.now()) {
  return limitsList().find((l) => l.hostId === hostId && Date.parse(l.until) > now) || null;
}
export const activeLimits = (now = Date.now()) => limitsList().filter((l) => Date.parse(l.until) > now);

const KEY = /^proxy-host-(\d+)$/;
const LINE = /\[Client ([^\]]+)\] \[Length (\d+)\]/;
export function record(line, key, now = Date.now()) {
  const k = KEY.exec(key || '');
  if (!k) return;
  const m = LINE.exec(line);
  if (!m || exempt(m[1])) return;
  const id = Number(k[1]);
  let b = hosts.get(id);
  if (!b) hosts.set(id, (b = new Map()));
  const n = Math.floor(now / BUCKET);
  let c = b.get(n);
  if (!c) {
    c = { req: 0, bytes: 0, limited: !!activeLimit(id, now) };
    b.set(n, c);
    for (const old of b.keys()) if (old < n - KEEP) b.delete(old);
  }
  c.req++;
  c.bytes += Number(m[2]) || 0;
}

// Dernière minute et moyenne par minute de l'heure précédente (hors périodes de limitation)
export function measure(id, now = Date.now()) {
  const b = hosts.get(id) || new Map();
  const n = Math.floor(now / BUCKET);
  const cur = { req: 0, bytes: 0 };
  for (let i = n - 5; i <= n; i++) {
    const c = b.get(i);
    if (c) {
      cur.req += c.req;
      cur.bytes += c.bytes;
    }
  }
  let req = 0;
  let bytes = 0;
  let slots = 0;
  for (let i = n - KEEP + 6; i < n - 5; i++) {
    const c = b.get(i);
    if (c?.limited) continue;
    slots++;
    if (c) {
      req += c.req;
      bytes += c.bytes;
    }
  }
  const minutes = Math.min(slots, Math.floor((now - startedAt) / BUCKET)) / 6;
  return { current: cur, baseline: { req: minutes ? req / minutes : 0, bytes: minutes ? bytes / minutes : 0 }, historyMinutes: Math.floor(minutes) };
}

const hostName = (id) => store.data.proxyHosts.find((h) => h.id === id)?.domains?.[0] || `hôte #${id}`;

// Pic détecté sur un hôte : raison lisible, ou null
export function spikeOf(id, now = Date.now()) {
  const c = cfg();
  const m = measure(id, now);
  if (m.historyMinutes < MIN_HISTORY_MIN) return null;
  const mb = (x) => x / 1e6;
  if (m.current.req >= Math.max(c.minReqPerMin, c.factor * m.baseline.req)) return `${m.current.req} requêtes/min (moyenne ${Math.round(m.baseline.req)}/min, ×${m.baseline.req ? Math.round(m.current.req / m.baseline.req) : '∞'})`;
  if (mb(m.current.bytes) >= Math.max(c.minMbPerMin, c.factor * mb(m.baseline.bytes))) return `${Math.round(mb(m.current.bytes))} Mo/min (moyenne ${Math.round(mb(m.baseline.bytes))} Mo/min)`;
  return null;
}

export async function limit(id, { by, minutes, reason = '' }, now = Date.now()) {
  const until = new Date(now + minutes * 60e3).toISOString();
  store.data.surgeLimits = [...limitsList().filter((l) => l.hostId !== id && Date.parse(l.until) > now), { hostId: id, since: new Date(now).toISOString(), until, by, reason }];
  store.audit(by, 'pic de trafic : hôte limité temporairement', `${hostName(id)} pendant ${minutes} min, ${cfg().limitRps} requêtes/s au total${reason ? ` — ${reason}` : ''}`);
  store.save();
  if (applier) await applier();
}

export async function lift(id, { by, reason = '' }, now = Date.now()) {
  const had = !!activeLimit(id, now);
  store.data.surgeLimits = limitsList().filter((l) => l.hostId !== id && Date.parse(l.until) > now);
  if (had) store.audit(by, 'pic de trafic : limitation levée', `${hostName(id)}${reason ? ` (${reason})` : ''}`);
  store.save();
  if (had && applier) await applier();
  return had;
}

export async function check(now = Date.now()) {
  // Fin des limitations arrivées à échéance : nginx régénéré une fois
  const expired = limitsList().filter((l) => Date.parse(l.until) <= now);
  if (expired.length) {
    store.data.surgeLimits = limitsList().filter((l) => Date.parse(l.until) > now);
    for (const l of expired) store.audit('RPM', 'pic de trafic : limitation levée', `${hostName(l.hostId)} (durée écoulée)`);
    store.save();
    if (applier) await applier();
  }
  const c = cfg();
  if (!c.enabled) return;
  for (const h of store.data.proxyHosts) {
    if (h.enabled === false || activeLimit(h.id, now)) continue;
    const reason = spikeOf(h.id, now);
    if (!reason) continue;
    if (c.action === 'limit') await limit(h.id, { by: 'RPM', minutes: c.minutes, reason }, now);
    else if (!(alerted.get(h.id) > now)) {
      // Alerte seule : une par hôte et par période (durée choisie), pas une toutes les 10 secondes
      alerted.set(h.id, now + c.minutes * 60e3);
      store.audit('RPM', 'pic de trafic sur un hôte', `${h.domains[0]} : ${reason}`);
      store.save();
    }
  }
}

// État pour le panel : limitations en cours et hôtes les plus chargés
export function status(now = Date.now()) {
  const top = store.data.proxyHosts.map((h) => ({ id: h.id, name: h.domains[0], ...measure(h.id, now) })).filter((x) => x.current.req || x.baseline.req).sort((a, b) => b.current.req - a.current.req).slice(0, 10);
  return { settings: cfg(), armedAfterMinutes: MIN_HISTORY_MIN, limits: activeLimits(now).map((l) => ({ ...l, name: hostName(l.hostId) })), top };
}

let timer = null;
export function start() {
  startedAt = Date.now();
  clearInterval(timer);
  timer = setInterval(() => check().catch(() => {}), BUCKET);
  timer.unref();
}

// Tests : historique simulé
export function _reset(at = Date.now()) {
  hosts.clear();
  alerted.clear();
  startedAt = at;
}
