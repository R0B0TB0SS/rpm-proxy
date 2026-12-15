// Mode urgence : tout ce qui vient de l'extérieur est refusé (connexion fermée, code 444), sauf le réseau
// local, la liste blanche CrowdSec et les validations Let's Encrypt. Le panel n'est plus accessible que
// depuis le réseau local.
//
// Déclenchement : bouton du panel, API (administrateur), ou automatiquement quand le trafic venu de
// l'extérieur explose par rapport à sa moyenne de l'heure précédente (requêtes ou volume par minute).
// Le mode automatique se désactive seul après la durée choisie (1 h par défaut).
import { store } from './store.js';
import { countryOf, LAN } from './geoip.js';
import { ipInCidr } from './crowdsec.js';

const BUCKET = 10e3; // compteurs par tranche de 10 s
const KEEP = 66 * 6; // 66 minutes d'historique
const MIN_HISTORY_MIN = 30; // pas de déclenchement automatique avant 30 min de mesures
export const SURGE_DEFAULT = { enabled: true, factor: 10, minReqPerMin: 3000, minMbPerMin: 3000, minutes: 60 };
const DURATIONS = [0, 60, 240, 1440]; // minutes ; 0 = jusqu'à désactivation

let applier = null;
let startedAt = Date.now();
const buckets = new Map(); // n° de tranche -> { req, bytes, locked }

export function setApplier(fn) {
  applier = fn;
}
export const surgeCfg = () => ({ ...SURGE_DEFAULT, ...(store.settings.surge || {}) });
export function state() {
  const l = store.settings.lockdown || {};
  return l.active ? l : { active: false };
}
export const isActive = () => !!state().active;

// Adresse jamais bloquée par le mode urgence (même définition que l'exemption de nginx)
export function exempt(ip) {
  const a = String(ip || '').replace(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/i, '$1');
  if (countryOf(a) === LAN) return true;
  const s = store.settings;
  return [...(s.crowdsec?.whitelist || []), ...(s.trustedProxies || [])].some((c) => ipInCidr(a, c));
}

export async function activate({ by, minutes = 0, auto = false, reason = '' }) {
  if (!DURATIONS.includes(Number(minutes)) && !auto) throw new Error('Durée invalide');
  const now = Date.now();
  store.settings.lockdown = { active: true, since: new Date(now).toISOString(), until: minutes > 0 ? new Date(now + minutes * 60e3).toISOString() : null, by, auto, reason };
  store.audit(by, auto ? 'mode urgence activé automatiquement' : 'mode urgence activé', reason || (minutes ? `pour ${minutes >= 60 ? `${minutes / 60} h` : `${minutes} min`}` : 'jusqu\'à désactivation'));
  store.save();
  if (applier) await applier();
  return state();
}

export async function deactivate({ by, reason = '' }) {
  if (!isActive()) return state();
  store.settings.lockdown = { active: false, endedAt: new Date().toISOString(), endedBy: by };
  store.audit(by, 'mode urgence désactivé', reason);
  store.save();
  if (applier) await applier();
  return state();
}

// ------------------------------ Détection des pics de trafic ------------------------------
const CLIENT = /\[Client ([^\]]+)\] \[Length (\d+)\]/;
export function record(line, now = Date.now()) {
  const m = CLIENT.exec(line);
  if (!m || exempt(m[1])) return;
  const k = Math.floor(now / BUCKET);
  let b = buckets.get(k);
  if (!b) {
    b = { req: 0, bytes: 0, locked: isActive() };
    buckets.set(k, b);
    for (const old of buckets.keys()) if (old < k - KEEP) buckets.delete(old);
  }
  b.req++;
  b.bytes += Number(m[2]) || 0;
  if (isActive()) b.locked = true;
}

// Trafic de la dernière minute et moyenne par minute de l'heure précédente (hors périodes d'urgence)
export function measure(now = Date.now()) {
  const k = Math.floor(now / BUCKET);
  const cur = { req: 0, bytes: 0 };
  for (let i = k - 5; i <= k; i++) {
    const b = buckets.get(i);
    if (b) {
      cur.req += b.req;
      cur.bytes += b.bytes;
    }
  }
  let req = 0;
  let bytes = 0;
  let n = 0;
  for (let i = k - KEEP + 6; i < k - 5; i++) {
    const b = buckets.get(i);
    if (b?.locked) continue;
    n++;
    if (b) {
      req += b.req;
      bytes += b.bytes;
    }
  }
  const minutes = Math.min(n, Math.floor((now - startedAt) / BUCKET)) / 6;
  const base = { req: minutes ? (req / minutes) : 0, bytes: minutes ? (bytes / minutes) : 0 };
  return { current: cur, baseline: base, historyMinutes: Math.floor(minutes) };
}

export async function check(now = Date.now()) {
  const l = state();
  // Fin du mode urgence à durée limitée (automatique ou choisie)
  if (l.active && l.until && Date.parse(l.until) <= now) {
    await deactivate({ by: 'RPM', reason: l.auto ? 'fin de la période automatique' : 'durée écoulée' });
    return;
  }
  const c = surgeCfg();
  if (l.active || !c.enabled) return;
  const m = measure(now);
  if (m.historyMinutes < MIN_HISTORY_MIN) return;
  const mb = (x) => x / 1e6;
  const reqLimit = Math.max(c.minReqPerMin, c.factor * m.baseline.req);
  const mbLimit = Math.max(c.minMbPerMin, c.factor * mb(m.baseline.bytes));
  let reason = null;
  if (m.current.req >= reqLimit) reason = `${m.current.req} requêtes/min (moyenne ${Math.round(m.baseline.req)}/min)`;
  else if (mb(m.current.bytes) >= mbLimit) reason = `${Math.round(mb(m.current.bytes))} Mo/min (moyenne ${Math.round(mb(m.baseline.bytes))} Mo/min)`;
  if (reason) await activate({ by: 'RPM', minutes: c.minutes, auto: true, reason: `pic de trafic : ${reason}` });
}

export function surgeStatus() {
  const m = measure();
  return { ...m, armed: m.historyMinutes >= MIN_HISTORY_MIN, settings: surgeCfg() };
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
  buckets.clear();
  startedAt = at;
}
export const _DURATIONS = DURATIONS;
