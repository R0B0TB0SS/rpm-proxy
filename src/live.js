// Visiteurs en direct : les requêtes des dernières minutes, alimentées en temps réel par la
// lecture continue des journaux (la même que CrowdSec). Tout reste en mémoire.
import { parseLine, hostInfo } from './stats.js';
import { classify } from './useragent.js';
import { countryOf } from './geoip.js';

const KEEP_MS = 10 * 60e3; // historique conservé
const MAX_EVENTS = 50000;
const events = []; // { t, key, method, path, status, ip, cc, bytes, ua: { browser, os, device } }

export function record(line, key) {
  const e = parseLine(line);
  if (!e) return;
  // Le rafraîchissement du « En direct » lui-même (panel ouvert par son domaine) n'est pas montré
  if (e.method === 'GET' && /^\/api\/live(\?|$)/.test(e.path || '')) return;
  // L'heure du journal est à la seconde : on garde l'ordre d'arrivée pour les requêtes simultanées
  const now = Date.now();
  if (e.t > now + 60e3 || e.t < now - KEEP_MS) return;
  events.push({ t: Math.max(e.t, events.length ? Math.min(events[events.length - 1].t, now) : e.t), key, method: e.method, path: e.path, status: e.status, ip: e.ip, cc: countryOf(e.ip) || '??', bytes: e.bytes, ua: classify(e.ua), block: e.block });
  if (events.length > MAX_EVENTS) events.splice(0, events.length - MAX_EVENTS);
}

function prune(now) {
  const from = now - KEEP_MS;
  let i = 0;
  while (i < events.length && events[i].t < from) i++;
  if (i) events.splice(0, i);
}

const top = (map, n) => [...map.entries()].sort((a, b) => b[1] - a[1]).slice(0, n);

export function snapshot() {
  const now = Date.now();
  prune(now);
  // Requêtes par seconde sur les 2 dernières minutes
  const SECS = 120;
  const start = Math.floor(now / 1000) - SECS + 1;
  const perSecond = Array.from({ length: SECS }, (_, k) => ({ t: (start + k) * 1000, n: 0, err: 0 }));
  const five = now - 5 * 60e3;
  const visitors = new Set();
  const visitors1 = new Set();
  const hosts = new Map();
  const countries = new Map();
  const devices = new Map();
  let req5 = 0;
  let req60 = 0;
  let err5 = 0;
  for (const e of events) {
    const s = Math.floor(e.t / 1000) - start;
    if (s >= 0 && s < SECS) {
      perSecond[s].n++;
      if (e.status >= 500) perSecond[s].err++;
    }
    if (e.t >= five) {
      req5++;
      if (e.status >= 500) err5++;
      visitors.add(e.ip);
      hosts.set(e.key, (hosts.get(e.key) || 0) + 1);
      countries.set(e.cc, (countries.get(e.cc) || 0) + 1);
      devices.set(e.ua.device, (devices.get(e.ua.device) || 0) + 1);
    }
    if (e.t >= now - 60e3) {
      req60++;
      visitors1.add(e.ip);
    }
  }
  return {
    now: new Date(now).toISOString(),
    perSecond,
    rps: Math.round((req60 / 60) * 10) / 10,
    requests1m: req60,
    requests5m: req5,
    errors5m: err5,
    blocked5m: events.filter((e) => e.block && e.t >= now - 300e3).length,
    visitors1m: visitors1.size,
    visitors5m: visitors.size,
    hosts: top(hosts, 6).map(([key, count]) => ({ key, label: hostInfo(key).label, count })),
    countries: top(countries, 8).map(([cc, count]) => ({ cc, count })),
    devices: top(devices, 6).map(([name, count]) => ({ name, count })),
    recent: events.slice(-40).reverse().map((e) => ({ t: new Date(e.t).toISOString(), host: hostInfo(e.key).label, method: e.method, path: e.path, status: e.status, ip: e.ip, cc: e.cc, bytes: e.bytes, browser: e.ua.browser, os: e.ua.os, device: e.ua.device, block: e.block || null })),
  };
}
