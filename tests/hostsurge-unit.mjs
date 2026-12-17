// Tests unitaires des pics de trafic par hôte : une heure de trafic simulé sur deux hôtes, puis un pic sur un seul.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

process.env.RPM_DATA_DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'rpm-hostsurge-'));
const { store } = await import('../src/store.js');
store.load();
const hs = await import('../src/hostsurge.js');
const ld = await import('../src/lockdown.js');
const { renderAll } = await import('../src/nginx.js');

let pass = 0;
let fail = 0;
const check = (name, ok) => {
  console.log(`  ${ok ? '✔' : '✘'} ${name}`);
  ok ? pass++ : fail++;
};
const line = (ip, bytes = 1000) => `[17/Dec/2026:00:00:00 +0100] 200 200 - GET https a.test "/" [Client ${ip}] [Length ${bytes}] [Gzip -] [Sent-to 127.0.0.1] "curl" "-"`;
let applied = 0;
hs.setApplier(async () => applied++);
store.data.proxyHosts = [
  { id: 1, domains: ['photos.test.lan'], forwardScheme: 'http', forwardHost: '127.0.0.1', forwardPort: 9000, enabled: true, locations: [] },
  { id: 2, domains: ['cloud.test.lan'], forwardScheme: 'http', forwardHost: '127.0.0.1', forwardPort: 9001, enabled: true, locations: [] },
];
const T0 = Date.UTC(2026, 11, 17, 0, 0, 0);
const feed = (key, from, minutes, perMin, ip = '81.246.0.10', bytes = 1000) => {
  for (let m = 0; m < minutes; m++) for (let i = 0; i < perMin; i++) hs.record(line(ip, bytes), key, from + m * 60e3 + (i * 60e3) / perMin);
};
const audits = () => store.data.audit.map((a) => a.action);

hs._reset(T0);
feed('proxy-host-1', T0, 20, 50);
feed('proxy-host-1', T0 + 20 * 60e3, 1, 5000, '45.83.64.10');
await hs.check(T0 + 21 * 60e3);
check('pas de décision avant 30 min de mesures', !audits().some((a) => a.startsWith('pic de trafic')));

hs._reset(T0);
feed('proxy-host-1', T0, 60, 50);
feed('proxy-host-2', T0, 60, 200);
feed('proxy-host-1', T0, 60, 2000, '192.168.130.20'); // réseau local : jamais compté
feed('redirection-host-3', T0, 60, 500); // seuls les hôtes proxy sont suivis
const t1 = T0 + 60 * 60e3;
const m = hs.measure(1, t1);
check('moyenne propre à l\'hôte ≈ 50 req/min (réseau local exclu)', m.baseline.req > 40 && m.baseline.req < 60 && m.historyMinutes >= 50);
await hs.check(t1);
check('trafic normal : rien', !audits().some((a) => a.startsWith('pic de trafic')));

// Hôte 1 : ×10 seulement (sous ×20) → rien ; puis ×40 → pic
feed('proxy-host-1', t1, 1, 500);
await hs.check(t1 + 60e3);
check('hausse ×10 sous le multiplicateur ×20 : rien', !audits().some((a) => a.startsWith('pic de trafic')));
hs._reset(T0);
feed('proxy-host-1', T0, 60, 50);
feed('proxy-host-2', T0, 60, 200);
feed('proxy-host-1', t1, 1, 2000);
feed('proxy-host-2', t1, 1, 200);
check('pic détecté sur l\'hôte concerné seulement', /\d+ requêtes\/min \(moyenne \d+\/min, ×\d+\)/.test(hs.spikeOf(1, t1 + 60e3) || '') && hs.spikeOf(2, t1 + 60e3) === null);
await hs.check(t1 + 60e3);
check('mode alerte : une alerte au journal, aucune limitation', store.data.audit[0].action === 'pic de trafic sur un hôte' && store.data.audit[0].detail.startsWith('photos.test.lan') && !hs.activeLimit(1, t1 + 60e3) && applied === 0);
const n = audits().length;
await hs.check(t1 + 70e3);
check('pas de nouvelle alerte à chaque contrôle', audits().length === n);

// Seuil minimal : un petit hôte (×40 mais 40 req/min) ne déclenche pas
hs._reset(T0);
feed('proxy-host-2', T0, 60, 1);
feed('proxy-host-2', t1, 1, 40);
check('seuil minimal de requêtes respecté', hs.spikeOf(2, t1 + 60e3) === null);

// Volume : pic de Mo sans pic de requêtes
hs._reset(T0);
feed('proxy-host-2', T0, 60, 20, '81.246.0.10', 1e6);
feed('proxy-host-2', t1, 1, 20, '81.246.0.10', 100e6);
check('pic de volume (Mo/min) détecté', /Mo\/min/.test(hs.spikeOf(2, t1 + 60e3) || ''));

// Mode limitation
store.settings.hostSurge = { ...hs.cfg(), action: 'limit', limitRps: 15, minutes: 30 };
hs._reset(T0);
feed('proxy-host-1', T0, 60, 50);
feed('proxy-host-1', t1, 1, 3000);
await hs.check(t1 + 60e3);
const lim = hs.activeLimit(1, t1 + 60e3);
check('mode limitation : hôte limité 30 min, nginx régénéré, journal', !!lim && Date.parse(lim.until) - (t1 + 60e3) === 30 * 60e3 && applied === 1 && store.data.audit[0].action === 'pic de trafic : hôte limité temporairement');
check('l\'autre hôte n\'est pas limité', !hs.activeLimit(2, t1 + 60e3));
// Configuration nginx pendant la limitation (dans la fenêtre réelle : on pose la limite à l'heure actuelle)
store.data.surgeLimits = [{ hostId: 1, since: new Date().toISOString(), until: new Date(Date.now() + 600e3).toISOString(), by: 'RPM' }];
const files = renderAll();
check('nginx : zone par hôte au débit choisi, clé vide pour le réseau local', files['ratelimit.conf'].includes('limit_req_zone $rpm_surge_key zone=rpm_surge_h1:1m rate=15r/s;') && /map \$rpm_rl_exempt \$rpm_surge_key \{\n    default \$server_name;\n    1 "";/.test(files['ratelimit.conf']));
check('nginx : limitation appliquée au seul hôte concerné', files['proxy_host/1.conf'].includes('limit_req zone=rpm_surge_h1 burst=30 nodelay;') && !files['proxy_host/2.conf'].includes('rpm_surge'));
await hs.lift(1, { by: 'admin@example.com' });
check('levée manuelle : journal, nginx régénéré, plus de zone', !hs.activeLimit(1) && store.data.audit[0].action === 'pic de trafic : limitation levée' && !renderAll()['ratelimit.conf'].includes('rpm_surge'));
// Fin automatique
store.data.surgeLimits = [{ hostId: 2, since: new Date(t1).toISOString(), until: new Date(t1 + 60e3).toISOString(), by: 'RPM' }];
const before = applied;
await hs.check(t1 + 120e3);
check('fin automatique à l\'échéance : levée et nginx régénéré', !store.data.surgeLimits.length && applied === before + 1 && store.data.audit.some((a) => a.detail === 'cloud.test.lan (durée écoulée)'));
// Désactivé
store.settings.hostSurge = { ...hs.cfg(), enabled: false };
hs._reset(T0);
feed('proxy-host-1', T0, 60, 50);
feed('proxy-host-1', t1, 1, 3000);
await hs.check(t1 + 60e3);
check('surveillance désactivée : rien', !hs.activeLimit(1, t1 + 60e3));
check('exemption du réseau local partagée avec le mode urgence', ld.exempt('192.168.1.5') && !ld.exempt('81.246.0.10'));

console.log(`\nRésultat : ${pass} réussis, ${fail} échoués`);
process.exit(fail ? 1 : 0);
