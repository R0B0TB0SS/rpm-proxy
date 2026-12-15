// Tests unitaires du mode urgence automatique : trafic simulé sur une heure, puis pic.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

process.env.RPM_DATA_DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'rpm-lockdown-'));
const { store } = await import('../src/store.js');
store.load();
const ld = await import('../src/lockdown.js');

let pass = 0;
let fail = 0;
const check = (name, ok) => {
  console.log(`  ${ok ? '✔' : '✘'} ${name}`);
  ok ? pass++ : fail++;
};
const line = (ip, bytes = 1000) => `[16/Dec/2026:00:00:00 +0100] 200 200 - GET https a.test "/" [Client ${ip}] [Length ${bytes}] [Gzip -] [Sent-to 127.0.0.1] "curl" "-"`;
let applied = 0;
ld.setApplier(async () => applied++);

// Une heure de trafic normal : 100 requêtes/min venant de l'extérieur, 500/min du réseau local
const T0 = Date.UTC(2026, 11, 16, 0, 0, 0);
ld._reset(T0);
const feed = (from, minutes, perMin, ip = '81.246.0.10', bytes = 1000) => {
  for (let m = 0; m < minutes; m++) for (let i = 0; i < perMin; i++) ld.record(line(ip, bytes), from + m * 60e3 + (i * 60e3) / perMin);
};
feed(T0, 19, 100);
feed(T0 + 19 * 60e3, 1, 9000, '45.83.64.10');
await ld.check(T0 + 20 * 60e3);
check('pas de déclenchement avant 30 min de mesures, même avec un pic', !ld.isActive());
ld._reset(T0);
feed(T0, 60, 100);
feed(T0, 60, 500, '192.168.130.20');
const t1 = T0 + 60 * 60e3;
const m = ld.measure(t1);
check('moyenne de référence ≈ 100 requêtes/min (réseau local exclu)', m.baseline.req > 80 && m.baseline.req < 120);
await ld.check(t1);
check('trafic normal : pas de déclenchement', !ld.isActive());

// Hausse modérée (×5) : sous le multiplicateur ×10, même avec un seuil minimal bas
store.settings.surge = { ...ld.SURGE_DEFAULT, minReqPerMin: 100 };
feed(t1, 1, 500);
await ld.check(t1 + 60e3);
check('hausse ×5 (seuil minimal bas) : pas de déclenchement (multiplicateur ×10)', !ld.isActive());
store.settings.surge = { ...ld.SURGE_DEFAULT };

// Pic : 5000 requêtes en une minute (> 3000 et > ×10)
const t2 = t1 + 2 * 60e3;
feed(t2, 1, 5000, '45.83.64.10');
await ld.check(t2 + 60e3);
const st = ld.state();
check('pic de requêtes : mode urgence activé automatiquement', st.active && st.auto && /requêtes\/min/.test(st.reason));
check('durée : 1 h, configuration nginx appliquée', st.until && Math.abs(Date.parse(st.until) - Date.parse(st.since) - 3600e3) < 2000 && applied === 1);
check('audit : « mode urgence activé automatiquement »', store.data.audit.some((a) => a.action === 'mode urgence activé automatiquement'));

// Fin automatique après la durée
await ld.check(Date.parse(st.until) + 1000);
check('fin automatique après 1 h', !ld.isActive() && applied === 2);

// Pic de volume (Mo/min) alors que le nombre de requêtes reste normal
ld._reset(T0);
feed(T0, 60, 100, '81.246.0.10', 100000); // 10 Mo/min
const t3 = T0 + 61 * 60e3;
feed(t3, 1, 100, '81.246.0.10', 40e6); // 4000 Mo/min
await ld.check(t3 + 60e3);
check('pic de bande passante : déclenchement', ld.isActive() && /Mo\/min/.test(ld.state().reason));
await ld.deactivate({ by: 'test' });

// Désactivé dans les réglages : jamais de déclenchement
store.settings.surge = { ...ld.SURGE_DEFAULT, enabled: false };
ld._reset(T0);
feed(T0, 60, 100);
feed(t3, 1, 9000, '45.83.64.10');
await ld.check(t3 + 60e3);
check('mode automatique désactivé : aucun déclenchement', !ld.isActive());

// Adresses exemptées : réseau local et liste blanche CrowdSec
store.settings.crowdsec.whitelist = ['203.0.113.0/24'];
check('exemptés : réseau local, liste blanche ; pas une adresse publique', ld.exempt('192.168.1.5') && ld.exempt('::ffff:10.0.0.1') && ld.exempt('203.0.113.9') && !ld.exempt('81.246.0.10'));

console.log(`${pass} réussis, ${fail} échoués`);
fs.rmSync(process.env.RPM_DATA_DIR, { recursive: true, force: true });
process.exit(fail ? 1 : 0);
