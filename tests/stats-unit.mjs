// Statistiques du trafic (src/stats.js) : totaux sur une fenêtre glissante exacte.
// Avant la 0.7.16d, les totaux « 24 h » partaient de l'heure pleine d'il y a 23 h : à chaque changement
// d'heure, une heure entière de trafic sortait d'un coup (courbe en dents de scie dans Home Assistant).
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const base = fs.mkdtempSync(path.join(os.tmpdir(), 'rpm-stats-'));
process.env.RPM_DATA_DIR = path.join(base, 'data');
process.env.RPM_LOG_DIR = path.join(base, 'logs');
fs.mkdirSync(process.env.RPM_LOG_DIR, { recursive: true });
const { store } = await import('../src/store.js');
store.load();
const stats = await import('../src/stats.js');

let ok = 0;
let ko = 0;
const check = async (name, fn) => {
  try {
    await fn();
    ok++;
    console.log(`✔ ${name}`);
  } catch (e) {
    ko++;
    console.log(`✘ ${name}\n   ${e.message.split('\n').join('\n   ')}`);
  }
};

const MON = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
const p2 = (n) => String(n).padStart(2, '0');
const stamp = (t) => {
  const d = new Date(t);
  return `${p2(d.getUTCDate())}/${MON[d.getUTCMonth()]}/${d.getUTCFullYear()}:${p2(d.getUTCHours())}:${p2(d.getUTCMinutes())}:${p2(d.getUTCSeconds())} +0000`;
};
const line = (t, ip = '203.0.113.7') => `[${stamp(t)}] 200 200 - GET https demo.lan "/" [Client ${ip}] [Length 100] [Gzip -] [Sent-to 127.0.0.1] "Mozilla/5.0" "-"`;

// Une requête toutes les 5 minutes pendant 9 jours (décalée de 17 s pour ne jamais tomber sur une limite)
const now = Date.now();
const times = [];
for (let t = now - 9 * 86400e3 + 17e3; t < now - 1000; t += 5 * 60e3) times.push(t);
fs.writeFileSync(path.join(process.env.RPM_LOG_DIR, 'proxy-host-1_access.log'), times.map((t) => line(t)).join('\n') + '\n');
const inWindow = (ms) => times.filter((t) => t >= Date.now() - ms).length;

await check('lecture d\'une ligne du journal (format rpm_proxy)', () => {
  const e = stats.parseLine(line(Date.UTC(2026, 11, 18, 10, 5, 0)));
  assert.equal(e.t, Date.UTC(2026, 11, 18, 10, 5, 0));
  assert.equal(e.status, 200);
  assert.equal(e.ip, '203.0.113.7');
});

for (const [range, ms] of [['24h', 24 * 3600e3], ['7d', 7 * 86400e3], ['30d', 30 * 86400e3]]) {
  await check(`${range} : total = requêtes des ${range} précédant maintenant, à la requête près`, async () => {
    const s = await stats.getStats(range, { fresh: true });
    const expected = inWindow(ms);
    assert.ok(Math.abs(s.totals.requests - expected) <= 1, `${s.totals.requests} au lieu de ${expected}`);
    assert.ok(Math.abs(Date.parse(s.since) - (Date.parse(s.generatedAt) - ms)) < 5000, 'début de la fenêtre = maintenant − période');
  });
}

await check('24 h : le graphique garde ses tranches d\'une heure pleine, sans les requêtes d\'avant la première', async () => {
  const s = await stats.getStats('24h', { fresh: true });
  assert.equal(s.series.length, 24);
  const first = s.series[0].t;
  assert.equal(new Date(first).getMinutes(), 0);
  const plotted = s.series.reduce((n, b) => n + b.s2 + b.s3 + b.s4 + b.s5, 0);
  assert.equal(plotted, times.filter((t) => t >= first).length);
  assert.ok(s.totals.requests >= plotted, 'total ≥ somme du graphique (début de l\'heure la plus ancienne inclus)');
  assert.equal(s.hosts[0].requests, s.totals.requests, 'total par hôte sur la même fenêtre');
});

await check('total stable : décaler la fenêtre de quelques minutes ne change le total que de quelques requêtes', async () => {
  // Une requête toutes les 5 min : sur une fenêtre de 24 h exacte, le total est toujours 288 (± 1),
  // quelle que soit la minute de l'heure. Avant, il variait entre 276 et 288 selon la minute.
  const s = await stats.getStats('24h', { fresh: true });
  assert.ok(Math.abs(s.totals.requests - 288) <= 1, `total ${s.totals.requests}`);
});

console.log(`Résultat : ${ok} réussis, ${ko} échoués`);
process.exit(ko ? 1 : 0);
