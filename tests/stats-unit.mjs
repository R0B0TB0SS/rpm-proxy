// Statistiques du trafic (src/stats.js) : totaux sur une fenêtre glissante exacte.
// Avant la 0.7.16d, les totaux « 24 h » partaient de l'heure pleine d'il y a 23 h : à chaque changement
// d'heure, une heure entière de trafic sortait d'un coup (courbe en dents de scie dans Home Assistant).
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import zlib from 'node:zlib';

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

// Filtre « hôte » : un domaine saisi à la main (hôte absent des 10 plus actifs, donc des suggestions)
// doit trouver ses requêtes. Avant, il était comparé à l'identifiant interne et ne trouvait rien.
store.data.proxyHosts.push({ id: 1, domains: ['demo.lan', 'Web-Admin.Example.FR'] }, { id: 2, domains: ['autre.lan'] });
fs.writeFileSync(path.join(process.env.RPM_LOG_DIR, 'proxy-host-2_access.log'), [line(now - 3600e3), line(now - 7200e3)].join('\n') + '\n');

await check('filtre hôte par identifiant interne', async () => {
  const s = await stats.getStats('24h', { fresh: true, filters: [{ field: 'host', op: 'eq', value: 'proxy-host-2' }] });
  assert.equal(s.totals.requests, 2);
});

await check('filtre hôte par nom de domaine saisi (casse et point final ignorés)', async () => {
  const byKey = await stats.getStats('24h', { filters: [{ field: 'host', op: 'eq', value: 'proxy-host-1' }] });
  const byDomain = await stats.getStats('24h', { filters: [{ field: 'host', op: 'eq', value: 'web-admin.example.fr.' }] });
  assert.ok(byKey.totals.requests > 0);
  assert.equal(byDomain.totals.requests, byKey.totals.requests);
  assert.equal(byDomain.filters[0].label, 'web-admin.example.fr.');
});

await check('filtre hôte « n\'est pas » avec un domaine', async () => {
  const all = await stats.getStats('24h', {});
  const s = await stats.getStats('24h', { filters: [{ field: 'host', op: 'ne', value: 'autre.lan' }] });
  assert.equal(s.totals.requests, all.totals.requests - 2);
});

await check('domaine inconnu : aucune requête (et pas d\'erreur)', async () => {
  const s = await stats.getStats('24h', { filters: [{ field: 'host', op: 'eq', value: 'inconnu.lan' }] });
  assert.equal(s.totals.requests, 0);
});

await check('suggestions : tous les hôtes configurés, pas seulement les plus actifs', async () => {
  const s = await stats.getStats('24h', {});
  const keys = s.hostChoices.map((h) => h.key);
  assert.ok(keys.includes('proxy-host-1') && keys.includes('proxy-host-2') && keys.includes('default-host'));
  assert.equal(s.hostChoices.find((h) => h.key === 'proxy-host-2').label, 'autre.lan');
});

// Clients bloqués dans le temps (onglet CrowdSec) : adresses distinctes par tranche et par source
{
  const blk = (t, ip, cause) => `[${stamp(t)}] - 403 - GET https demo.lan "/" [Client ${ip}] [Length 0] [Gzip -] [Sent-to -] "curl" "-" [Cache -] [Block ${cause}]`;
  const t1 = Math.floor((now - 2 * 3600e3) / 3600e3) * 3600e3 + 600e3; // 10 min après une heure pleine : jamais à cheval
  fs.writeFileSync(path.join(process.env.RPM_LOG_DIR, 'proxy-host-3_access.log'), [
    blk(t1, '198.51.100.1', 'crowdsec'), blk(t1 + 1000, '198.51.100.1', 'crowdsec'), // même client, 2 requêtes
    blk(t1 + 2000, '198.51.100.2', 'blocklist'), blk(t1 + 3000, '198.51.100.3', 'blocklist'),
    blk(t1 + 4000, '198.51.100.4', 'geo'), // autre cause : ignorée
    blk(now - 30 * 3600e3, '198.51.100.9', 'crowdsec'), // hors des 24 h
  ].join('\n') + '\n');
  await check('clients bloqués : distincts par source, requêtes comptées, autres causes ignorées', async () => {
    const r = await stats.blockedClients('24h', { fresh: true });
    assert.equal(r.series.length, 24);
    assert.deepEqual(r.totals.crowdsec, { clients: 1, requests: 2 });
    assert.deepEqual(r.totals.blocklist, { clients: 2, requests: 2 });
    assert.equal(r.totals.clients, 3);
    const sum = r.series.reduce((n, b) => n + b.crowdsec + b.blocklist, 0);
    assert.equal(sum, 3, 'les 3 clients dans une seule tranche horaire');
  });
  await check('clients bloqués : 7 jours inclut le client d\'il y a 30 h, en tranches journalières', async () => {
    const r = await stats.blockedClients('7d', { fresh: true });
    assert.equal(r.unit, 'day');
    assert.equal(r.totals.crowdsec.clients, 2);
  });
  await check('clients bloqués : un client banni par CrowdSec compte même sans requête refusée', async () => {
    const at = new Date(t1 + 5000).toISOString();
    store.data.crowdsec = {
      decisions: [],
      alerts: [
        { ip: '203.0.113.50', createdAt: at, status: 'banned' }, // scanner parti juste après le bannissement
        { ip: '198.51.100.1', createdAt: at, status: 'banned' }, // déjà compté par ses requêtes refusées
        { ip: '203.0.113.51', createdAt: at, status: 'simulation' }, // simulation : jamais bloqué
        { ip: '203.0.113.52', createdAt: new Date(now - 3 * 86400e3).toISOString(), status: 'banned' }, // hors période
      ],
      listHits: [{ ip: '203.0.113.60', createdAt: at, lastAt: at, status: 'listed' }],
    };
    const r = await stats.blockedClients('24h', { fresh: true });
    assert.deepEqual(r.totals.crowdsec, { clients: 2, requests: 2 });
    assert.equal(r.totals.blocklist.clients, 3);
    assert.equal(r.totals.clients, 5);
    const b = r.series.find((x) => x.crowdsec);
    assert.deepEqual([b.crowdsec, b.blocklist], [2, 3], 'bannissement dans la même tranche que les refus, sans doublon');
    store.data.crowdsec = { decisions: [], alerts: [], listHits: [] };
  });
  await check('clients bloqués : période inconnue → 24 h', async () => {
    const r = await stats.blockedClients('1an');
    assert.equal(r.range, '24h');
  });
}

// Accès refusé (simulé, le test pouvant tourner en root) : signalé, et jamais gardé en cache
await check('dossier des journaux refusé : signalé, puis relu dès que l\'accès revient', async () => {
  const real = fs.readdirSync;
  const expected = (await stats.getStats('24h', { fresh: true })).totals.requests;
  fs.readdirSync = (dir, ...a) => {
    if (dir === process.env.RPM_LOG_DIR) throw Object.assign(new Error('EACCES'), { code: 'EACCES' });
    return real(dir, ...a);
  };
  try {
    const r = await stats.getStats('24h', { fresh: true });
    assert.equal(r.unreadable, 'dir');
    assert.equal((await stats.blockedClients('24h')).unreadable, 'dir');
  } finally {
    fs.readdirSync = real;
  }
  const r = await stats.getStats('24h'); // sans « fresh »
  assert.equal(r.unreadable, null);
  assert.ok(Math.abs(r.totals.requests - expected) <= 1);
});

await check('journal renommé pendant la lecture : tout est relu, rien en double', async () => {
  const real = fs.openSync;
  const expected = (await stats.getStats('24h', { fresh: true })).totals.requests;
  const f = path.join(process.env.RPM_LOG_DIR, 'proxy-host-2_access.log');
  let done = false;
  fs.openSync = (file, ...a) => {
    if (!done && file === f) {
      done = true;
      fs.renameSync(f, `${f}.1`);
      fs.writeFileSync(f, '');
    }
    return real(file, ...a);
  };
  try {
    const r = await stats.getStats('24h', { fresh: true });
    assert.ok(done);
    assert.ok(Math.abs(r.totals.requests - expected) <= 1, `${r.totals.requests} au lieu de ${expected}`);
  } finally {
    fs.openSync = real;
  }
});

await check('archive en cours de compression : comptée une fois ; archive abîmée : signalée, le reste est lu', async () => {
  const expected = (await stats.getStats('24h', { fresh: true })).totals.requests;
  const f = path.join(process.env.RPM_LOG_DIR, 'proxy-host-2_access.log.1');
  const gz = zlib.gzipSync(fs.readFileSync(f));
  fs.writeFileSync(`${f}.gz`, gz);
  let r = await stats.getStats('24h', { fresh: true });
  assert.ok(Math.abs(r.totals.requests - expected) <= 1);
  assert.equal(r.unreadable, null);
  fs.rmSync(f);
  fs.writeFileSync(`${f}.gz`, 'pas une archive');
  r = await stats.getStats('24h', { fresh: true });
  assert.equal(r.unreadable, 'file');
  assert.ok(Math.abs(r.totals.requests - (expected - 2)) <= 1);
  fs.writeFileSync(`${f}.gz`, gz);
  r = await stats.getStats('24h', { fresh: true });
  assert.equal(r.unreadable, null);
  assert.ok(Math.abs(r.totals.requests - expected) <= 1);
});

console.log(`Résultat : ${ok} réussis, ${ko} échoués`);
process.exit(ko ? 1 : 0);
