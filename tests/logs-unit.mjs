// Journaux des jours précédents (src/logs.js) : archives de logrotate (.1, .2.gz…) et journal du service.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import zlib from 'node:zlib';

const base = fs.mkdtempSync(path.join(os.tmpdir(), 'rpm-logs-'));
process.env.RPM_DATA_DIR = path.join(base, 'data');
process.env.RPM_LOG_DIR = path.join(base, 'logs');
fs.mkdirSync(process.env.RPM_LOG_DIR, { recursive: true });
const { store } = await import('../src/store.js');
store.load();
const logs = await import('../src/logs.js');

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
// Heure locale d'il y a « ago » jours (midi : aucun effet du changement d'heure)
const at = (ago, h = 12, m = 0) => {
  const d = new Date();
  return new Date(d.getFullYear(), d.getMonth(), d.getDate() - ago, h, m);
};
const iso = (d) => `${d.getFullYear()}-${p2(d.getMonth() + 1)}-${p2(d.getDate())}`;
const access = (d, url) => `[${p2(d.getDate())}/${MON[d.getMonth()]}/${d.getFullYear()}:${p2(d.getHours())}:${p2(d.getMinutes())}:00 +0000] 200 200 - GET https demo.lan "${url}" [Client 203.0.113.7]`;
const error = (d, t) => `${d.getFullYear()}/${p2(d.getMonth() + 1)}/${p2(d.getDate())} ${p2(d.getHours())}:00:00 [error] 1#1: ${t}`;
const put = (name, lines, when) => {
  const f = path.join(process.env.RPM_LOG_DIR, name);
  const text = Buffer.from(lines.length ? `${lines.join('\n')}\n` : '');
  fs.writeFileSync(f, name.endsWith('.gz') ? zlib.gzipSync(text) : text);
  fs.utimesSync(f, when, when);
  return f;
};
const A = 'proxy-host-1_access';
const read = (day, o = {}) => logs.readLog(A, { day, lines: 5000, ...o });
const urls = (r) => r.lines.map((l) => /"([^"]*)"/.exec(l)[1]);

// Rotation à 0 h 30 : le début de chaque jour est à la fin de l'archive du jour précédent
put(`${A}.log`, [access(at(0, 0, 40), '/auj')], new Date());
put(`${A}.log.1`, [access(at(1, 9), '/hier'), 'suite sans date', access(at(0, 0, 10), '/auj-tot')], at(0, 0, 10));
put(`${A}.log.2.gz`, [access(at(2, 9), '/avant'), access(at(1, 0, 10), '/hier-tot')], at(1, 0, 10));
put(`${A}.log.3.gz`, [access(at(6, 9), '/vieux'), access(at(5, 9), '/moins-vieux')], at(5, 9));
put('proxy-host-1_error.log', [], new Date());
put('proxy-host-1_error.log.1', [error(at(1), 'panne')], at(1));
put('proxy-host-11_access.log', [access(at(0, 0, 5), '/autre')], new Date());

await check('jour d\'une ligne : accès, erreurs, format nginx global, ligne sans date', () => {
  assert.equal(logs.lineDay('[30/Dec/2026:10:00:00 +0100] 200 200 - GET'), '2026-12-30');
  assert.equal(logs.lineDay('2026/12/30 10:00:00 [error] x'), '2026-12-30');
  assert.equal(logs.lineDay('203.0.113.7 - - [30/Dec/2026:10:00:00 +0100] "GET / HTTP/1.1"'), '2026-12-30');
  assert.equal(logs.lineDay('suite'), null);
});
await check('jours proposés, du plus récent au plus ancien', async () => {
  const r = await logs.readLog(A);
  assert.deepEqual(r.days, [0, 1, 2, 5, 6].map((n) => iso(at(n))));
  assert.equal(r.today, iso(at(0)));
  assert.deepEqual(urls(r), ['/auj'], 'sans jour : journal en cours, comme avant');
});
await check('un jour réunit ses lignes de deux fichiers, dans l\'ordre, et rien d\'autre', async () => {
  const r = await read(iso(at(1)));
  assert.equal(r.total, 3);
  assert.deepEqual(r.lines.map((l) => (/"([^"]*)"/.exec(l) || [null, l])[1]), ['/hier-tot', '/hier', 'suite sans date']);
  assert.deepEqual(urls(await read(iso(at(0)))), ['/auj-tot', '/auj']);
  assert.deepEqual(urls(await read(iso(at(5)))), ['/moins-vieux']);
});
await check('filtre et nombre de lignes', async () => {
  const many = Array.from({ length: 40 }, (_, i) => access(at(2, 10), `/n${i}`));
  put(`${A}.log.2.gz`, [access(at(2, 9), '/avant'), ...many, access(at(1, 0, 10), '/hier-tot')], at(1, 0, 10));
  assert.deepEqual(urls(await read(iso(at(2)), { query: 'AVANT' })), ['/avant']);
  const r = await read(iso(at(2)), { lines: 10 });
  assert.equal(r.total, 41);
  assert.deepEqual(urls(r), Array.from({ length: 10 }, (_, i) => `/n${30 + i}`));
});
await check('journal des erreurs : vide aujourd\'hui, lisible hier', async () => {
  const r = await logs.readLog('proxy-host-1_error', { day: iso(at(1)) });
  assert.equal(r.total, 1);
  assert.deepEqual(r.days, [iso(at(1))]);
});
await check('jour sans ligne : vide ; jour invalide ou chemin : refusé', async () => {
  assert.equal((await read('2001-01-01')).total, 0);
  for (const d of ['hier', '../../etc/passwd', '2026-1-1', ['a']]) await assert.rejects(read(d), (e) => e.statusCode === 400 && e.message === 'Jour invalide', String(d));
  await assert.rejects(logs.readLog('../x', { day: iso(at(1)) }), (e) => e.statusCode === 404);
});
await check('compression en cours : pas de ligne en double', async () => {
  const f = put(`${A}.log.1.gz`, [access(at(1, 9), '/hier')], at(0, 0, 10));
  assert.equal((await read(iso(at(1)))).total, 3);
  fs.rmSync(f);
});
await check('fausse ligne datée glissée par un visiteur (nom d\'utilisateur avec retour à la ligne) : rien n\'est masqué', async () => {
  const H = 'proxy-host-2_error';
  const auth = (d, t) => error(d, `user "a\n${t} x" was not found`);
  // Hier : fausses dates dans le futur, dans le passé et à la date du jour, suivies de vraies lignes
  put(`${H}.log`, [], new Date());
  put(`${H}.log.1`, [error(at(1, 8), 'un'), auth(at(1, 9), '2099/01/01'), error(at(1, 10), 'deux'), auth(at(1, 11), '2001/01/01'), error(at(1, 12), 'trois'), auth(at(1, 13), iso(at(0)).replaceAll('-', '/')), error(at(1, 14), 'quatre'), error(at(0, 0, 10), 'matin')], at(0, 0, 10));
  const day = async (n) => (await logs.readLog(H, { day: iso(at(n)) })).lines.join('\n');
  const hier = await day(1);
  for (const t of ['un', 'deux', 'trois', 'quatre']) assert.ok(hier.includes(`1#1: ${t}`), t);
  assert.ok((await day(0)).includes('matin'));
  // Première ligne du fichier fausse : les jours restent proposés
  put(`${H}.log.1`, ['2099/01/01 x', error(at(1, 8), 'un')], at(1, 8));
  assert.ok((await logs.readLog(H)).days.includes(iso(at(1))));
  assert.ok((await day(1)).includes('un'));
});
await check('page fermée : lecture abandonnée', async () => {
  let n = 0;
  const r = await read(iso(at(2)), { gone: () => ++n > 5 });
  assert.ok(r.total < 10 && n < 10, `${r.total} lignes, ${n} contrôles`);
});
await check('archive tronquée : signalée, les autres fichiers restent lus', async () => {
  const f = path.join(process.env.RPM_LOG_DIR, `${A}.log.2.gz`);
  const buf = fs.readFileSync(f);
  fs.writeFileSync(f, buf.subarray(0, buf.length - 12));
  fs.utimesSync(f, at(1, 0, 10), at(1, 0, 10));
  const r = await read(iso(at(1)));
  assert.equal(r.incomplete, true);
  assert.ok(urls({ lines: r.lines.filter((l) => l.includes('"')) }).includes('/hier'));
});
await check('journal du service : gardé par jour, purgé après 30 jours, jamais lisible par d\'autres', async () => {
  const dir = path.join(process.env.RPM_DATA_DIR, 'service-logs');
  logs.keepServiceLines(['INFO très ancien'], at(32).getTime());
  logs.keepServiceLines(['INFO hier'], at(1).getTime());
  logs.keepServiceLines(['INFO auj'], Date.now());
  assert.deepEqual(fs.readdirSync(dir).sort(), [`rpm-${iso(at(1))}.log`, `rpm-${iso(at(0))}.log`]);
  const r = await logs.readLog('rpm', { day: iso(at(1)) });
  assert.deepEqual(r.lines, ['INFO hier']);
  assert.deepEqual(r.days, [iso(at(0)), iso(at(1))]);
  if (process.platform !== 'win32') assert.equal(fs.statSync(path.join(dir, `rpm-${iso(at(1))}.log`)).mode & 0o077, 0);
});

fs.rmSync(base, { recursive: true, force: true });
console.log(`\nlogs-unit : ${ok} réussis, ${ko} échoués`);
process.exit(ko ? 1 : 0);
