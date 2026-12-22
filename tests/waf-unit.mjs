// Alertes du pare-feu applicatif (src/waf.js) : suivi du journal d'audit de ModSecurity, archivage compris.
// ModSecurity garde son fichier ouvert en ajout : l'archivage le copie puis le vide (copytruncate).
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const base = fs.mkdtempSync(path.join(os.tmpdir(), 'rpm-waf-'));
process.env.RPM_DATA_DIR = path.join(base, 'data');
const log = path.join(base, 'modsec_audit.log');
process.env.RPM_WAF_AUDIT_LOG = log;
const { store } = await import('../src/store.js');
store.load();
store.data.proxyHosts = [{ id: 7, domains: ['pve.demo.lan'] }];
const waf = await import('../src/waf.js');

let ok = 0;
let ko = 0;
const check = (name, fn) => {
  try {
    fn();
    ok++;
    console.log(`✔ ${name}`);
  } catch (e) {
    ko++;
    console.log(`✘ ${name}\n   ${e.message}`);
  }
};
const line = (id) => JSON.stringify({ transaction: {
  client_ip: '192.168.129.39', time_stamp: 'Mon Dec 21 22:50:03 2026', server_id: 'x'.repeat(40), client_port: 50000, host_ip: '192.168.130.2', host_port: 443, unique_id: id,
  request: { method: 'GET', uri: '/', headers: { host: 'pve.demo.lan' } }, response: { http_code: 403 },
  messages: [
    { message: 'XSS Filter - Category 2: Event Handler Vector', details: { ruleId: '941120', data: 'x', severity: '2' } },
    { message: 'Inbound Anomaly Score Exceeded (Total Score: 5)', details: { ruleId: '949110', data: '', severity: '2' } },
  ],
} }) + '\n';

// Même descripteur du début à la fin, comme ModSecurity
const fd = fs.openSync(log, 'a');
const write = (id) => fs.writeSync(fd, line(id));
const ids = () => waf.list().map((e) => e.id);

check('blocage affiché avec l\'hôte et la règle fautive, sans la règle de synthèse', () => {
  write('a1');
  write('a2');
  const [e] = waf.list({ hostId: 7 });
  assert.deepEqual(ids(), ['a2', 'a1']);
  assert.equal(e.blocked, true);
  assert.equal(e.score, 5);
  assert.deepEqual(e.rules.map((r) => r.id), ['941120']);
});
check('après l\'archivage (copie puis vidage), les nouvelles alertes sont toujours lues', () => {
  fs.copyFileSync(log, `${log}.1`);
  fs.truncateSync(log);
  write('b1');
  assert.deepEqual(ids(), ['b1', 'a2', 'a1']);
});
check('alertes déjà lues : jamais comptées deux fois', () => {
  assert.deepEqual(ids(), ['b1', 'a2', 'a1']);
  assert.equal(waf.topRules(7)[0].count, 3);
});
check('journal vidé puis revenu à la même taille entre deux lectures : alerte lue', () => {
  const size = fs.statSync(log).size;
  fs.truncateSync(log);
  write('c1');
  assert.equal(fs.statSync(log).size, size);
  assert.deepEqual(ids(), ['c1', 'b1', 'a2', 'a1']);
});
check('journal vidé puis devenu plus gros entre deux lectures : toutes les alertes lues', () => {
  fs.truncateSync(log);
  for (const id of ['d1', 'd2', 'd3']) write(id);
  assert.deepEqual(ids(), ['d3', 'd2', 'd1', 'c1', 'b1', 'a2', 'a1']);
  assert.equal(ids().length, 7);
});
check('alertes écrites juste avant l\'archivage, pas encore lues : reprises de l\'archive, une seule fois', () => {
  write('e1');
  fs.copyFileSync(log, `${log}.1`);
  fs.truncateSync(log);
  write('e2');
  assert.deepEqual(ids().slice(0, 3), ['e2', 'e1', 'd3']);
  assert.equal(ids().length, 9);
});
check('première alerte du journal archivée avant toute lecture : reprise de l\'archive', () => {
  fs.truncateSync(log);
  assert.equal(ids().length, 9); // journal vide lu
  write('f1');
  fs.copyFileSync(log, `${log}.1`);
  assert.deepEqual(ids().slice(0, 2), ['f1', 'e2']); // copie faite, journal pas encore vidé : pas de doublon
  fs.truncateSync(log);
  assert.equal(ids().length, 10);
  write('g1');
  fs.copyFileSync(log, `${log}.1`);
  fs.truncateSync(log);
  assert.deepEqual(ids().slice(0, 3), ['g1', 'f1', 'e2']);
  assert.equal(ids().length, 11);
});

fs.closeSync(fd);
fs.rmSync(base, { recursive: true, force: true });
console.log(`Résultat : ${ok} réussis, ${ko} échoués`);
process.exitCode = ko ? 1 : 0;
