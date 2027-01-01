// Renumérotation des éléments (deploy/renumber.mjs) et compteurs par type (src/store.js)
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const base = fs.mkdtempSync(path.join(os.tmpdir(), 'rpm-renum-'));
process.env.RPM_DATA_DIR = path.join(base, 'store');
process.env.RPM_LETSENCRYPT_DIR = path.join(base, 'le');
const R = await import('../deploy/renumber.mjs');

let ok = 0;
let ko = 0;
const check = (name, fn) => {
  try {
    fn();
    ok++;
    console.log(`✔ ${name}`);
  } catch (e) {
    ko++;
    console.log(`✘ ${name}\n   ${e.message.split('\n').join('\n   ')}`);
  }
};

const DB = {
  version: 1,
  nextId: 1200,
  nextAlertId: 1e9 + 5,
  settings: {},
  users: [{ id: 1, email: 'admin@lan' }, { id: 40, email: 'b@lan' }],
  // Ordre du tableau différent de l'ordre de création ; 2 → 1 et 3 → 2 : un nouveau numéro est l'ancien d'un autre
  proxyHosts: [
    { id: 929, domains: ['neuf.lan'], ownerId: 40, certificateId: 31, accessListId: 50, cacheVersion: 4 },
    { id: 2, domains: ['a.lan'], ownerId: 1, certificateId: 7, accessListId: null },
    { id: 3, domains: ['b.lan'], ownerId: 33, certificateId: 777, accessListId: 888 },
  ],
  redirectionHosts: [{ id: 12, domains: ['r.lan'], ownerId: 1, certificateId: 31 }],
  deadHosts: [],
  streams: [{ id: 500, incomingPort: 8443, ownerId: 1, certificateId: null }],
  certificates: [{ id: 7, provider: 'custom', niceName: 'maison' }, { id: 31, provider: 'letsencrypt', domains: ['neuf.lan'] }, { id: 60, provider: 'letsencrypt', certName: 'npm-4', domains: ['z.lan'] }],
  accessLists: [{ id: 50, name: 'amis', ownerId: 1 }],
  accessLinks: [{ id: 1000, hostId: 929, token: 't' }, { id: 1001, hostId: 4, token: 'u' }],
  surgeLimits: [{ hostId: 3 }],
  sessions: [{ id: 's1', userId: 40 }, { id: 's2', userId: 2 }],
  apiTokens: [{ id: 1002, userId: 40 }],
  crowdsec: { decisions: [{ id: 800, ip: '203.0.113.1' }], alerts: [], listHits: [] },
  audit: [],
};
const LOGS = ['proxy-host-929_access.log', 'proxy-host-929_access.log.1', 'proxy-host-929_error.log.2.gz', 'proxy-host-2_access.log', 'proxy-host-3_access.log', 'proxy-host-1_access.log.3.gz', 'redirection-host-12_error.log', 'dead-host-9_access.log', 'default-host_access.log', 'modsec_audit.log'];

function setup(name) {
  const d = path.join(base, name);
  const dirs = { dataDir: path.join(d, 'data'), logDir: path.join(d, 'logs'), cacheDir: path.join(d, 'cache'), updates: path.join(d, 'updates') };
  for (const x of [dirs.dataDir, dirs.logDir, path.join(dirs.dataDir, 'certs', 'custom-7'), `${dirs.cacheDir}-hosts/h929-v4`, dirs.updates]) fs.mkdirSync(x, { recursive: true });
  fs.writeFileSync(path.join(dirs.dataDir, 'db.json'), JSON.stringify(DB));
  fs.writeFileSync(path.join(dirs.dataDir, 'certs', 'custom-7', 'privkey.pem'), 'cle-7');
  for (const f of LOGS) fs.writeFileSync(path.join(dirs.logDir, f), f); // contenu = nom d'origine
  return dirs;
}
const calls = [];
const hooks = (o = {}) => Object.fromEntries(['stop', 'start', 'apply', 'backup', 'log'].map((k) => [k, o[k] || (() => calls.push(k))]));
const db = (d) => JSON.parse(fs.readFileSync(path.join(d.dataDir, 'db.json'), 'utf8'));
const snap = (d) => Object.fromEntries(fs.readdirSync(d.logDir).sort().map((f) => [f, fs.readFileSync(path.join(d.logDir, f), 'utf8')]));

const A = setup('a');
const before = snap(A);
check('exécution : arrêt, sauvegarde, application, redémarrage, dans cet ordre', () => {
  R.execute(A, hooks());
  assert.deepEqual(calls, ['stop', 'backup', 'apply', 'start']);
});
const n = db(A);
const byName = (list, x) => list.find((h) => (h.domains || [h.name || h.email])[0] === x);
check('numéros par type, dans l\'ordre de création', () => {
  assert.deepEqual(['a.lan', 'b.lan', 'neuf.lan'].map((x) => byName(n.proxyHosts, x).id), [1, 2, 3]);
  assert.equal(n.redirectionHosts[0].id, 1);
  assert.equal(n.streams[0].id, 1);
  assert.deepEqual(n.certificates.map((c) => c.id), [1, 2, 3]);
  assert.deepEqual(n.users.map((c) => c.id), [1, 2]);
});
check('liens entre éléments conservés', () => {
  const h = byName(n.proxyHosts, 'neuf.lan');
  assert.deepEqual([h.certificateId, h.accessListId, h.ownerId], [2, 1, 2]);
  assert.equal(byName(n.proxyHosts, 'a.lan').accessListId, null);
  assert.equal(n.redirectionHosts[0].certificateId, 2);
  assert.equal(n.accessLinks[0].hostId, 3);
  assert.equal(n.surgeLimits[0].hostId, 2);
  assert.equal(n.sessions[0].userId, 2);
  assert.equal(n.apiTokens[0].userId, 2);
});
check('référence vers un élément disparu : ne désigne jamais un élément actuel (compte, liste, certificat, hôte)', () => {
  const h = byName(n.proxyHosts, 'b.lan');
  for (const x of [h.ownerId, h.certificateId, h.accessListId, n.accessLinks[1].hostId, n.sessions[1].userId]) assert.ok(x > R.FAR, String(x));
});
check('certificats Let\'s Encrypt : nom certbot inchangé ; importé : dossier renommé', () => {
  assert.deepEqual(n.certificates.slice(1).map((c) => c.certName), ['rpm-31', 'npm-4']);
  assert.equal(fs.readFileSync(path.join(A.dataDir, 'certs', 'custom-1', 'privkey.pem'), 'utf8'), 'cle-7');
  assert.ok(!fs.existsSync(path.join(A.dataDir, 'certs', 'custom-7')));
});
check('journaux : chaque hôte garde les siens, ceux d\'hôtes supprimés sont mis à part', () => {
  const s = snap(A);
  assert.equal(s['proxy-host-3_access.log'], 'proxy-host-929_access.log');
  assert.equal(s['proxy-host-3_access.log.1'], 'proxy-host-929_access.log.1');
  assert.equal(s['proxy-host-3_error.log.2.gz'], 'proxy-host-929_error.log.2.gz');
  assert.equal(s['proxy-host-1_access.log'], 'proxy-host-2_access.log');
  assert.equal(s['proxy-host-2_access.log'], 'proxy-host-3_access.log');
  assert.equal(s['proxy-host-1000001_access.log.3.gz'], 'proxy-host-1_access.log.3.gz');
  assert.equal(s['dead-host-1000009_access.log'], 'dead-host-9_access.log');
  assert.equal(s['redirection-host-1_error.log'], 'redirection-host-12_error.log');
  assert.ok(s['default-host_access.log'] && s['modsec_audit.log'] && Object.keys(s).length === LOGS.length);
});
check('cache : nouvelle version partout, ancien dossier supprimé ; blocages et jetons intacts', () => {
  assert.ok(n.proxyHosts.every((h) => h.cacheVersion === 5));
  assert.deepEqual(fs.readdirSync(`${A.cacheDir}-hosts`), []);
  assert.equal(n.crowdsec.decisions[0].id, 800);
  assert.equal(n.apiTokens[0].id, 1002);
  assert.equal(n.nextId, 1200);
  assert.equal(n.numbering, 1);
  assert.equal(n.audit[0].action, 'éléments renumérotés');
});
check('deuxième passage : plus rien à changer', () => assert.equal(R.plan(n).changes.length, 0));
check('retour à une sauvegarde antérieure : journaux à leurs anciens numéros, une seule fois', () => {
  fs.writeFileSync(path.join(A.logDir, 'proxy-host-4_access.log'), 'créé depuis');
  fs.writeFileSync(path.join(A.dataDir, 'db.json'), JSON.stringify(DB));
  assert.equal(R.undoAfterRestore(A).length, 1);
  const s = snap(A);
  assert.equal(s['proxy-host-1000004_access.log'], 'créé depuis');
  delete s['proxy-host-1000004_access.log'];
  assert.deepEqual(s, before);
  assert.deepEqual(R.undoAfterRestore(A), []);
});
check('sauvegarde postérieure à la renumérotation : journaux laissés tels quels', () => {
  const d = setup('b');
  R.execute(d, hooks());
  const s = snap(d);
  assert.deepEqual(R.undoAfterRestore(d), []);
  assert.deepEqual(snap(d), s);
});
check('nginx refuse la configuration : tout est remis, service redémarré', () => {
  const d = setup('c');
  let started = false;
  assert.throws(() => R.execute(d, hooks({ apply: () => { throw new Error('nginx -t'); }, start: () => { started = true; } })), /nginx -t/);
  assert.deepEqual(db(d), DB);
  assert.deepEqual(snap(d), before);
  assert.ok(fs.existsSync(path.join(d.dataDir, 'certs', 'custom-7')) && started);
  assert.deepEqual(fs.readdirSync(path.join(d.updates, 'renumber')), []);
});
check('sauvegarde impossible : rien n\'est touché', () => {
  const d = setup('d');
  assert.throws(() => R.execute(d, hooks({ backup: () => { throw new Error('disque plein'); } })), /disque plein/);
  assert.deepEqual(db(d), DB);
  assert.deepEqual(snap(d), before);
});
// Panne : le programme s'arrête net après k renommages ; le lancement suivant annule, puis reprend depuis le début
check('coupure à n\'importe quel moment : état d\'origine retrouvé, puis renumérotation complète', () => {
  const real = fs.renameSync;
  let total = 0;
  for (let k = 0; ; k++) {
    const d = setup(`p${k}`);
    let i = 0;
    let dead = false;
    fs.renameSync = (...a) => {
      if (dead || i++ === k) {
        dead = true;
        throw new Error('panne');
      }
      return real(...a);
    };
    try {
      R.execute(d, hooks());
    } catch { /* panne simulée */ } finally {
      fs.renameSync = real;
    }
    if (!dead) {
      total = k;
      break;
    }
    let seen = null;
    R.execute(d, hooks({ backup: () => { seen = { db: db(d), logs: snap(d) }; } }));
    assert.deepEqual(seen.db, DB, `coupure ${k} : données`);
    assert.deepEqual(seen.logs, before, `coupure ${k} : journaux`);
    assert.deepEqual(db(d).proxyHosts, n.proxyHosts, `coupure ${k} : résultat`);
  }
  assert.ok(total > 20, String(total));
});
check('numéro en double ou invalide : refusé', () => {
  for (const id of [2, '../x', -1, 1.5]) assert.throws(() => R.plan({ ...DB, proxyHosts: [...DB.proxyHosts, { id, domains: ['x'] }] }), /invalide ou en double/);
});

const { store } = await import('../src/store.js');
const { freeCertName } = await import('../src/certs.js');
store.load();
check('nouvelle installation : un compteur par type, jamais le numéro d\'un élément supprimé', () => {
  assert.equal(store.nextIdFor('proxyHosts'), 1);
  assert.equal(store.nextIdFor('streams'), 1);
  assert.equal(store.nextIdFor('proxyHosts'), 2);
  store.data.proxyHosts = [{ id: 7 }];
  assert.equal(store.nextIdFor('proxyHosts'), 8);
});
check('base non renumérotée : compteur commun conservé', () => {
  store.data = { ...store.data, numbering: undefined, nextId: 930 };
  assert.deepEqual([store.nextIdFor('proxyHosts'), store.nextIdFor('streams')], [930, 931]);
});
check('nouveau certificat : jamais le nom certbot d\'un autre', () => {
  store.data.certificates = [{ id: 1, provider: 'letsencrypt', certName: 'rpm-4' }];
  fs.mkdirSync(path.join(base, 'le', 'live', 'rpm-5'), { recursive: true });
  assert.deepEqual([freeCertName(4), freeCertName(5), freeCertName(6)], ['rpm-1000004', 'rpm-1000005', 'rpm-6']);
});

fs.rmSync(base, { recursive: true, force: true });
console.log(`\nrenumber-unit : ${ok} réussis, ${ko} échoués`);
process.exit(ko ? 1 : 0);
