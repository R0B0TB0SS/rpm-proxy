// Renumérotation des éléments (deploy/renumber.mjs) et compteurs par type (src/store.js)
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import crypto from 'node:crypto';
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
  notifyOnce: { 'cert-7': 1, autre: 1 },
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
check('certificats Let\'s Encrypt : nom certbot inchangé ; importé : dossier inchangé', () => {
  assert.deepEqual(n.certificates.slice(1).map((c) => c.certName), ['rpm-31', 'npm-4']);
  assert.equal(n.certificates[0].certDir, 'custom-7');
  assert.equal(fs.readFileSync(path.join(A.dataDir, 'certs', 'custom-7', 'privkey.pem'), 'utf8'), 'cle-7');
  assert.deepEqual(n.notifyOnce, { autre: 1 });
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
// Panne : le programme s'arrête net après k opérations sur le disque. nginx peut alors recréer les journaux qui manquent
// (rotation, redémarrage), et RPM redémarrer (reprise en root avant le service, puis modifications dans le panel).
const crash = (d, k) => {
  const real = { renameSync: fs.renameSync, rmSync: fs.rmSync, writeFileSync: fs.writeFileSync };
  let i = 0;
  let dead = false;
  for (const f of Object.keys(real)) fs[f] = (...a) => {
    if (dead || i++ === k) {
      dead = true;
      throw new Error('panne');
    }
    return real[f](...a);
  };
  try {
    R.execute(d, hooks());
  } catch { /* panne simulée */ } finally {
    Object.assign(fs, real);
  }
  return dead;
};
const total = (d) => Object.entries(snap(d)).filter(([f]) => !/^(default|modsec)/.test(f)).map(([, x]) => x).join('|');
for (const nginx of [false, true]) {
  check(`coupure à n'importe quel moment${nginx ? ', nginx a recréé des journaux' : ''} : reprise complète, aucune donnée ni ligne perdue`, () => {
    let k = 0;
    for (; ; k++) {
      const d = setup(`p${nginx}${k}`);
      if (!crash(d, k)) break;
      const numbered = !!db(d).numbering;
      if (nginx) for (const f of LOGS.slice(0, 7)) if (!fs.existsSync(path.join(d.logDir, f))) fs.writeFileSync(path.join(d.logDir, f), '+nginx');
      R.recover(d);
      assert.equal(R.isPending(d), false, `coupure ${k} : opération close`);
      assert.ok(!fs.readdirSync(d.logDir).some((f) => f.startsWith('.')), `coupure ${k} : nom provisoire restant`);
      for (const f of LOGS) assert.ok(Object.values(snap(d)).some((x) => x.includes(f)), `coupure ${k} : ${f} perdu`);
      // Un hôte créé entre la coupure et la reprise suivante doit toujours être là
      const now = db(d);
      assert.equal(!!now.numbering, numbered);
      now.proxyHosts.push({ id: 5000, domains: ['depuis.lan'], ownerId: 1 });
      fs.writeFileSync(path.join(d.dataDir, 'db.json'), JSON.stringify(now));
      R.execute(d, hooks());
      assert.deepEqual(db(d).proxyHosts.map((h) => [h.domains[0], h.id]), [['neuf.lan', 3], ['a.lan', 1], ['b.lan', 2], ['depuis.lan', 4]], `coupure ${k}`);
      if (!nginx) assert.ok(snap(d)['proxy-host-3_access.log'].includes('proxy-host-929_access.log'), `coupure ${k} : journal du bon hôte`);
      assert.ok(total(d).includes('proxy-host-929_error.log.2.gz'));
    }
    assert.ok(k > 20, String(k));
  });
}
check('coupure pendant le retour arrière (nginx avait refusé) : terminé à la reprise', () => {
  for (let k = 0; ; k++) {
    const d = setup(`u${k}`);
    const real = fs.renameSync;
    let i = 0;
    let armed = false;
    let dead = false;
    fs.renameSync = (...a) => {
      if (dead || (armed && i++ === k)) {
        dead = true;
        throw new Error('panne');
      }
      return real(...a);
    };
    try {
      R.execute(d, hooks({ apply: () => { armed = true; throw new Error('nginx -t'); } }));
    } catch { /* attendu */ } finally {
      fs.renameSync = real;
    }
    if (!dead) break;
    R.recover(d);
    // Coupure avant le premier enregistrement du retour arrière : la renumérotation est alors complète et cohérente
    const back = !db(d).numbering;
    assert.ok(back || k === 0, `coupure ${k}`);
    if (back) assert.deepEqual([db(d), snap(d)], [DB, before], `coupure ${k}`);
    else assert.equal(snap(d)['proxy-host-3_access.log'], 'proxy-host-929_access.log');
  }
});
check('db.json remplacé par un lien : refusé, rien n\'est touché', () => {
  if (process.platform === 'win32') return;
  const d = setup('lien');
  const target = path.join(base, 'cible.json');
  fs.writeFileSync(target, JSON.stringify(DB));
  fs.rmSync(path.join(d.dataDir, 'db.json'));
  fs.symlinkSync(target, path.join(d.dataDir, 'db.json'));
  assert.throws(() => R.execute(d, hooks()), /fichier ordinaire/);
  assert.deepEqual(JSON.parse(fs.readFileSync(target, 'utf8')), DB);
  assert.deepEqual(snap(d), before);
});
check('en root, données d\'un autre compte (installation normale) : lues et écrites sous ce compte', () => {
  if (process.geteuid?.() !== 0) return;
  fs.chmodSync(base, 0o755);
  const d = setup('compte');
  // Plus d'1 Mo : au-delà de la taille d'un tube
  fs.writeFileSync(path.join(d.dataDir, 'db.json'), JSON.stringify({ ...DB, gros: 'é'.repeat(3e6) }), { mode: 0o600 });
  for (const f of ['', 'db.json']) fs.chownSync(path.join(d.dataDir, f), 65534, 65534);
  fs.chmodSync(d.dataDir, 0o750);
  R.execute(d, hooks());
  assert.equal(db(d).gros.length, 3e6);
  assert.deepEqual(db(d).proxyHosts, n.proxyHosts);
  const st = fs.statSync(path.join(d.dataDir, 'db.json'));
  assert.deepEqual([st.uid, st.gid, st.mode & 0o777], [65534, 65534, 0o600]);
  // Lien vers un fichier que seul root peut lire : jamais lu
  const secret = path.join(base, 'secret.json');
  fs.writeFileSync(secret, JSON.stringify(DB), { mode: 0o600 });
  fs.rmSync(path.join(d.dataDir, 'db.json'));
  fs.symlinkSync(secret, path.join(d.dataDir, 'db.json'));
  assert.throws(() => R.execute(d, hooks()), /fichier ordinaire/);
  assert.equal(process.geteuid(), 0);
});
check('commande tuée pendant l\'écriture : une base reçue en partie ne remplace jamais db.json', () => {
  const d = setup('tronque');
  const file = path.join(d.dataDir, 'db.json');
  const whole = JSON.stringify({ gros: 'é'.repeat(1e6) });
  const sum = crypto.createHash('sha256').update(whole).digest('hex');
  const write = (input) => spawnSync(process.execPath, ['-e', R.DB_IO, '--', file, `${file}.x.tmp`, sum], { input, encoding: 'utf8' });
  for (const part of ['', whole.slice(0, 1000), whole.slice(0, -1)]) {
    const r = write(part);
    assert.equal(r.status, 1);
    assert.match(r.stderr, /interrompue/);
    assert.deepEqual(db(d), DB);
    assert.deepEqual(fs.readdirSync(d.dataDir).sort(), ['certs', 'db.json']);
  }
  assert.equal(write(whole).status, 0);
  assert.equal(fs.readFileSync(file, 'utf8'), whole);
});
check('retour à une sauvegarde coupé entre les données et les journaux : repris au démarrage ou par renumber', () => {
  for (const how of ['recover', 'execute']) {
    const d = setup(`rb-${how}`);
    R.execute(d, hooks());
    const after = snap(d);
    if (how === 'recover') R.beforeRestore(d);
    fs.writeFileSync(path.join(d.dataDir, 'db.json'), JSON.stringify(DB));
    if (how === 'recover') {
      R.recover(d);
      assert.deepEqual(snap(d), before);
      assert.equal(R.isPending(d), false);
    }
    R.execute(d, hooks());
    assert.deepEqual(snap(d), after, how);
  }
  // Sauvegarde plus récente que la renumérotation : rien à défaire
  const d = setup('rb-recent');
  R.execute(d, hooks());
  const after = snap(d);
  R.beforeRestore(d);
  R.recover(d);
  assert.deepEqual([snap(d), R.isPending(d)], [after, false]);
});
check('coupure pendant l\'application : signalée, et renumber relance RPM', () => {
  const d = setup('apply');
  let pending = false;
  R.execute(d, hooks({ apply: () => { pending = R.isPending(d); } }));
  assert.ok(pending);
  assert.equal(R.isPending(d), false);
});
check('arrêt du service interrompu : il est toujours redémarré', () => {
  let started = false;
  assert.throws(() => R.execute(setup('stop'), hooks({ stop: () => { throw new Error('ctrl+c'); }, start: () => { started = true; } })), /ctrl/);
  assert.ok(started);
});
check('numéro en double ou invalide : refusé', () => {
  for (const id of [2, '../x', -1, 1.5]) assert.throws(() => R.plan({ ...DB, proxyHosts: [...DB.proxyHosts, { id, domains: ['x'] }] }), /invalide ou en double/);
});

const { store } = await import('../src/store.js');
const { freeCertName, freeCertDir } = await import('../src/certs.js');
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
check('nouveau certificat : jamais le nom certbot ni le dossier d\'un autre', () => {
  store.data.certificates = [{ id: 1, provider: 'letsencrypt', certName: 'rpm-4' }];
  fs.mkdirSync(path.join(base, 'le', 'live', 'rpm-5'), { recursive: true });
  store.data.certificates.push({ id: 2, provider: 'custom', certDir: 'custom-7' });
  assert.deepEqual([freeCertDir(7), freeCertDir(8)], ['custom-1000007', 'custom-8']);
  assert.deepEqual([freeCertName(4), freeCertName(5), freeCertName(6)], ['rpm-1000004', 'rpm-1000005', 'rpm-6']);
});

fs.rmSync(base, { recursive: true, force: true });
console.log(`\nrenumber-unit : ${ok} réussis, ${ko} échoués`);
process.exit(ko ? 1 : 0);
