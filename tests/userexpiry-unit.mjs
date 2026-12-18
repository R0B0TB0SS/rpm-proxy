// Désactivation programmée des comptes utilisateurs (src/expiry.js, Utilisateurs → fiche du compte).
// Règles de l'échéance, puis API du panel construit en mémoire (app.inject) : aucun service ni nginx démarré.
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

process.env.RPM_DATA_DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'rpm-userexpiry-'));
process.env.RPM_DRY_RUN = '1';
process.env.RPM_EXPIRY_CHECK_MS = '3600000'; // passage périodique désactivé : appliqué à la main ci-dessous
const { store } = await import('../src/store.js');
store.load();
const expiry = await import('../src/expiry.js');
const { buildAdmin } = await import('../src/admin.js');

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

const NOW = Date.UTC(2026, 11, 18, 12, 0, 0);
const iso = (ms) => new Date(ms).toISOString();

await check('échéance : comptes échus désactivés, sessions coupées, trace gardée, date effacée', () => {
  const d = {
    users: [
      { id: 1, email: 'admin@x', role: 'admin', disabled: false },
      { id: 2, email: 'presta@x', role: 'manager', disabled: false, disableAt: iso(NOW - 1000) },
      { id: 3, email: 'futur@x', role: 'viewer', disabled: false, disableAt: iso(NOW + 3600e3) },
      { id: 4, email: 'deja@x', role: 'viewer', disabled: true, disableAt: iso(NOW - 1000) },
    ],
    sessions: [{ userId: 1 }, { userId: 2 }, { userId: 2 }, { userId: 3 }],
  };
  const { disabled, kept } = expiry.applyDueUsers(d, NOW);
  assert.deepEqual(disabled.map((u) => u.id), [2]);
  assert.equal(kept.length, 0);
  const p = d.users[1];
  assert.equal(p.disabled, true);
  assert.equal(p.disabledBy, 'expiry');
  assert.equal(p.autoDisabledAt, iso(NOW));
  assert.equal(p.disableAt, null);
  assert.deepEqual(d.sessions.map((s) => s.userId), [1, 3]);
  assert.equal(d.users[2].disabled, false, 'échéance future intacte');
  assert.equal(d.users[3].disableAt, null, 'déjà désactivé : seule la date tombe');
  assert.equal(d.users[3].disabledBy, undefined);
  assert.equal(expiry.applyDueUsers(d, NOW).disabled.length, 0, 'second passage : rien');
});

await check('dernier administrateur actif jamais désactivé (date retirée)', () => {
  const d = {
    users: [
      { id: 1, email: 'seul@x', role: 'admin', disabled: false, disableAt: iso(NOW - 1000) },
      { id: 2, email: 'gest@x', role: 'manager', disabled: false },
      { id: 3, email: 'ancien@x', role: 'admin', disabled: true },
    ],
    sessions: [{ userId: 1 }],
  };
  const { disabled, kept } = expiry.applyDueUsers(d, NOW);
  assert.equal(disabled.length, 0);
  assert.deepEqual(kept.map((u) => u.id), [1]);
  assert.equal(d.users[0].disabled, false);
  assert.equal(d.users[0].disableAt, null);
  assert.equal(d.sessions.length, 1);
});

await check('deux administrateurs échus en même temps : aucun ne sert d\'« autre administrateur » à l\'autre', () => {
  const d = {
    users: [
      { id: 1, email: 'a@x', role: 'admin', disabled: false, disableAt: iso(NOW - 2000) },
      { id: 2, email: 'b@x', role: 'admin', disabled: false, disableAt: iso(NOW - 1000) },
    ],
    sessions: [],
  };
  const { disabled, kept } = expiry.applyDueUsers(d, NOW);
  assert.equal(disabled.length + kept.length, 2);
  assert.ok(d.users.some((u) => !u.disabled), 'au moins un administrateur reste actif');
});

// ------------------------------ API du panel ------------------------------
const sha = (s) => crypto.createHash('sha256').update(s).digest('hex');
const users = store.data.users;
users.length = 0;
const mk = (id, email, role) => {
  users.push({ id, email, name: email, role, passwordHash: null, disabled: false, createdAt: '' });
  return users.at(-1);
};
const session = (u) => {
  const raw = `s-${u.id}-${Math.random()}`;
  store.data.sessions.push({ id: sha(raw), userId: u.id, method: 'oidc', createdAt: Date.now(), expiresAt: Date.now() + 3600e3 });
  return raw;
};
const token = (u) => {
  const raw = `rpm_${crypto.randomBytes(16).toString('hex')}`;
  store.data.apiTokens.push({ id: store.nextId(), userId: u.id, name: 'script', hash: sha(raw), prefix: raw.slice(0, 10), readOnly: false, allowedIps: [], createdAt: '', expiresAt: null });
  return raw;
};
const admin = mk(1, 'admin@example.org', 'admin');
const presta = mk(2, 'presta@example.org', 'manager');
const app = buildAdmin();
const call = async (method, url, { s, t, body } = {}) => {
  const r = await app.inject({ method, url, ...(s ? { cookies: { rpm_admin: s } } : {}), ...(t ? { headers: { authorization: `Bearer ${t}` } } : {}), ...(body ? { payload: body } : {}) });
  return { code: r.statusCode, body: r.json?.() ?? null };
};
const sA = session(admin);
// Une requête refusée restaure les données (copie) : toujours relire le compte dans le magasin
const P = () => store.data.users.find((u) => u.id === 2);
const inAnHour = iso(Date.now() + 3600e3);
let tP = null;

try {
  await check('programmer, afficher puis retirer la date d\'un compte (journal d\'audit)', async () => {
    let r = await call('PUT', `/api/users/${presta.id}`, { s: sA, body: { disableAt: inAnHour } });
    assert.equal(r.code, 200, JSON.stringify(r.body));
    assert.equal(r.body.disableAt, inAnHour);
    r = await call('GET', '/api/users', { s: sA });
    assert.equal(r.body.find((u) => u.id === presta.id).disableAt, inAnHour);
    assert.ok(store.data.audit.some((e) => e.action === 'désactivation du compte programmée'));
    r = await call('PUT', `/api/users/${presta.id}`, { s: sA, body: { disableAt: null } });
    assert.equal(r.body.disableAt, null);
    assert.equal(P().disableAt, undefined);
    assert.ok(store.data.audit.some((e) => e.action === 'désactivation du compte annulée'));
  });

  await check('création d\'un compte avec une date ; date passée ou invalide refusée', async () => {
    let r = await call('POST', '/api/users', { s: sA, body: { email: 'stagiaire@example.org', name: 'Stagiaire', role: 'viewer', disableAt: inAnHour } });
    assert.equal(r.code, 200, JSON.stringify(r.body));
    assert.equal(r.body.disableAt, inAnHour);
    r = await call('PUT', `/api/users/${presta.id}`, { s: sA, body: { disableAt: iso(Date.now() - 60e3) } });
    assert.equal(r.code, 400);
    r = await call('PUT', `/api/users/${presta.id}`, { s: sA, body: { disableAt: 'demain' } });
    assert.equal(r.code, 400);
  });

  await check('impossible sur son propre compte', async () => {
    const r = await call('PUT', `/api/users/${admin.id}`, { s: sA, body: { disableAt: inAnHour } });
    assert.equal(r.code, 400);
    assert.match(r.body.error, /propre compte/);
    assert.equal(store.data.users.find((u) => u.id === 1).disableAt, undefined);
  });

  await check('un gestionnaire ne peut pas programmer de date (comptes réservés aux administrateurs)', async () => {
    const r = await call('PUT', `/api/users/${presta.id}`, { s: session(presta), body: { disableAt: inAnHour } });
    assert.equal(r.code, 403);
  });

  await check('échéance atteinte : session et jeton d\'API refusés tout de suite, puis compte désactivé', async () => {
    const sP = session(P());
    tP = token(P());
    assert.equal((await call('GET', '/api/proxy-hosts', { s: sP })).code, 200);
    assert.equal((await call('GET', '/api/proxy-hosts', { t: tP })).code, 200);
    P().disableAt = iso(Date.now() - 1000); // échéance passée, passage périodique pas encore fait
    assert.equal((await call('GET', '/api/proxy-hosts', { s: sP })).code, 401, 'session refusée avant même le passage');
    assert.equal((await call('GET', '/api/proxy-hosts', { t: tP })).code, 401, 'jeton refusé avant même le passage');
    const { disabled } = expiry.applyDueUsers(store.data);
    assert.deepEqual(disabled.map((u) => u.id), [presta.id]);
    assert.ok(!store.data.sessions.some((s) => s.userId === presta.id), 'sessions supprimées');
    const r = await call('GET', '/api/users', { s: sA });
    const p = r.body.find((u) => u.id === presta.id);
    assert.equal(p.disabled, true);
    assert.ok(p.expiredAt, 'date de désactivation automatique visible');
    assert.equal((await call('GET', '/api/proxy-hosts', { t: tP })).code, 401, 'jeton toujours refusé');
  });

  await check('réactivation par un administrateur : trace effacée, jeton de nouveau accepté', async () => {
    const r = await call('PUT', `/api/users/${presta.id}`, { s: sA, body: { disabled: false } });
    assert.equal(r.code, 200);
    assert.equal(r.body.disabled, false);
    assert.equal(r.body.expiredAt, null);
    assert.equal(P().disabledBy, undefined);
    assert.equal((await call('GET', '/api/proxy-hosts', { t: tP })).code, 200, 'jeton de nouveau accepté');
  });

  await check('compte désactivé par la date : une connexion SSO ne le réactive pas', async () => {
    const sv = await import('../src/ssoverify.js');
    const p = P();
    Object.assign(p, { disabled: true, disabledBy: 'expiry', oidcSub: 'u-presta' });
    assert.equal(sv.onSsoLogin(p, 'rt', 'u-presta'), false);
    assert.equal(p.disabled, true);
  });
} finally {
  await app.close();
}

console.log(`Résultat : ${ok} réussis, ${ko} échoués`);
process.exit(ko ? 1 : 0);
