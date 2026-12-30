// Contrôles d'accès de l'API : décidés sur la route atteinte, jamais sur l'adresse brute.
// Le routeur décode les %XX avant de choisir la route (« /%61pi/users » = « /api/users ») : avant 0.7.13,
// une telle adresse échappait au contrôle de session (création d'un administrateur sans connexion) et aux rôles.
// Panel construit en mémoire (app.inject) avec des données jetables : aucun service ni nginx n'est démarré.
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'rpm-routeauth-'));
process.env.RPM_DATA_DIR = dir;
process.env.RPM_DRY_RUN = '1';
const { store } = await import('../src/store.js');
store.load();
const sha = (s) => crypto.createHash('sha256').update(s).digest('hex');
const session = (id, role) => {
  store.data.users.push({ id, email: `${role}@example.com`, name: role, role, passwordHash: null, disabled: false, createdAt: '' });
  store.data.sessions.push({ id: sha(`s-${role}`), userId: id, method: 'oidc', createdAt: Date.now(), expiresAt: Date.now() + 3600e3 });
  return `s-${role}`;
};
const ADMIN = session(1, 'admin');
const MANAGER = session(2, 'manager');
const VIEWER = session(3, 'viewer');
const RO_TOKEN = 'rpm_lecture00000000000000000000000000';
store.data.apiTokens.push({ id: 10, userId: 1, name: 'lecture', hash: sha(RO_TOKEN), prefix: RO_TOKEN.slice(0, 10), readOnly: true, allowedIps: [], createdAt: '', expiresAt: null });

const { buildAdmin } = await import('../src/admin.js');
const app = buildAdmin();
const call = async (method, url, { s, token, body } = {}) => {
  const r = await app.inject({ method, url, ...(s ? { cookies: { rpm_admin: s } } : {}), ...(token ? { headers: { authorization: `Bearer ${token}` } } : {}), ...(body ? { payload: body } : {}) });
  return r.statusCode;
};
const users = () => store.data.users.length;

try {
  // Sans session : refus normal, et chemins encodés refusés avant tout traitement
  assert.equal(await call('GET', '/api/users'), 401);
  const n = users();
  for (const u of ['/%61pi/users', '/%61%70%69/users', '/api/%75sers', '/%2561pi/users']) {
    assert.equal(await call('GET', u), 400, `GET ${u}`);
    assert.equal(await call('POST', u, { body: { email: 'intrus@example.com', password: 'motdepasse-intrus', role: 'admin' } }), 400, `POST ${u}`);
  }
  assert.equal(users(), n, 'aucun compte créé sans connexion');
  assert.equal(await call('GET', '/%61pi/settings'), 400);
  // Message du refus traduit dans le panel en anglais
  assert.equal((await app.inject({ method: 'GET', url: '/%61pi/users' })).json().error, 'Adresse invalide');
  assert.equal(JSON.parse(fs.readFileSync(new URL('../tools/i18n/en.json', import.meta.url), 'utf8')).dict['Adresse invalide'], 'Invalid address');
  // Paramètres après « ? » : toujours acceptés
  assert.equal(await call('GET', '/api/geo/lookup?ip=203.0.113.7%20', { s: ADMIN }), 200);
  // Routes publiques inchangées
  assert.equal(await call('GET', '/api/auth/status'), 200);
  assert.equal(await call('GET', '/'), 200);

  // Gestionnaire : pas de comptes ni de mises à jour, même encodé
  assert.equal(await call('GET', '/api/users', { s: MANAGER }), 403);
  assert.equal(await call('PUT', '/api/%75sers/2', { s: MANAGER, body: { role: 'admin' } }), 400);
  assert.equal(await call('GET', '/api/%75pdate', { s: MANAGER }), 400);
  assert.equal(await call('PUT', '/api/users/2', { s: MANAGER, body: { role: 'admin' } }), 403);
  assert.equal(await call('GET', '/api/update', { s: MANAGER }), 403);
  assert.equal(store.data.users.find((u) => u.id === 2).role, 'manager', 'le gestionnaire ne devient pas administrateur');
  assert.equal(await call('GET', '/api/proxy-hosts', { s: MANAGER }), 200);
  assert.equal(await call('POST', '/api/crowdsec/decisions', { s: MANAGER, body: { ip: '203.0.113.99', minutes: 5 } }), 200);

  // Lecture seule : lecture oui, écriture non
  assert.equal(await call('GET', '/api/proxy-hosts/1', { s: VIEWER }), 404);
  assert.equal(await call('POST', '/api/crowdsec/decisions', { s: VIEWER, body: { ip: '203.0.113.98' } }), 403);
  assert.equal(await call('GET', '/api/settings', { s: VIEWER }), 403);

  // Jeton lecture seule : ni écriture, ni gestion des jetons, même encodé
  assert.equal(await call('GET', '/api/streams', { token: RO_TOKEN }), 200);
  assert.equal(await call('POST', '/api/tokens', { token: RO_TOKEN, body: { name: 'x' } }), 403);
  assert.equal(await call('POST', '/api/%74okens', { token: RO_TOKEN, body: { name: 'x' } }), 400);
  assert.equal(await call('GET', '/api/update', { token: RO_TOKEN }), 403);
  assert.equal(store.data.apiTokens.length, 1, 'aucun jeton créé');

  // Administrateur : accès complet
  assert.equal(await call('GET', '/api/users', { s: ADMIN }), 200);
  assert.equal(await call('GET', '/api/update', { s: ADMIN }), 200);
  assert.equal(await call('GET', '/api/users/1', { s: ADMIN }), 404); // route inexistante : 404, pas 401/403
  assert.equal(await call('GET', '/api/inexistant'), 404);

  // Double authentification à configurer : seul /api/me(/2fa/…) reste accessible
  store.data.users.push({ id: 4, email: 'pw@example.com', name: 'pw', role: 'admin', passwordHash: 'scrypt$x$y', disabled: false, createdAt: '' });
  store.data.sessions.push({ id: sha('s-pw'), userId: 4, method: 'password', createdAt: Date.now(), expiresAt: Date.now() + 3600e3 });
  assert.equal(await call('GET', '/api/proxy-hosts', { s: 's-pw' }), 403);
  assert.equal(await call('GET', '/api/me/2fa', { s: 's-pw' }), 200);

  // Double authentification avec un jeton d'API (même administrateur) : refusée, le compte reste inchangé
  const FULL_TOKEN = 'rpm_complet00000000000000000000000000';
  store.data.apiTokens.push({ id: 11, userId: 4, name: 'complet', hash: sha(FULL_TOKEN), prefix: FULL_TOKEN.slice(0, 10), readOnly: false, allowedIps: [], createdAt: '', expiresAt: null });
  assert.equal(await call('GET', '/api/proxy-hosts', { token: FULL_TOKEN }), 200);
  assert.equal(await call('GET', '/api/me/2fa', { token: FULL_TOKEN }), 403);
  for (const x of ['setup', 'enable', 'recovery', 'disable']) assert.equal(await call('POST', `/api/me/2fa/${x}`, { token: FULL_TOKEN, body: { code: '000000' } }), 403, `jeton : ${x}`);
  const owner = store.data.users.find((u) => u.id === 4);
  assert.ok(!owner.totp && !owner.totpPending, 'double authentification du compte inchangée');

  // Compte « Lecture seule » : configure sa propre double authentification quand elle est obligatoire pour tous
  store.settings.mfaRequired = 'all';
  store.data.users.push({ id: 5, email: 'lecteur-pw@example.com', name: 'lecteur-pw', role: 'viewer', passwordHash: 'scrypt$x$y', disabled: false, createdAt: '' });
  store.data.sessions.push({ id: sha('s-vpw'), userId: 5, method: 'password', createdAt: Date.now(), expiresAt: Date.now() + 3600e3 });
  assert.equal(await call('GET', '/api/proxy-hosts', { s: 's-vpw' }), 403);
  const setup = await app.inject({ method: 'POST', url: '/api/me/2fa/setup', cookies: { rpm_admin: 's-vpw' } });
  assert.equal(setup.statusCode, 200);
  const code = execFileSync(process.execPath, [fileURLToPath(new URL('./totp-code.mjs', import.meta.url)), setup.json().secret.replace(/ /g, '')], { encoding: 'utf8' }).trim();
  assert.equal(await call('POST', '/api/me/2fa/enable', { s: 's-vpw', body: { code } }), 200);
  assert.equal(await call('GET', '/api/proxy-hosts', { s: 's-vpw' }), 200);
  assert.equal(await call('POST', '/api/proxy-hosts', { s: 's-vpw', body: {} }), 403, 'toujours en lecture seule');

  // En-têtes de sécurité et cache
  const r = await app.inject({ method: 'GET', url: '/api/auth/status' });
  assert.equal(r.headers['cache-control'], 'no-store');
  assert.match(String(r.headers['content-security-policy']), /frame-ancestors 'none'/);
  console.log('routeauth-unit : OK');
} finally {
  await app.close();
  fs.rmSync(dir, { recursive: true, force: true });
}
process.exit(0);
