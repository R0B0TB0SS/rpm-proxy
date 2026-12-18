// Vérification des comptes SSO auprès du fournisseur (src/ssoverify.js, Paramètres → SSO).
// 1re partie : règles, avec un fournisseur remplacé (aucun réseau).
// 2e partie : vrai échange OpenID (code, offline_access, jeton de rafraîchissement) avec tests/mock-idp.mjs.
// Panel construit en mémoire (app.inject) avec des données jetables : aucun service ni nginx n'est démarré.
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'rpm-ssoverify-'));
process.env.RPM_DATA_DIR = dir;
process.env.RPM_DRY_RUN = '1';
process.env.RPM_ALLOW_INSECURE_OIDC = '1';
const { store } = await import('../src/store.js');
store.load();
const sv = await import('../src/ssoverify.js');
const oidc = await import('../src/oidc.js');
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

const sha = (s) => crypto.createHash('sha256').update(s).digest('hex');
const o = store.settings.oidc;
Object.assign(o, { enabled: true, issuer: 'http://127.0.0.1:1', clientId: 'rpm', clientSecret: 'secret', adminGroups: ['admins'], managerGroups: ['gestion'], adminOrigins: ['http://panel.test'], verifyAccounts: false });
const users = store.data.users;
const mkUser = (id, email, role, sub) => {
  users.push({ id, email, name: email, role, passwordHash: null, disabled: false, createdAt: '', oidcSub: sub });
  return users.at(-1);
};
const session = (u, method = 'oidc') => {
  const raw = `s-${u.id}-${Math.random()}`;
  store.data.sessions.push({ id: sha(raw), userId: u.id, method, createdAt: Date.now(), expiresAt: Date.now() + 3600e3 });
  return raw;
};
const token = (u) => {
  const raw = `rpm_${crypto.randomBytes(16).toString('hex')}`;
  store.data.apiTokens.push({ id: store.nextId(), userId: u.id, name: 'script', hash: sha(raw), prefix: raw.slice(0, 10), readOnly: false, allowedIps: [], createdAt: '', expiresAt: null });
  return raw;
};
const alice = mkUser(1, 'alice@example.org', 'admin', 'u-alice');
const bob = mkUser(2, 'bob@example.org', 'admin', 'u-bob');
const local = mkUser(3, 'local@example.org', 'admin', null);
const app = buildAdmin();
const call = async (method, url, { s, t, body } = {}) => {
  const r = await app.inject({ method, url, ...(s ? { cookies: { rpm_admin: s } } : {}), ...(t ? { headers: { authorization: `Bearer ${t}` } } : {}), ...(body ? { payload: body } : {}) });
  return { code: r.statusCode, body: r.json?.() ?? null };
};
// Modification simple et sans effet sur nginx : un tag sur un hôte qui n'existe pas (404 = la modification a passé le contrôle)
const MOD = ['PUT', '/api/me', { name: 'Nouveau nom' }];
const modify = (opts) => call(MOD[0], MOD[1], { ...opts, body: MOD[2] });

// Fournisseur remplacé : réponses programmées par sub
let replies = {};
let calls = 0;
sv.setRefresher(async (rt, sub) => {
  calls++;
  const r = replies[sub] || { status: 'unreachable', detail: 'non programmé' };
  return r.status === 'ok' ? { ...r, refreshToken: `${rt}+` } : r;
});
const okWith = (sub, groups, known = true) => ({ status: 'ok', identity: { sub, email: '', emailVerified: false, name: sub, groups, groupsKnown: known } });
const expire = (u) => {
  if (u.ssoCheck) u.ssoCheck.at = new Date(Date.now() - sv.VALID_MS - 1000).toISOString();
};

try {
  let sA = session(alice);
  const tA = token(alice);

  await check('vérification désactivée : modification acceptée sans interroger le fournisseur', async () => {
    assert.equal((await modify({ s: sA })).code, 200);
    assert.equal(calls, 0);
  });

  o.verifyAccounts = true;
  await check('offline_access ajouté aux permissions demandées quand la vérification est active', async () => {
    assert.match(oidc.loginScopes(), /(^| )offline_access( |$)/);
    o.verifyAccounts = false;
    assert.doesNotMatch(oidc.loginScopes(), /offline_access/);
    o.verifyAccounts = true;
  });

  await check('compte SSO sans jeton de rafraîchissement : modification refusée (reconnexion SSO), lecture permise', async () => {
    const r = await modify({ s: sA });
    assert.equal(r.code, 401);
    assert.match(r.body.error, /Reconnectez-vous avec le SSO/);
    assert.equal((await call('GET', '/api/proxy-hosts', { s: sA })).code, 200);
  });

  await check('compte local (sans SSO) : jamais interrogé', async () => {
    assert.equal((await modify({ s: session(local, 'password') })).code, 200);
    assert.equal(calls, 0);
  });

  alice.ssoRefresh = 'rt-a';
  replies['u-alice'] = okWith('u-alice', ['admins']);
  await check('compte toujours autorisé chez le fournisseur : modification acceptée, jeton renouvelé', async () => {
    assert.equal((await modify({ s: sA })).code, 200);
    assert.equal(calls, 1);
    assert.equal(alice.ssoRefresh, 'rt-a+');
    assert.equal(alice.ssoCheck.state, 'ok');
  });

  await check('vérification récente réutilisée (moins de 5 minutes) : pas de nouvelle requête', async () => {
    assert.equal((await modify({ s: sA })).code, 200);
    assert.equal(calls, 1);
  });

  await check('lecture (GET) : jamais bloquée par la vérification', async () => {
    expire(alice);
    replies['u-alice'] = { status: 'unreachable', detail: 'ECONNREFUSED' };
    assert.equal((await call('GET', '/api/proxy-hosts', { s: sA })).code, 200);
    assert.equal(calls, 1);
  });

  await check('fournisseur injoignable : modification refusée (503), compte et session intacts', async () => {
    const r = await modify({ s: sA });
    assert.equal(r.code, 503);
    assert.match(r.body.error, /injoignable/);
    assert.equal(alice.disabled, false);
    assert.equal((await call('GET', '/api/proxy-hosts', { s: sA })).code, 200);
    assert.equal(alice.ssoRefresh, 'rt-a+', 'jeton conservé');
  });

  await check('groupes non transmis par le fournisseur : rien à conclure, compte conservé', async () => {
    replies['u-alice'] = okWith('u-alice', [], false);
    assert.equal((await modify({ s: sA })).code, 200);
    assert.equal(alice.disabled, false);
    assert.equal(alice.role, 'admin');
  });

  await check('rôle abaissé chez le fournisseur : rôle mis à jour et action refusée si elle ne l\'est plus permise', async () => {
    expire(alice);
    replies['u-alice'] = okWith('u-alice', ['gestion']);
    const r = await call('PUT', '/api/settings/sso', { s: sA, body: { oidc: {} } });
    assert.equal(r.code, 403);
    assert.match(r.body.error, /rôle mis à jour par le SSO/);
    assert.equal(alice.role, 'manager');
  });

  await check('jeton refusé par le fournisseur (compte supprimé, jeton expiré) : sessions SSO coupées, compte NON désactivé', async () => {
    expire(alice);
    replies['u-alice'] = { status: 'denied', detail: 'invalid_grant' };
    const sPw = session(alice, 'password');
    const r = await modify({ s: sA });
    assert.equal(r.code, 401);
    assert.equal(alice.disabled, false);
    assert.equal(alice.ssoRefresh, undefined);
    assert.equal((await call('GET', '/api/proxy-hosts', { s: sA })).code, 401, 'session SSO coupée');
    assert.equal((await call('GET', '/api/proxy-hosts', { s: sPw })).code, 200, 'session par mot de passe conservée');
    assert.equal((await call('GET', '/api/proxy-hosts', { t: tA })).code, 200, 'jetons d\'API intacts');
  });

  await check('plus de groupe d\'accès : compte désactivé, sessions coupées, jetons d\'API refusés', async () => {
    alice.role = 'admin';
    alice.ssoRefresh = 'rt-a2';
    sA = session(alice);
    replies['u-alice'] = okWith('u-alice', ['famille']);
    const r = await modify({ s: sA });
    assert.equal(r.code, 403);
    assert.match(r.body.error, /plus accès/);
    assert.equal(alice.disabled, true);
    assert.equal(alice.disabledBy, 'sso');
    assert.equal(store.data.sessions.filter((x) => x.userId === alice.id).length, 0);
    assert.equal((await call('GET', '/api/proxy-hosts', { t: tA })).code, 401);
    assert.ok(store.data.audit.some((a) => /compte désactivé \(plus d'accès SSO\)/.test(a.action)));
  });

  await check('le panel voit l\'état de vérification, jamais le jeton de rafraîchissement', async () => {
    const sB = session(bob);
    bob.ssoRefresh = 'rt-secret-bob';
    replies['u-bob'] = okWith('u-bob', ['admins']);
    const r = await call('GET', '/api/users', { s: sB });
    assert.equal(r.code, 200);
    assert.doesNotMatch(JSON.stringify(r.body), /rt-secret-bob|ssoRefresh/);
    const a = r.body.find((x) => x.id === alice.id);
    assert.equal(a.ssoCheck.disabledBySso, true);
    const tokens = await call('GET', '/api/tokens', { s: sB });
    assert.equal(tokens.body.find((x) => x.userId === alice.id).ownerDisabled, true);
  });

  await check('reconnexion SSO réussie du même compte : réactivé, jetons d\'API de nouveau acceptés ; une autre identité au même e-mail ne le réactive pas', async () => {
    assert.equal(sv.onSsoLogin(alice, 'rt-autre', 'u-intrus'), false, 'autre identité du fournisseur');
    assert.equal(alice.disabled, true);
    assert.equal(sv.onSsoLogin(alice, 'rt-nouveau', 'u-alice'), true);
    assert.equal(alice.disabled, false);
    assert.equal(alice.disabledBy, undefined);
    assert.equal(alice.ssoRefresh, 'rt-nouveau');
    assert.equal((await call('GET', '/api/proxy-hosts', { t: tA })).code, 200);
  });

  await check('compte désactivé à la main : jetons refusés, et une connexion SSO ne le réactive pas', async () => {
    const sB = session(bob);
    bob.ssoCheck = { at: new Date().toISOString(), state: 'ok' };
    assert.equal((await call('PUT', `/api/users/${alice.id}`, { s: sB, body: { disabled: true } })).code, 200);
    assert.equal(alice.disabledBy, undefined);
    assert.equal((await call('GET', '/api/proxy-hosts', { t: tA })).code, 401);
    assert.equal(sv.onSsoLogin(alice, 'rt-x', 'u-alice'), false);
    assert.equal(alice.disabled, true);
    assert.equal((await call('PUT', `/api/users/${alice.id}`, { s: sB, body: { disabled: false } })).code, 200);
  });

  await check('dernier administrateur actif sans groupe : jamais désactivé automatiquement', async () => {
    for (const u of [alice, local]) u.disabled = true;
    bob.ssoCheck = null;
    replies['u-bob'] = okWith('u-bob', []);
    assert.equal(await sv.checkUser(bob), 'lost-kept');
    assert.equal(bob.disabled, false);
    for (const u of [alice, local]) u.disabled = false;
  });

  await check('vérification périodique : comptes SSO actifs vérifiés, le compte sans groupe est désactivé', async () => {
    alice.ssoRefresh = 'rt-p';
    bob.ssoRefresh = 'rt-q';
    replies['u-alice'] = okWith('u-alice', ['admins']);
    replies['u-bob'] = okWith('u-bob', ['autre']);
    const r = await sv.sweep();
    assert.deepEqual(r, { 'alice@example.org': 'ok', 'bob@example.org': 'lost' });
    assert.equal(bob.disabled, true);
    assert.equal(alice.disabled, false);
    bob.disabled = false;
    delete bob.disabledBy;
  });

  await check('vérifications simultanées d\'un même compte : une seule requête au fournisseur (jeton à usage unique)', async () => {
    let n = 0;
    sv.setRefresher(async (rt, sub) => {
      n++;
      await new Promise((res) => setTimeout(res, 30));
      return { ...okWith(sub, ['admins']), refreshToken: `${rt}+` };
    });
    alice.ssoRefresh = 'rt-c';
    await Promise.all([sv.checkUser(alice), sv.checkUser(alice), sv.checkUser(alice)]);
    assert.equal(n, 1);
  });

  // ---------------- 2e partie : vrai échange OpenID avec le fournisseur simulé ----------------
  const port = 19100 + Math.floor(Math.random() * 500);
  const idp = spawn(process.execPath, [new URL('./mock-idp.mjs', import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, '$1')], { env: { ...process.env, MOCK_PORT: String(port) }, stdio: ['ignore', 'pipe', 'inherit'] });
  await new Promise((res, rej) => {
    idp.stdout.on('data', (d) => /IdP simulé/.test(d) && res());
    idp.on('exit', () => rej(new Error('fournisseur simulé arrêté')));
    setTimeout(() => rej(new Error('fournisseur simulé : délai dépassé')), 10000);
  });
  const IDP = `http://127.0.0.1:${port}`;
  try {
    sv.setRefresher(null);
    o.issuer = IDP;
    oidc.resetOidcClient();
    const origin = 'http://panel.test';
    const loginAs = async (who) => {
      await fetch(`${IDP}/set-user?u=${who}`);
      const start = await app.inject({ method: 'GET', url: '/api/auth/oidc/start', headers: { host: 'panel.test' } });
      assert.equal(start.statusCode, 302, start.body);
      const state = start.cookies.find((c) => c.name === 'rpm_oidc_state').value;
      assert.match(start.headers.location, /scope=[^&]*offline_access/);
      const back = await fetch(start.headers.location, { redirect: 'manual' });
      const cb = new URL(back.headers.get('location'));
      return app.inject({ method: 'GET', url: cb.pathname + cb.search, headers: { host: 'panel.test' }, cookies: { rpm_oidc_state: state } });
    };

    await check('OpenID réel : la connexion SSO enregistre un jeton de rafraîchissement', async () => {
      const r = await loginAs('alice');
      assert.equal(r.statusCode, 302, r.body);
      assert.ok(alice.ssoRefresh && alice.ssoRefresh.length >= 16);
      assert.equal(alice.ssoCheck.state, 'ok');
    });

    await check('OpenID réel : compte valide, jeton renouvelé et groupes relus (userinfo)', async () => {
      const before = alice.ssoRefresh;
      assert.equal(await sv.checkUser(alice), 'ok');
      assert.notEqual(alice.ssoRefresh, before);
    });

    await check('OpenID réel : retiré du groupe chez le fournisseur → désactivé ; autre identité au même e-mail refusée ; remis puis reconnecté → réactivé', async () => {
      await fetch(`${IDP}/set-groups?u=alice&g=famille`);
      assert.equal(await sv.checkUser(alice), 'lost');
      assert.equal(alice.disabled, true);
      await fetch(`${IDP}/set-groups?u=alice&g=admins,famille`);
      const intrus = await loginAs('alicebis');
      assert.equal(intrus.statusCode, 403, 'autre identité au même e-mail : refusée');
      assert.equal(alice.disabled, true);
      assert.equal(alice.oidcSub, 'u-alice', 'compte non rattaché à l\'autre identité');
      const r = await loginAs('alice');
      assert.equal(r.statusCode, 302, r.body);
      assert.equal(alice.disabled, false);
    });

    await check('OpenID réel : compte désactivé chez le fournisseur → jeton refusé, sessions coupées, compte conservé', async () => {
      await fetch(`${IDP}/disable?u=alice`);
      assert.equal(await sv.checkUser(alice), 'denied');
      assert.equal(alice.disabled, false);
      assert.equal(store.data.sessions.filter((x) => x.userId === alice.id && x.method === 'oidc').length, 0);
      await fetch(`${IDP}/enable?u=alice`);
    });

    await check('OpenID réel : fournisseur arrêté → injoignable, rien n\'est changé', async () => {
      await loginAs('alice');
      idp.kill();
      await new Promise((res) => setTimeout(res, 200));
      const rt = alice.ssoRefresh;
      assert.equal(await sv.checkUser(alice), 'unreachable');
      assert.equal(alice.ssoRefresh, rt);
      assert.equal(alice.disabled, false);
    });
  } finally {
    idp.kill();
  }
} finally {
  await app.close();
  fs.rmSync(dir, { recursive: true, force: true });
}
console.log(`\nRésultat : ${ok} réussis, ${ko} échoués`);
process.exit(ko ? 1 : 0);
