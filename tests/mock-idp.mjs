// Fournisseur OpenID minimal pour les tests (connexion automatique).
// L'utilisateur simulé est choisi via ?login_hint=alice|bob sur /authorize,
// sinon via la variable MOCK_USER.
import http from 'node:http';
import crypto from 'node:crypto';
import { SignJWT, generateKeyPair, exportJWK } from 'jose';

const PORT = Number(process.env.MOCK_PORT || 9100);
const BASE = `http://127.0.0.1:${PORT}`;
// MOCK_ISSUER_SLASH=1 : émetteur annoncé avec barre oblique finale (comme Authentik)
const ISSUER = process.env.MOCK_ISSUER_SLASH === '1' ? `${BASE}/` : BASE;
const USERS = {
  alice: { sub: 'u-alice', email: 'alice@example.org', email_verified: true, name: 'Alice Lefèvre', preferred_username: 'alice', groups: ['admins', 'famille'] },
  // e-mail non vérifié (claim email_verified absent) : ne doit pas suffire pour être admin
  mallory: { sub: 'u-mallory', email: 'boss@corp.test', name: 'Mallory', preferred_username: 'mallory', groups: [] },
  // Autre compte du fournisseur avec le même e-mail vérifié qu'alice (tests de la réactivation SSO)
  alicebis: { sub: 'u-alice-bis', email: 'alice@example.org', email_verified: true, name: 'Alice bis', preferred_username: 'alicebis', groups: ['admins'] },
  bob: { sub: 'u-bob', email: 'bob@example.org', email_verified: true, name: 'Bob', preferred_username: 'bob', groups: ['invites'] },
};
let currentUser = process.env.MOCK_USER || 'alice';

const { publicKey, privateKey } = await generateKeyPair('RS256');
const jwk = { ...(await exportJWK(publicKey)), kid: 'k1', use: 'sig', alg: 'RS256' };
const codes = new Map();
const tokens = new Map();
// Jetons de rafraîchissement (scope offline_access), renouvelés à chaque usage comme chez Authentik ou Keycloak
const refreshTokens = new Map();
const disabled = new Set();

const json = (res, obj, code = 200) => { res.writeHead(code, { 'content-type': 'application/json' }); res.end(JSON.stringify(obj)); };

http.createServer(async (req, res) => {
  const url = new URL(req.url, BASE);
  if (url.pathname === '/.well-known/openid-configuration') {
    return json(res, {
      issuer: ISSUER, authorization_endpoint: `${BASE}/authorize`, token_endpoint: `${BASE}/token`,
      userinfo_endpoint: `${BASE}/userinfo`, jwks_uri: `${BASE}/jwks`, end_session_endpoint: `${BASE}/logout`,
      response_types_supported: ['code'], subject_types_supported: ['public'], id_token_signing_alg_values_supported: ['RS256'],
      scopes_supported: ['openid', 'profile', 'email', 'groups', 'offline_access'], code_challenge_methods_supported: ['S256'],
      token_endpoint_auth_methods_supported: ['client_secret_post', 'client_secret_basic'],
    });
  }
  if (url.pathname === '/jwks') return json(res, { keys: [jwk] });
  if (url.pathname === '/set-user') { currentUser = url.searchParams.get('u'); return json(res, { currentUser }); }
  // Tests de la vérification des comptes : groupes modifiés, compte désactivé ou réactivé chez le fournisseur
  if (url.pathname === '/set-groups') { USERS[url.searchParams.get('u')].groups = (url.searchParams.get('g') || '').split(',').filter(Boolean); return json(res, { ok: true }); }
  if (url.pathname === '/disable') { disabled.add(url.searchParams.get('u')); return json(res, { ok: true }); }
  if (url.pathname === '/enable') { disabled.delete(url.searchParams.get('u')); return json(res, { ok: true }); }
  if (url.pathname === '/authorize') {
    const p = url.searchParams;
    const user = p.get('login_hint') || currentUser;
    const code = crypto.randomBytes(16).toString('hex');
    codes.set(code, { user, nonce: p.get('nonce'), challenge: p.get('code_challenge'), redirect: p.get('redirect_uri'), client: p.get('client_id'), offline: (p.get('scope') || '').split(' ').includes('offline_access') });
    const back = new URL(p.get('redirect_uri'));
    back.searchParams.set('code', code);
    back.searchParams.set('state', p.get('state'));
    res.writeHead(302, { location: back.href });
    return res.end();
  }
  if (url.pathname === '/token' && req.method === 'POST') {
    let body = '';
    for await (const c of req) body += c;
    const p = new URLSearchParams(body);
    const clientOf = () => p.get('client_id') || Buffer.from((req.headers.authorization || '').split(' ')[1] || '', 'base64').toString().split(':')[0];
    if (p.get('grant_type') === 'refresh_token') {
      const r = refreshTokens.get(p.get('refresh_token'));
      refreshTokens.delete(p.get('refresh_token'));
      if (!r || disabled.has(r.user)) return json(res, { error: 'invalid_grant', error_description: 'compte désactivé ou jeton inconnu' }, 400);
      const at = crypto.randomBytes(16).toString('hex');
      tokens.set(at, r.user);
      const rt = crypto.randomBytes(16).toString('hex');
      refreshTokens.set(rt, r);
      const u = USERS[r.user];
      const idToken = await new SignJWT({ email: u.email, name: u.name }).setProtectedHeader({ alg: 'RS256', kid: 'k1' }).setIssuer(ISSUER).setAudience(clientOf()).setSubject(u.sub).setIssuedAt().setExpirationTime('5m').sign(privateKey);
      return json(res, { access_token: at, token_type: 'Bearer', expires_in: 300, id_token: idToken, refresh_token: rt });
    }
    const c = codes.get(p.get('code'));
    if (!c) return json(res, { error: 'invalid_grant' }, 400);
    codes.delete(p.get('code'));
    const verifierHash = crypto.createHash('sha256').update(p.get('code_verifier') || '').digest('base64url');
    if (verifierHash !== c.challenge) return json(res, { error: 'invalid_grant', error_description: 'pkce' }, 400);
    if (p.get('redirect_uri') !== c.redirect) return json(res, { error: 'invalid_grant', error_description: 'redirect_uri' }, 400);
    const u = USERS[c.user];
    const clientId = p.get('client_id') || Buffer.from((req.headers.authorization || '').split(' ')[1] || '', 'base64').toString().split(':')[0];
    const idToken = await new SignJWT({ nonce: c.nonce, email: u.email, ...(u.email_verified !== undefined && { email_verified: u.email_verified }), name: u.name, preferred_username: u.preferred_username })
      .setProtectedHeader({ alg: 'RS256', kid: 'k1' }).setIssuer(ISSUER).setAudience(clientId).setSubject(u.sub)
      .setIssuedAt().setExpirationTime('5m').sign(privateKey);
    const at = crypto.randomBytes(16).toString('hex');
    tokens.set(at, c.user);
    let rt;
    if (c.offline) {
      rt = crypto.randomBytes(16).toString('hex');
      refreshTokens.set(rt, { user: c.user });
    }
    return json(res, { access_token: at, token_type: 'Bearer', expires_in: 300, id_token: idToken, ...(rt && { refresh_token: rt }) });
  }
  if (url.pathname === '/userinfo') {
    const at = (req.headers.authorization || '').replace(/^Bearer /, '');
    const u = USERS[tokens.get(at)];
    if (!u || disabled.has(tokens.get(at))) return json(res, { error: 'invalid_token' }, 401);
    return json(res, u);
  }
  json(res, { error: 'not_found' }, 404);
}).listen(PORT, '127.0.0.1', () => console.log(`IdP simulé sur ${ISSUER}`));
