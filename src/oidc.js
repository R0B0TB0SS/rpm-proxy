// OpenID Connect : connexion des administrateurs au panel RPM
import * as client from 'openid-client';
import { config } from './config.js';
import { store } from './store.js';
import { randomId } from './util.js';

let cached = null; // { key, cfg }

export function resetOidcClient() {
  cached = null;
}

const insecure = () => (config.allowInsecureOidc ? { execute: [client.allowInsecureRequests] } : undefined);

// Compare deux émetteurs en ignorant la barre oblique finale et la casse du nom d'hôte
function sameIssuer(a, b) {
  const norm = (x) => {
    try {
      const u = new URL(x);
      return `${u.protocol}//${u.host.toLowerCase()}${u.pathname.replace(/\/+$/, '')}`;
    } catch {
      return String(x).replace(/\/+$/, '');
    }
  };
  return norm(a) === norm(b);
}

async function fetchMetadata(issuer) {
  const url = `${issuer.replace(/\/+$/, '')}/.well-known/openid-configuration`;
  const res = await fetch(url, { headers: { accept: 'application/json' }, signal: AbortSignal.timeout(10000) });
  if (!res.ok) throw new Error(`HTTP ${res.status} sur ${url}`);
  return res.json();
}

// Découverte tolérante : si le fournisseur annonce le même émetteur à une barre oblique près,
// on utilise exactement le sien ; sinon on explique clairement la différence.
async function discover(issuer, clientId, clientSecret) {
  try {
    return await client.discovery(new URL(issuer), clientId, clientSecret, undefined, insecure());
  } catch (err) {
    let meta = null;
    try {
      meta = await fetchMetadata(issuer);
    } catch {
      throw err;
    }
    if (!meta?.issuer || meta.issuer === issuer) throw err;
    if (sameIssuer(meta.issuer, issuer)) {
      return client.discovery(new URL(meta.issuer), clientId, clientSecret, undefined, insecure());
    }
    throw httpError(502, `Le fournisseur annonce l'émetteur « ${meta.issuer} », différent de l'URL saisie « ${issuer} ». Saisissez exactement « ${meta.issuer} » comme URL de l'émetteur. Si cette adresse est interne (http://, nom de conteneur…), corrigez l'URL publique dans la configuration de votre fournisseur.`);
  }
}

export async function getOidcClient() {
  const o = store.settings.oidc;
  if (!o.enabled) throw httpError(400, 'Le SSO OpenID n\'est pas activé.');
  if (!o.issuer || !o.clientId) throw httpError(500, 'Le SSO est activé mais l\'émetteur ou le client ID est manquant.');
  const key = JSON.stringify([o.issuer, o.clientId, o.clientSecret]);
  if (cached?.key === key) return cached.cfg;
  const cfg = await discover(o.issuer, o.clientId, o.clientSecret || undefined);
  cached = { key, cfg };
  return cfg;
}

export async function testDiscovery(o) {
  const cfg = await discover(o.issuer, o.clientId || 'test', undefined);
  const m = cfg.serverMetadata();
  return {
    issuer: m.issuer,
    authorization_endpoint: m.authorization_endpoint,
    token_endpoint: m.token_endpoint,
    userinfo_endpoint: m.userinfo_endpoint,
    end_session_endpoint: m.end_session_endpoint,
    scopes_supported: m.scopes_supported,
  };
}

export function httpError(statusCode, message) {
  return Object.assign(new Error(message), { statusCode });
}

export const CALLBACK_PATH = '/api/auth/oidc/callback';
export const callbackUrl = (origin) => `${origin}${CALLBACK_PATH}`;

// Adresses du panel autorisées pour le SSO (chacune = une URL de retour chez le fournisseur)
export function allowedOrigins() {
  return store.settings.oidc.adminOrigins.map((o) => o.toLowerCase().replace(/\/$/, ''));
}

// ---------------------------------------------------------------------------
// États de connexion (entre le départ vers le fournisseur et le retour)
// ---------------------------------------------------------------------------
const states = new Map();

function sweep() {
  const now = Date.now();
  for (const [k, v] of states) if (v.exp < now) states.delete(k);
  if (states.size > 5000) states.delete(states.keys().next().value);
}

// Renvoie { url, state } ; `state` est aussi posé dans un cookie pour lier le retour au navigateur
export async function beginLogin(origin) {
  const cfg = await getOidcClient();
  sweep();
  const state = randomId();
  const nonce = randomId();
  const verifier = client.randomPKCECodeVerifier();
  const challenge = await client.calculatePKCECodeChallenge(verifier);
  states.set(state, { origin, nonce, verifier, exp: Date.now() + 10 * 60 * 1000 });
  const url = client.buildAuthorizationUrl(cfg, {
    redirect_uri: callbackUrl(origin),
    scope: loginScopes(),
    state,
    nonce,
    code_challenge: challenge,
    code_challenge_method: 'S256',
  });
  return { url: url.href, state };
}

// Vérification des comptes auprès du fournisseur : « offline_access » donne un jeton de rafraîchissement,
// présenté plus tard sans l'utilisateur pour savoir si son compte existe encore et quels groupes il a
export const verifyEnabled = () => !!(store.settings.oidc.enabled && store.settings.oidc.verifyAccounts);
export function loginScopes() {
  const scopes = (store.settings.oidc.scopes || 'openid profile email').split(/\s+/).filter(Boolean);
  if (verifyEnabled() && !scopes.includes('offline_access')) scopes.push('offline_access');
  return scopes.join(' ');
}

function getPath(obj, p) {
  return p.split('.').reduce((o, k) => (o == null ? undefined : o[k]), obj);
}

// Traite le retour du fournisseur ; renvoie l'identité de l'utilisateur
export async function completeLogin(currentUrl, origin, browserState) {
  const state = currentUrl.searchParams.get('state');
  const meta = state && states.get(state);
  if (!meta || meta.exp < Date.now()) throw httpError(400, 'Session de connexion expirée ou inconnue, recommencez.');
  states.delete(state);
  if (meta.origin !== origin || browserState !== state) throw httpError(400, 'Retour de connexion inattendu (adresse ou navigateur différent), recommencez.');
  const err = currentUrl.searchParams.get('error');
  if (err) throw httpError(401, `Le fournisseur d'identité a refusé la connexion : ${err} ${currentUrl.searchParams.get('error_description') || ''}`.trim());
  const cfg = await getOidcClient();
  const tokens = await client.authorizationCodeGrant(cfg, currentUrl, {
    pkceCodeVerifier: meta.verifier,
    expectedState: state,
    expectedNonce: meta.nonce,
  });
  const claims = await withUserInfo(cfg, { ...tokens.claims() }, tokens.access_token);
  return { ...identityOf(claims), refreshToken: tokens.refresh_token || null };
}

async function withUserInfo(cfg, claims, accessToken, sub = claims.sub) {
  if (!cfg.serverMetadata().userinfo_endpoint || !accessToken) return claims;
  try {
    return { ...claims, ...(await client.fetchUserInfo(cfg, accessToken, sub)) };
  } catch {
    return claims; /* userinfo facultatif */
  }
}

function identityOf(claims) {
  let groups = getPath(claims, store.settings.oidc.groupsClaim || 'groups');
  // groupsKnown : le fournisseur a bien transmis la liste des groupes (vide ou non)
  const groupsKnown = groups !== undefined && groups !== null;
  if (typeof groups === 'string') groups = groups.split(/[,\s]+/);
  if (!Array.isArray(groups)) groups = [];
  groups = groups.map(String).filter(Boolean).map((g) => g.replace(/^\//, ''));
  return {
    sub: String(claims.sub),
    email: String(claims.email || '').toLowerCase(),
    // Un e-mail n'est pris en compte que s'il est vérifié par le fournisseur (sauf choix explicite)
    emailVerified: claims.email_verified === true || claims.email_verified === 'true' || !!store.settings.oidc.trustUnverifiedEmail,
    name: String(claims.name || claims.preferred_username || claims.email || claims.sub),
    groups,
    groupsKnown,
  };
}

// Revérifie un compte avec son jeton de rafraîchissement, sans l'utilisateur.
//  { status: 'ok', identity, refreshToken }   compte valide ; identité et groupes à jour
//  { status: 'denied', detail }               jeton refusé (invalid_grant) : compte supprimé ou désactivé, ou jeton expiré
//  { status: 'unreachable', detail }          fournisseur injoignable ou mal configuré : rien n'est conclu
export async function refreshIdentity(refreshToken, sub) {
  let cfg;
  let tokens;
  try {
    cfg = await getOidcClient();
    tokens = await client.refreshTokenGrant(cfg, refreshToken, undefined, { signal: AbortSignal.timeout(10000) });
  } catch (e) {
    if (e?.error === 'invalid_grant') return { status: 'denied', detail: e.error_description || e.error };
    return { status: 'unreachable', detail: e?.error || e?.cause?.message || e?.message || 'erreur inconnue' };
  }
  let claims = { sub };
  try {
    claims = { ...claims, ...(tokens.claims() || {}) };
  } catch {
    /* pas de jeton d'identité dans la réponse */
  }
  if (String(claims.sub) !== String(sub)) return { status: 'unreachable', detail: 'identité différente renvoyée par le fournisseur' };
  claims = await withUserInfo(cfg, claims, tokens.access_token, sub);
  return { status: 'ok', identity: identityOf(claims), refreshToken: tokens.refresh_token || refreshToken };
}

export async function endSessionUrl() {
  try {
    const cfg = await getOidcClient();
    if (!cfg.serverMetadata().end_session_endpoint) return null;
    return client.buildEndSessionUrl(cfg, {}).href;
  } catch {
    return null;
  }
}

// Rôle accordé par le SSO (le plus élevé), ou null si l'utilisateur n'a aucun droit
export function ssoRole(identity) {
  if (isAdminAllowed(identity)) return 'admin';
  const o = store.settings.oidc;
  const g = new Set(identity.groups.map((x) => x.toLowerCase()));
  if ((o.managerGroups || []).some((x) => g.has(x.toLowerCase()))) return 'manager';
  if ((o.viewerGroups || []).some((x) => g.has(x.toLowerCase()))) return 'viewer';
  return null;
}

// L'utilisateur fait-il partie des groupes / e-mails administrateurs ?
export function isAdminAllowed(identity) {
  const o = store.settings.oidc;
  if (!o.adminGroups.length && !o.adminEmails.length) return false;
  const g = new Set(identity.groups.map((x) => x.toLowerCase()));
  if (o.adminGroups.some((x) => g.has(x.toLowerCase()))) return true;
  if (identity.email && identity.emailVerified) {
    for (const e of o.adminEmails) {
      if (e.startsWith('@') ? identity.email.endsWith(e) : identity.email === e) return true;
    }
  }
  return false;
}
