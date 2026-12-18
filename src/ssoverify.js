// Vérification des comptes SSO auprès du fournisseur (Paramètres → SSO → « Vérifier les comptes »).
// Le fournisseur n'est interrogé qu'avec le jeton de rafraîchissement reçu à la dernière connexion SSO :
//  - avant chaque modification faite par un compte SSO (résultat valable VALID_MS) ;
//  - périodiquement pour tous les comptes SSO (sweep).
// Règles du propriétaire :
//  - un compte n'est désactivé QUE s'il n'a plus de groupe donnant accès à RPM (rôle nul) ; ses jetons d'API
//    cessent alors de fonctionner (compte désactivé) et une reconnexion SSO réussie le réactive ;
//  - jeton refusé par le fournisseur (compte supprimé, désactivé ou jeton expiré) : sessions coupées, reconnexion
//    SSO demandée, compte NON désactivé ;
//  - fournisseur injoignable : modification refusée, rien d'autre.
import { store } from './store.js';
import { refreshIdentity, ssoRole, verifyEnabled } from './oidc.js';
import * as notify from './notify.js';

export const VALID_MS = 5 * 60e3;
export const SWEEP_MS = 15 * 60e3;
const ROLE_LABEL = { admin: 'Administrateur', manager: 'Gestionnaire', viewer: 'Lecture seule' };

// Remplaçable par les tests (aucun fournisseur réel)
let refresher = refreshIdentity;
export function setRefresher(fn) {
  refresher = fn || refreshIdentity;
}

// Une seule vérification à la fois par compte : les fournisseurs qui renouvellent le jeton à chaque usage
// (rotation) refuseraient la seconde requête simultanée, ce qui passerait pour un compte refusé
const running = new Map();

export const ssoLinked = (u) => !!u?.oidcSub;
const activeAdmins = (except) => store.data.users.filter((x) => x !== except && x.role === 'admin' && !x.disabled);

function audit(u, action, detail) {
  store.audit('vérification SSO', action, `${u.email}${detail ? ` — ${detail}` : ''}`);
}

// Désactivation par la vérification SSO (perte du groupe d'accès) : sessions coupées, jetons d'API inutilisables
function disableBySso(u, detail) {
  if (u.role === 'admin' && !activeAdmins(u).length) {
    // Dernier administrateur actif : jamais désactivé automatiquement (évite de fermer le panel à tout le monde
    // après une erreur de configuration des groupes chez le fournisseur)
    audit(u, 'désactivation SSO non appliquée', 'dernier administrateur actif');
    notify.emit('account.sso', { title: `Compte SSO sans accès conservé : ${u.email}`, message: `${u.email} n'a plus de groupe d'accès à RPM chez le fournisseur, mais c'est le dernier administrateur actif : le compte reste actif. Vérifiez les groupes du fournisseur et de Paramètres → SSO.`, once: `last-admin|${u.id}` });
    return false;
  }
  u.disabled = true;
  u.disabledBy = 'sso';
  u.ssoDisabledAt = new Date().toISOString();
  delete u.ssoRefresh;
  store.data.sessions = store.data.sessions.filter((s) => s.userId !== u.id);
  const tokens = store.data.apiTokens.filter((t) => t.userId === u.id).length;
  audit(u, 'compte désactivé (plus d\'accès SSO)', `${detail}${tokens ? ` ; ${tokens} jeton(s) d'API inutilisable(s)` : ''}`);
  notify.emit('account.sso', { title: `Compte désactivé : ${u.email}`, message: `${u.email} n'a plus de groupe donnant accès à RPM chez le fournisseur SSO. Compte désactivé, sessions coupées${tokens ? `, ${tokens} jeton(s) d'API inutilisable(s)` : ''}. Une reconnexion SSO réussie le réactivera.` });
  return true;
}

// Jeton refusé par le fournisseur : on coupe les sessions SSO et on oublie le jeton (reconnexion SSO demandée)
function endSsoSessions(u, detail) {
  const before = store.data.sessions.length;
  store.data.sessions = store.data.sessions.filter((s) => !(s.userId === u.id && s.method === 'oidc'));
  delete u.ssoRefresh;
  const n = before - store.data.sessions.length;
  audit(u, 'session SSO refusée par le fournisseur', `${detail || 'jeton refusé'}${n ? ` ; ${n} session(s) coupée(s)` : ''}`);
  notify.emit('account.sso', { title: `Session SSO refusée : ${u.email}`, message: `Le fournisseur SSO refuse le compte ${u.email} (compte supprimé ou désactivé, ou jeton expiré). Sessions SSO coupées ; le compte reste actif et devra se reconnecter par le SSO.`, once: `denied|${u.id}`, onceFor: 6 * 3600e3 });
}

// Vérifie un compte ; renvoie l'état : ok | lost | lost-kept | denied | unreachable | missing | skip
export async function checkUser(u) {
  if (!verifyEnabled() || !ssoLinked(u)) return 'skip';
  if (running.has(u.id)) return running.get(u.id);
  const p = (async () => {
    if (!u.ssoRefresh) return 'missing';
    const r = await refresher(u.ssoRefresh, u.oidcSub);
    const now = new Date().toISOString();
    if (r.status === 'unreachable') {
      u.ssoCheck = { ...(u.ssoCheck || {}), triedAt: now, state: u.ssoCheck?.state || 'unknown', error: String(r.detail || '').slice(0, 200) };
      store.save();
      return 'unreachable';
    }
    if (r.status === 'denied') {
      u.ssoCheck = { at: now, state: 'denied' };
      endSsoSessions(u, r.detail);
      store.save();
      return 'denied';
    }
    u.ssoRefresh = r.refreshToken;
    const role = ssoRole(r.identity);
    if (!role && r.identity.groupsKnown) {
      u.ssoCheck = { at: now, state: 'lost' };
      const done = disableBySso(u, 'aucun groupe d\'accès à RPM');
      store.save();
      return done ? 'lost' : 'lost-kept';
    }
    // Groupes non transmis par le fournisseur : rien à conclure sur le rôle, le compte reste tel quel
    if (role && role !== u.role) {
      if (u.role === 'admin' && role !== 'admin' && !activeAdmins(u).length) {
        audit(u, 'changement de rôle SSO non appliqué', 'dernier administrateur actif');
      } else {
        audit(u, 'rôle mis à jour via SSO', `${ROLE_LABEL[u.role] || '?'} → ${ROLE_LABEL[role]}`);
        u.role = role;
      }
    }
    u.ssoCheck = { at: now, state: 'ok' };
    store.save();
    return 'ok';
  })().finally(() => running.delete(u.id));
  running.set(u.id, p);
  return p;
}

// Avant une modification : vérification récente réussie, sinon nouvelle vérification.
// Renvoie null si la modification peut passer, sinon { status, message }.
export async function gate(u) {
  if (!verifyEnabled() || !ssoLinked(u)) return null;
  if (u.ssoCheck?.state === 'ok' && Date.now() - Date.parse(u.ssoCheck.at) < VALID_MS && u.ssoRefresh) return null;
  const st = await checkUser(u);
  switch (st) {
    case 'ok':
    case 'lost-kept':
      return null;
    case 'lost':
      return { status: 403, message: 'Votre compte n\'a plus accès à RPM chez le fournisseur SSO : il a été désactivé.' };
    case 'denied':
      return { status: 401, message: 'Le fournisseur SSO refuse votre compte ou votre session a expiré : reconnectez-vous avec le SSO.' };
    case 'missing':
      return { status: 401, message: 'Reconnectez-vous avec le SSO pour que RPM puisse vérifier votre compte avant d\'enregistrer.' };
    default:
      return { status: 503, message: 'Fournisseur SSO injoignable : modification refusée, votre compte ne peut pas être vérifié. Réessayez dans quelques instants.' };
  }
}

// Connexion SSO réussie (rôle valide) : nouveau jeton, et réactivation d'un compte désactivé par la vérification SSO.
// Renvoie false si le compte reste désactivé : désactivé à la main par un administrateur, ou identité du fournisseur
// différente de celle du compte (un autre compte SSO avec le même e-mail ne réactive jamais ce compte ni ses jetons).
export function onSsoLogin(u, refreshToken, sub) {
  if (u.disabled) {
    if (u.disabledBy !== 'sso' || !u.oidcSub || String(u.oidcSub) !== String(sub)) return false;
    u.disabled = false;
    delete u.disabledBy;
    delete u.ssoDisabledAt;
    const tokens = store.data.apiTokens.filter((t) => t.userId === u.id).length;
    audit(u, 'compte réactivé (reconnexion SSO)', tokens ? `${tokens} jeton(s) d'API de nouveau utilisable(s)` : '');
  }
  if (refreshToken) u.ssoRefresh = refreshToken;
  else delete u.ssoRefresh;
  u.ssoCheck = { at: new Date().toISOString(), state: refreshToken ? 'ok' : 'missing' };
  return true;
}

// Vérification périodique de tous les comptes SSO actifs
export async function sweep() {
  if (!verifyEnabled()) return {};
  const out = {};
  for (const u of store.data.users.filter((x) => ssoLinked(x) && !x.disabled && x.ssoRefresh)) {
    try {
      out[u.email] = await checkUser(u);
    } catch (e) {
      out[u.email] = `erreur : ${e.message}`;
    }
  }
  return out;
}

// Ce que voit le panel (jamais le jeton lui-même)
export function publicSsoState(u) {
  if (!ssoLinked(u)) return null;
  return {
    checking: verifyEnabled(),
    verified: !!u.ssoRefresh,
    state: u.ssoCheck?.state || null,
    at: u.ssoCheck?.at || null,
    error: u.ssoCheck?.error || null,
    disabledBySso: u.disabledBy === 'sso',
    disabledAt: u.ssoDisabledAt || null,
  };
}
