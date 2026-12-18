// Expirations programmées : un hôte (proxy, redirection, 404) ou un stream peut être désactivé
// automatiquement à une date et une heure précises (service ouvert pour un événement, un test, un prestataire).
// La date est enregistrée dans « disableAt » (ISO 8601). À l'échéance, l'élément passe en « désactivé »,
// la date est effacée et « autoDisabledAt » garde la trace de la désactivation automatique.

import { ValidationError } from './util.js';

export const KINDS = [
  { key: 'proxyHosts', label: 'hôte proxy' },
  { key: 'redirectionHosts', label: 'hôte de redirection' },
  { key: 'deadHosts', label: 'hôte 404' },
  { key: 'streams', label: 'stream' },
];
const MAX_AHEAD = 5 * 366 * 86400e3; // 5 ans

export class ExpiryError extends ValidationError {}

// Nom lisible d'un élément (journal d'audit, notifications, ligne de commande)
export const itemName = (x) => (x.domains?.length ? x.domains.join(', ') : `port ${x.incomingPort}`);

// Valeur saisie → date ISO ou null. « previous » : valeur déjà enregistrée (acceptée telle quelle même si
// l'échéance vient de passer : la désactivation sera faite au prochain contrôle).
export function disableAtInput(value, previous = null, now = Date.now()) {
  if (value === undefined || value === null || value === '' || value === false) return null;
  const t = Date.parse(String(value));
  if (!Number.isFinite(t)) throw new ExpiryError('Date de désactivation programmée invalide');
  const iso = new Date(t).toISOString();
  if (previous && Date.parse(previous) === t) return iso;
  if (t <= now + 60e3) throw new ExpiryError('Date de désactivation programmée déjà passée (une minute au moins dans le futur)');
  if (t > now + MAX_AHEAD) throw new ExpiryError('Date de désactivation programmée trop lointaine (5 ans au maximum)');
  return iso;
}

// Éléments dont l'échéance est atteinte
export function due(data, now = Date.now()) {
  const out = [];
  for (const k of KINDS) for (const x of data[k.key] || []) if (x.disableAt && Date.parse(x.disableAt) <= now) out.push({ kind: k, item: x });
  return out;
}

// Applique les échéances atteintes. Renvoie les éléments réellement désactivés (ceux déjà désactivés à la main
// perdent seulement leur date, pour ne pas être désactivés plus tard par surprise après une réactivation).
export function applyDue(data, now = Date.now()) {
  const disabled = [];
  for (const { kind, item } of due(data, now)) {
    if (item.enabled !== false) {
      item.enabled = false;
      item.autoDisabledAt = new Date(now).toISOString();
      item.updatedAt = item.autoDisabledAt;
      disabled.push({ kind, item });
    }
    item.disableAt = null;
  }
  return disabled;
}

// ---------------------------------------------------------------------------
// Comptes utilisateurs : même champ « disableAt ». À l'échéance, le compte est désactivé (disabledBy = 'expiry'),
// ses sessions sont coupées et ses jetons d'API refusés. Une connexion SSO ne le réactive pas : seul un
// administrateur le peut. Le dernier administrateur actif n'est jamais désactivé automatiquement.
// ---------------------------------------------------------------------------

// Échéance atteinte (contrôlée aussi à chaque requête, sans attendre le passage périodique)
export const accountExpired = (u, now = Date.now()) => !!(u?.disableAt && Date.parse(u.disableAt) <= now);

// Applique les échéances des comptes. Renvoie { disabled: [comptes désactivés], kept: [derniers administrateurs conservés] }
export function applyDueUsers(data, now = Date.now()) {
  const disabled = [];
  const kept = [];
  for (const u of data.users || []) {
    if (!accountExpired(u, now)) continue;
    u.disableAt = null;
    if (u.disabled) continue; // déjà désactivé à la main : la date tombe, rien d'autre
    const otherAdmins = data.users.some((x) => x !== u && (x.role || 'admin') === 'admin' && !x.disabled && !accountExpired(x, now));
    if ((u.role || 'admin') === 'admin' && !otherAdmins) {
      kept.push(u);
      continue;
    }
    u.disabled = true;
    u.disabledBy = 'expiry';
    u.autoDisabledAt = new Date(now).toISOString();
    delete u.ssoDisabledAt;
    data.sessions = (data.sessions || []).filter((s) => s.userId !== u.id);
    disabled.push(u);
  }
  return { disabled, kept };
}

// Prochaine échéance (ms) ou null
export function nextDue(data) {
  let next = null;
  for (const k of KINDS) {
    for (const x of data[k.key] || []) {
      const t = x.disableAt ? Date.parse(x.disableAt) : NaN;
      if (Number.isFinite(t) && (next === null || t < next)) next = t;
    }
  }
  return next;
}
