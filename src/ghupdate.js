// Mises à jour publiées sur GitHub (releases) : vérification régulière et téléchargement de l'archive.
//
// Seule la dernière release publiée (ni brouillon ni préversion) est prise en compte. Son archive
// rpm-proxy-X.Y.Z.tar.gz est téléchargée puis passée au même circuit que l'envoi manuel : l'assistant root
// vérifie la signature Ed25519 avant toute installation. GitHub n'est donc qu'un moyen de transport :
// une archive modifiée ou non signée est refusée comme si elle avait été déposée à la main.
//
// Dépôt public : aucun jeton (60 requêtes/h par adresse, une vérification toutes les 6 h suffit).
// Dépôt privé : un jeton GitHub en lecture seule (fine-grained, « Contents : Read-only » sur le dépôt)
// est nécessaire. Il est gardé dans db.json (600) et n'est jamais renvoyé au navigateur.
import { store } from './store.js';
import { cmpVersion, VERSION_RE } from '../deploy/updater.mjs';
import * as notify from './notify.js';

export const DEFAULT_REPO = 'R0B0TB0SS/rpm-proxy';
const API = () => (process.env.RPM_GITHUB_API || 'https://api.github.com').replace(/\/+$/, '');
const MAX_ARCHIVE = 200 * 1024 * 1024;
const CHECK_EVERY = 6 * 3600e3;
export const REPO_RE = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})\/[A-Za-z0-9._-]{1,100}$/;

let state = { checkedAt: null, latest: null, error: null };
let checking = null;
let downloading = false;
let running = '0.0.0';

export function settings() {
  const s = store.settings.githubUpdate || {};
  return { enabled: s.enabled !== false, repo: s.repo || DEFAULT_REPO, token: s.token || '' };
}

function headers(token, accept = 'application/vnd.github+json') {
  const h = { accept, 'user-agent': `rpm-proxy/${running}`, 'x-github-api-version': '2022-11-28' };
  if (token) h.authorization = `Bearer ${token}`;
  return h;
}

function explain(status, hasToken) {
  if (status === 401) return 'Jeton GitHub refusé (expiré ou révoqué)';
  if (status === 403) return hasToken ? 'Accès refusé par GitHub (droits du jeton ou limite de requêtes)' : 'Limite de requêtes GitHub atteinte : ajoutez un jeton';
  if (status === 404) return hasToken ? 'Dépôt introuvable ou aucune release publiée (vérifiez le nom et les droits du jeton)' : 'Dépôt introuvable ou privé : ajoutez un jeton en lecture seule, ou aucune release publiée';
  return `GitHub a répondu ${status}`;
}

// Nouveautés de la release : lignes de liste du texte de la release (CHANGELOG), sans le Markdown
function notesOf(body) {
  return String(body || '')
    .split('\n')
    .map((l) => l.trim())
    .filter((l) => /^[-*]\s+/.test(l))
    .map((l) => l.replace(/^[-*]\s+/, '').replace(/\*\*|__|`/g, '').slice(0, 300))
    .slice(0, 15);
}

export async function check() {
  if (checking) return checking;
  checking = (async () => {
    const { repo, token } = settings();
    try {
      if (!REPO_RE.test(repo)) throw new Error('Nom de dépôt invalide (propriétaire/dépôt)');
      const res = await fetch(`${API()}/repos/${repo}/releases/latest`, { headers: headers(token), signal: AbortSignal.timeout(15000) });
      if (!res.ok) throw new Error(explain(res.status, !!token));
      const r = await res.json();
      const version = String(r.tag_name || '').replace(/^v/i, '');
      if (!VERSION_RE.test(version)) throw new Error(`Étiquette de release inattendue : ${String(r.tag_name).slice(0, 40)}`);
      const asset = (r.assets || []).find((a) => a.name === `rpm-proxy-${version}.tar.gz`);
      state = {
        checkedAt: new Date().toISOString(),
        error: null,
        latest: {
          version,
          name: String(r.name || '').slice(0, 120),
          publishedAt: r.published_at || null,
          url: /^https:\/\/github\.com\//.test(r.html_url || '') ? r.html_url : null,
          notes: notesOf(r.body),
          asset: asset ? { id: Number(asset.id), size: Number(asset.size) || 0 } : null,
        },
      };
      if (asset && cmpVersion(version, running) > 0) notify.emit('update.available', { title: `RPM ${version} est disponible`, message: `${state.latest.notes.slice(0, 8).map((x) => `• ${x}`).join('\n')}\nInstallation : Paramètres → Mise à jour.`, once: version, onceFor: 365 * 86400e3 });
    } catch (e) {
      state = { ...state, checkedAt: new Date().toISOString(), error: e.name === 'TimeoutError' ? 'GitHub ne répond pas' : e.message === 'fetch failed' ? 'GitHub injoignable (connexion Internet du conteneur ?)' : e.message };
    }
    return status();
  })();
  // Remis à zéro une fois terminé (même si la vérification s'est faite sans attente)
  checking.finally(() => {
    checking = null;
  });
  return checking;
}

export function status() {
  const s = settings();
  const l = state.latest;
  return {
    enabled: s.enabled,
    repo: s.repo,
    hasToken: !!s.token,
    checkedAt: state.checkedAt,
    error: state.error,
    latest: l,
    available: !!(l && l.asset && cmpVersion(l.version, running) > 0),
    downloading,
  };
}

// Télécharge l'archive de la dernière release (après une nouvelle vérification) et la renvoie en mémoire
export async function download() {
  if (downloading) throw new Error('Téléchargement déjà en cours');
  downloading = true;
  try {
    await check();
    const l = state.latest;
    if (state.error) throw new Error(state.error);
    if (!l?.asset) throw new Error(`La release ${l?.version || ''} ne contient pas rpm-proxy-${l?.version || 'X.Y.Z'}.tar.gz`);
    if (l.asset.size > MAX_ARCHIVE) throw new Error('Archive trop volumineuse');
    const { repo, token } = settings();
    // L'API répond par une redirection vers un lien signé temporaire : fetch retire l'en-tête
    // Authorization quand la redirection change de domaine.
    const res = await fetch(`${API()}/repos/${repo}/releases/assets/${l.asset.id}`, { headers: headers(token, 'application/octet-stream'), signal: AbortSignal.timeout(10 * 60e3) });
    if (!res.ok) throw new Error(explain(res.status, !!token));
    const chunks = [];
    let total = 0;
    for await (const c of res.body) {
      total += c.length;
      if (total > MAX_ARCHIVE) throw new Error('Archive trop volumineuse');
      chunks.push(c);
    }
    const buf = Buffer.concat(chunks);
    if (buf.length < 100 || buf[0] !== 0x1f || buf[1] !== 0x8b) throw new Error('Le fichier téléchargé n\'est pas une archive .tar.gz');
    return { buf, version: l.version };
  } finally {
    downloading = false;
  }
}

export function start(version) {
  running = version;
  const tick = () => {
    if (settings().enabled) check().catch(() => {});
  };
  setTimeout(tick, 60e3).unref();
  setInterval(tick, CHECK_EVERY).unref();
}

// Après un changement de dépôt ou de jeton : l'ancien résultat ne vaut plus
export function reset() {
  state = { checkedAt: null, latest: null, error: null };
}
