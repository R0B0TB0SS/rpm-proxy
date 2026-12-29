// Mises à jour publiées sur un dépôt GitHub (par défaut), Forgejo ou Gitea : vérification régulière et
// téléchargement de l'archive.
//
// Seule la dernière release publiée (ni brouillon ni préversion) est prise en compte. Son archive
// rpm-proxy-X.Y.Z.tar.gz est téléchargée puis passée au même circuit que l'envoi manuel : l'assistant root
// vérifie la signature Ed25519 avant toute installation. Le dépôt n'est donc qu'un moyen de transport :
// une archive modifiée ou non signée est refusée comme si elle avait été déposée à la main.
//
// Dépôt public : aucun jeton (60 requêtes/h par adresse, une vérification toutes les 6 h suffit).
// Si l'API refuse pour cause de limite (403/429, quota partagé par toutes les machines derrière la même
// adresse publique), RPM se rabat sur les pages publiques du dépôt, qui ne comptent pas dans ce quota :
// redirection de /releases/latest pour la version, flux releases.atom pour les nouveautés, et lien
// /releases/download/ pour l'archive. Sans jeton seulement : un dépôt privé a toujours besoin de l'API.
// Dépôt privé : un jeton GitHub en lecture seule (fine-grained, « Contents : Read-only » sur le dépôt)
// est nécessaire. Il est gardé dans db.json (600) et n'est jamais renvoyé au navigateur.
//
// Forgejo / Gitea : adresse complète du dépôt (https://git.exemple.be/moi/rpm-proxy). RPM lit la dernière
// release et, en plus, la branche « release » : un miroir recopie les branches mais pas les releases ni leurs
// archives. L'archive est toujours demandée à l'adresse configurée, jamais à celle annoncée par le serveur :
// le jeton ne part donc pas ailleurs.
import { store } from './store.js';
import { cmpVersion, VERSION_RE } from '../deploy/updater.mjs';
import * as notify from './notify.js';

export const DEFAULT_REPO = 'R0B0TB0SS/rpm-proxy';
const API = () => (process.env.RPM_GITHUB_API || 'https://api.github.com').replace(/\/+$/, '');
const WEB = () => (process.env.RPM_GITHUB_WEB || 'https://github.com').replace(/\/+$/, '');
const MAX_ARCHIVE = 200 * 1024 * 1024;
const CHECK_EVERY = 6 * 3600e3;
export const REPO_RE = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})\/[A-Za-z0-9._-]{1,100}$/;
const SEGMENT_RE = /^[A-Za-z0-9._-]{1,100}$/;
// Pages d'un dépôt (…/moi/rpm-proxy/releases) : retirées d'une adresse copiée depuis le navigateur
const PAGES = new Set(['src', 'releases', 'commits', 'branches', 'tags', 'issues', 'pulls', 'actions', 'settings', 'wiki', 'activity', 'tree']);

// Adresse locale : seul cas où « http:// » est accepté (le jeton circulerait en clair)
function isLocalHost(h) {
  const m = /^(\d+)\.(\d+)\.\d+\.\d+$/.exec(h);
  if (m) {
    const [a, b] = [Number(m[1]), Number(m[2])];
    return a === 10 || a === 127 || (a === 169 && b === 254) || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 100 && b >= 64 && b <= 127);
  }
  if (h.startsWith('[')) return h === '[::1]' || /^\[f[cd][0-9a-f]{2}:/.test(h) || /^\[fe[89ab][0-9a-f]:/.test(h);
  return !h.includes('.') || /\.(lan|local|localhost|home|internal|home\.arpa)$/.test(h);
}

// « propriétaire/dépôt » (GitHub) ou adresse complète → source, ou null si invalide.
// value : forme enregistrée (courte pour GitHub, adresse complète sinon) ; host : à qui le jeton est destiné
export function parseRepo(input) {
  const text = String(input || '').trim();
  const github = (repo) => (REPO_RE.test(repo) && !/\/\.{1,2}$/.test(repo) ? { kind: 'github', name: 'GitHub', repo, value: repo, web: `https://github.com/${repo}`, host: 'https://github.com' } : null);
  if (!/^https?:\/\//i.test(text)) return github(text.replace(/\/+$/, '').replace(/\.git$/, ''));
  let u;
  try {
    u = new URL(text);
  } catch {
    return null;
  }
  if (u.username || u.password) return null;
  let parts = u.pathname.split('/').filter(Boolean);
  const page = parts.findIndex((p, i) => i >= 2 && PAGES.has(p));
  if (page > 0) parts = parts.slice(0, page);
  if (parts.length < 2) return null;
  parts[parts.length - 1] = parts[parts.length - 1].replace(/\.git$/, '');
  if (!parts.every((p) => SEGMENT_RE.test(p) && !/^\.+$/.test(p))) return null;
  if (/^(www\.)?github\.com$/.test(u.hostname)) return parts.length === 2 ? github(parts.join('/')) : null;
  if (u.protocol === 'http:' && !isLocalHost(u.hostname)) return null;
  // Forgejo peut être installé dans un sous-dossier (https://exemple.be/git/moi/rpm-proxy)
  const host = [u.origin, ...parts.slice(0, -2)].join('/');
  const repo = parts.slice(-2).join('/');
  return { kind: 'forgejo', name: u.host, repo, value: `${host}/${repo}`, web: `${host}/${repo}`, host };
}

// Jeton plausible pour cette source (un jeton GitHub n'est jamais accepté pour un autre serveur)
export function validToken(src, token) {
  const gh = /^(github_pat_|ghp_|gho_|ghs_)/.test(token);
  return src.kind === 'github' ? gh && /^[a-z]+_[A-Za-z0-9_]{20,255}$/.test(token) : !gh && /^[A-Za-z0-9_-]{20,255}$/.test(token);
}

let state = { checkedAt: null, latest: null, error: null };
let checking = null;
let downloading = false;
let running = '0.0.0';
let generation = 0; // change avec la source : le résultat d'une vérification déjà en cours est alors ignoré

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

const limited = (status) => status === 403 || status === 429;

// Texte des <li> d'un fragment HTML (contenu d'une entrée du flux Atom, déjà déséchappé)
function listItems(html) {
  const ent = { amp: '&', lt: '<', gt: '>', quot: '"', '#39': "'", apos: "'", nbsp: ' ' };
  const plain = (s) => s.replace(/<[^>]*>/g, '').replace(/&(amp|lt|gt|quot|#39|apos|nbsp);/g, (_, k) => ent[k]).replace(/\s+/g, ' ').trim();
  return [...String(html).matchAll(/<li[^>]*>([\s\S]*?)<\/li>/gi)].map((m) => plain(m[1]).slice(0, 300)).filter(Boolean).slice(0, 15);
}

// Dernière release lue sur les pages publiques (secours quand l'API est limitée, dépôt public seulement)
async function checkWeb(repo) {
  const opts = (extra = {}) => ({ headers: { 'user-agent': `rpm-proxy/${running}` }, signal: AbortSignal.timeout(15000), ...extra });
  const res = await fetch(`${WEB()}/${repo}/releases/latest`, opts({ redirect: 'manual' }));
  const loc = res.headers.get('location') || '';
  const m = loc.match(/\/releases\/tag\/([^/?#]+)$/);
  if (!m) throw new Error(res.status === 404 ? explain(404, false) : 'Limite de requêtes GitHub atteinte : ajoutez un jeton');
  const tag = decodeURIComponent(m[1]);
  const version = tag.replace(/^v/i, '');
  if (!VERSION_RE.test(version)) throw new Error(`Étiquette de release inattendue : ${tag.slice(0, 40)}`);
  const url = `${WEB()}/${repo}/releases/download/${encodeURIComponent(tag)}/rpm-proxy-${version}.tar.gz`;
  // L'archive existe-t-elle ? (HEAD suit la redirection vers le stockage de GitHub)
  const head = await fetch(url, opts({ method: 'HEAD' }));
  const asset = head.ok ? { id: null, size: Number(head.headers.get('content-length')) || 0, url } : null;
  // Nouveautés : entrée du flux Atom qui correspond à l'étiquette (au mieux : vide si le flux change)
  let notes = [];
  let publishedAt = null;
  try {
    const feed = await fetch(`${WEB()}/${repo}/releases.atom`, opts());
    if (feed.ok) {
      const xml = (await feed.text()).slice(0, 2_000_000);
      const entry = [...xml.matchAll(/<entry>([\s\S]*?)<\/entry>/g)].map((e) => e[1]).find((e) => e.includes(`/releases/tag/${tag}"`));
      if (entry) {
        const content = (entry.match(/<content[^>]*>([\s\S]*?)<\/content>/) || [])[1] || '';
        notes = listItems(content.replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&amp;/g, '&'));
        publishedAt = (entry.match(/<updated>([^<]+)<\/updated>/) || [])[1] || null;
      }
    }
  } catch {
    // nouveautés facultatives
  }
  return { version, name: `RPM ${version}`, publishedAt, url: `https://github.com/${repo}/releases/tag/${encodeURIComponent(tag)}`, notes, asset, via: 'web' };
}

// ------------------------------ Forgejo / Gitea ------------------------------
const forgejoHeaders = (token) => ({ accept: 'application/json', 'user-agent': `rpm-proxy/${running}`, ...(token ? { authorization: `token ${token}` } : {}) });

function explainForgejo(status, hasToken) {
  if (status === 401 || status === 403) return hasToken ? 'Accès refusé par le dépôt : jeton expiré ou sans droit de lecture' : 'Ce dépôt demande un compte : ajoutez un jeton en lecture seule';
  if (status === 404) return hasToken ? 'Dépôt introuvable, ou aucune version publiée (vérifiez l\'adresse et les droits du jeton)' : 'Dépôt introuvable ou privé (ajoutez un jeton en lecture seule), ou aucune version publiée';
  return `Le dépôt a répondu ${status}`;
}

async function checkForgejo(src, token) {
  const api = `${src.host}/api/v1/repos/${src.repo}`;
  const get = (p) => fetch(api + p, { headers: forgejoHeaders(token), signal: AbortSignal.timeout(15000) });
  const json = async (res) => {
    try {
      return await res.json();
    } catch {
      throw new Error('Réponse inattendue : cette adresse n\'est pas un dépôt Forgejo ou Gitea, ou une page de connexion la protège');
    }
  };
  let dirError = null; // panne à la lecture de la branche (404 : pas de branche, ce n'est pas une panne)
  const [rel, dir] = await Promise.all([get('/releases/latest'), get('/contents?ref=release').catch((e) => { dirError = e; })]);
  if (!rel.ok && rel.status !== 404) throw new Error(explainForgejo(rel.status, !!token));
  const found = [];
  let badTag = null;
  if (rel.ok) {
    const r = await json(rel);
    const tag = String(r?.tag_name || '');
    const version = tag.replace(/^v/i, '');
    if (VERSION_RE.test(version)) {
      const file = `rpm-proxy-${version}.tar.gz`;
      const a = (r.assets || []).find((x) => x.name === file);
      found.push({ version, name: String(r.name || '').slice(0, 120), publishedAt: r.published_at || null, url: `${src.web}/releases/tag/${encodeURIComponent(tag)}`, notes: notesOf(r.body), asset: a ? { id: null, size: Number(a.size) || 0, url: `${src.web}/releases/download/${encodeURIComponent(tag)}/${file}` } : null });
    } else badTag = tag.slice(0, 40);
  }
  // Branche « release » (miroir) : l'archive signée et ses nouveautés (notes.md)
  const files = dir?.ok ? await json(dir).catch((e) => { dirError = e; }) : null;
  if (dir && !dir.ok && dir.status !== 404) dirError = new Error(explainForgejo(dir.status, !!token));
  let branch = null;
  for (const f of Array.isArray(files) ? files : []) {
    const version = /^rpm-proxy-(.+)\.tar\.gz$/.exec(String(f?.name))?.[1];
    if (!version || f.type !== 'file' || !VERSION_RE.test(version) || (branch && cmpVersion(version, branch.version) <= 0)) continue;
    branch = { version, name: `RPM ${version}`, publishedAt: null, url: `${src.web}/src/branch/release`, notes: [], asset: { id: null, size: Number(f.size) || 0, url: `${api}/raw/${f.name}?ref=release` }, via: 'branch' };
  }
  if (branch) found.push(branch);
  if (!found.length && badTag === null && dirError) throw dirError;
  if (!found.length) throw new Error(badTag !== null ? `Étiquette de release inattendue : ${badTag}` : explainForgejo(404, !!token));
  // La plus récente qui a une archive ; à égalité, la vraie release (première de la liste)
  const usable = found.filter((x) => x.asset);
  const best = (usable.length ? usable : found).reduce((a, b) => (cmpVersion(b.version, a.version) > 0 ? b : a));
  if (best.via === 'branch') {
    try {
      const res = await get('/raw/notes.md?ref=release');
      if (res.ok) best.notes = notesOf((await res.text()).slice(0, 200_000));
    } catch {
      // nouveautés facultatives
    }
  }
  return best;
}

const TLS_ERROR = /CERT|SELF_SIGNED|UNABLE_TO_(GET|VERIFY)|ERR_TLS/;
function unreachable(e, src) {
  const gh = !src || src.kind === 'github';
  if (e.name === 'TimeoutError') return gh ? 'GitHub ne répond pas' : 'Le dépôt ne répond pas';
  if (e.message !== 'fetch failed') return e.message;
  if (gh) return 'GitHub injoignable (connexion Internet du conteneur ?)';
  return TLS_ERROR.test(String(e.cause?.code)) ? 'Certificat HTTPS du dépôt non reconnu (expiré, auto-signé ou pour un autre nom)' : 'Dépôt injoignable : vérifiez l\'adresse, et que le serveur RPM peut y accéder';
}

export async function check() {
  if (checking) return checking;
  const gen = generation;
  const run = (async () => {
    const { repo: configured, token } = settings();
    const src = parseRepo(configured);
    const setState = (s) => {
      if (gen === generation) state = s;
    };
    try {
      if (!src) throw new Error('Adresse de dépôt invalide');
      if (src.kind === 'forgejo') {
        const latest = await checkForgejo(src, token);
        if (gen !== generation) return status();
        setState({ checkedAt: new Date().toISOString(), error: null, latest });
        if (latest.asset && cmpVersion(latest.version, running) > 0) announce(latest);
        return status();
      }
      const { repo } = src;
      const res = await fetch(`${API()}/repos/${repo}/releases/latest`, { headers: headers(token), signal: AbortSignal.timeout(15000) });
      if (!res.ok && limited(res.status) && !token) {
        const latest = await checkWeb(repo);
        if (gen !== generation) return status();
        setState({ checkedAt: new Date().toISOString(), error: null, latest });
        if (latest.asset && cmpVersion(latest.version, running) > 0) announce(latest);
        return status();
      }
      if (!res.ok) throw new Error(explain(res.status, !!token));
      const r = await res.json();
      const version = String(r.tag_name || '').replace(/^v/i, '');
      if (!VERSION_RE.test(version)) throw new Error(`Étiquette de release inattendue : ${String(r.tag_name).slice(0, 40)}`);
      const asset = (r.assets || []).find((a) => a.name === `rpm-proxy-${version}.tar.gz`);
      const latest = {
        version,
        name: String(r.name || '').slice(0, 120),
        publishedAt: r.published_at || null,
        url: /^https:\/\/github\.com\//.test(r.html_url || '') ? r.html_url : null,
        notes: notesOf(r.body),
        asset: asset ? { id: Number(asset.id), size: Number(asset.size) || 0 } : null,
      };
      if (gen !== generation) return status();
      setState({ checkedAt: new Date().toISOString(), error: null, latest });
      if (asset && cmpVersion(version, running) > 0) announce(latest);
    } catch (e) {
      setState({ ...state, checkedAt: new Date().toISOString(), error: unreachable(e, src) });
    }
    return status();
  })();
  checking = run;
  // Remis à zéro une fois terminé (même si la vérification s'est faite sans attente)
  run.finally(() => {
    if (checking === run) checking = null;
  });
  return run;
}

function announce(l) {
  notify.emit('update.available', { title: `RPM ${l.version} est disponible`, message: `${l.notes.slice(0, 8).map((x) => `• ${x}`).join('\n')}\nInstallation : Paramètres → Mise à jour.`, once: l.version, onceFor: 365 * 86400e3 });
}

export function status() {
  const s = settings();
  const l = state.latest;
  return {
    enabled: s.enabled,
    repo: s.repo,
    repoUrl: parseRepo(s.repo)?.web || s.repo,
    kind: parseRepo(s.repo)?.kind || 'github',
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
    const { repo: configured, token } = settings();
    const src = parseRepo(configured);
    const { repo } = src;
    const forgejo = src.kind === 'forgejo';
    // La source a changé pendant la vérification : rien de l'ancienne n'est demandé à la nouvelle
    if (forgejo && !l.asset.url?.startsWith(`${src.host}/`)) throw new Error('Source des mises à jour modifiée : relancez la vérification');
    // L'API répond par une redirection vers un lien signé temporaire : fetch retire l'en-tête
    // Authorization quand la redirection change de domaine.
    // Secours (API limitée) : lien public de téléchargement, construit à partir du dépôt configuré
    const res = l.asset.url
      ? await fetch(l.asset.url, { headers: forgejo ? { ...forgejoHeaders(token), accept: '*/*' } : { 'user-agent': `rpm-proxy/${running}` }, signal: AbortSignal.timeout(10 * 60e3) })
      : await fetch(`${API()}/repos/${repo}/releases/assets/${l.asset.id}`, { headers: headers(token, 'application/octet-stream'), signal: AbortSignal.timeout(10 * 60e3) });
    if (!res.ok) throw new Error(forgejo ? explainForgejo(res.status, !!token) : l.asset.url ? `GitHub a répondu ${res.status} au téléchargement` : explain(res.status, !!token));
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
  generation++;
  checking = null;
  state = { checkedAt: null, latest: null, error: null };
}
