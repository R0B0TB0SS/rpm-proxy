// Notifications par webhook : chaque webhook choisit les événements qui le déclenchent.
//
// Formats : JSON générique (Home Assistant, n8n…, signature HMAC facultative), Discord, Slack / Mattermost,
// ntfy, Gotify. Les événements viennent du journal d'audit (store.onAudit) et de quelques points directs
// (échec de certificat, nouvelle version…). Les événements nombreux (blocages, échecs de connexion) sont
// regroupés en un seul message par minute.
import crypto from 'node:crypto';
import { store } from './store.js';

export const EVENTS = [
  { key: 'lockdown.on', group: 'security', label: 'Mode urgence activé (manuellement ou automatiquement)', severity: 'critical', def: true },
  { key: 'lockdown.off', group: 'security', label: 'Mode urgence désactivé', severity: 'info', def: true },
  { key: 'ct.alert', group: 'security', label: 'Certificat inconnu émis pour vos domaines (Certificate Transparency)', severity: 'critical', def: true },
  { key: 'token.refused', group: 'security', label: 'Jeton d\'API utilisé depuis une adresse non autorisée', severity: 'warning', def: true },
  { key: 'login.failed', group: 'security', label: 'Échecs de connexion au panel (regroupés par minute)', severity: 'warning', def: false },
  { key: 'account.sso', group: 'security', label: 'Compte désactivé ou session coupée par la vérification SSO', severity: 'warning', def: true },
  { key: 'account.expired', group: 'security', label: 'Compte désactivé à sa date de désactivation', severity: 'info', def: true },
  { key: 'login.admin', group: 'security', label: 'Connexion d\'un administrateur', severity: 'info', def: false },
  { key: 'crowdsec.ban', group: 'security', label: 'Clients bloqués par CrowdSec (regroupés par minute)', severity: 'info', def: false },
  { key: 'cert.failed', group: 'certs', label: 'Échec d\'obtention ou de renouvellement d\'un certificat', severity: 'critical', def: true },
  { key: 'cert.expiring', group: 'certs', label: 'Certificat qui expire dans moins de 14 jours', severity: 'warning', def: true },
  { key: 'cert.obtained', group: 'certs', label: 'Certificat obtenu ou renouvelé', severity: 'info', def: false },
  { key: 'host.spike', group: 'system', label: 'Pic de trafic sur un hôte (alerte ou limitation temporaire)', severity: 'warning', def: true },
  { key: 'host.expired', group: 'system', label: 'Hôte ou stream désactivé automatiquement (expiration programmée)', severity: 'info', def: true },
  { key: 'update.available', group: 'system', label: 'Nouvelle version de RPM publiée', severity: 'info', def: true },
  { key: 'update.result', group: 'system', label: 'Mise à jour installée ou annulée (retour arrière)', severity: 'warning', def: true },
  { key: 'nginx.failed', group: 'system', label: 'Configuration nginx refusée (ancienne configuration conservée)', severity: 'critical', def: true },
  { key: 'audit.all', group: 'system', label: 'Toute action du journal d\'audit', severity: 'info', def: false },
];
export const FORMATS = ['json', 'discord', 'slack', 'ntfy', 'gotify'];
const KEYS = new Set(EVENTS.map((e) => e.key));
const BATCHED = new Set(['login.failed', 'crowdsec.ban']);
const BATCH_MS = Number(process.env.RPM_NOTIFY_BATCH_MS) || 60e3; // regroupement (réglable pour les tests)
const COLORS = { info: 0x3b82f6, warning: 0xf59f00, critical: 0xe03131 };
const NTFY_PRIO = { info: 3, warning: 4, critical: 5 };
const GOTIFY_PRIO = { info: 4, warning: 6, critical: 9 };

let version = '0.0.0';
const batches = new Map(); // événement -> { items, timer }

const webhooks = () => store.settings.notify?.webhooks || [];
const statusOf = () => (store.data.notifyStatus ||= {});
export const defaultEvents = () => EVENTS.filter((e) => e.def).map((e) => e.key);

// Corps et adresse de la requête selon le format
export function build(w, n) {
  const title = `RPM · ${n.title}`;
  const time = new Date().toISOString();
  switch (w.format) {
    case 'discord':
      return { url: w.url, body: { username: 'RPM', embeds: [{ title: n.title, description: n.message.slice(0, 4000), color: COLORS[n.severity], timestamp: time, footer: { text: `RPM ${version} · ${n.event}` } }] } };
    case 'slack':
      return { url: w.url, body: { text: `*${title}*\n${n.message}`.slice(0, 3900) } };
    case 'ntfy': {
      const u = new URL(w.url);
      u.searchParams.set('title', title);
      u.searchParams.set('priority', String(NTFY_PRIO[n.severity]));
      u.searchParams.set('tags', n.severity === 'critical' ? 'rotating_light' : n.severity === 'warning' ? 'warning' : 'information_source');
      return { url: u.toString(), raw: n.message.slice(0, 4000) };
    }
    case 'gotify':
      return { url: w.url, body: { title, message: n.message.slice(0, 4000), priority: GOTIFY_PRIO[n.severity] } };
    default:
      return { url: w.url, body: { event: n.event, title: n.title, message: n.message, severity: n.severity, time, rpm: { version }, data: n.data || null } };
  }
}

async function deliver(w, n, attempt = 1) {
  const r = build(w, n);
  const headers = { 'user-agent': `rpm-proxy/${version}` };
  let payload;
  if (r.raw !== undefined) {
    payload = r.raw;
    headers['content-type'] = 'text/plain; charset=utf-8';
  } else {
    payload = JSON.stringify(r.body);
    headers['content-type'] = 'application/json';
    // Signature : HMAC-SHA256 du corps, pour vérifier que la notification vient bien de RPM
    if (w.secret && w.format === 'json') headers['x-rpm-signature'] = `sha256=${crypto.createHmac('sha256', w.secret).update(payload).digest('hex')}`;
  }
  let result;
  try {
    const res = await fetch(r.url, { method: 'POST', headers, body: payload, redirect: 'manual', signal: AbortSignal.timeout(10000) });
    result = res.status >= 200 && res.status < 300 ? { ok: true, code: res.status } : { ok: false, code: res.status, error: `réponse ${res.status}` };
  } catch (e) {
    result = { ok: false, error: e.name === 'TimeoutError' ? 'pas de réponse (10 s)' : e.cause?.code || e.message };
  }
  // Essai d'une configuration pas encore enregistrée : aucun état gardé
  if (w.id) {
    statusOf()[w.id] = { at: new Date().toISOString(), event: n.event, ...result };
    store.save();
  }
  // Une seule nouvelle tentative, 30 s plus tard
  if (!result.ok && attempt === 1 && !n.test) setTimeout(() => deliver(w, n, 2), 30e3).unref();
  return result;
}

function dispatch(n) {
  for (const w of webhooks()) if (w.enabled && w.events.includes(n.event)) deliver(w, n).catch(() => {});
}

// Point d'entrée : un événement. « once » évite les répétitions (ex. même certificat, même version).
export function emit(event, { title, message, data, once, onceFor = 24 * 3600e3 } = {}) {
  if (!KEYS.has(event)) return;
  if (!webhooks().some((w) => w.enabled && w.events.includes(event))) return;
  const severity = EVENTS.find((e) => e.key === event).severity;
  if (once) {
    // Gardé dans db.json : pas de nouvel envoi après un redémarrage
    const seen = (store.data.notifyOnce ||= {});
    const k = `${event}|${once}`;
    if (seen[k] && Date.now() - seen[k] < onceFor) return;
    seen[k] = Date.now();
    const keys = Object.keys(seen);
    if (keys.length > 300) for (const old of keys.sort((a, b) => seen[a] - seen[b]).slice(0, keys.length - 300)) delete seen[old];
    store.save();
  }
  if (BATCHED.has(event)) {
    let b = batches.get(event);
    if (!b) {
      b = { items: [] };
      batches.set(event, b);
      b.timer = setTimeout(() => {
        batches.delete(event);
        const lines = b.items.slice(0, 20).map((x) => `• ${x}`);
        if (b.items.length > 20) lines.push(`… et ${b.items.length - 20} autres`);
        const label = event === 'crowdsec.ban' ? `${b.items.length} client${b.items.length > 1 ? 's' : ''} bloqué${b.items.length > 1 ? 's' : ''} par CrowdSec` : `${b.items.length} échec${b.items.length > 1 ? 's' : ''} de connexion au panel`;
        dispatch({ event, severity, title: label, message: lines.join('\n') });
      }, BATCH_MS);
      b.timer.unref();
    }
    b.items.push(message);
    return;
  }
  dispatch({ event, severity, title, message, data });
}

// Événements tirés du journal d'audit
function fromAudit(e) {
  const a = e.action;
  const d = e.detail || '';
  if (a === 'mode urgence activé' || a === 'mode urgence activé automatiquement') emit('lockdown.on', { title: a === 'mode urgence activé' ? 'Mode urgence activé' : 'Mode urgence activé automatiquement', message: `${d}\nPar : ${e.user}. Seul le réseau local est servi.` });
  else if (a === 'mode urgence désactivé') emit('lockdown.off', { title: 'Mode urgence désactivé', message: `Par : ${e.user}${d ? ` (${d})` : ''}. Tous les hôtes sont de nouveau accessibles.` });
  else if (a.startsWith('certificat inconnu détecté')) emit('ct.alert', { title: 'Certificat inconnu détecté', message: `${d}\nVérifiez la page Certificats du panel.` });
  else if (a.startsWith('jeton d\'API refusé')) emit('token.refused', { title: 'Jeton d\'API refusé', message: `${d} — adresse non autorisée (compte ${e.user}).`, once: d, onceFor: 3600e3 });
  else if (a === 'échec de connexion') emit('login.failed', { message: `${e.user} — ${d}` });
  else if (a === 'connexion') {
    const u = store.data.users.find((x) => x.email === e.user);
    if ((u?.role || 'admin') === 'admin') emit('login.admin', { title: 'Connexion d\'un administrateur', message: `${e.user} (${d})` });
  } else if (a === 'client bloqué') emit('crowdsec.ban', { message: d });
  else if (a.endsWith('désactivé (expiration programmée)')) emit('host.expired', { title: 'Désactivation programmée', message: `${a.charAt(0).toUpperCase() + a.slice(1)} : ${d}` });
  else if (a.startsWith('pic de trafic')) emit('host.spike', { title: a.charAt(0).toUpperCase() + a.slice(1), message: d });
  else if (a === 'certificat obtenu') emit('cert.obtained', { title: 'Certificat obtenu', message: d });
  if (!a.startsWith('notification')) emit('audit.all', { title: a.charAt(0).toUpperCase() + a.slice(1), message: `${d}${d ? '\n' : ''}Par : ${e.user}` });
}

// Résultat d'une mise à jour, annoncé au démarrage qui suit (état écrit par deploy/updater.mjs)
export function updateResult(st) {
  if (!st || !['done', 'rolledback', 'failed'].includes(st.state) || !st.updatedAt) return;
  const ok = st.state === 'done';
  const title = st.rollback ? (ok ? `Retour à la version ${st.to}` : 'Retour arrière échoué') : ok ? `RPM ${st.to} installé` : st.state === 'rolledback' ? `Mise à jour ${st.to} annulée` : 'Mise à jour échouée';
  emit('update.result', { title, message: `${st.from || '?'} → ${st.to || '?'}${st.error ? `\n${String(st.error).slice(0, 500)}` : ''}${st.state === 'rolledback' ? `\nVersion ${st.from} restaurée automatiquement.` : ''}`, once: st.updatedAt, onceFor: 365 * 86400e3 });
}

export function start(v) {
  version = v;
  store.onAudit = (e) => {
    try {
      fromAudit(e);
    } catch { /* une notification ne doit jamais bloquer l'action */ }
  };
}

// Envoi d'essai (bouton « Tester »)
export function test(w) {
  return deliver(w, { event: 'test', severity: 'info', title: 'Notification d\'essai', message: 'Ce webhook est bien configuré. Les événements choisis seront envoyés ici.', test: true });
}

export const status = (id) => statusOf()[id] || null;
export function forget(id) {
  delete statusOf()[id];
}
