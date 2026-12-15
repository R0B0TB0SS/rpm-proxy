// Surveillance Certificate Transparency : alerte si un certificat est émis pour vos domaines ailleurs que
// par RPM (erreur de configuration, autre serveur, ou certificat obtenu par un tiers).
//
// Les autorités de certification publient chaque certificat dans des journaux publics (CT). RPM interroge
// l'API gratuite de Cert Spotter (SSLMate) toutes les 6 h. Un certificat est reconnu comme le vôtre quand
// sa clé publique est celle d'un certificat de RPM (actuel ou ancien) : seul RPM possède la clé privée.
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { config } from './config.js';
import { store } from './store.js';
import { certFiles, certName } from './certs.js';

const API = () => (process.env.RPM_CT_API || 'https://api.certspotter.com').replace(/\/+$/, '');
const CHECK_EVERY = 6 * 3600e3;
const PRIVATE_TLD = /\.(lan|local|home|internal|intranet|corp|test|localhost|invalid|example|arpa|localdomain)$/i;
const TWO_LEVEL = /\.(co|com|net|org|gov|ac|edu)\.[a-z]{2}$/i; // co.uk, com.au…
export const CT_DEFAULT = { enabled: true, domains: [], ignore: [] };

let running = null;
const data = () => (store.data.ct ||= { cursors: {}, knownKeys: [], alerts: [], lastCheck: null, lastError: null, nextAlertId: 1 });
export const settings = () => ({ ...CT_DEFAULT, ...(store.settings.ct || {}) });

// Domaine enregistré (exemple.be) à partir d'un nom (*.npm.exemple.be)
function registrable(name) {
  const n = String(name).toLowerCase().replace(/^\*\./, '').replace(/\.$/, '');
  if (!n.includes('.') || PRIVATE_TLD.test(n) || /^[\d.]+$/.test(n) || n.includes(':')) return null;
  const parts = n.split('.');
  return parts.slice(TWO_LEVEL.test(n) ? -3 : -2).join('.');
}
// Domaines surveillés : ceux choisis, sinon ceux des certificats et des hôtes
export function domains() {
  const s = settings();
  if (s.domains.length) return s.domains;
  const names = [...store.data.certificates.flatMap((c) => c.domains || []), ...store.data.proxyHosts.flatMap((h) => h.domains || []), ...store.data.redirectionHosts.flatMap((h) => h.domains || [])];
  return [...new Set(names.map(registrable).filter(Boolean))].sort().slice(0, 20);
}

// Empreinte SHA-256 de la clé publique (SubjectPublicKeyInfo DER), comme « pubkey_sha256 » de Cert Spotter
function spkiOf(pem) {
  try {
    return crypto.createHash('sha256').update(new crypto.X509Certificate(pem).publicKey.export({ type: 'spki', format: 'der' })).digest('hex');
  } catch {
    return null;
  }
}
const firstPem = (text) => /-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/.exec(text)?.[0];
// Clés des certificats de RPM : actuels, et anciens gardés par certbot (archive)
function currentKeys() {
  const keys = new Set();
  for (const c of store.data.certificates) {
    try {
      const k = spkiOf(firstPem(fs.readFileSync(certFiles(c).cert, 'utf8')));
      if (k) keys.add(k);
    } catch { /* absent */ }
    if (c.provider === 'letsencrypt') {
      const dir = path.join(config.letsencryptDir, 'archive', certName(c));
      try {
        for (const f of fs.readdirSync(dir)) if (/^cert\d+\.pem$/.test(f)) {
          const k = spkiOf(fs.readFileSync(path.join(dir, f), 'utf8'));
          if (k) keys.add(k);
        }
      } catch { /* illisible ou absent */ }
    }
  }
  return keys;
}
function learnKeys() {
  const d = data();
  const known = new Set(d.knownKeys);
  for (const k of currentKeys()) known.add(k);
  d.knownKeys = [...known].slice(-1000);
  return known;
}

// Nom ignoré (ex. mail.exemple.be, *.ovh.exemple.be) : certificats d'un autre serveur que vous connaissez
function ignored(names) {
  const list = settings().ignore.map((x) => x.toLowerCase());
  if (!list.length) return false;
  const match = (n) => list.some((p) => (p.startsWith('*.') ? n === p.slice(2) || n.endsWith(p.slice(1)) : n === p));
  return names.length > 0 && names.every((n) => match(n.toLowerCase().replace(/^\*\./, '')) || match(n.toLowerCase()));
}

async function fetchPage(domain, after) {
  const q = new URLSearchParams({ domain, include_subdomains: 'true' });
  q.append('expand', 'dns_names');
  q.append('expand', 'issuer');
  if (after) q.set('after', after);
  const res = await fetch(`${API()}/v1/issuances?${q}`, { headers: { accept: 'application/json', 'user-agent': 'rpm-proxy (surveillance CT)' }, signal: AbortSignal.timeout(30000) });
  if (res.status === 429) throw new Error('Cert Spotter : limite de requêtes atteinte, nouvel essai plus tard');
  if (!res.ok) throw new Error(`Cert Spotter a répondu ${res.status}`);
  const list = await res.json();
  if (!Array.isArray(list)) throw new Error('Réponse inattendue de Cert Spotter');
  return list;
}

export async function check() {
  if (running) return running;
  running = (async () => {
    const d = data();
    const s = settings();
    let added = 0;
    try {
      if (!s.enabled) return status();
      const known = learnKeys();
      for (const domain of domains()) {
        // Curseur : dernier identifiant lu ; « ready » une fois l'historique de référence lu en entier
        const cur = (d.cursors[domain] ||= { after: null, ready: false });
        for (let page = 0; page < 20; page++) {
          const list = await fetchPage(domain, cur.after);
          if (!list.length) {
            cur.ready = true;
            break;
          }
          for (const c of list) {
            cur.after = String(c.id);
            if (!cur.ready) continue; // première lecture : l'historique sert de référence
            if (c.pubkey_sha256 && known.has(c.pubkey_sha256)) continue;
            const names = (c.dns_names || []).map(String).slice(0, 50);
            if (ignored(names)) continue;
            if (d.alerts.some((a) => a.ctId === String(c.id))) continue;
            d.alerts.unshift({ id: d.nextAlertId++, ctId: String(c.id), domain, names, issuer: c.issuer?.friendly_name || c.issuer?.name || '?', notBefore: c.not_before || null, notAfter: c.not_after || null, pubkey: c.pubkey_sha256 || null, seenAt: new Date().toISOString(), ack: false });
            added++;
          }
        }
      }
      d.alerts = d.alerts.slice(0, 200);
      d.lastError = null;
      if (added) store.audit('RPM', 'certificat inconnu détecté (Certificate Transparency)', `${added} certificat${added > 1 ? 's' : ''} émis pour ${[...new Set(d.alerts.slice(0, added).map((a) => a.domain))].join(', ')}`);
    } catch (e) {
      d.lastError = e.name === 'TimeoutError' ? 'Cert Spotter ne répond pas' : e.message === 'fetch failed' ? 'Cert Spotter injoignable (connexion Internet du conteneur ?)' : e.message;
    } finally {
      d.lastCheck = new Date().toISOString();
      store.save();
    }
    return status();
  })();
  // Remis à zéro une fois terminé (même si la vérification s'est faite sans attente)
  running.finally(() => {
    running = null;
  });
  return running;
}

export function status() {
  const d = data();
  return { settings: settings(), domains: domains(), alerts: d.alerts, lastCheck: d.lastCheck, lastError: d.lastError, watching: Object.values(d.cursors).filter((c) => c?.ready).length, knownKeys: d.knownKeys.length };
}
export const unacknowledged = () => (store.data.ct?.alerts || []).filter((a) => !a.ack).length;

export function acknowledge(id, { trust = false } = {}) {
  const d = data();
  const list = id === 'all' ? d.alerts : d.alerts.filter((a) => a.id === Number(id));
  if (!list.length) return null;
  for (const a of list) {
    a.ack = true;
    // « C'est le mien » : cette clé est reconnue pour la suite (autre serveur qui vous appartient)
    if (trust && a.pubkey && !d.knownKeys.includes(a.pubkey)) d.knownKeys.push(a.pubkey);
  }
  store.save();
  return list;
}

// Domaines ou noms ignorés modifiés : les curseurs des domaines retirés sont oubliés
export function onSettingsChanged() {
  const d = data();
  const keep = new Set(domains());
  for (const k of Object.keys(d.cursors)) if (!keep.has(k)) delete d.cursors[k];
}

let timer = null;
export function start() {
  clearInterval(timer);
  setTimeout(() => settings().enabled && check().catch(() => {}), 120e3).unref();
  timer = setInterval(() => settings().enabled && check().catch(() => {}), CHECK_EVERY);
  timer.unref();
}
