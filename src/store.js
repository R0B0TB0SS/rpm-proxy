// Stockage JSON atomique (quelques dizaines d'hôtes : pas besoin d'une vraie base)
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { config } from './config.js';

const DB_FILE = () => path.join(config.dataDir, 'db.json');
const SECRET_FILE = () => path.join(config.dataDir, 'secret.key');

export const defaultSettings = () => ({
  letsencryptEmail: '',
  defaultSite: 'congratulations', // congratulations | 404 | 444 | redirect | custom
  defaultHtml: '', // page personnalisée (defaultSite = custom)
  defaultHtmlStatus: 200, // code HTTP de la page personnalisée
  errorPage: { enabled: false, html: '', codes: [502, 503, 504] }, // page d'erreur globale des hôtes proxy
  defaultRedirect: '',
  localLoginEnabled: true,
  adminSessionHours: 12,
  gravatar: true, // photos de profil Gravatar (empreinte de l'e-mail envoyée à gravatar.com)
  trustedProxies: [], // proxys en amont (Cloudflare, routeur…) qui terminent le HTTPS avant RPM
  // Connexions jamais renvoyées vers HTTPS par « Forcer SSL » (proxy qui joint RPM en HTTP) : src/sslbypass.js
  sslBypass: { presets: [], ranges: [] },
  // Blocage par pays appliqué à tous les hôtes (un hôte peut s'en exclure dans son onglet « Sécurité »)
  geoBlock: { mode: 'off', countries: [], panel: false }, // mode : off | allow | deny
  // Défi anti-robots appliqué à tous les hôtes proxy (un hôte peut s'en exclure ou avoir sa propre règle)
  // Double authentification des comptes locaux : off | admins | all
  mfaRequired: 'admins',
  // Pare-feu applicatif (ModSecurity + OWASP CRS) pour tous les hôtes proxy : off | detect | block
  waf: { mode: 'off', paranoia: 1, threshold: 5 },
  // Limitation de débit appliquée à tous les hôtes proxy (requêtes par seconde et par adresse IP)
  rateLimit: { mode: 'off', rps: 20, burst: 60 },
  challengeGlobal: { mode: 'off', countries: [], difficulty: 'normal', hours: 24, excludePaths: [], allowBots: true },
  geoOverrides: [], // corrections de localisation : [{ cidr, country, note }]
  geoAutoUpdate: true, // base IP → pays mise à jour chaque mois (DB-IP)
  // Mises à jour publiées sur GitHub (ou Forgejo / Gitea : adresse complète) : vérification toutes les 6 h, jeton facultatif
  githubUpdate: { enabled: true, repo: 'R0B0TB0SS/rpm-proxy', token: '' },
  crowdsec: {
    enabled: true,
    mode: 'ban', // ban | simulation (détections enregistrées sans bloquer)
    banMinutes: 240,
    ignoreLan: true, // les adresses locales ne sont jamais bloquées
    whitelist: [], // IP ou plages jamais bloquées
    scenarios: {}, // { cle: false } pour désactiver un scénario
    blockedCountries: [], // obsolète (0.4.1) : déplacé dans settings.geoBlock
    blocklists: {}, // { 'spamhaus-drop': true, … } listes communautaires activées
    customBlocklists: [], // [{ id, name, url, enabled }]
    blocklistRefreshHours: 12,
    // Blocage immédiat par nginx, dès la 1re requête (CrowdSec bannit ensuite l'adresse)
    shield: { sensitive: true, scanners: true, allowPaths: [] },
  },
  oidc: {
    enabled: false,
    issuer: '',
    clientId: '',
    clientSecret: '',
    scopes: 'openid profile email',
    groupsClaim: 'groups',
    buttonLabel: 'Se connecter avec le SSO',
    adminGroups: [],
    adminEmails: [],
    managerGroups: [], // groupes SSO → rôle « Gestionnaire »
    viewerGroups: [], // groupes SSO → rôle « Lecture seule »
    autoCreateAdmins: true,
    trustUnverifiedEmail: false,
    // Vérification des comptes auprès du fournisseur (offline_access requis chez lui) : avant chaque modification
    // et toutes les 15 minutes ; un compte sans groupe d'accès est désactivé (src/ssoverify.js)
    verifyAccounts: false,
    adminOrigins: [],
  },
});

const empty = () => ({
  version: 1,
  nextId: 1,
  settings: defaultSettings(),
  users: [],
  proxyHosts: [],
  redirectionHosts: [],
  deadHosts: [],
  accessLists: [],
  streams: [],
  certificates: [],
  sessions: [],
  audit: [],
  crowdsec: { decisions: [], alerts: [], listHits: [] },
  apiTokens: [],
  accessLinks: [], // liens d'accès temporaires aux hôtes proxy
});

function deepMerge(base, extra) {
  if (!extra || typeof extra !== 'object' || Array.isArray(extra)) return extra ?? base;
  const out = { ...base };
  for (const [k, v] of Object.entries(extra)) {
    out[k] = base && typeof base[k] === 'object' && !Array.isArray(base[k]) && base[k] !== null ? deepMerge(base[k], v) : v;
  }
  return out;
}

class Store {
  data = empty();
  secret = null;

  load() {
    fs.mkdirSync(config.dataDir, { recursive: true });
    // Installation sans root : données privées (750). Ancienne installation root : nginx lit acme/ dans les données
    try {
      fs.chmodSync(config.dataDir, config.helperSocket ? 0o750 : 0o755);
    } catch { /* dossier d'un autre utilisateur */ }
    if (fs.existsSync(DB_FILE())) {
      const raw = JSON.parse(fs.readFileSync(DB_FILE(), 'utf8'));
      this.data = { ...empty(), ...raw, settings: deepMerge(defaultSettings(), raw.settings || {}) };
    } else {
      this.data.numbering = 1; // nouvelle installation : un compteur par type d'élément (voir nextIdFor)
      this.save();
    }
    if (!fs.existsSync(SECRET_FILE())) {
      fs.writeFileSync(SECRET_FILE(), crypto.randomBytes(48).toString('base64'), { mode: 0o600 });
    }
    this.secret = fs.readFileSync(SECRET_FILE(), 'utf8').trim();
    // Migration depuis Gardien : les certificats existants conservent leur nom certbot
    for (const c of this.data.certificates) {
      if (c.provider === 'letsencrypt' && !c.certName && fs.existsSync(path.join(config.letsencryptDir, 'live', `gardien-${c.id}`))) {
        c.certName = `gardien-${c.id}`;
        this.save();
      }
    }
    // Rôles (0.4.0) : les comptes existants restent administrateurs
    for (const u of this.data.users) if (!u.role) u.role = 'admin';
    // Blocage global par pays (0.4.2) : les « pays bloqués partout » de CrowdSec passent dans Paramètres
    const oldGeo = this.data.settings.crowdsec?.blockedCountries || [];
    if (oldGeo.length) {
      if (this.data.settings.geoBlock.mode === 'off') this.data.settings.geoBlock = { mode: 'deny', countries: [...oldGeo], panel: true };
      this.data.settings.crowdsec.blockedCountries = [];
      this.save();
    }
    // Purge des sessions expirées
    const now = Date.now();
    this.data.sessions = this.data.sessions.filter((s) => s.expiresAt > now);
  }

  save() {
    const tmp = `${DB_FILE()}.${process.pid}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(this.data, null, 2), { mode: 0o600 });
    fs.renameSync(tmp, DB_FILE());
  }

  nextId() {
    return this.data.nextId++;
  }

  // Numéro d'un élément visible (hôte, stream, certificat, liste d'accès, compte) : un compteur par type, et jamais le
  // numéro d'un élément supprimé. Une base d'avant la 1.0.3 garde le compteur commun jusqu'à « rpm-proxy renumber ».
  nextIdFor(key) {
    if (!this.data.numbering) return this.nextId();
    const counters = (this.data.nextIds ??= {});
    const id = Math.max(counters[key] || 1, ...(this.data[key] || []).map((x) => x.id + 1));
    counters[key] = id + 1;
    return id;
  }

  // Blocages CrowdSec : compteur à part, sinon chaque client bloqué ferait avancer le numéro du prochain hôte.
  // Il part très haut : aucun doublon avec les anciens blocages, même après un retour à une version précédente.
  nextAlertId() {
    this.data.nextAlertId ??= 1e9;
    return this.data.nextAlertId++;
  }

  get settings() {
    return this.data.settings;
  }

  audit(user, action, detail) {
    const entry = { ts: new Date().toISOString(), user: user || 'système', action, detail };
    this.data.audit.unshift(entry);
    this.data.audit.length = Math.min(this.data.audit.length, 1000);
    // Notifications par webhook (src/notify.js)
    if (this.onAudit) this.onAudit(entry);
  }

  // Copie de sauvegarde avant modification importante
  backup() {
    const dir = path.join(config.dataDir, 'backups');
    fs.mkdirSync(dir, { recursive: true });
    const file = path.join(dir, `db-${new Date().toISOString().replace(/[:.]/g, '-')}.json`);
    fs.writeFileSync(file, JSON.stringify(this.data), { mode: 0o600 });
    const files = fs.readdirSync(dir).filter((f) => f.startsWith('db-')).sort();
    for (const f of files.slice(0, Math.max(0, files.length - 20))) fs.unlinkSync(path.join(dir, f));
  }
}

export const store = new Store();
