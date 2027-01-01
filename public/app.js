// Interface RPM — mise en page calquée sur Nginx Proxy Manager 2.17 (Tabler), pilotée par Alpine.js
const VERSION = '1.0.3a';

const blank = {
  proxy: () => ({ domains: [], forwardScheme: 'http', forwardHost: '', forwardPort: 80, certificateId: '', accessListId: '', sslForced: false, http2: false, hsts: false, hstsSubdomains: false, websockets: false, blockExploits: false, cachingEnabled: false, advancedConfig: '', locations: [], enabled: true, geo: { mode: 'off', countries: [] }, forwardAuth: { enabled: false, provider: 'authentik', url: '', excludePaths: [] } }),
  redirect: () => ({ domains: [], forwardScheme: 'auto', forwardDomain: '', forwardCode: 301, preservePath: true, certificateId: '', sslForced: false, http2: false, hsts: false, hstsSubdomains: false, blockExploits: false, advancedConfig: '', enabled: true, geo: { mode: 'off', countries: [] } }),
  dead: () => ({ domains: [], certificateId: '', sslForced: false, http2: false, hsts: false, hstsSubdomains: false, advancedConfig: '', enabled: true, geo: { mode: 'off', countries: [] } }),
  stream: () => ({ incomingPort: '', forwardHost: '', forwardPort: '', tcp: true, udp: false, certificateId: '', enabled: true }),
  access: () => ({ name: '', satisfyAny: false, passAuth: false, deniedAction: '403', items: [{ username: '', password: '' }], clients: [] }),
};

const OBJECTS = {
  proxy: { route: 'proxy-hosts', label: 'hôte proxy', color: 'lime' },
  redirect: { route: 'redirection-hosts', label: 'hôte de redirection', color: 'yellow' },
  dead: { route: 'dead-hosts', label: 'hôte 404', color: 'red' },
  stream: { route: 'streams', label: 'stream', color: 'blue' },
  cert: { route: 'certificates', label: 'certificat', color: 'pink' },
  user: { route: 'users', label: 'utilisateur', color: 'orange' },
  access: { route: 'access-lists', label: "liste d'accès", color: 'cyan', fem: true },
};

const DOMAIN_RE = /^(\*\.)?([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/;
// Tri des tableaux : clé par défaut (A → Z) et accès aux valeurs de chaque colonne
const SORTS = {
  'proxy-hosts': { def: 'source', keys: {
    source: (h) => h.domains[0], destination: (h) => `${h.forwardScheme}://${h.forwardHost}:${h.forwardPort}`,
    ssl: (h, app) => app.certLabel(h.certificateId), access: (h, app) => app.accessListName(h.accessListId) || '', status: (h) => (h.enabled ? 0 : 1) } },
  'redirection-hosts': { def: 'source', keys: {
    source: (h) => h.domains[0], code: (h) => h.forwardCode, scheme: (h) => h.forwardScheme, destination: (h) => h.forwardDomain,
    ssl: (h, app) => app.certLabel(h.certificateId), status: (h) => (h.enabled ? 0 : 1) } },
  streams: { def: 'port', keys: {
    port: (x) => x.incomingPort, destination: (x) => streamDest(x), protocol: (x) => (x.tcp ? 'tcp' : '') + (x.udp ? 'udp' : ''), ssl: (x, app) => app.streamSslLabel(x), status: (x) => (x.enabled ? 0 : 1) } },
  'dead-hosts': { def: 'source', keys: {
    source: (h) => h.domains[0], ssl: (h, app) => app.certLabel(h.certificateId), status: (h) => (h.enabled ? 0 : 1) } },
  'access-lists': { def: 'name', keys: {
    name: (a) => a.name, items: (a) => a.items.length, clients: (a) => a.clients.length, satisfy: (a) => (a.satisfyAny ? 0 : 1), hosts: (a) => (a.usedBy || []).length } },
  certificates: { def: 'name', keys: {
    name: (c) => c.niceName || c.domains[0] || '', provider: (c, app) => app.providerLabel(c), expires: (c) => c.expiresAt || '9999', status: (c) => c.status } },
  users: { def: 'name', keys: {
    name: (u) => u.name, email: (u) => u.email, login: (u) => (u.sso ? 'a' : 'b') + (u.hasPassword ? 'a' : 'b'), status: (u) => (u.disabled ? 1 : 0) } },
  'audit-log': { def: 'date', dir: 'desc', keys: {
    event: (a) => a.action, detail: (a) => a.detail, date: (a) => a.ts } },
};
const LOCALE = () => window.RPM_LOCALE || 'fr-FR';
const collator = new Intl.Collator(window.RPM_LANG || 'fr', { numeric: true, sensitivity: 'base' });
function compareValues(a, b) {
  if (typeof a === 'number' && typeof b === 'number') return a - b;
  return collator.compare(String(a ?? ''), String(b ?? ''));
}
function readSorts() {
  try {
    return JSON.parse(localStorage.getItem('rpm-sort') || '{}');
  } catch {
    return {};
  }
}

// Destination affichée d'un stream : aucune par défaut quand le routage SNI refuse les autres noms
const streamDest = (s) => (s.sni?.enabled && s.sni.rejectOthers ? window.rpmT('autres refusés') : `${s.forwardHost}:${s.forwardPort}`);
const escapeHtml = (s) => String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const cap = (s) => s[0].toUpperCase() + s.slice(1);

const clone = (x) => JSON.parse(JSON.stringify(x));
const lines = (a) => (Array.isArray(a) ? a.join('\n') : a || '');

function readTheme() {
  try {
    return localStorage.getItem('rpm-theme') || 'dark';
  } catch {
    return 'dark';
  }
}

window.rpmApp = () => ({
  version: VERSION,
  ready: false,
  auth: { authenticated: false },
  route: 'dashboard',
  theme: readTheme(),
  loginForm: { email: '', password: '' },
  loginStep: 'password', // password | code (double authentification)
  loginTicket: '',
  loginCode: '',
  // Configuration de la double authentification (page imposée ou fenêtre du profil)
  mfa: { step: 'intro', qr: '', secret: '', code: '', codes: [], status: null, password: '', busy: false },
  loginError: '',
  busy: false,
  toasts: [],
  dash: {},
  stats: null, // statistiques du trafic (tableau de bord)
  statsRange: '24h',
  statsLoading: false,
  statsError: '',
  statsView: 'chart', // 'chart' | 'table'
  chartW: 640,
  chartHover: null,
  statsFilters: [], // [{ field, op: 'eq'|'ne', value, label }]
  statsMenu: null, // menu « Filtrer / Exclure » ouvert sur une ligne
  filterForm: null, // formulaire « Ajouter un filtre »
  world: null, // contours des pays (public/world.json), chargés une fois
  mapHover: null,
  tokens: [],
  live: null, // visiteurs en direct
  livePaused: true, // en pause par défaut : actualisation manuelle
  liveAt: null,
  liveLoading: false,
  cacheDurations: [[5, '5 minutes'], [15, '15 minutes'], [30, '30 minutes'], [60, '1 heure'], [360, '6 heures'], [1440, '24 heures'], [10080, '7 jours']],
  countries: [], // codes pays connus (pour les sélecteurs)
  csRefreshing: false,
  csNewList: { name: '', url: '' },
  cs: null, // onglet CrowdSec
  csCountry: '',
  // Graphique « Clients bloqués » de l'onglet CrowdSec (CrowdSec et listes communautaires)
  csBlocked: null,
  csBlocked24: null,
  csRange: '24h',
  csChartW: 640,
  csHover: null,
  csClasses: [
    { key: 'crowdsec', label: 'CrowdSec', color: '#dc3c3d' },
    { key: 'blocklist', label: 'Listes communautaires', color: '#ae3ec9' }, // mauve du badge « Liste communautaire »
  ],
  csModal: null,
  csHistoryKind: 'all', // historique : all | detections | lists
  linksModal: null,
  installPrompt: null, // installation de l'application (PWA), proposée par le navigateur
  offline: false,
  caps: { http3: false, version: '' },
  csHistoryOpen: false,
  csActiveCount: 0,
  csDurations: [[60, '1 heure'], [240, '4 heures'], [720, '12 heures'], [1440, '24 heures'], [4320, '3 jours'], [10080, '7 jours'], [43200, '30 jours']],
  proxyHosts: [], redirectionHosts: [], deadHosts: [], streams: [], certificates: [], users: [], audit: [], accessLists: [],
  logSources: [],
  logs: { source: 'rpm', q: '', lines: 300, day: '', days: [], today: '', auto: false, data: null, timer: null, seq: 0, busy: false },
  hostLogs: null,
  diag: null,
  sorts: readSorts(),
  loaded: {}, // pages dont les données ont déjà été chargées une fois (évite le clignotement)
  settings: null, dnsProviders: {},
  // Ordre et libellés selon les recommandations actuelles (Let's Encrypt, décembre 2026)
  keyTypes: { 'ecdsa-384': 'ECDSA P-384 (recommandé)', 'rsa-3072': 'RSA 3072 (si un client exige RSA)', 'rsa-4096': 'RSA 4096', 'ecdsa-256': 'ECDSA P-256 (déconseillé)', 'rsa-2048': 'RSA 2048 (déconseillé)' },
  modal: null,
  confirmBox: null,
  lockdownModal: null,
  palette: null, // recherche rapide (Ctrl+K ou /)
  ctState: null,
  notifyState: null,
  hookForm: null,
  ctBusy: false,
  ctEdit: false,
  ctForm: { enabled: true, domains: '', ignore: '' },
  upd: null,
  updStaged: null,
  updBusy: false,
  gh: null, // mises à jour publiées (GitHub, Forgejo, Gitea)
  defaultPreview: false,
  errPreview: false,
  globalErrorPageOn: false,
  lang: window.RPM_LANG || 'fr',
  selectedHosts: [],
  tagFilter: '',
  bulk: { action: 'enable', value: '' },
  customStatuses: [[200, '200 — OK'], [400, '400 — Requête invalide'], [401, '401 — Non autorisé'], [403, '403 — Interdit'], [404, '404 — Introuvable'], [410, '410 — Supprimé'], [429, '429 — Trop de requêtes'], [444, '444 — Fermer sans répondre'], [451, '451 — Indisponible pour raisons légales'], [500, '500 — Erreur du serveur'], [502, '502 — Mauvaise passerelle'], [503, '503 — Service indisponible']],
  ghForm: { repo: '', token: '', enabled: true },
  ghBusy: '',
  ghEdit: false,
  updDrag: false,
  updWatching: false,
  updTarget: null,
  search: '',
  ssoTest: null,
  certLog: null,
  nginxPreview: null,
  settingsTab: 'default-site',
  geoGlobal: null,
  challengeGlobal: null,
  csGlobal: null, // état général de CrowdSec, pour l'onglet CrowdSec d'un hôte
  rateGlobal: null,
  wafInfo: null,
  wafShown: 25,
  wafGlobalInfo: null,
  geoStatus: null,
  geoTest: { ip: '', result: null, error: '' },
  domainInput: '',
  domainFocus: false,

  async init() {
    this.applyTheme();
    this.setupPwa();
    window.addEventListener('hashchange', () => this.onRoute());
    // Recherche rapide : Ctrl+K (⌘K) partout, « / » hors d'un champ de saisie
    window.addEventListener('keydown', (e) => {
      if (!this.auth.authenticated || this.auth.mfaSetupRequired) return;
      const t = e.target;
      const typing = t && (/^(INPUT|TEXTAREA|SELECT)$/.test(t.tagName) || t.isContentEditable);
      if ((e.ctrlKey || e.metaKey) && !e.altKey && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        if (this.palette) this.palette = null;
        else this.openPalette();
      } else if (e.key === '/' && !typing && !e.ctrlKey && !e.metaKey && !this.palette && !this.modal) {
        e.preventDefault();
        this.openPalette();
      }
    });
    await this.refreshAuth();
    this.ready = true;
    this.onRoute();

    setInterval(() => {
      if (this.auth.authenticated && this.route === 'certificates' && this.certificates.some((c) => c.status === 'pending')) this.load('certificates');
    }, 4000);
    // Mode urgence (déclenché automatiquement) et alertes de certificats : état rafraîchi toutes les 30 s
    setInterval(async () => {
      if (!this.auth.authenticated || document.hidden) return;
      try {
        const a = await (await fetch('/api/auth/status')).json();
        if (a.authenticated) this.auth = { ...this.auth, lockdown: a.lockdown, ctAlerts: a.ctAlerts };
      } catch { /* hors ligne */ }
    }, 30000);
  },

  // ------------------------------ Thème ------------------------------
  applyTheme() {
    document.documentElement.setAttribute('data-bs-theme', this.theme);
  },
  toggleTheme() {
    this.theme = this.theme === 'dark' ? 'light' : 'dark';
    try {
      localStorage.setItem('rpm-theme', this.theme);
    } catch { /* stockage indisponible */ }
    this.applyTheme();
  },

  // ------------------------------ Navigation ------------------------------
  async refreshAuth() {
    this.auth = await (await fetch('/api/auth/status')).json();
    // Fonctions du nginx installé (HTTP/3…)
    if (this.auth.authenticated) this.api('GET', '/api/caps').then((c) => (this.caps = c)).catch(() => {});
    // Nouvelle version publiée : signalée aux administrateurs
    if (this.auth.authenticated && this.auth.user?.role === 'admin') this.loadGh();
    // Lecture seule : les commandes de modification (classe « w ») sont masquées
    document.body.classList.toggle('ro', this.auth.user?.role === 'viewer');
  },
  onRoute() {
    const h = location.hash.replace(/^#\/?/, '');
    const [r, q] = h.split('?');
    if (r === 'login' && q) this.loginError = new URLSearchParams(q).get('error') || '';
    if (!this.auth.authenticated) {
      this.route = 'login';
      return;
    }
    // Compte qui doit d'abord activer la double authentification : seule cette page est accessible
    if (this.auth.mfaSetupRequired) {
      this.route = 'mfa-setup';
      return;
    }
    this.route = r && r !== 'login' ? r : 'dashboard';
    // Pages réservées aux administrateurs
    if (['users', 'settings'].includes(this.route) && !this.isAdmin()) {
      this.route = 'dashboard';
      history.replaceState(null, '', '#/');
    }
    this.search = '';
    this.selectedHosts = [];
    if (this.route !== 'logs' && this.logs.timer) {
      clearInterval(this.logs.timer);
      this.logs.timer = null;
      this.logs.auto = false;
    }
    this.load(this.route);
    window.scrollTo(0, 0);
  },
  go(r) {
    location.hash = '#/' + r;
  },
  isHostsRoute() {
    return ['proxy-hosts', 'redirection-hosts', 'streams', 'dead-hosts'].includes(this.route);
  },

  async api(method, url, body) {
    const res = await fetch(url, {
      method,
      headers: body !== undefined ? { 'Content-Type': 'application/json' } : {},
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
    if (res.status === 401 && !url.startsWith('/api/auth/')) {
      await this.refreshAuth();
      this.route = 'login';
      throw new Error('Session expirée');
    }
    const type = res.headers.get('content-type') || '';
    const data = type.includes('json') ? await res.json() : await res.text();
    if (!res.ok) throw new Error(data?.error || data || `Erreur ${res.status}`);
    return data;
  },

  // Notifications : disparaissent seules après 5 s (comparaison par identifiant : Alpine
  // enveloppe les objets dans des proxys, une comparaison d'objets ne fonctionnerait pas)
  toast(msg, err = false) {
    const id = `${Date.now()}-${Math.random()}`;
    this.toasts.push({ id, msg, err });
    setTimeout(() => this.dismissToast(id), 5000);
  },
  dismissToast(id) {
    this.toasts = this.toasts.filter((x) => x.id !== id);
  },
  gravatar(hash) {
    return `https://gravatar.com/avatar/${hash}?s=80&d=404`;
  },

  async load(r) {
    try {
      await this.fetchRoute(r);
    } finally {
      this.loaded[r] = true;
    }
    // Recherche rapide : élément à ouvrir une fois sa page chargée
    if (this._afterLoad?.route === r && this.route === r) {
      const fn = this._afterLoad.fn;
      this._afterLoad = null;
      fn();
    }
    this.startCsTimer();
    if (r !== 'crowdsec') this.refreshCsCount();
  },
  // Badge de l'onglet CrowdSec (nombre de clients bloqués), actualisé au plus toutes les 30 s
  async refreshCsCount() {
    if (!this.auth.authenticated || Date.now() - (this._csCountAt || 0) < 30e3) return;
    this._csCountAt = Date.now();
    try {
      this.csActiveCount = (await this.api('GET', '/api/crowdsec')).stats.active;
    } catch { /* sans importance */ }
  },
  // Onglet CrowdSec ouvert : actualisation automatique toutes les 15 s (sauf fenêtre ouverte)
  startCsTimer() {
    if (this._csTimer) return;
    this._csTimer = setInterval(() => {
      if (this.route === 'crowdsec' && !this.csModal && !this.confirmBox && document.visibilityState === 'visible') this.fetchRoute('crowdsec');
    }, 15000);
  },

  async fetchRoute(r) {
    try {
      const need = (...xs) => xs.includes(r);
      if (need('dashboard')) {
        this.dash = await this.api('GET', '/api/dashboard');
        this.loadStats();
      }
      if (need('proxy-hosts', 'redirection-hosts', 'dead-hosts', 'streams', 'certificates', 'settings')) this.certificates = await this.api('GET', '/api/certificates');
      if (need('certificates')) this.api('GET', '/api/ct').then((c) => (this.ctState = c)).catch(() => {});
      if (need('proxy-hosts', 'access-lists')) this.proxyHosts = await this.api('GET', '/api/proxy-hosts');
      if (need('proxy-hosts', 'access-lists')) this.accessLists = await this.api('GET', '/api/access-lists');
      if (need('crowdsec')) {
        this.cs = await this.api('GET', '/api/crowdsec');
        this.csActiveCount = this.cs.stats.active;
        this.loadCsBlocked();
        if (!this.world) this.loadWorld();
      }
      if (need('logs')) {
        this.logSources = await this.api('GET', '/api/logs/sources');
        if (!this.logSources.some((x) => x.id === this.logs.source)) this.logs.source = 'rpm';
        await this.loadLog();
      }
      if (need('redirection-hosts')) this.redirectionHosts = await this.api('GET', '/api/redirection-hosts');
      if (need('dead-hosts')) this.deadHosts = await this.api('GET', '/api/dead-hosts');
      if (need('streams')) this.streams = await this.api('GET', '/api/streams');
      if (need('users')) this.users = await this.api('GET', '/api/users');
      if (need('audit-log')) this.audit = await this.api('GET', '/api/audit');
      if (need('tokens')) this.tokens = await this.api('GET', '/api/tokens');
      if (need('settings')) {
        const st = await this.api('GET', '/api/settings');
        const cg = st.challengeGlobal || {};
        st.challengeGlobal = { ...cg, countries: [...(cg.countries || [])], excludePathsText: (cg.excludePaths || []).join('\n') };
        this.settings = { ...st, trustedProxiesText: lines(st.trustedProxies), sslBypassText: lines(st.sslBypass?.ranges), sslBypassPresetsSel: [...(st.sslBypass?.presets || [])], geoOverrides: (st.geoOverrides || []).map((o) => ({ ...o, _k: Math.random() })) };
        if (this.settingsTab === 'network') this.loadDiagnostic();
        if (this.settingsTab === 'geodata') this.openGeoData();
        if (this.settingsTab === 'waf') this.loadWaf();
      }
      if (need('certificates', 'proxy-hosts', 'redirection-hosts', 'dead-hosts', 'streams') && !Object.keys(this.dnsProviders).length) this.dnsProviders = await this.api('GET', '/api/dns-providers');
    } catch (e) {
      if (e.message !== 'Session expirée') this.toast(e.message, true);
    }
  },

  // ------------------------------ Connexion ------------------------------
  async login() {
    this.loginError = '';
    this.busy = true;
    try {
      if (this.loginStep === 'code') {
        const r = await this.api('POST', '/api/auth/login/2fa', { ticket: this.loginTicket, code: this.loginCode });
        this.loginStep = 'password';
        this.loginCode = '';
        if (r.recoveryLeft !== undefined && r.recoveryLeft <= 2) setTimeout(() => this.toast(`Il vous reste ${r.recoveryLeft} code(s) de secours : régénérez-les dans « Double authentification ».`, true), 800);
      } else {
        const r = await this.api('POST', '/api/auth/login', this.loginForm);
        if (r.mfaRequired) {
          this.loginTicket = r.ticket;
          this.loginStep = 'code';
          this.loginForm.password = '';
          setTimeout(() => document.querySelector('#login-code')?.focus(), 50);
          return;
        }
      }
      await this.refreshAuth();
      this.loginForm.password = '';
      this.go('dashboard');
      this.onRoute();
    } catch (e) {
      this.loginError = e.message;
      if (/reconnectez-vous/.test(e.message)) {
        this.loginStep = 'password';
        this.loginCode = '';
      }
    } finally {
      this.busy = false;
    }
  },
  cancelLoginCode() {
    this.loginStep = 'password';
    this.loginCode = '';
    this.loginError = '';
  },
  // ---- Double authentification
  async mfaStart() {
    this.mfa = { ...this.mfa, step: 'scan', code: '', codes: [], busy: true };
    try {
      const r = await this.api('POST', '/api/me/2fa/setup');
      this.mfa.qr = r.qr;
      this.mfa.secret = r.secret;
      setTimeout(() => document.querySelector('#mfa-code')?.focus(), 80);
    } catch (e) {
      this.toast(e.message, true);
      this.mfa.step = 'intro';
    } finally {
      this.mfa.busy = false;
    }
  },
  async mfaEnable() {
    this.mfa.busy = true;
    try {
      const r = await this.api('POST', '/api/me/2fa/enable', { code: this.mfa.code });
      this.mfa.codes = r.recoveryCodes;
      this.mfa.step = 'codes';
      this.mfa.qr = '';
      this.mfa.secret = '';
    } catch (e) {
      this.toast(e.message, true);
    } finally {
      this.mfa.busy = false;
    }
  },
  async mfaFinish() {
    this.mfa = { step: 'intro', qr: '', secret: '', code: '', codes: [], status: null, password: '', busy: false };
    if (this.modal?.kind === 'mfa') this.modal = null;
    await this.refreshAuth();
    this.onRoute();
    this.toast('Double authentification activée');
  },
  async openMfa() {
    this.mfa = { step: 'intro', qr: '', secret: '', code: '', codes: [], status: null, password: '', busy: false };
    this.modal = { kind: 'mfa', title: 'Double authentification', data: {}, error: '' };
    try {
      this.mfa.status = await this.api('GET', '/api/me/2fa');
    } catch (e) {
      this.toast(e.message, true);
    }
  },
  async mfaRegenerate() {
    this.mfa.busy = true;
    try {
      const r = await this.api('POST', '/api/me/2fa/recovery', { code: this.mfa.code });
      this.mfa.codes = r.recoveryCodes;
      this.mfa.step = 'codes';
      this.mfa.code = '';
    } catch (e) {
      this.toast(e.message, true);
    } finally {
      this.mfa.busy = false;
    }
  },
  async mfaDisable() {
    this.mfa.busy = true;
    try {
      await this.api('POST', '/api/me/2fa/disable', { code: this.mfa.code, password: this.mfa.password });
      this.modal = null;
      await this.refreshAuth();
      this.toast('Double authentification désactivée');
    } catch (e) {
      this.toast(e.message, true);
    } finally {
      this.mfa.busy = false;
    }
  },
  mfaCodesText() {
    return `Codes de secours RPM — ${this.auth.user?.email}\nChaque code ne fonctionne qu'une fois.\n\n${this.mfa.codes.join('\n')}\n`;
  },
  mfaDownload() {
    const a = document.createElement('a');
    a.href = URL.createObjectURL(new Blob([this.mfaCodesText()], { type: 'text/plain' }));
    a.download = 'rpm-codes-de-secours.txt';
    a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 1000);
  },
  async resetUserMfa(u) {
    if (!confirm(`Réinitialiser la double authentification de ${u.email} ? Ses sessions seront fermées${u.mfaRequired ? ' et il devra la reconfigurer à sa prochaine connexion' : ''}.`)) return;
    try {
      await this.api('POST', `/api/users/${u.id}/2fa/reset`);
      this.load('users');
      this.toast('Double authentification réinitialisée');
    } catch (e) {
      this.toast(e.message, true);
    }
  },
  async saveSecurity() {
    try {
      const r = await this.api('PUT', '/api/settings/security', { mfaRequired: this.settings.mfaRequired });
      this.settings = { ...this.settings, mfaRequired: r.mfaRequired };
      await this.refreshAuth();
      this.onRoute();
      this.toast('Sécurité des comptes enregistrée');
    } catch (e) {
      this.toast(e.message, true);
    }
  },
  async logout() {
    await this.api('POST', '/api/auth/logout');
    await this.refreshAuth();
    this.go('login');
  },

  // ------------------------------ Formatage ------------------------------
  initials(name) {
    const p = String(name || '?').trim().split(/[\s@._-]+/).filter(Boolean);
    return ((p[0]?.[0] || '?') + (p[1]?.[0] || '')).toUpperCase();
  },
  avatarColor(name) {
    const colors = ['blue', 'azure', 'indigo', 'purple', 'pink', 'red', 'orange', 'yellow', 'lime', 'green', 'teal', 'cyan'];
    let h = 0;
    for (const c of String(name || '')) h = (h * 31 + c.charCodeAt(0)) >>> 0;
    return `bg-${colors[h % colors.length]}-lt`;
  },
  // Clic sur la liste d'accès d'un hôte : ouvre directement sa fenêtre d'édition
  openAccessList(id) {
    const a = this.accessLists.find((x) => x.id === id);
    if (a) this.open('access', a);
  },
  hostsShown() {
    return this.sortedList('proxy-hosts', this.filtered(this.proxyHosts)).filter((h) => !this.tagFilter || (h.tags || []).includes(this.tagFilter));
  },
  async runBulk() {
    const ids = [...this.selectedHosts];
    const { action, value } = this.bulk;
    if ((action === 'add-tag' || action === 'remove-tag') && !String(value).trim()) return this.toast('Indiquez le tag', true);
    const go = async () => {
      this.busy = true;
      try {
        const r = await this.api('POST', '/api/proxy-hosts/bulk', { ids, action, value: action === 'access-list' ? (value === '' ? null : Number(value)) : String(value).trim() });
        this.toast(`${r.count} hôte${r.count > 1 ? 's' : ''} modifié${r.count > 1 ? 's' : ''}`);
        this.selectedHosts = [];
        this.bulk = { action: 'enable', value: '' };
      } catch (e) {
        this.toast(e.message, true);
      }
      this.busy = false;
      await this.load('proxy-hosts');
    };
    if (action === 'delete') {
      this.confirmBox = { title: `Supprimer ${ids.length} hôte${ids.length > 1 ? 's' : ''}`, message: 'Leur configuration et leurs liens d\'accès sont supprimés.', detail: this.proxyHosts.filter((h) => ids.includes(h.id)).map((h) => h.domains[0]).join(', '), yes: 'Supprimer', action: go };
    } else await go();
  },
  // ------------------------------ Mode urgence ------------------------------
  async openLockdown() {
    try {
      const r = await this.api('GET', '/api/lockdown');
      const st = await this.api('GET', '/api/settings').catch(() => null);
      const hosts = await this.api('GET', '/api/lockdown/hosts').catch(() => null);
      this.lockdownModal = { state: r, minutes: 60, surge: { ...r.surge.settings }, measure: r.surge, hosts: hosts && { ...hosts, settings: { ...hosts.settings } }, local: !st || this.isLocalIp(st.client?.ip, st.client?.country) };
    } catch (e) {
      this.toast(e.message, true);
    }
  },
  isLocalIp(ip, country) {
    return country === 'LAN' || /^(127\.|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|::1$|f[cd])/.test(String(ip || ''));
  },
  async setLockdown(active) {
    const go = async () => {
      try {
        const r = await this.api('POST', '/api/lockdown', { active, minutes: this.lockdownModal?.minutes ?? 60 });
        if (this.lockdownModal) this.lockdownModal = { ...this.lockdownModal, state: r, measure: r.surge };
        this.toast(active ? 'Mode urgence activé' : 'Mode urgence désactivé');
        await this.refreshAuth();
      } catch (e) {
        this.toast(e.message, true);
      }
    };
    if (active) {
      this.confirmBox = { title: 'Activer le mode urgence', message: 'Tout ce qui vient de l\'extérieur sera refusé, sur tous les hôtes et le panel.', detail: this.lockdownModal && !this.lockdownModal.local ? 'Vous n\'êtes pas sur le réseau local : vous perdrez l\'accès au panel.' : '', yes: 'Activer', action: go };
    } else await go();
  },
  async saveSurge() {
    try {
      const r = await this.api('PUT', '/api/lockdown/settings', this.lockdownModal.surge);
      const hosts = this.lockdownModal.hosts ? await this.api('PUT', '/api/lockdown/hosts', this.lockdownModal.hosts.settings) : null;
      this.lockdownModal = { ...this.lockdownModal, state: r, measure: r.surge, surge: { ...r.surge.settings }, hosts: hosts && { ...hosts, settings: { ...hosts.settings } } };
      this.toast('Réglages enregistrés');
    } catch (e) {
      this.toast(e.message, true);
    }
  },
  // ------------------------------ Recherche rapide ------------------------------
  async openPalette() {
    this.palette = { q: '', sel: 0, loading: true, index: [] };
    this.$nextTick(() => document.getElementById('palette-input')?.focus());
    const get = (u) => this.api('GET', u).catch(() => []);
    const [proxy, redirect, dead, streams, certs, access] = await Promise.all(['/api/proxy-hosts', '/api/redirection-hosts', '/api/dead-hosts', '/api/streams', '/api/certificates', '/api/access-lists'].map(get));
    if (!this.palette) return;
    const idx = [];
    const add = (o) => idx.push({ ...o, hay: o.terms.filter(Boolean).join(' ').toLowerCase() });
    for (const h of proxy) add({ kind: 'proxy', route: 'proxy-hosts', id: h.id, icon: 'ti-bolt', type: 'Hôte proxy', title: h.domains.join(', '), sub: `→ ${h.forwardScheme}://${h.forwardHost}:${h.forwardPort}${(h.tags || []).length ? ` · ${h.tags.join(', ')}` : ''}`, off: !h.enabled, terms: [...h.domains, h.forwardHost, `${h.forwardHost}:${h.forwardPort}`, ...(h.tags || []), ...(h.locations || []).map((l) => l.forwardHost)] });
    for (const h of redirect) add({ kind: 'redirect', route: 'redirection-hosts', id: h.id, icon: 'ti-arrows-cross', type: 'Redirection', title: h.domains.join(', '), sub: `→ ${h.forwardDomain}`, off: !h.enabled, terms: [...h.domains, h.forwardDomain] });
    for (const h of dead) add({ kind: 'dead', route: 'dead-hosts', id: h.id, icon: 'ti-bolt-off', type: 'Hôte 404', title: h.domains.join(', '), sub: '404', off: !h.enabled, terms: h.domains });
    for (const x of streams) add({ kind: 'stream', route: 'streams', id: x.id, icon: 'ti-disc', type: 'Stream', title: `Port ${x.incomingPort}`, sub: `→ ${streamDest(x)}${x.sni?.enabled ? ` · SNI : ${x.sni.routes.flatMap((r) => r.domains).join(', ')}` : ''}`, off: !x.enabled, terms: [String(x.incomingPort), `port ${x.incomingPort}`, x.forwardHost, `${x.forwardHost}:${x.forwardPort}`, ...(x.sni?.routes || []).flatMap((r) => [...r.domains, r.forwardHost])] });
    for (const c of certs) add({ kind: 'cert', route: 'certificates', id: c.id, icon: 'ti-shield', type: 'Certificat', title: c.niceName || c.domains.join(', '), sub: `${c.domains.join(', ')} · expire le ${this.fmtDate(c.expiresAt)}`, terms: [c.niceName, ...c.domains], search: c.domains[0] || c.niceName });
    for (const a of access) add({ kind: 'access', route: 'access-lists', id: a.id, icon: 'ti-lock', type: "Liste d'accès", title: a.name, sub: `${(a.clients || []).length} règle(s) IP`, terms: [a.name, ...(a.clients || []).map((c) => c.address)] });
    // Pages du panel
    const pages = [['dashboard', 'Tableau de bord', 'ti-home'], ['crowdsec', 'CrowdSec', 'ti-shield-bolt'], ['audit-log', "Journaux d'audit", 'ti-book'], ['logs', 'Journaux', 'ti-file-text'], ...(this.isAdmin() ? [['users', 'Utilisateurs', 'ti-user'], ['settings', 'Paramètres', 'ti-settings']] : [])];
    for (const [route, title, icon] of pages) add({ kind: 'page', route, icon, type: 'Page', title, sub: '', terms: [title, route] });
    this.palette.index = idx;
    this.palette.loading = false;
  },
  paletteResults() {
    const p = this.palette;
    if (!p) return [];
    const q = p.q.trim().toLowerCase();
    if (!q) return p.index.filter((x) => x.kind !== 'page').slice(0, 8);
    const words = q.split(/\s+/);
    return p.index
      .filter((x) => words.every((w) => x.hay.includes(w)))
      .map((x) => ({ x, score: (x.title.toLowerCase().startsWith(q) ? 0 : x.hay.split(' ').some((t) => t.startsWith(q)) ? 1 : 2) + (x.kind === 'page' ? 0.5 : 0) + (x.off ? 0.1 : 0) }))
      .sort((a, b) => a.score - b.score || a.x.title.localeCompare(b.x.title))
      .slice(0, 20)
      .map((r) => r.x);
  },
  paletteKey(e) {
    const n = this.paletteResults().length;
    if (e.key === 'ArrowDown') {
      e.preventDefault();
      this.palette.sel = n ? (this.palette.sel + 1) % n : 0;
    } else if (e.key === 'ArrowUp') {
      e.preventDefault();
      this.palette.sel = n ? (this.palette.sel - 1 + n) % n : 0;
    } else if (e.key === 'Enter') {
      e.preventDefault();
      const r = this.paletteResults()[this.palette.sel];
      if (r) this.paletteGo(r);
    } else if (e.key === 'Escape') {
      e.preventDefault();
      this.palette = null;
    }
  },
  // Ouvre la page de l'élément, puis sa fiche (droit d'écriture) ou la liste filtrée sur lui
  paletteGo(r) {
    const term = r.search || r.title.split(',')[0];
    this.palette = null;
    const then = () => {
      if (r.kind === 'page') return;
      const lists = { proxy: this.proxyHosts, redirect: this.redirectionHosts, dead: this.deadHosts, stream: this.streams, access: this.accessLists };
      const item = lists[r.kind]?.find((x) => x.id === r.id);
      if (item && this.canWrite()) this.open(r.kind, item);
      else this.search = r.kind === 'stream' ? String(item?.incomingPort ?? '') : term;
    };
    if (this.route === r.route && this.loaded[r.route]) then();
    else {
      this._afterLoad = { route: r.route, fn: then };
      location.hash = `#/${r.route}`;
    }
  },
  async liftHostLimit(l) {
    try {
      const hosts = await this.api('DELETE', `/api/lockdown/hosts/${l.hostId}`);
      this.lockdownModal.hosts = { ...hosts, settings: this.lockdownModal.hosts.settings };
      this.toast(`Limitation levée : ${l.name}`);
      if (this.route === 'proxy-hosts') await this.load('proxy-hosts');
    } catch (e) {
      this.toast(e.message, true);
    }
  },
  // ------------------------------ Certificate Transparency ------------------------------
  async ctCheck() {
    this.ctBusy = true;
    try {
      this.ctState = await this.api('POST', '/api/ct/check');
      if (this.ctState.lastError) this.toast(this.ctState.lastError, true);
      this.auth = { ...this.auth, ctAlerts: this.ctState.alerts.filter((a) => !a.ack).length };
    } catch (e) {
      this.toast(e.message, true);
    }
    this.ctBusy = false;
  },
  async ctSave() {
    this.ctBusy = true;
    try {
      this.ctState = await this.api('PUT', '/api/ct/settings', this.ctForm);
      this.ctEdit = false;
      this.toast(this.ctState.lastError ? `Enregistré, mais : ${this.ctState.lastError}` : 'Surveillance enregistrée', !!this.ctState.lastError);
    } catch (e) {
      this.toast(e.message, true);
    }
    this.ctBusy = false;
  },
  async ctAck(a, trust) {
    try {
      this.ctState = await this.api('POST', `/api/ct/alerts/${a.id}/ack`, { trust });
      this.auth = { ...this.auth, ctAlerts: this.ctState.alerts.filter((x) => !x.ack).length };
    } catch (e) {
      this.toast(e.message, true);
    }
  },
  // ------------------------------ Notifications ------------------------------
  async openNotifyTab() {
    this.settingsTab = 'notify';
    this.hookForm = null;
    try {
      this.notifyState = await this.api('GET', '/api/notify');
    } catch (e) {
      this.toast(e.message, true);
    }
  },
  editHook(w) {
    this.hookForm = w
      ? { id: w.id, name: w.name, format: w.format, url: '', maskedUrl: w.url, secret: '', hasSecret: w.hasSecret, events: [...w.events], enabled: w.enabled }
      : { name: '', format: 'json', url: '', secret: '', hasSecret: false, events: this.notifyState.events.filter((e) => e.def).map((e) => e.key), enabled: true };
  },
  hookPlaceholder(f) {
    return { json: 'http://192.168.130.20:8123/api/webhook/rpm', discord: 'https://discord.com/api/webhooks/…', ntfy: 'https://ntfy.sh/mon-sujet', gotify: 'https://gotify.exemple.be/message?token=…', slack: 'https://hooks.slack.com/services/…' }[f];
  },
  hookHelp(f) {
    return {
      json: 'POST JSON : event, title, message, severity, time. Home Assistant : automatisation déclenchée par un webhook.',
      discord: 'Salon Discord → Paramètres → Intégrations → Webhooks → copier l\'URL.',
      ntfy: 'Adresse du sujet ntfy (ntfy.sh ou votre serveur). Priorité selon la gravité.',
      gotify: 'Adresse /message de votre serveur Gotify avec le jeton de l\'application (?token=…).',
      slack: 'Webhook entrant Slack, Mattermost ou Rocket.Chat.',
    }[f];
  },
  async saveHook() {
    const f = this.hookForm;
    const body = { name: f.name, format: f.format, events: f.events, enabled: f.enabled };
    if (f.url) body.url = f.url;
    if (f.secret) body.secret = f.secret;
    this.busy = true;
    try {
      await this.api(f.id ? 'PUT' : 'POST', f.id ? `/api/notify/webhooks/${f.id}` : '/api/notify/webhooks', body);
      this.hookForm = null;
      this.notifyState = await this.api('GET', '/api/notify');
      this.toast('Webhook enregistré');
    } catch (e) {
      this.toast(e.message, true);
    }
    this.busy = false;
  },
  async testHookForm() {
    const f = this.hookForm;
    const body = { id: f.id, name: f.name, format: f.format };
    if (f.url) body.url = f.url;
    if (f.secret) body.secret = f.secret;
    this.busy = true;
    try {
      const r = await this.api('POST', '/api/notify/test', body);
      this.toast(r.ok ? 'Notification d\'essai envoyée' : `Échec : ${r.error}`, !r.ok);
    } catch (e) {
      this.toast(e.message, true);
    }
    this.busy = false;
  },
  async testHook(w) {
    this.busy = true;
    try {
      const r = await this.api('POST', `/api/notify/webhooks/${w.id}/test`);
      this.toast(r.ok ? 'Notification d\'essai envoyée' : `Échec : ${r.error}`, !r.ok);
      this.notifyState = await this.api('GET', '/api/notify');
    } catch (e) {
      this.toast(e.message, true);
    }
    this.busy = false;
  },
  deleteHook(w) {
    this.confirmBox = {
      title: 'Supprimer ce webhook',
      message: 'Plus aucune notification ne sera envoyée à cette adresse.',
      detail: w.name,
      yes: 'Supprimer',
      action: async () => {
        try {
          await this.api('DELETE', `/api/notify/webhooks/${w.id}`);
          this.notifyState = await this.api('GET', '/api/notify');
        } catch (e) {
          this.toast(e.message, true);
        }
      },
    };
  },
  allTags() {
    return [...new Set(this.proxyHosts.flatMap((h) => h.tags || []))].sort((a, b) => a.localeCompare(b));
  },
  accessListName(id) {
    return this.accessLists.find((a) => a.id === id)?.name || null;
  },
  fmtSize(n) {
    if (n === null || n === undefined) return '';
    const [o, k, m] = window.RPM_LANG === 'en' ? ['B', 'KB', 'MB'] : ['o', 'Ko', 'Mo'];
    return n < 1024 ? `${n} ${o}` : n < 1048576 ? `${(n / 1024).toFixed(1)} ${k}` : `${(n / 1048576).toFixed(1)} ${m}`;
  },
  cert(id) {
    return this.certificates.find((x) => x.id === id);
  },
  certLabel(id) {
    const c = this.cert(id);
    if (!c) return 'HTTP uniquement';
    return c.provider === 'letsencrypt' ? "Let's Encrypt" : c.niceName || 'Certificat personnalisé';
  },
  streamDest,
  streamSslLabel(s) {
    return s.tcp && this.cert(s.certificateId) ? this.certLabel(s.certificateId) : 'Aucun';
  },
  certClass(id) {
    const d = this.daysLeft(this.cert(id)?.expiresAt);
    if (d === null) return '';
    return d < 0 ? 'text-danger' : d <= 30 ? 'text-warning' : '';
  },
  // ------------------------------- Rôles ------------------------------------
  isAdmin() {
    return (this.auth.user?.role || 'admin') === 'admin';
  },
  canWrite() {
    return (this.auth.user?.role || 'admin') !== 'viewer';
  },
  roleNames() {
    return this.auth.roles || { admin: 'Administrateur', manager: 'Gestionnaire', viewer: 'Lecture seule' };
  },
  // État de la vérification SSO d'un compte (Paramètres → SSO → vérifier les comptes)
  ssoCheckLabel(c) {
    if (!c.verified) return c.state === 'denied' ? 'SSO : refusé, reconnexion requise' : 'SSO : reconnexion requise';
    if (c.error && c.state !== 'ok') return 'SSO : fournisseur injoignable';
    return c.at ? `SSO vérifié ${this.fmtAgo(c.at)}` : 'SSO : pas encore vérifié';
  },
  roleLabel(r) {
    return this.roleNames()[r || 'admin'] || r;
  },
  roleHelp(r) {
    return {
      admin: 'Accès complet, y compris les comptes, les paramètres et le SSO.',
      manager: 'Gère hôtes, streams, certificats, listes d\'accès et blocages CrowdSec. Pas d\'accès aux comptes ni aux paramètres.',
      viewer: 'Consulte tout (tableau de bord, hôtes, journaux…) sans rien pouvoir modifier.',
    }[r] || '';
  },
  // ------------------------------ Jetons d'API -------------------------------
  revokeToken(t) {
    this.confirmBox = {
      title: 'Révoquer ce jeton',
      message: 'Les scripts qui l\'utilisent ne pourront plus accéder à l\'API.',
      detail: t.name,
      yes: 'Révoquer',
      action: async () => {
        try {
          await this.api('DELETE', `/api/tokens/${t.id}`);
          this.toast('Jeton révoqué');
        } catch (e) {
          this.toast(e.message, true);
        }
        await this.load('tokens');
      },
    };
  },
  regenerateToken(t) {
    this.confirmBox = {
      title: 'Régénérer ce jeton',
      message: 'Un nouveau secret est créé et l\'ancien cesse de fonctionner immédiatement. Nom, droits, adresses et échéance sont conservés.',
      detail: t.name,
      yes: 'Régénérer',
      action: async () => {
        try {
          const created = await this.api('POST', `/api/tokens/${t.id}/regenerate`);
          this.open('token', t);
          this.modal.data.created = created;
          this.modal.data.regenerated = true;
        } catch (e) {
          this.toast(e.message, true);
        }
        await this.load('tokens');
      },
    };
  },
  async copyText(txt) {
    try {
      await navigator.clipboard.writeText(txt);
      this.toast('Copié dans le presse-papiers');
    } catch {
      this.toast('Copie impossible : sélectionnez le texte et copiez-le', true);
    }
  },
  apiExamples() {
    const o = location.origin;
    return [`# Lister les hôtes proxy`, `curl -H "Authorization: Bearer rpm_…" ${o}/api/proxy-hosts`, '', `# Statistiques des dernières 24 h`, `curl -H "Authorization: Bearer rpm_…" "${o}/api/dashboard/stats?range=24h"`, '', `# Bloquer une adresse pendant 1 heure (rôle Gestionnaire ou Administrateur)`, `curl -X POST -H "Authorization: Bearer rpm_…" -H "Content-Type: application/json" \\`, `     -d '{"ip":"203.0.113.7","minutes":60,"reason":"script"}' ${o}/api/crowdsec/decisions`].join('\n');
  },
  weakCerts() {
    return (this.certificates || []).filter((c) => c.weakKey);
  },
  upgradeKeys() {
    const n = this.weakCerts().filter((c) => c.provider === 'letsencrypt').length;
    this.confirmBox = {
      title: 'Passer en ECDSA P-384',
      message: `Réémettre ${n} certificat${n > 1 ? 's' : ''} Let's Encrypt en ECDSA P-384 ?`,
      detail: 'Les demandes passent une par une ; les sites restent servis avec le certificat actuel en attendant.',
      yes: 'Réémettre',
      tone: 'accent',
      action: async () => {
        try {
          const r = await this.api('POST', '/api/certificates/upgrade-keys');
          this.toast(`${r.upgraded} certificat${r.upgraded > 1 ? 's' : ''} en cours de réémission en ECDSA P-384`);
        } catch (e) {
          this.toast(e.message, true);
        }
        this.load('certificates');
      },
    };
  },
  normKey(k) {
    return k === 'rsa' ? 'rsa-4096' : this.keyTypes[k] ? k : 'ecdsa-384';
  },
  providerLabel(c) {
    if (c.provider !== 'letsencrypt') return 'Certificat personnalisé';
    return c.dnsChallenge ? `Let's Encrypt – ${this.dnsProviders[c.dnsProvider]?.label || c.dnsProvider}` : "Let's Encrypt";
  },
  certInUse(c) {
    return [...this.proxyHosts, ...this.redirectionHosts, ...this.deadHosts, ...this.streams].some((h) => h.certificateId === c.id);
  },
  fmtDate(d) {
    return d ? new Date(d).toLocaleString(LOCALE(), { day: 'numeric', month: 'long', year: 'numeric', hour: '2-digit', minute: '2-digit' }) : '—';
  },
  // Heure seule aujourd'hui, date et heure sinon
  fmtTime(d) {
    if (!d) return '—';
    const t = new Date(d);
    return t.toDateString() === new Date().toDateString() ? t.toLocaleTimeString(LOCALE(), { hour: '2-digit', minute: '2-digit' }) : this.fmtDate(d);
  },
  // Champ « date et heure » (datetime-local, heure du navigateur) ↔ date ISO
  toLocalInput(iso) {
    if (!iso) return '';
    const t = new Date(iso);
    const p = (n) => String(n).padStart(2, '0');
    return `${t.getFullYear()}-${p(t.getMonth() + 1)}-${p(t.getDate())}T${p(t.getHours())}:${p(t.getMinutes())}`;
  },
  fromLocalInput(v) {
    return v ? new Date(v).toISOString() : null;
  },
  nowLocalInput() {
    return this.toLocalInput(new Date(Date.now() + 120e3).toISOString());
  },
  daysLeft(d) {
    return d ? Math.floor((Date.parse(d) - Date.now()) / 86400e3) : null;
  },
  // ------------------------- Statistiques du trafic -------------------------
  async loadStats(range = this.statsRange, fresh = false) {
    this.statsRange = range;
    this.statsLoading = true;
    this.statsError = '';
    try {
      const filters = JSON.stringify(this.statsFilters.map(({ field, op, value }) => ({ field, op, value })));
      const data = await this.api('GET', `/api/dashboard/stats?range=${encodeURIComponent(range)}&filters=${encodeURIComponent(filters)}${fresh ? '&fresh=1' : ''}`);
      if (data.range === this.statsRange && JSON.stringify(data.filters.map(({ field, op, value }) => ({ field, op, value }))) === filters) this.stats = data;
      if (!this.world) this.loadWorld();
    } catch (e) {
      this.statsError = e.message || 'Statistiques indisponibles';
    } finally {
      this.statsLoading = false;
    }
  },
  // ------------------------------ Filtres ----------------------------------
  filterFields: [
    { key: 'host', label: 'Hôte', icon: 'ti-world-www' },
    { key: 'country', label: 'Pays', icon: 'ti-map-pin' },
    { key: 'ip', label: 'Adresse IP', short: 'IP', icon: 'ti-device-desktop' },
    { key: 'status', label: 'Code de réponse', short: 'Code', icon: 'ti-arrow-back-up' },
    { key: 'path', label: 'Chemin', icon: 'ti-route' },
    { key: 'browser', label: 'Navigateur', icon: 'ti-browser' },
    { key: 'os', label: 'Système', icon: 'ti-device-laptop' },
    { key: 'device', label: 'Appareil', icon: 'ti-devices' },
    { key: 'block', label: 'Blocage', icon: 'ti-shield-x' },
  ],
  // Causes de blocage (champ [Block …] des journaux nginx)
  blockCauses: [
    { key: 'crowdsec', label: 'CrowdSec', icon: 'ti-shield-x', help: 'Client bloqué par CrowdSec (détection ou blocage manuel)' },
    { key: 'blocklist', label: 'Liste communautaire', icon: 'ti-list-details', help: 'Adresse présente dans une liste de blocage communautaire' },
    { key: 'geo', label: 'Pays bloqué', icon: 'ti-world-off', help: "Blocage par pays (règle de l'hôte ou règle globale)" },
    { key: 'challenge', label: 'Défi anti-robots', icon: 'ti-robot-off', help: 'Page de vérification affichée (défi non encore résolu)' },
    { key: 'sensitive', label: 'Fichier sensible', icon: 'ti-file-alert', help: 'Bouclier CrowdSec : demande de .env, .git/, clés, sauvegardes… refusée dès la 1re requête' },
    { key: 'scanner', label: "Outil d'attaque", icon: 'ti-bug', help: "Bouclier CrowdSec : outil de scan connu (sqlmap, nuclei, nikto…) refusé dès la 1re requête" },
    { key: 'ratelimit', label: 'Trop de requêtes', icon: 'ti-gauge', help: 'Limitation de débit : trop de requêtes de la même adresse (code 429)' },
    { key: 'unknown', label: 'Hôte inconnu (connexion fermée)', icon: 'ti-plug-connected-x', help: 'Domaine inconnu : le site par défaut ferme la connexion sans répondre (code 444)' },
    { key: 'nginx', label: "Liste d'accès, WAF ou règle nginx", icon: 'ti-lock', help: "Refus 403 de nginx sans passer par l'application : liste d'accès, pare-feu applicatif, blocage des exploits…" },
  ],
  blockLabel(k) {
    return k === 'any' ? 'Toutes les requêtes bloquées' : this.blockCauses.find((c) => c.key === k)?.label || k;
  },
  blockIcon(k) {
    return this.blockCauses.find((c) => c.key === k)?.icon || 'ti-shield-x';
  },
  // Sélecteur rapide : tout le trafic, seulement le trafic servi, ou seulement le trafic bloqué
  trafficMode() {
    const f = this.statsFilters.find((x) => x.field === 'block' && x.value === 'any');
    return !f ? 'all' : f.op === 'eq' ? 'blocked' : 'served';
  },
  setTrafficMode(mode) {
    this.statsFilters = this.statsFilters.filter((x) => !(x.field === 'block' && x.value === 'any'));
    if (mode === 'all') return this.loadStats();
    this.addFilter('block', mode === 'blocked' ? 'eq' : 'ne', 'any', 'Toutes les requêtes bloquées');
  },
  fieldLabel(field) {
    return this.filterFields.find((f) => f.key === field)?.label || field;
  },
  filterValueLabel(f) {
    if (f.field === 'country') return this.countryName(f.value);
    if (f.field === 'block') return this.blockLabel(f.value);
    if (f.field === 'status' && /xx$/.test(f.value)) return this.statusClasses.find((c) => c.key === `s${f.value[0]}`)?.label || f.value;
    return f.label || f.value;
  },
  addFilter(field, op, value, label = value) {
    value = String(value);
    // un même couple champ/valeur ne peut être à la fois inclus et exclu
    this.statsFilters = this.statsFilters.filter((f) => !(f.field === field && f.value === value));
    this.statsFilters.push({ field, op, value, label });
    this.statsMenu = null;
    this.filterForm = null;
    this.chartHover = null;
    this.loadStats();
  },
  removeFilter(i) {
    this.statsFilters.splice(i, 1);
    this.loadStats();
  },
  clearFilters() {
    this.statsFilters = [];
    this.loadStats();
  },
  isFiltered(field, value) {
    return this.statsFilters.some((f) => f.field === field && f.op === 'eq' && f.value === String(value));
  },
  // Menu contextuel « Filtrer / Exclure », positionné à l'endroit du clic (ou de l'élément au clavier)
  openStatsMenu(e, field, value, label = value) {
    const r = e.currentTarget.getBoundingClientRect();
    const x = e.clientX || r.left + 16;
    const y = e.clientY || r.bottom;
    const w = 260;
    const menu = { field, value: String(value), label, x: Math.max(8, Math.min(x, window.innerWidth - w - 8)), y: Math.min(y + 6, window.innerHeight - 120), w };
    // ouvert après la fin du clic, sinon ce même clic serait vu comme « en dehors » et le refermerait
    setTimeout(() => (this.statsMenu = menu));
  },
  openFilterForm() {
    setTimeout(() => (this.filterForm = { field: 'host', op: 'eq', value: '', hi: -1 }));
  },
  // Clic en dehors du formulaire de filtre (les menus des listes déroulantes sont rattachés au <body>)
  filterFormOutside(e) {
    if (!e.target.closest?.('.rpm-select-menu')) this.filterForm = null;
  },
  filterSuggestions() {
    const st = this.stats;
    if (!st || !this.filterForm) return [];
    switch (this.filterForm.field) {
      case 'host': {
        // Hôtes les plus actifs d'abord (avec leur nombre de requêtes), puis tous les autres hôtes configurés
        const top = st.hosts.map((h) => ({ value: h.key, label: h.label, count: h.requests }));
        return [...top, ...(st.hostChoices || []).filter((h) => !top.some((t) => t.value === h.key)).map((h) => ({ value: h.key, label: h.label }))];
      }
      case 'country': return st.countries.map((c) => ({ value: c.cc, label: this.countryName(c.cc), count: c.count }));
      case 'ip': return st.clients.map((c) => ({ value: c.ip, label: c.ip, count: c.count }));
      case 'status': return [...['2xx', '3xx', '4xx', '5xx'].map((v) => ({ value: v, label: v })), ...st.statuses.map((x) => ({ value: String(x.code), label: String(x.code), count: x.count }))];
      case 'path': return st.paths.map((x) => ({ value: x.path, label: x.path, count: x.count }));
      case 'browser': return (st.browsers || []).map((x) => ({ value: x.name, label: x.name, count: x.count }));
      case 'os': return (st.oses || []).map((x) => ({ value: x.name, label: x.name, count: x.count }));
      case 'device': return (st.devices || []).map((x) => ({ value: x.name, label: x.name, count: x.count }));
      case 'block': return [{ value: 'any', label: 'Toutes les requêtes bloquées' }, ...this.blockCauses.map((c) => ({ value: c.key, label: c.label }))];
      default: return [];
    }
  },
  // Suggestions qui contiennent le texte saisi (libellé ou valeur)
  filterMatches() {
    const q = String(this.filterForm?.value || '').trim().toLowerCase();
    const all = this.filterSuggestions();
    return (q ? all.filter((o) => o.label.toLowerCase().includes(q) || o.value.toLowerCase().includes(q)) : all).slice(0, 30);
  },
  filterPlaceholder() {
    return { host: 'Rechercher un domaine', country: 'France ou FR', ip: '203.0.113.7 ou 10.0.0.0/8', status: '404 ou 5xx', path: '/wp-login.php', browser: 'Firefox', os: 'Windows', device: 'Mobile', block: 'Cause de blocage' }[this.filterForm?.field] || '';
  },
  filterMove(d) {
    const n = this.filterMatches().length;
    if (!n) return;
    this.filterForm.hi = (this.filterForm.hi + d + n) % n;
    this.$nextTick(() => document.querySelector('.filter-sugg-item.active')?.scrollIntoView({ block: 'nearest' }));
  },
  pickFilter(o) {
    this.addFilter(this.filterForm.field, this.filterForm.op, o.value, o.label);
  },
  submitFilterForm() {
    const f = this.filterForm;
    const hi = this.filterMatches()[f.hi];
    if (hi) return this.pickFilter(hi);
    let value = String(f.value || '').trim();
    if (!value) return;
    // un libellé choisi dans les suggestions (domaine, nom de pays) est converti en valeur technique
    const sug = this.filterSuggestions().find((x) => x.label.toLowerCase() === value.toLowerCase() || x.value.toLowerCase() === value.toLowerCase());
    if (sug) this.addFilter(f.field, f.op, sug.value, sug.label);
    else this.addFilter(f.field, f.op, f.field === 'country' ? value.toUpperCase() : value);
  },
  // ------------------------------- Pays -------------------------------------
  countryName(cc) {
    if (cc === 'LAN') return 'Réseau local';
    if (!cc || cc === '??') return 'Inconnu';
    try {
      this._regionNames ||= new Intl.DisplayNames([window.RPM_LANG || 'fr'], { type: 'region' });
      return this._regionNames.of(cc) || cc;
    } catch {
      return cc;
    }
  },
  async loadCountries() {
    try {
      this.countries = await this.api('GET', '/api/geo/countries');
    } catch { /* sélecteur vide */ }
  },
  countryOptions() {
    this._ccOpts ||= {};
    if (this._ccOpts.n !== this.countries.length) {
      this._ccOpts = { n: this.countries.length, list: this.countries.map((cc) => ({ cc, label: `${this.countryName(cc)} (${cc})` })).sort((a, b) => a.label.localeCompare(b.label, window.RPM_LANG || 'fr')) };
    }
    return this._ccOpts.list;
  },
  // Propositions : pays dont le nom commence par la saisie d'abord, puis ceux qui la contiennent
  countryMatches(q, exclude = []) {
    const norm = (x) => x.normalize('NFD').replace(/[\u0300-\u036f]/g, '').toLowerCase();
    const t = norm(String(q || '').trim());
    if (!t) return [];
    const opts = this.countryOptions().filter((o) => !exclude.includes(o.cc));
    const name = (o) => norm(this.countryName(o.cc));
    const starts = opts.filter((o) => o.cc.toLowerCase() === t || name(o).startsWith(t));
    const contains = opts.filter((o) => !starts.includes(o) && name(o).includes(t));
    return [...starts, ...contains].slice(0, 8);
  },
  // Nom du pays avec la partie saisie en gras (texte échappé)
  countryHighlight(o, q) {
    const esc = (x) => x.replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
    const name = this.countryName(o.cc);
    const norm = (x) => x.normalize('NFD').replace(/[\u0300-\u036f]/g, '').toLowerCase();
    const i = norm(name).indexOf(norm(String(q || '').trim()));
    const len = String(q || '').trim().length;
    if (i < 0 || !len) return esc(name);
    return `${esc(name.slice(0, i))}<b>${esc(name.slice(i, i + len))}</b>${esc(name.slice(i + len))}`;
  },
  // Ajoute un pays (saisi par son nom, « Nom (XX) » ou son code) à une liste ; true si ajouté
  addCountry(list, q) {
    const t = String(q || '').trim().toLowerCase();
    if (!t) return false;
    const o = this.countryOptions().find((x) => x.label.toLowerCase() === t || x.cc.toLowerCase() === t || this.countryName(x.cc).toLowerCase() === t);
    if (!o) {
      this.toast(`Pays inconnu : ${q}`, true);
      return false;
    }
    if (!list.includes(o.cc)) list.push(o.cc);
    return true;
  },
  async loadWorld() {
    try {
      const r = await fetch('/world.json', { credentials: 'same-origin' });
      if (r.ok) this.world = await r.json();
    } catch { /* carte indisponible : la liste des pays reste affichée */ }
  },
  // ------------------------- Cartes (tableau de bord, CrowdSec) -------------------------
  // Données par carte : [{ cc, count }] (hors réseau local et pays inconnu)
  mapData(key) {
    const list = key === 'cs' ? this.cs?.stats.countries : this.stats?.countries;
    return (list || []).filter((c) => c.cc !== 'LAN' && c.cc !== '??');
  },
  mapCountries() {
    return this.mapData('dash');
  },
  // Échelle séquentielle en 5 classes, logarithmique entre le plus petit et le plus grand pays
  // (quelques pays concentrent souvent l'essentiel du trafic)
  mapScale(key = 'dash') {
    const vals = this.mapData(key).map((c) => c.count);
    if (!vals.length) return { bins: [], binOf: () => -1 };
    const min = Math.min(...vals);
    const max = Math.max(...vals);
    const steps = min === max ? 1 : Math.min(5, vals.length);
    const edges = [];
    for (let k = 1; k <= steps; k++) edges.push(Math.round(Math.exp(Math.log(min) + ((Math.log(max) - Math.log(min)) * k) / steps)));
    edges[steps - 1] = max;
    const bins = [];
    edges.forEach((hi, k) => {
      const lo = k === 0 ? min : edges[k - 1] + 1;
      if (hi >= lo) bins.push({ k: steps === 1 ? 4 : Math.round((k * 4) / (steps - 1)), lo, hi });
    });
    return { bins, binOf: (v) => (v <= 0 ? -1 : bins.find((b) => v <= b.hi)?.k ?? 4) };
  },
  // Couleur d'un pays de la carte CrowdSec : nuance k (0 à 4) de rouge, mêlée de mauve selon la part des listes
  mapMix(k, share) {
    const pct = Math.round(Math.min(1, Math.max(0, share)) * 100);
    if (pct <= 0) return `var(--map-q${k})`;
    if (pct >= 100) return `var(--map-p${k})`;
    return `color-mix(in oklab, var(--map-p${k}) ${pct}%, var(--map-q${k}))`;
  },
  worldSvg() {
    const w = this.world;
    if (!w) return '';
    const out = [`<svg viewBox="0 0 ${w.w} ${w.h}" role="img" aria-label="Carte du monde">`];
    for (const sh of w.shapes) out.push(`<path class="country" data-cc="${sh.cc || ''}" d="${sh.d}"/>`);
    out.push('</svg>');
    return out.join('');
  },
  // Colore une carte selon ses données (appelé quand les données ou la carte changent)
  paintMap(key, el) {
    if (typeof key !== 'string') [key, el] = ['dash', key];
    if (!el || !this.world) return;
    const counts = new Map(this.mapData(key).map((c) => [c.cc, c.count]));
    const scale = this.mapScale(key);
    const selected = new Set(key === 'cs' ? (this.csCountry ? [this.csCountry] : []) : this.statsFilters.filter((f) => f.field === 'country' && f.op === 'eq').map((f) => f.value));
    const hover = this.mapHover?.key === key ? this.mapHover.cc : null;
    // Carte CrowdSec bicolore : rouge pour CrowdSec, mauve pour les listes communautaires, mélange des deux
    // selon la part de chacune quand un pays a les deux. L'intensité suit toujours le nombre de clients.
    const mix = key === 'cs' ? new Map(this.mapData('cs').map((c) => [c.cc, (c.lists || 0) / Math.max(1, (c.crowdsec || 0) + (c.lists || 0))])) : null;
    for (const p of el.querySelectorAll('path.country')) {
      const cc = p.dataset.cc;
      const k = scale.binOf(counts.get(cc) || 0);
      p.setAttribute('class', `country${k >= 0 ? ` q${k}` : ''}${selected.has(cc) ? ' selected' : ''}${hover === cc ? ' hover' : ''}`);
      const share = mix && k >= 0 ? mix.get(cc) : null;
      p.style.fill = share == null ? '' : this.mapMix(k, share);
    }
    this.applyMapView(key, el);
  },
  // ---- Zoom : molette, pincement, glisser, double-clic, boutons ----
  mapViews: {},
  mapView(key) {
    const w = this.world || { w: 960, h: 470 };
    return this.mapViews[key] || { x: 0, y: 0, w: w.w, h: w.h };
  },
  mapZoomed(key) {
    return !!this.world && this.mapView(key).w < this.world.w - 0.5;
  },
  applyMapView(key, el) {
    const svg = el?.querySelector('svg');
    if (!svg || !this.world) return;
    const v = this.mapView(key);
    svg.setAttribute('viewBox', `${v.x} ${v.y} ${v.w} ${v.h}`);
    el.classList.toggle('is-zoomed', this.mapZoomed(key));
  },
  setMapView(key, v, el) {
    const W = this.world.w;
    const H = this.world.h;
    const w = Math.min(W, Math.max(W / 12, v.w));
    const h = (w * H) / W;
    const x = Math.min(W - w, Math.max(0, v.x));
    const y = Math.min(H - h, Math.max(0, v.y));
    this.mapViews = { ...this.mapViews, [key]: { x, y, w, h } };
    this.applyMapView(key, el);
  },
  // Zoom d'un facteur autour d'un point de l'écran (centre de la carte par défaut)
  zoomMap(key, el, factor, clientX, clientY) {
    if (!this.world || !el) return;
    const v = this.mapView(key);
    const r = el.getBoundingClientRect();
    const fx = clientX === undefined ? 0.5 : (clientX - r.left) / r.width;
    const fy = clientY === undefined ? 0.5 : (clientY - r.top) / r.height;
    const w = v.w / factor;
    const h = v.h / factor;
    this.setMapView(key, { x: v.x + (v.w - w) * fx, y: v.y + (v.h - h) * fy, w, h }, el);
  },
  resetMap(key, el) {
    const m = { ...this.mapViews };
    delete m[key];
    this.mapViews = m;
    this.applyMapView(key, el);
  },
  initMapZoom(key, el) {
    if (el._zoomReady) return;
    el._zoomReady = true;
    const pointers = new Map();
    let pan = null;
    let pinch = null;
    el.addEventListener('wheel', (e) => {
      if (!this.world) return;
      e.preventDefault();
      this.zoomMap(key, el, e.deltaY < 0 ? 1.25 : 0.8, e.clientX, e.clientY);
    }, { passive: false });
    el.addEventListener('dblclick', (e) => {
      e.preventDefault();
      this.zoomMap(key, el, 2, e.clientX, e.clientY);
    });
    el.addEventListener('pointerdown', (e) => {
      if (e.button !== undefined && e.button !== 0) return;
      pointers.set(e.pointerId, { x: e.clientX, y: e.clientY });
      if (pointers.size === 2) {
        const [a, b] = [...pointers.values()];
        pinch = { d: Math.hypot(a.x - b.x, a.y - b.y), view: this.mapView(key) };
        pan = null;
      } else if (pointers.size === 1) {
        pan = { x: e.clientX, y: e.clientY, view: this.mapView(key), moved: false };
      }
    });
    el.addEventListener('pointermove', (e) => {
      if (!pointers.has(e.pointerId)) return;
      pointers.set(e.pointerId, { x: e.clientX, y: e.clientY });
      const r = el.getBoundingClientRect();
      if (pinch && pointers.size === 2) {
        const [a, b] = [...pointers.values()];
        const d = Math.hypot(a.x - b.x, a.y - b.y);
        const f = d / (pinch.d || 1);
        const v = pinch.view;
        const fx = ((a.x + b.x) / 2 - r.left) / r.width;
        const fy = ((a.y + b.y) / 2 - r.top) / r.height;
        const w = v.w / f;
        const h = v.h / f;
        this.setMapView(key, { x: v.x + (v.w - w) * fx, y: v.y + (v.h - h) * fy, w, h }, el);
        el._dragged = true;
      } else if (pan && this.mapZoomed(key)) {
        const dx = e.clientX - pan.x;
        const dy = e.clientY - pan.y;
        if (Math.abs(dx) + Math.abs(dy) > 4) pan.moved = el._dragged = true;
        if (pan.moved) {
          el.setPointerCapture?.(e.pointerId);
          this.setMapView(key, { ...pan.view, x: pan.view.x - (dx / r.width) * pan.view.w, y: pan.view.y - (dy / r.height) * pan.view.h }, el);
        }
      }
    });
    const end = (e) => {
      pointers.delete(e.pointerId);
      if (pointers.size < 2) pinch = null;
      if (!pointers.size) {
        pan = null;
        setTimeout(() => (el._dragged = false), 0); // le clic qui suit un glisser n'ouvre rien
      }
    };
    el.addEventListener('pointerup', end);
    el.addEventListener('pointercancel', end);
  },
  mapPointer(key, e) {
    if (typeof key !== 'string') [key, e] = ['dash', key];
    const p = e.target.closest?.('path.country');
    if (!p || e.currentTarget._dragged) {
      if (!p) this.mapHover = null;
      return;
    }
    const box = e.currentTarget.getBoundingClientRect();
    const cc = p.dataset.cc;
    const c = this.mapData(key).find((x) => x.cc === cc);
    this.mapHover = { key, cc, count: c?.count || 0, crowdsec: c?.crowdsec || 0, lists: c?.lists || 0, x: e.clientX - box.left, y: e.clientY - box.top, w: box.width };
  },
  mapClick(key, e) {
    if (typeof key !== 'string') [key, e] = ['dash', key];
    if (e.currentTarget._dragged) return;
    const p = e.target.closest?.('path.country');
    if (!p || !p.dataset.cc) return;
    if (key === 'cs') this.csCountry = this.csCountry === p.dataset.cc ? '' : p.dataset.cc;
    else this.openStatsMenu(e, 'country', p.dataset.cc, this.countryName(p.dataset.cc));
  },
  mapTooltipStyle(key = 'dash') {
    const h = this.mapHover;
    if (!h || h.key !== key) return 'display:none';
    const left = h.x + 14 + 190 > h.w ? h.x - 14 - 190 : h.x + 14;
    return `left:${Math.max(0, left)}px;top:${Math.max(0, h.y - 20)}px;`;
  },
  // ------------------------------ CrowdSec ---------------------------------
  csDecisions() {
    const q = this.search.trim().toLowerCase();
    return (this.cs?.decisions || []).filter((d) => (!this.csCountry || (d.country || '??') === this.csCountry) && (!q || [d.ip, d.reason, d.detail, d.host, this.countryName(d.country)].join(' ').toLowerCase().includes(q)));
  },
  csAlerts() {
    const k = this.csHistoryKind;
    return (this.cs?.alerts || []).filter((a) => (!this.csCountry || (a.country || '??') === this.csCountry) && (k === 'all' || (k === 'lists') === (a.status === 'listed')));
  },
  // Clients bloqués dans le temps (journaux nginx). Les indicateurs gardent toujours la fenêtre de 24 h.
  async loadCsBlocked(fresh = false) {
    const q = fresh ? '&fresh=1' : '';
    try {
      const [r, d] = await Promise.all([
        this.api('GET', `/api/crowdsec/blocked?range=${this.csRange}${q}`),
        this.csRange === '24h' ? null : this.api('GET', `/api/crowdsec/blocked?range=24h${q}`),
      ]);
      this.csBlocked = r;
      this.csBlocked24 = d || r;
    } catch {
      /* graphique indisponible : le reste de l'onglet fonctionne */
    }
  },
  setCsRange(r) {
    if (this.csRange === r) return;
    this.csRange = r;
    this.csHover = null;
    this.loadCsBlocked();
  },
  csChart() {
    return this.barGeom(this.csBlocked?.series || [], this.csClasses, this.csChartW, this.csBlocked?.unit);
  },
  csChartSvg() {
    const b = this.csBlocked;
    return this.barSvg(this.csChart(), this.csHover, `Clients bloqués ${b.unit === 'hour' ? 'par heure' : 'par jour'}, ${this.fmtNum(b.totals.clients)} au total`);
  },
  csChartPointer(e) {
    if (this.csBlocked) this.csHover = this.barIndex(this.csChart(), e);
  },
  watchCsChartWidth(el) {
    const set = () => (this.csChartW = Math.round(el.clientWidth) || 640);
    set();
    new ResizeObserver(set).observe(el);
  },
  csTopScenario() {
    const sc = this.cs?.stats.scenarios || {};
    const top = Object.entries(sc).sort((a, b) => b[1] - a[1])[0];
    if (!top) return null;
    return { label: this.cs.scenarios.find((x) => x.key === top[0])?.label || (top[0] === 'manual' ? 'Blocage manuel' : top[0]), count: top[1] };
  },
  csScenarioDescription(key) {
    if (key === 'manual') return 'Adresse bloquée manuellement depuis le panel.';
    if (key === 'blocklist') return 'Adresse d\'une liste communautaire, refusée par nginx (regroupée par jour).';
    return this.cs?.scenarios.find((x) => x.key === key)?.description || '';
  },
  csStatus(a) {
    if (a.status === 'listed') return { key: 'listed', label: 'Liste communautaire', cls: 'bg-purple-lt' };
    const active = a.status === 'active' && a.expiresAt && Date.parse(a.expiresAt) > Date.now() && this.cs?.decisions.some((d) => d.id === a.id);
    if (active || (a.blocked !== undefined && a.status === undefined)) return { key: 'active', label: 'Bloqué', cls: 'bg-red-lt' };
    if (a.status === 'simulation') return { key: 'simulation', label: 'Simulation', cls: 'bg-yellow-lt' };
    if (a.status === 'removed') return { key: 'removed', label: 'Débloqué', cls: 'bg-azure-lt' };
    return { key: 'expired', label: 'Expiré', cls: 'bg-secondary-lt' };
  },
  openCsModal(kind, item = null) {
    if (kind === 'settings') {
      const st = this.cs.settings;
      const scenarios = {};
      for (const sc of this.cs.scenarios) scenarios[sc.key] = sc.enabled;
      this.csModal = { kind, error: '', data: { enabled: st.enabled, mode: st.mode, banMinutes: st.banMinutes, ignoreLan: st.ignoreLan, whitelistText: (st.whitelist || []).join('\n'), scenarios, shield: { sensitive: st.shield?.sensitive !== false, scanners: st.shield?.scanners !== false, allowPathsText: (st.shield?.allowPaths || []).join('\n') } } };
      if (!this.countries.length) this.loadCountries();
      if (!this.csDurations.some((o) => o[0] === st.banMinutes)) this.csDurations = [...this.csDurations, [st.banMinutes, `${st.banMinutes} minutes`]].sort((a, b) => a[0] - b[0]);
    } else if (kind === 'ban') {
      this.csModal = { kind, error: '', data: { ip: '', minutes: this.cs?.settings.banMinutes || 240, reason: '' } };
    } else {
      this.csModal = { kind, error: '', item };
    }
  },
  async csSubmit() {
    const m = this.csModal;
    this.busy = true;
    m.error = '';
    try {
      if (m.kind === 'settings') {
        const d = m.data;
        await this.api('PUT', '/api/crowdsec/settings', { enabled: d.enabled, mode: d.mode, banMinutes: d.banMinutes, ignoreLan: d.ignoreLan, whitelist: d.whitelistText, scenarios: d.scenarios, shield: { sensitive: d.shield.sensitive, scanners: d.shield.scanners, allowPaths: d.shield.allowPathsText } });
        this.toast('Paramètres CrowdSec enregistrés');
      } else {
        await this.api('POST', '/api/crowdsec/decisions', { ip: m.data.ip.trim(), minutes: m.data.minutes, reason: m.data.reason });
        this.toast(`${m.data.ip.trim()} bloqué`);
      }
      this.csModal = null;
      await this.load('crowdsec');
    } catch (e) {
      m.error = e.message;
    } finally {
      this.busy = false;
    }
  },
  // Listes de blocage communautaires
  async csSaveLists(body, msg) {
    this.csRefreshing = true;
    try {
      this.cs = { ...(await this.api('PUT', '/api/crowdsec/settings', body)), myIp: this.cs?.myIp };
      if (msg) this.toast(msg);
      // Téléchargement en arrière-plan : on actualise l'affichage quelques secondes plus tard
      setTimeout(() => this.route === 'crowdsec' && this.fetchRoute('crowdsec'), 4000);
    } catch (e) {
      this.toast(e.message, true);
      await this.fetchRoute('crowdsec');
    } finally {
      this.csRefreshing = false;
    }
  },
  customLists() {
    return (this.cs?.settings.customBlocklists || []).map(({ name, url, enabled }) => ({ name, url, enabled }));
  },
  csToggleList(l, on) {
    if (l.custom) {
      const list = (this.cs.settings.customBlocklists || []).map((c) => ({ name: c.name, url: c.url, enabled: c.id === l.id ? on : c.enabled }));
      return this.csSaveLists({ customBlocklists: list }, on ? `${l.label} activée` : `${l.label} désactivée`);
    }
    return this.csSaveLists({ blocklists: { [l.key]: on } }, on ? `${l.label} activée : téléchargement…` : `${l.label} désactivée`);
  },
  csAddList() {
    const n = this.csNewList;
    if (!n.url.trim()) return;
    this.csSaveLists({ customBlocklists: [...this.customLists(), { name: n.name.trim(), url: n.url.trim(), enabled: true }] }, 'Liste ajoutée : téléchargement…').then(() => {
      this.csNewList = { name: '', url: '' };
    });
  },
  csRemoveList(l) {
    this.confirmBox = {
      title: 'Supprimer cette liste',
      message: 'Ses adresses ne seront plus bloquées.',
      detail: l.label,
      action: () => this.csSaveLists({ customBlocklists: (this.cs.settings.customBlocklists || []).filter((c) => c.id !== l.id).map(({ name, url, enabled }) => ({ name, url, enabled })) }, 'Liste supprimée'),
    };
  },
  async csRefreshLists() {
    this.csRefreshing = true;
    try {
      const r = await this.api('POST', '/api/crowdsec/blocklists/refresh', {});
      this.cs = { ...this.cs, blocklists: r.blocklists };
      const errs = r.blocklists.filter((l) => l.enabled && l.error);
      this.toast(errs.length ? `${errs.length} liste(s) en échec` : 'Listes à jour', !!errs.length);
    } catch (e) {
      this.toast(e.message, true);
    } finally {
      this.csRefreshing = false;
    }
  },
  csUnban(d) {
    this.confirmBox = {
      title: 'Débloquer ce client',
      message: `${d.ip} pourra de nouveau accéder à vos sites.`,
      note: "Il n'est pas ajouté à la liste blanche : s'il récidive, il sera détecté et bloqué à nouveau.",
      yes: 'Débloquer',
      action: async () => {
        try {
          await this.api('DELETE', `/api/crowdsec/decisions/${d.id}`);
          this.toast(`${d.ip} débloqué`);
        } catch (e) {
          this.toast(e.message, true);
        }
        this.csModal = null;
        await this.load('crowdsec');
      },
    };
  },
  fmtAgo(d) {
    const s = Math.round((Date.now() - Date.parse(d)) / 1000);
    if (s < 60) return "à l'instant";
    if (s < 3600) return `il y a ${Math.floor(s / 60)} min`;
    if (s < 86400) return `il y a ${Math.floor(s / 3600)} h ${String(Math.floor((s % 3600) / 60)).padStart(2, '0')}`;
    return `il y a ${Math.floor(s / 86400)} j`;
  },
  // Blocage manuel sans fin : expiration au 31/12/9999
  forever(d) {
    return !!d && new Date(d).getUTCFullYear() >= 9999;
  },
  fmtIn(d) {
    if (this.forever(d)) return 'indéfini';
    const s = Math.round((Date.parse(d) - Date.now()) / 1000);
    if (s <= 0) return 'expiré';
    if (s < 3600) return `dans ${Math.max(1, Math.floor(s / 60))} min`;
    if (s < 86400) return `dans ${Math.floor(s / 3600)} h ${String(Math.floor((s % 3600) / 60)).padStart(2, '0')}`;
    return `dans ${Math.floor(s / 86400)} j ${Math.floor((s % 86400) / 3600)} h`;
  },
  // ------------------------------- En direct ---------------------------------
  startLive() {
    this.loadLive();
    if (this._liveTimer) return;
    this._liveTimer = setInterval(() => {
      if (this.route === 'dashboard' && !this.livePaused && document.visibilityState === 'visible') this.loadLive();
    }, 2000);
  },
  async loadLive() {
    if (this.liveLoading) return;
    this.liveLoading = true;
    try {
      this.live = await this.api('GET', '/api/live');
      this.liveAt = new Date();
    } catch { /* prochain essai dans 2 s, ou bouton Actualiser */ } finally {
      this.liveLoading = false;
    }
  },
  // Histogramme des requêtes par seconde (SVG généré : Alpine ne fait pas de x-for dans un <svg>)
  liveSpark() {
    const pts = this.live?.perSecond || [];
    if (!pts.length) return '';
    const W = 600;
    const H = 48;
    const max = Math.max(1, ...pts.map((p) => p.n));
    const bw = W / pts.length;
    const out = [`<svg viewBox="0 0 ${W} ${H}" preserveAspectRatio="none" width="100%" height="${H}" role="img" aria-label="Requêtes par seconde, 2 dernières minutes, maximum ${max}">`];
    pts.forEach((p, i) => {
      if (!p.n) return;
      const h = Math.max(2, (p.n / max) * (H - 2));
      const e = p.err ? Math.max(2, (p.err / max) * (H - 2)) : 0;
      out.push(`<rect x="${(i * bw + 0.5).toFixed(1)}" y="${(H - h).toFixed(1)}" width="${Math.max(1, bw - 1).toFixed(1)}" height="${h.toFixed(1)}" rx="1" class="spark-ok"/>`);
      if (e) out.push(`<rect x="${(i * bw + 0.5).toFixed(1)}" y="${(H - e).toFixed(1)}" width="${Math.max(1, bw - 1).toFixed(1)}" height="${e.toFixed(1)}" rx="1" class="spark-err"/>`);
    });
    out.push('</svg>');
    return out.join('');
  },
  browserIcon(n) {
    return { Chrome: 'ti-brand-chrome', Firefox: 'ti-brand-firefox', Safari: 'ti-brand-safari', Edge: 'ti-brand-edge', Opera: 'ti-brand-opera', 'Samsung Internet': 'ti-world', curl: 'ti-terminal-2', Python: 'ti-brand-python', 'Home Assistant': 'ti-home', Nextcloud: 'ti-cloud', Jellyfin: 'ti-movie' }[n] || (/bot|Googlebot|Bingbot|robot/i.test(n) ? 'ti-robot' : 'ti-world-www');
  },
  osIcon(n) {
    if (/Windows/.test(n)) return 'ti-brand-windows';
    return { macOS: 'ti-brand-apple', iOS: 'ti-brand-apple', iPadOS: 'ti-brand-apple', Android: 'ti-brand-android', Linux: 'ti-brand-ubuntu', ChromeOS: 'ti-brand-chrome' }[n] || 'ti-device-desktop-question';
  },
  deviceIcon(n) {
    return { Ordinateur: 'ti-device-desktop', Téléphone: 'ti-device-mobile', Tablette: 'ti-device-tablet', Télévision: 'ti-device-tv', Robot: 'ti-robot', 'Script ou application': 'ti-terminal-2' }[n] || 'ti-help-circle';
  },
  // ------------------------- Cache et redirections -------------------------
  cacheHelp(mode) {
    return mode === 'all'
      ? "Les visiteurs connectés (cookie ou en-tête Authorization) sont toujours servis directement par l'application. La durée s'applique quand l'application ne précise rien."
      : 'Les ressources sont servies depuis le cache pendant la durée choisie, même pour les visiteurs connectés.';
  },
  async purgeCache(id) {
    this.busy = true;
    try {
      await this.api('POST', `/api/proxy-hosts/${id}/cache/purge`);
      this.toast('Cache vidé');
    } catch (e) {
      this.toast(e.message, true);
    } finally {
      this.busy = false;
    }
  },
  // Exemple lisible de ce que fait une règle de redirection
  redirectPreview(r) {
    if (!r.path || !r.target) return '';
    const q = r.keepQuery ? '?x=1' : '';
    const target = r.target.replace(/\/+$/, '');
    if (r.match === 'exact') return `${r.path}${q} → ${r.target}${r.keepQuery && !r.target.includes('?') ? q : ''}`;
    const base = r.path === '/' ? '' : r.path.replace(/\/+$/, '');
    return `${base}/a/b${q} → ${r.keepPath ? `${target}/a/b` : r.target}${r.keepQuery && !r.target.includes('?') ? q : ''}`;
  },
  fmtNum(n) {
    return (n ?? 0).toLocaleString(LOCALE());
  },
  fmtBytes(n) {
    n = n || 0;
    const u = window.RPM_LANG === 'en' ? ['B', 'KB', 'MB', 'GB', 'TB'] : ['o', 'Ko', 'Mo', 'Go', 'To'];
    let i = 0;
    while (n >= 1024 && i < u.length - 1) {
      n /= 1024;
      i++;
    }
    return `${n.toLocaleString(LOCALE(), { maximumFractionDigits: i && n < 10 ? 1 : 0 })} ${u[i]}`;
  },
  pct(part, total) {
    if (!total) return '0 %';
    const v = (part / total) * 100;
    return `${v.toLocaleString(LOCALE(), { maximumFractionDigits: v < 10 ? 1 : 0 })} %`;
  },
  statusClassOf(code) {
    return code >= 500 ? 's5' : code >= 400 ? 's4' : code >= 300 ? 's3' : 's2';
  },
  // Classes de codes HTTP : couleurs de statut (jamais seules : légende + infobulle + tableau)
  statusClasses: [
    { key: 's2', label: '2xx Succès', color: '#0aac23' },
    { key: 's3', label: '3xx Redirection', color: '#3b82f6' },
    { key: 's4', label: '4xx Erreur client', color: '#fbb315' },
    { key: 's5', label: '5xx Erreur serveur', color: '#dc3c3d' },
  ],
  bucketLabel(t, long = false, unit = this.stats?.unit) {
    const d = new Date(t);
    if (unit === 'hour') {
      const h = d.getHours();
      return long ? `${d.toLocaleDateString(LOCALE(), { weekday: 'short', day: 'numeric', month: 'short' })}, ${h} h – ${(h + 1) % 24} h` : `${h} h`;
    }
    return d.toLocaleDateString(LOCALE(), long ? { weekday: 'long', day: 'numeric', month: 'long' } : { weekday: 'short', day: 'numeric' });
  },
  bucketTotal(b) {
    return b.s2 + b.s3 + b.s4 + b.s5;
  },
  // Géométrie du graphique en colonnes empilées (SVG dessiné à la largeur réelle du conteneur)
  chart() {
    return this.barGeom(this.stats?.series || [], this.statusClasses, this.chartW, this.stats?.unit);
  },
  // Colonnes empilées : séries [{ t, <clé>: n }], classes [{ key, color }] dans l'ordre d'empilement
  barGeom(series, classes, width, unit) {
    const total = (b) => classes.reduce((n, c) => n + (b[c.key] || 0), 0);
    const W = Math.max(280, width);
    const H = 220;
    const pad = { l: 44, r: 8, t: 12, b: 26 };
    const pw = W - pad.l - pad.r;
    const ph = H - pad.t - pad.b;
    const max = Math.max(1, ...series.map(total));
    // Graduations « rondes »
    const raw = max / 4;
    const mag = 10 ** Math.floor(Math.log10(raw));
    const step = Math.max(1, [1, 2, 2.5, 5, 10].map((k) => k * mag).filter(Number.isInteger).find((k) => k >= raw) || Math.ceil(raw)); // des requêtes ou des clients : graduations entières
    const top = Math.max(step, Math.ceil(max / step) * step);
    const ticks = [];
    for (let v = 0; v <= top + 1e-9; v += step) ticks.push({ v, y: pad.t + ph - (v / top) * ph, label: v >= 10000 ? `${(v / 1000).toLocaleString(LOCALE())} k` : v.toLocaleString(LOCALE()) });
    const n = series.length || 1;
    const slot = pw / n;
    const gap = 2;
    const bw = Math.max(2, Math.min(36, slot - gap - (slot > 14 ? slot * 0.25 : 0)));
    const every = n > 24 ? 5 : n > 12 ? 3 : 1;
    const bars = series.map((b, i) => {
      const x = pad.l + i * slot + (slot - bw) / 2;
      let y = pad.t + ph;
      const segs = [];
      const present = classes.filter((c) => b[c.key] > 0);
      present.forEach((c, k) => {
        const h = (b[c.key] / top) * ph;
        const last = k === present.length - 1;
        const hh = Math.max(1, h - (last ? 0 : gap));
        y -= h;
        const yy = last ? y : y + gap;
        segs.push({ key: c.key, color: c.color, d: last ? this.roundTop(x, yy, bw, hh, Math.min(4, bw / 2, hh)) : `M${x},${yy}h${bw}v${hh}h${-bw}z` });
      });
      return { i, x, bw, slotX: pad.l + i * slot, slot, segs, label: i % every === (n - 1) % every ? this.bucketLabel(b.t, false, unit) : '', cx: x + bw / 2 };
    });
    return { W, H, pad, ticks, bars, baseY: pad.t + ph };
  },
  chartSvg() {
    const st = this.stats;
    return this.barSvg(this.chart(), this.chartHover, `Requêtes ${st.unit === 'hour' ? 'par heure' : 'par jour'}, ${this.fmtNum(st.totals.requests)} au total`);
  },
  barSvg(c, hover, aria) {
    const esc = (x) => String(x).replace(/[&<>"]/g, (ch) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[ch]));
    const out = [`<svg width="${c.W}" height="${c.H}" viewBox="0 0 ${c.W} ${c.H}" role="img" aria-label="${esc(aria)}">`];
    for (const t of c.ticks) out.push(`<line class="grid" x1="${c.pad.l}" x2="${c.W - c.pad.r}" y1="${t.y}" y2="${t.y}"/><text class="axis" x="${c.pad.l - 8}" y="${t.y + 4}" text-anchor="end">${esc(t.label)}</text>`);
    for (const b of c.bars) {
      out.push(`<g${hover !== null && hover !== b.i ? ' class="dim"' : ''}>`);
      for (const sg of b.segs) out.push(`<path d="${sg.d}" fill="${sg.color}"/>`);
      if (b.label) out.push(`<text class="axis" x="${b.cx}" y="${c.H - 8}" text-anchor="middle">${esc(b.label)}</text>`);
      out.push('</g>');
    }
    out.push('</svg>');
    return out.join('');
  },
  chartPointer(e) {
    if (!this.stats) return;
    this.chartHover = this.barIndex(this.chart(), e);
  },
  barIndex(c, e) {
    const x = e.clientX - e.currentTarget.getBoundingClientRect().left;
    const slot = (c.W - c.pad.l - c.pad.r) / (c.bars.length || 1);
    const i = Math.floor((x - c.pad.l) / slot);
    return i >= 0 && i < c.bars.length ? i : null;
  },
  roundTop(x, y, w, h, r) {
    return `M${x},${y + h}V${y + r}Q${x},${y} ${x + r},${y}H${x + w - r}Q${x + w},${y} ${x + w},${y + r}V${y + h}z`;
  },
  watchChartWidth(el) {
    const set = () => (this.chartW = Math.round(el.clientWidth) || 640);
    set();
    new ResizeObserver(set).observe(el);
  },
  tooltipStyle() {
    return this.barTooltipStyle(this.chartHover === null ? null : this.chart(), this.chartHover);
  },
  barTooltipStyle(c, hover) {
    if (hover === null || !c) return 'display:none';
    const b = c.bars[hover];
    if (!b) return 'display:none';
    // À côté de la colonne survolée (jamais par-dessus) : à droite, ou à gauche près du bord
    const w = 200;
    const right = b.x + b.bw + 10;
    const left = right + w <= c.W ? right : Math.max(0, b.x - 10 - w);
    return `left:${left}px;width:${w}px;`;
  },
  plural(n, one, many) {
    return `${n ?? 0} ${n === 1 ? one : many}`;
  },
  filtered(list) {
    const q = this.search.trim().toLowerCase();
    if (!q) return list;
    return list.filter((x) => JSON.stringify(x).toLowerCase().includes(q));
  },
  domainHref(d, h) {
    return d.includes('*') ? null : `${h?.certificateId ? 'https' : 'http'}://${d}`;
  },
  copy(text) {
    navigator.clipboard?.writeText(text);
    this.toast('Copié dans le presse-papiers');
  },
  auditIcon(a) {
    const s = a.action;
    if (/supprim/.test(s)) return 'ti-trash text-danger';
    if (/créé|demandé|importé|obtenu/.test(s)) return 'ti-plus text-success';
    if (/connexion/.test(s)) return 'ti-login text-azure';
    if (/échec|refus/.test(s)) return 'ti-alert-triangle text-warning';
    if (/désactivé/.test(s)) return 'ti-power text-secondary';
    return 'ti-pencil text-primary';
  },

  // ------------------------------ Tri ------------------------------
  sortOf(route) {
    const conf = SORTS[route];
    const st = this.sorts[route];
    return st && conf.keys[st.key] ? st : { key: conf.def, dir: conf.dir || 'asc' };
  },
  sortedList(route, list) {
    const conf = SORTS[route];
    if (!conf) return list;
    const { key, dir } = this.sortOf(route);
    const get = conf.keys[key];
    const fallback = conf.keys[conf.def];
    const sign = dir === 'desc' ? -1 : 1;
    return [...list].sort((a, b) => (compareValues(get(a, this), get(b, this)) || compareValues(fallback(a, this), fallback(b, this))) * sign);
  },
  setSort(route, key) {
    const cur = this.sortOf(route);
    this.sorts = { ...this.sorts, [route]: { key, dir: cur.key === key && cur.dir === 'asc' ? 'desc' : 'asc' } };
    try {
      localStorage.setItem('rpm-sort', JSON.stringify(this.sorts));
    } catch { /* stockage indisponible */ }
  },
  sortClass(route, key) {
    const cur = this.sortOf(route);
    return cur.key === key ? cur.dir : '';
  },

  // ------------------------------ Modales ------------------------------
  open(kind, item = null, opts = {}) {
    let data;
    if (blank[kind]) {
      data = item ? clone(item) : blank[kind]();
      if (data.certificateId === null || data.certificateId === undefined) data.certificateId = '';
      if (kind === 'proxy' && (data.accessListId === null || data.accessListId === undefined)) data.accessListId = '';
      // Sécurité : blocage par pays, SSO intégré (anciens hôtes sans ces champs)
      if (['proxy', 'redirect', 'dead'].includes(kind)) {
        data.geo = data.geo ? { mode: data.geo.mode || 'off', countries: [...(data.geo.countries || [])], ignoreGlobal: !!data.geo.ignoreGlobal } : { mode: 'off', countries: [], ignoreGlobal: false };
        this.api('GET', '/api/geo/global').then((g) => (this.geoGlobal = g)).catch(() => {});
        if (!this.countries.length) this.loadCountries();
        const cs = data.crowdsec || {};
        data.crowdsec = { enabled: cs.enabled !== false, excludeIpsText: (cs.excludeIps || []).join('\n'), excludePathsText: (cs.excludePaths || []).join('\n'), excludeScenarios: [...(cs.excludeScenarios || [])] };
        this.api('GET', '/api/crowdsec/global').then((g) => (this.csGlobal = g)).catch(() => {});
      }
      if (kind === 'proxy' || kind === 'redirect') data.redirects = (data.redirects || []).map((r) => ({ ...r, _k: Math.random() }));
      if (kind === 'proxy') {
        const c = data.cache || { mode: data.cachingEnabled ? 'static' : 'off', minutes: 30, exclude: [], force: false };
        data.cache = { mode: c.mode, minutes: c.minutes || 30, force: !!c.force, excludeText: (c.exclude || []).join('\n') };
        if (!this.cacheDurations.some((o) => o[0] === data.cache.minutes)) this.cacheDurations = [...this.cacheDurations, [data.cache.minutes, `${data.cache.minutes} minutes`]].sort((a, b) => a[0] - b[0]);
        const ch = data.challenge || {};
        data.challenge = { mode: ch.mode || 'off', countries: [...(ch.countries || [])], difficulty: ch.difficulty || 'normal', hours: ch.hours || 24, allowBots: ch.allowBots !== false, ignoreGlobal: !!ch.ignoreGlobal, excludePathsText: (ch.excludePaths || []).join('\n') };
        if (kind === 'proxy') this.api('GET', '/api/challenge/global').then((g) => (this.challengeGlobal = g)).catch(() => {});
        const rl = data.rateLimit || {};
        data.rateLimit = { mode: rl.mode || 'global', rps: rl.rps || 20, burst: rl.burst ?? 60, loginPerMin: rl.loginPerMin || 10, loginPathsText: (rl.loginPaths || []).join('\n') };
        if (kind === 'proxy') this.api('GET', '/api/ratelimit/global').then((g) => (this.rateGlobal = g)).catch(() => {});
        const wf = data.waf || {};
        data.waf = { mode: wf.mode || 'global', excludeRulesText: (wf.excludeRules || []).join(' '), excludePathsText: (wf.excludePaths || []).join('\n') };
        if (kind === 'proxy') this.api('GET', '/api/waf/global').then((g) => (this.wafGlobalInfo = g)).catch(() => {});
        data.http3 = !!data.http3;
        data.tagsText = (data.tags || []).join(', ');
        this.api('GET', '/api/settings').then((st) => (this.globalErrorPageOn = !!st.errorPage?.enabled)).catch(() => (this.globalErrorPageOn = false));
        const ep = data.errorPage || {};
        data.errorPage = { enabled: !!ep.enabled, html: ep.html || '', codes: ep.codes?.length ? [...ep.codes] : [502, 503, 504], noGlobal: !!ep.noGlobal };
        data._errPreview = false;
        const hl = data.hotlink || {};
        data.hotlink = { enabled: !!hl.enabled, extensionsText: (hl.extensions || ['jpg', 'jpeg', 'png', 'gif', 'webp', 'avif', 'svg', 'mp4', 'webm', 'mp3']).join(' '), allowedText: (hl.allowed || []).join('\n'), allowEmpty: hl.allowEmpty !== false };
        const bw = data.bandwidth || {};
        data.bandwidth = { enabled: !!bw.enabled, mbps: bw.mbps ?? 10, burstMb: bw.burstMb ?? 0, maxConn: bw.maxConn ?? 0 };
                const fa = data.forwardAuth || {};
        data.forwardAuth = { enabled: !!fa.enabled, provider: fa.provider || 'authentik', url: fa.url || '', excludePaths: fa.excludePaths || [], excludePathsText: (fa.excludePaths || []).join('\n') };
      }
      // Désactivation programmée (champ date et heure du navigateur)
      if (['proxy', 'redirect', 'dead', 'stream'].includes(kind)) data._disableAt = this.toLocalInput(data.disableAt);
      // Routage SNI d'un stream : nom de domaine → destination (TLS transmis sans être déchiffré)
      if (kind === 'stream') data.sni = { enabled: !!data.sni?.enabled, rejectOthers: !!data.sni?.rejectOthers, routes: (data.sni?.routes || []).map((r) => ({ domainsText: r.domains.join(', '), forwardHost: r.forwardHost, forwardPort: r.forwardPort, _k: Math.random() })) };
      // Nouveau certificat demandé depuis l'onglet SSL
      data._newCert = { domains: '', keyType: 'ecdsa-384', challenge: 'http', dnsProvider: Object.keys(this.dnsProviders)[0] || 'cloudflare', dnsCredentials: '', staging: false };
      // Affichage façon NPM : chemin de destination recollé à l'hôte
      if (kind === 'proxy') data.locations = (data.locations || []).map((l) => ({ ...l, forwardHost: l.forwardHost + (l.forwardPath || ''), forwardPath: '' }));
      if (kind === 'access' && item) {
        data.items = data.items.map((i) => ({ username: i.username, password: '', existing: true }));
        if (!data.items.length) data.items.push({ username: '', password: '' });
      }
    } else if (kind === 'cert') {
      data = { provider: opts.provider || 'letsencrypt', dnsChallenge: !!opts.dns, domains: [], dnsProvider: 'cloudflare', dnsCredentials: '', propagationSeconds: '', staging: false, keyType: 'ecdsa-384', niceName: '', certificate: '', certificateKey: '', intermediate: '' };
    } else if (kind === 'user') {
      data = item ? { ...item, password: '', _disableAt: this.toLocalInput(item.disableAt) } : { email: '', name: '', password: '', role: 'manager', _disableAt: '' };
    } else if (kind === 'password') {
      data = { userId: item?.id ?? null, self: !item, currentPassword: '', newPassword: '', confirm: '' };
    } else if (kind === 'profile') {
      data = { name: this.auth.user.name };
    } else if (kind === 'token') {
      data = item
        ? { id: item.id, name: item.name, allowedIpsText: (item.allowedIps || []).join('\n'), created: null }
        : { name: '', expiresDays: 0, readOnly: this.auth.user?.role === 'viewer', allowedIpsText: '', created: null };
    } else if (kind === 'certkey') {
      data = { certId: item.id, domains: item.domains, current: item.onDisk?.key || this.keyTypes[this.normKey(item.keyType)], keyType: this.normKey(item.keyType) };
    }
    this.domainInput = '';
    this.modal = { kind, tab: 'details', data, error: '', id: item?.id ?? null };
  },
  close() {
    this.modal = null;
  },
  modalTitle() {
    const m = this.modal;
    const o = OBJECTS[m.kind];
    if (m.kind === 'access') return `${m.id ? 'Modifier' : 'Ajouter'} une liste d'accès`;
    if (m.kind === 'cert') return m.data.provider === 'custom' ? 'Ajouter un certificat personnalisé' : 'Demander un nouveau certificat';
    if (m.kind === 'password') return 'Modifier le mot de passe';
    if (m.kind === 'profile') return 'Modifier le profil';
    if (m.kind === 'certkey') return 'Changer le type de clé';
    if (m.kind === 'mfa') return 'Double authentification';
    if (m.kind === 'token') return m.data.created ? (m.data.regenerated ? 'Jeton régénéré' : 'Jeton créé') : m.data.id ? "Modifier le jeton d'API" : "Créer un jeton d'API";
    return `${m.id ? 'Modifier' : 'Ajouter'} ${o.label}`;
  },
  modalColor() {
    return OBJECTS[this.modal?.kind]?.color || 'primary';
  },

  // Champ « Noms de domaine » à étiquettes (comme le sélecteur multiple de NPM)
  domainCandidates() {
    return this.domainInput.split(/[\s,;]+/).map((d) => d.trim().toLowerCase()).filter(Boolean).map((value) => ({
      value,
      valid: DOMAIN_RE.test(value) && value.length <= 253,
      dup: this.modal?.data.domains.includes(value),
    }));
  },
  // Domaines des certificats existants qui correspondent à la saisie
  domainSuggestions() {
    const q = this.domainInput.trim().toLowerCase();
    if (!q || /[\s,;]/.test(q)) return [];
    const all = [...new Set(this.certificates.flatMap((c) => c.domains || []))];
    return all.filter((d) => d.includes(q) && d !== q && !this.modal?.data.domains.includes(d)).slice(0, 5);
  },
  // Ajoute les domaines valides ; les invalides restent dans le champ (signalés dans le menu)
  addDomain(silent = false) {
    if (!this.modal) return;
    const rest = [];
    for (const c of this.domainCandidates()) {
      if (c.valid) {
        if (!c.dup) this.modal.data.domains.push(c.value);
      } else rest.push(c.value);
    }
    this.domainInput = rest.join(' ');
    if (rest.length && !silent) this.toast(`Nom de domaine invalide : ${rest.join(', ')}`, true);
  },
  domainKey(e) {
    if (['Enter', ',', ' ', 'Tab'].includes(e.key) && this.domainInput.trim()) {
      e.preventDefault();
      this.addDomain();
    } else if (e.key === 'Backspace' && !this.domainInput && this.modal.data.domains.length) {
      this.modal.data.domains.pop();
    }
  },

  addLocation() {
    const d = this.modal.data;
    d.locations.push({ path: '/', forwardScheme: d.forwardScheme, forwardHost: d.forwardHost, forwardPort: d.forwardPort, forwardPath: '', advancedConfig: '', _adv: false });
  },

  async saveModal() {
    const m = this.modal;
    if (m.data.domains !== undefined && this.domainInput.trim()) this.addDomain();
    m.error = '';
    this.busy = true;
    try {
      const o = OBJECTS[m.kind];
      if (blank[m.kind]) {
        // « Demander un nouveau certificat » : demande envoyée d'abord, puis l'hôte est lié au certificat
        if (m.data.certificateId === 'new') {
          const nc = m.data._newCert;
          const domains = m.kind === 'stream' ? nc.domains.split(/[\s,;]+/).map((x) => x.trim().toLowerCase()).filter(Boolean) : [...m.data.domains];
          if (!domains.length) throw new Error(m.kind === 'stream' ? 'Indiquez le nom de domaine du certificat (onglet SSL).' : "Ajoutez d'abord les noms de domaine (onglet Détails).");
          const c = await this.api('POST', '/api/certificates', { provider: 'letsencrypt', domains, keyType: nc.keyType, staging: nc.staging, dnsChallenge: nc.challenge === 'dns', dnsProvider: nc.dnsProvider, dnsCredentials: nc.dnsCredentials });
          m.data.certificateId = c.id; // en cas d'erreur ensuite, on ne redemande pas le certificat
          this.certificates = await this.api('GET', '/api/certificates');
          this.toast("Certificat demandé à Let's Encrypt…");
        }
        const body = clone(m.data);
        delete body._newCert;
        delete body._errPreview;
        if ('_disableAt' in body) {
          body.disableAt = this.fromLocalInput(body._disableAt);
          delete body._disableAt;
        }
        delete body.autoDisabledAt;
        delete body.surgeLimitUntil;
        if (m.kind === 'stream') body.sni = { enabled: body.sni.enabled, rejectOthers: body.sni.rejectOthers, routes: body.sni.routes.map((r) => ({ domains: r.domainsText.split(/[\s,;]+/).map((x) => x.trim().toLowerCase()).filter(Boolean), forwardHost: r.forwardHost, forwardPort: r.forwardPort })) };
        if (m.kind === 'proxy') {
          body.tags = body.tagsText || '';
          delete body.tagsText;
          body.hotlink = { enabled: body.hotlink.enabled, extensions: body.hotlink.extensionsText.split(/[\s,;]+/).filter(Boolean), allowed: body.hotlink.allowedText, allowEmpty: body.hotlink.allowEmpty };
          body.bandwidth = { enabled: body.bandwidth.enabled, mbps: Number(body.bandwidth.mbps) || 0, burstMb: Number(body.bandwidth.burstMb) || 0, maxConn: Number(body.bandwidth.maxConn) || 0 };
        }
        if (body.forwardAuth) {
          body.forwardAuth.excludePaths = body.forwardAuth.excludePathsText || '';
          delete body.forwardAuth.excludePathsText;
        }
        if (body.crowdsec) {
          body.crowdsec = { enabled: body.crowdsec.enabled, excludeIps: body.crowdsec.excludeIpsText || '', excludePaths: body.crowdsec.excludePathsText || '', excludeScenarios: body.crowdsec.excludeScenarios };
        }
        if (body.waf) {
          body.waf = { mode: body.waf.mode, excludeRules: body.waf.excludeRulesText || '', excludePaths: body.waf.excludePathsText || '' };
        }
        if (body.rateLimit) {
          body.rateLimit.loginPaths = body.rateLimit.loginPathsText || '';
          delete body.rateLimit.loginPathsText;
        }
        if (body.challenge) {
          body.challenge.excludePaths = body.challenge.excludePathsText || '';
          delete body.challenge.excludePathsText;
        }
        if (m.kind !== 'proxy') delete body.forwardAuth;
        if (body.cache) {
          body.cache = { mode: body.cache.mode, minutes: body.cache.minutes, force: body.cache.force, exclude: body.cache.excludeText || '' };
          delete body.cachingEnabled;
        }
        if (body.redirects) body.redirects = body.redirects.map(({ _k, ...r }) => r);
        if (body.certificateId === '') body.certificateId = null;
        if (body.accessListId === '') body.accessListId = null;
        if (body.items) body.items = body.items.map(({ existing, ...i }) => i);
        if (body.locations) body.locations = body.locations.map(({ _adv, ...l }) => l);
        await this.api(m.id ? 'PUT' : 'POST', `/api/${o.route}${m.id ? '/' + m.id : ''}`, body);
        this.toast(`${cap(o.label)} enregistré${o.fem ? 'e' : ''}`);
        await this.load(o.route);
      } else if (m.kind === 'cert') {
        await this.api('POST', '/api/certificates', m.data);
        this.toast(m.data.provider === 'custom' ? 'Certificat importé' : "Demande envoyée à Let's Encrypt…");
        await this.load('certificates');
      } else if (m.kind === 'user') {
        const disableAt = m.id === this.auth.user.id ? undefined : this.fromLocalInput(m.data._disableAt);
        await this.api(m.id ? 'PUT' : 'POST', `/api/users${m.id ? '/' + m.id : ''}`, { email: m.data.email, name: m.data.name, role: m.data.role, password: m.data.password || undefined, disableAt });
        this.toast('Utilisateur enregistré');
        await this.load('users');
      } else if (m.kind === 'password') {
        if (m.data.newPassword !== m.data.confirm) throw new Error('Les deux mots de passe ne correspondent pas');
        if (m.data.self) await this.api('PUT', '/api/me', { currentPassword: m.data.currentPassword, newPassword: m.data.newPassword });
        else await this.api('PUT', `/api/users/${m.data.userId}`, { password: m.data.newPassword });
        await this.refreshAuth();
        this.toast('Mot de passe modifié');
      } else if (m.kind === 'token') {
        if (m.data.created) {
          this.modal = null;
          await this.load('tokens');
          return;
        }
        if (m.data.id) {
          await this.api('PUT', `/api/tokens/${m.data.id}`, { name: m.data.name, allowedIps: m.data.allowedIpsText });
          this.toast('Jeton enregistré');
          await this.load('tokens');
        } else {
          m.data.created = await this.api('POST', '/api/tokens', { name: m.data.name, readOnly: m.data.readOnly, expiresDays: m.data.expiresDays || 0, allowedIps: m.data.allowedIpsText });
          await this.load('tokens');
          return; // la fenêtre reste ouverte pour copier le jeton
        }
      } else if (m.kind === 'certkey') {
        await this.api('POST', `/api/certificates/${m.data.certId}/key-type`, { keyType: m.data.keyType });
        this.toast('Nouvelle clé en cours de génération…');
        await this.load('certificates');
      } else if (m.kind === 'profile') {
        await this.api('PUT', '/api/me', { name: m.data.name });
        await this.refreshAuth();
        this.toast('Profil mis à jour');
      }
      this.modal = null;
    } catch (e) {
      m.error = e.message;
    } finally {
      this.busy = false;
    }
  },

  async action(method, url, msg, reload) {
    try {
      await this.api(method, url);
      if (msg) this.toast(msg);
    } catch (e) {
      this.toast(e.message, true);
    }
    await this.load(reload || this.route);
  },
  toggle(kind, item) {
    const o = OBJECTS[kind];
    this.action('POST', `/api/${o.route}/${item.id}/toggle`, `${cap(o.label)} ${item.enabled ? 'désactivé' : 'activé'}${o.fem ? 'e' : ''}`);
  },
  remove(kind, item, detail) {
    const o = OBJECTS[kind];
    this.confirmBox = {
      title: `Supprimer ${o.label}`,
      message: `Êtes-vous sûr de vouloir supprimer ${o.label} ?`,
      detail,
      action: () => this.action('DELETE', `/api/${o.route}/${item.id}`, `${cap(o.label)} supprimé${o.fem ? 'e' : ''}`),
    };
  },
  async confirmYes() {
    const a = this.confirmBox.action;
    this.confirmBox = null;
    await a();
  },
  async toggleUser(u) {
    try {
      await this.api('PUT', `/api/users/${u.id}`, { disabled: !u.disabled });
      this.toast(`Utilisateur ${u.disabled ? 'activé' : 'désactivé'}`);
    } catch (e) {
      this.toast(e.message, true);
    }
    this.load('users');
  },

  async showNginx(kind, item) {
    try {
      this.nginxPreview = { title: `${OBJECTS[kind].label} #${item.id}`, text: await this.api('GET', `/api/${OBJECTS[kind].route}/${item.id}/nginx`) };
    } catch (e) {
      this.toast(e.message, true);
    }
  },
  // ------------------------------ Mise à jour de RPM ------------------------------
  async openUpdateTab() {
    this.settingsTab = 'update';
    await this.loadUpdate();
    this.loadGh();
  },
  async loadUpdate() {
    try {
      const r = await this.api('GET', '/api/update');
      this.upd = r;
      // la mise à jour préparée suit le serveur (supprimée une fois installée ou annulée)
      if (!this.updBusy && r.state !== 'running') this.updStaged = r.staged || null;
      return r;
    } catch (e) {
      return null;
    }
  },
  // ------------------------------ Mises à jour (GitHub, Forgejo, Gitea) ------------------------------
  async loadGh() {
    try {
      this.gh = await this.api('GET', '/api/update/github');
      if (!this.ghEdit) this.ghForm = { repo: this.gh.repoUrl, token: '', enabled: this.gh.enabled };
    } catch { /* pas administrateur ou panel en redémarrage */ }
  },
  async ghCheck() {
    this.ghBusy = 'check';
    try {
      this.gh = await this.api('POST', '/api/update/github/check');
      if (this.gh.error) this.toast(this.gh.error, true);
      else if (!this.gh.available) this.toast(`RPM est à jour (dernière version publiée : ${this.gh.latest?.version || '?'})`);
    } catch (e) {
      this.toast(e.message, true);
    }
    this.ghBusy = '';
  },
  async ghSave() {
    this.ghBusy = 'save';
    try {
      const body = { repo: this.ghForm.repo, enabled: this.ghForm.enabled };
      if (this.ghForm.token) body.token = this.ghForm.token;
      this.gh = await this.api('PUT', '/api/update/github', body);
      this.ghEdit = false;
      this.ghForm = { repo: this.gh.repoUrl, token: '', enabled: this.gh.enabled };
      this.toast(this.gh.error ? `Enregistré, mais : ${this.gh.error}` : 'Source des mises à jour enregistrée', !!this.gh.error);
    } catch (e) {
      this.toast(e.message, true);
    }
    this.ghBusy = '';
  },
  async ghClearToken() {
    try {
      this.gh = await this.api('PUT', '/api/update/github', { clearToken: true });
      this.toast('Jeton effacé');
    } catch (e) {
      this.toast(e.message, true);
    }
  },
  // Télécharge l'archive de la release : l'assistant root vérifie la signature, puis l'admin confirme
  async ghInstall() {
    if (this.updBusy) return;
    this.updBusy = true;
    this.ghBusy = 'download';
    try {
      this.updStaged = await this.api('POST', '/api/update/github/install');
    } catch (e) {
      this.toast(e.message, true);
    }
    this.updBusy = false;
    this.ghBusy = '';
    this.loadGh();
  },
  ghSize(b) {
    return b ? `${(b / 1048576).toFixed(1)} Mo` : '';
  },
  async updUpload(file) {
    if (!file || this.updBusy) return;
    if (!/\.(tar\.gz|tgz)$/i.test(file.name)) return this.toast('Choisissez le fichier rpm-proxy-X.Y.Z.tar.gz', true);
    this.updBusy = true;
    try {
      const res = await fetch('/api/update/upload', { method: 'POST', headers: { 'content-type': 'application/octet-stream' }, body: file, credentials: 'same-origin' });
      const j = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(j.error || j.message || `Erreur ${res.status}`);
      this.updStaged = j;
    } catch (e) {
      this.toast(e.message, true);
    }
    this.updBusy = false;
  },
  async updDiscard() {
    if (!this.updStaged) return;
    try {
      await this.api('DELETE', `/api/update/staged/${this.updStaged.id}`);
    } catch { /* déjà supprimée */ }
    this.updStaged = null;
  },
  async updApply() {
    if (!this.updStaged) return;
    this.updBusy = true;
    try {
      await this.api('POST', '/api/update/apply', { id: this.updStaged.id });
      this.updTarget = this.updStaged.version;
      this.updStaged = null;
      this.upd = { ...(this.upd || {}), state: 'running', step: 'démarrage', to: this.updTarget, from: this.upd?.current };
      this.updWatch();
    } catch (e) {
      this.toast(e.message, true);
    }
    this.updBusy = false;
  },
  updRollback(b) {
    this.confirmBox = {
      title: `Revenir à la version ${b.version}`,
      message: `RPM et ses données reviennent à l'état du ${this.fmtDate(b.at)}.`,
      detail: 'Les modifications faites depuis (hôtes, certificats, comptes…) seront perdues. Une sauvegarde de l\'état actuel n\'est pas faite.',
      yes: 'Revenir à cette version',
      action: async () => {
        try {
          await this.api('POST', '/api/update/rollback', { backup: b.id });
          this.updTarget = b.version;
          this.upd = { ...(this.upd || {}), state: 'running', step: 'retour arrière', to: b.version, rollback: true };
          this.updWatch();
        } catch (e) {
          this.toast(e.message, true);
        }
      },
    };
  },
  // Suit la mise à jour : le panel redémarre pendant l'installation, les erreurs réseau sont normales
  updWatch() {
    this.updWatching = true;
    clearInterval(this._updTimer);
    const started = Date.now();
    this._updTimer = setInterval(async () => {
      const r = await this.loadUpdate();
      if (r && r.state !== 'running' && Date.now() - started > 3000) {
        clearInterval(this._updTimer);
        if (r.state === 'done' && r.running && r.running !== this.version) {
          this.toast(`RPM ${r.running} est installé : la page va se recharger`);
          setTimeout(() => location.reload(), 2500);
        }
      }
      if (Date.now() - started > 15 * 60e3) clearInterval(this._updTimer);
    }, 2000);
  },
  updTitle() {
    const u = this.upd || {};
    const what = u.rollback ? `Retour à la version ${u.to}` : `Mise à jour ${u.from || ''} → ${u.to || ''}`;
    return { running: `${what} en cours…`, done: u.rollback ? `${what} : terminé` : `RPM ${u.to} installé`, rolledback: `Mise à jour vers ${u.to} annulée : version ${u.from} rétablie`, failed: `${what} : échec` }[u.state] || what;
  },
  updSteps() {
    const u = this.upd || {};
    const steps = u.rollback ? [['retour arrière', 'Restauration de la sauvegarde'], ['terminé', 'Contrôle']] : [['sauvegarde', 'Sauvegarde'], ['installation', 'Installation'], ['contrôle', 'Contrôle du redémarrage'], ['terminé', 'Terminé']];
    const order = steps.map((s) => s[0]);
    let cur = order.indexOf(u.step);
    if (u.state === 'rolledback') return [...steps.slice(0, 3).map(([k, l]) => ({ key: k, label: l, cls: 'is-done' })), { key: 'rb', label: 'Retour arrière automatique', cls: 'is-warn' }];
    if (u.state === 'done') cur = order.length;
    return steps.map(([k, l], i) => ({ key: k, label: l, cls: i < cur ? 'is-done' : i === cur ? (u.state === 'failed' ? 'is-fail' : 'is-active') : '' }));
  },
  async showUpdLog(name) {
    try {
      const r = await this.api('GET', `/api/update/log/${encodeURIComponent(name)}`);
      this.certLog = { title: 'Journal de mise à jour', text: r.log || 'Journal vide' };
    } catch (e) {
      this.toast(e.message, true);
    }
  },

  async showLog(c) {
    const r = await this.api('GET', `/api/certificates/${c.id}/log`);
    this.certLog = { cert: c, text: (r.log || []).join('\n') || c.lastError || 'Aucun journal disponible (le service a peut-être redémarré).' };
  },

  // ------------------------------ Journaux ------------------------------
  logGroups() {
    const groups = {};
    for (const s of this.logSources) (groups[s.group] ||= []).push(s);
    return Object.entries(groups).map(([name, items]) => ({ name, items }));
  },
  // Jours proposés (le jour choisi reste dans la liste même si ce journal n'a rien ce jour-là)
  logDays(l) {
    return [...new Set([...(l.day ? [l.day] : []), ...(l.days || [])])].sort().reverse();
  },
  logDayLabel(day, today) {
    const d = new Date(`${day}T12:00:00`);
    if (day === today) return "Aujourd'hui";
    if (Math.round((new Date(`${today}T12:00:00`) - d) / 86400e3) === 1) return 'Hier';
    return d.toLocaleDateString(LOCALE(), { weekday: 'short', day: 'numeric', month: 'long' });
  },
  // Un jour passé ne change plus : pas de mode « Direct »
  logDayChanged() {
    if (this.logs.day && this.logs.day !== this.logs.today) {
      this.logs.auto = false;
      this.logAutoRefresh();
    }
    this.logs.data = null;
    this.loadLog();
  },
  async loadLog() {
    const seq = ++this.logs.seq; // une réponse lente n'écrase pas un choix plus récent
    this.logs.busy = true;
    try {
      const p = new URLSearchParams({ source: this.logs.source, lines: this.logs.lines, q: this.logs.q, day: this.logs.day });
      const r = await this.api('GET', `/api/logs?${p}`);
      if (seq !== this.logs.seq) return;
      this.logs.data = r;
      this.logs.days = r.days;
      this.logs.today = r.today;
      this.$nextTick(() => {
        const el = this.$refs.logView;
        if (el) el.scrollTop = el.scrollHeight;
      });
    } catch (e) {
      if (seq !== this.logs.seq) return;
      this.logs.data = null;
      this.toast(e.message, true);
    } finally {
      if (seq === this.logs.seq) this.logs.busy = false;
    }
  },
  logAutoRefresh() {
    clearInterval(this.logs.timer);
    this.logs.timer = this.logs.auto ? setInterval(() => this.route === 'logs' && !this.logs.busy && this.loadLog(), 3000) : null;
  },
  logClass(l) {
    const m = /^\[[^\]]+\] \S+ (\d)\d\d /.exec(l);
    if (m) return `l-${m[1]}xx`;
    if (/\[(error|crit|alert|emerg)\]|\bERROR\b/.test(l)) return 'l-err';
    if (/\[warn\]|\bWARN\b/.test(l)) return 'l-warn';
    return '';
  },
  // Le texte du journal est toujours échappé avant d'insérer le surlignage
  highlight(line, query) {
    const q = String(query ?? this.logs.q ?? '').trim();
    if (!q) return escapeHtml(line);
    const low = line.toLowerCase();
    const needle = q.toLowerCase();
    let out = '';
    let i = 0;
    for (let j = low.indexOf(needle); j !== -1; j = low.indexOf(needle, i)) {
      out += escapeHtml(line.slice(i, j)) + '<mark>' + escapeHtml(line.slice(j, j + q.length)) + '</mark>';
      i = j + q.length;
    }
    return out + escapeHtml(line.slice(i));
  },
  openHostLogs(kind, item) {
    const prefix = { proxy: 'proxy-host', redirect: 'redirection-host', dead: 'dead-host' }[kind];
    this.hostLogs = { prefix: `${prefix}-${item.id}`, title: item.domains.join(', '), type: 'access', q: '', day: '', days: [], today: '', data: null, error: '', seq: 0 };
    this.loadHostLog();
  },
  async loadHostLog() {
    const h = this.hostLogs;
    const seq = ++h.seq;
    try {
      const p = new URLSearchParams({ source: `${h.prefix}_${h.type}`, lines: 500, q: h.q, day: h.day });
      const r = await this.api('GET', `/api/logs?${p}`);
      if (seq !== h.seq) return;
      h.data = r;
      h.days = r.days;
      h.today = r.today;
      h.error = '';
    } catch (e) {
      if (seq !== h.seq) return;
      h.data = null;
      h.error = e.message === 'Journal introuvable' ? "Aucun journal pour l'instant : il sera créé à la première requête vers cet hôte." : e.message;
    }
  },
  closeHostLogs() {
    this.hostLogs = null;
  },

  // ------------------------------ Paramètres ------------------------------
  async loadDiagnostic() {
    this.diag = null;
    try {
      this.diag = await this.api('GET', '/api/diagnostic');
    } catch (e) {
      this.toast(e.message, true);
    }
  },
  // ---- Application installable (PWA)
  setupPwa() {
    if ('serviceWorker' in navigator && window.isSecureContext) navigator.serviceWorker.register(`/sw.js?v=${VERSION}`).catch(() => {});
    window.addEventListener('beforeinstallprompt', (e) => {
      e.preventDefault();
      this.installPrompt = e;
    });
    window.addEventListener('appinstalled', () => {
      this.installPrompt = null;
      this.toast('Application installée');
    });
    this.offline = !navigator.onLine;
    window.addEventListener('offline', () => (this.offline = true));
    window.addEventListener('online', () => {
      this.offline = false;
      if (this.auth.authenticated) this.onRoute();
    });
  },
  async installApp() {
    const p = this.installPrompt;
    if (!p) return;
    p.prompt();
    await p.userChoice.catch(() => {});
    this.installPrompt = null;
  },
  isIos: () => /iphone|ipad|ipod/i.test(navigator.userAgent) || (navigator.platform === 'MacIntel' && navigator.maxTouchPoints > 1),
  isStandalone: () => window.matchMedia('(display-mode: standalone)').matches || navigator.standalone === true,
  // ---- Liens d'accès temporaires
  async openLinks(h) {
    this.linksModal = { host: h, links: [], compatible: true, created: null, form: { label: '', hours: 24, maxUses: 1, until: '' } };
    await this.loadLinks();
  },
  async loadLinks() {
    try {
      const r = await this.api('GET', `/api/proxy-hosts/${this.linksModal.host.id}/links`);
      this.linksModal.links = r.links;
      this.linksModal.compatible = r.compatible;
    } catch (e) {
      this.toast(e.message, true);
    }
  },
  async createLink() {
    const m = this.linksModal;
    this.busy = true;
    try {
      const f = m.form;
      // Durée « date précise » : échéance choisie au calendrier
      const body = f.hours === 0 ? { label: f.label, maxUses: f.maxUses, expiresAt: this.fromLocalInput(f.until) } : { label: f.label, maxUses: f.maxUses, hours: f.hours };
      if (f.hours === 0 && !f.until) throw new Error("Choisissez la date et l'heure de fin du lien");
      m.created = await this.api('POST', `/api/proxy-hosts/${m.host.id}/links`, body);
      m.form.label = '';
      await this.loadLinks();
    } catch (e) {
      this.toast(e.message, true);
    } finally {
      this.busy = false;
    }
  },
  async revokeLink(l) {
    if (!confirm(`Révoquer le lien de « ${l.label} » ? L'accès est coupé immédiatement.`)) return;
    try {
      await this.api('DELETE', `/api/proxy-hosts/${this.linksModal.host.id}/links/${l.id}`);
      if (this.linksModal.created?.id === l.id) this.linksModal.created = null;
      await this.loadLinks();
      this.toast('Lien révoqué');
    } catch (e) {
      this.toast(e.message, true);
    }
  },
  closeLinks() {
    this.linksModal = null;
    this.load('proxy-hosts');
  },
  canShare: () => !!navigator.share,
  shareLink(l) {
    navigator.share({ title: `Accès à ${this.linksModal.host.domains[0]}`, text: `Voici ton lien d'accès (valable jusqu'au ${this.fmtDate(l.expiresAt)}) :`, url: l.url }).catch(() => {});
  },
  // ---- Localisation des IP : base DB-IP, test d'une adresse, corrections manuelles
  openGeoData() {
    this.settingsTab = 'geodata';
    if (!this.countries.length) this.loadCountries();
    this.loadGeoStatus();
  },
  async loadGeoStatus() {
    try {
      this.geoStatus = await this.api('GET', '/api/geo/status');
    } catch { /* affiché vide */ }
  },
  async geoUpdateNow() {
    try {
      this.geoStatus = { ...(this.geoStatus || {}), running: true };
      this.geoStatus = await this.api('POST', '/api/geo/update');
      if (this.geoStatus.error) this.toast(`Mise à jour impossible : ${this.geoStatus.error}`, true);
      else this.toast(`Base de pays à jour (DB-IP ${this.geoStatus.version})`);
    } catch (e) {
      this.toast(e.message, true);
      this.loadGeoStatus();
    }
  },
  async geoResetBase() {
    if (!confirm('Revenir à la base de pays livrée avec RPM ? La base téléchargée sera supprimée.')) return;
    try {
      this.geoStatus = await this.api('POST', '/api/geo/reset');
      this.toast('Base embarquée rétablie');
    } catch (e) {
      this.toast(e.message, true);
    }
  },
  async geoLookup() {
    const t = this.geoTest;
    t.error = '';
    t.result = null;
    if (!t.ip.trim()) return;
    try {
      t.result = await this.api('GET', `/api/geo/lookup?ip=${encodeURIComponent(t.ip.trim())}`);
    } catch (e) {
      t.error = e.message;
    }
  },
  geoTestLabel(cc) {
    if (cc === 'LAN') return 'Réseau local';
    return cc ? `${this.countryName(cc)} (${cc})` : 'Pays inconnu';
  },
  addGeoOverride(cidr = '', country = '') {
    this.settings.geoOverrides = [...(this.settings.geoOverrides || []), { cidr, country, note: '', _k: Math.random() }];
  },
  async saveGeoData() {
    try {
      const list = (this.settings.geoOverrides || []).filter((o) => o.cidr.trim() || o.country).map(({ cidr, country, note }) => ({ cidr, country, note }));
      const r = await this.api('PUT', '/api/settings/geo-data', { overrides: list, autoUpdate: this.geoStatus ? this.geoStatus.autoUpdate : true });
      this.settings = { ...this.settings, geoOverrides: r.geoOverrides.map((o) => ({ ...o, _k: Math.random() })), geoAutoUpdate: r.geoAutoUpdate };
      if (this.geoTest.result) this.geoLookup();
      this.toast('Localisation enregistrée');
    } catch (e) {
      this.toast(e.message, true);
    }
  },
  openWafTab() {
    this.settingsTab = 'waf';
    this.loadWaf();
  },
  async loadWaf() {
    this.wafShown = 25;
    try {
      this.wafInfo = await this.api('GET', '/api/waf');
    } catch (e) {
      this.toast(e.message, true);
    }
  },
  async saveWaf() {
    try {
      const r = await this.api('PUT', '/api/settings/waf', this.settings.waf);
      this.settings = { ...this.settings, waf: r.waf, wafExcluded: r.wafExcluded };
      this.toast({ off: 'Pare-feu applicatif global désactivé', detect: 'Pare-feu applicatif : surveillance de tous les hôtes', block: 'Pare-feu applicatif : blocage sur tous les hôtes' }[r.waf.mode]);
    } catch (e) {
      this.toast(e.message, true);
    }
  },
  async wafExclude(e, r) {
    if (!confirm(`Exclure la règle ${r.id} (« ${r.msg} ») pour ${e.host} ? Elle ne sera plus appliquée sur cet hôte.`)) return;
    try {
      await this.api('POST', `/api/proxy-hosts/${e.hostId}/waf/exclude`, { ruleId: r.id });
      this.toast(`Règle ${r.id} exclue pour ${e.host}`);
    } catch (err) {
      this.toast(err.message, true);
    }
  },
  async saveRateLimit() {
    try {
      const r = await this.api('PUT', '/api/settings/ratelimit', this.settings.rateLimit);
      this.settings = { ...this.settings, rateLimit: r.rateLimit, rateLimitExcluded: r.rateLimitExcluded };
      this.toast(r.rateLimit.mode === 'on' ? `Limitation de débit : ${r.rateLimit.rps} requêtes/s par adresse` : 'Limitation de débit globale désactivée');
    } catch (e) {
      this.toast(e.message, true);
    }
  },
  async saveChallenge() {
    try {
      const { excludePathsText, ...c } = this.settings.challengeGlobal;
      const r = await this.api('PUT', '/api/settings/challenge', { ...c, excludePaths: excludePathsText || '' });
      const cg = r.challengeGlobal;
      this.settings = { ...this.settings, challengeExcluded: r.challengeExcluded, challengeOwn: r.challengeOwn, challengeGlobal: { ...cg, excludePathsText: cg.excludePaths.join('\n') } };
      this.toast(cg.mode === 'off' ? 'Défi anti-robots global désactivé' : 'Défi anti-robots appliqué à tous les hôtes proxy');
    } catch (e) {
      this.toast(e.message, true);
    }
  },
  async saveGeo() {
    try {
      const g = this.settings.geoBlock;
      const r = await this.api('PUT', '/api/settings/geo', { mode: g.mode, countries: g.countries, panel: g.panel });
      this.settings = { ...this.settings, geoBlock: r.geoBlock, geoExcluded: r.geoExcluded };
      this.toast(r.geoBlock.mode === 'off' ? 'Blocage par pays global désactivé' : 'Blocage par pays appliqué à tous les hôtes');
    } catch (e) {
      this.toast(e.message, true);
    }
  },
  async saveGeneral() {
    try {
      const s = this.settings;
      const r = await this.api('PUT', '/api/settings/general', { letsencryptEmail: s.letsencryptEmail, defaultSite: s.defaultSite, defaultRedirect: s.defaultRedirect, defaultHtml: s.defaultHtml ?? '', defaultHtmlStatus: s.defaultHtmlStatus ?? 200, errorPage: s.errorPage ?? { enabled: false, html: '', codes: [502, 503, 504] }, adminSessionHours: s.adminSessionHours, gravatar: s.gravatar, trustedProxies: s.trustedProxiesText ?? lines(s.trustedProxies), sslBypass: { presets: s.sslBypassPresetsSel ?? s.sslBypass?.presets ?? [], ranges: s.sslBypassText ?? lines(s.sslBypass?.ranges) } });
      await this.refreshAuth();
      this.settings = { ...r, currentOrigin: s.currentOrigin, client: s.client, sslBypassPresets: s.sslBypassPresets, trustedProxiesText: lines(r.trustedProxies), sslBypassText: lines(r.sslBypass?.ranges), sslBypassPresetsSel: [...(r.sslBypass?.presets || [])] };
      if (this.settingsTab === 'network') setTimeout(() => this.loadDiagnostic(), 600);
      this.toast('Paramètres enregistrés');
    } catch (e) {
      this.toast(e.message, true);
    }
  },
  ssoForm() {
    const s = this.settings;
    if (!s._form) {
      s._form = {
        oidc: { ...s.oidc, clientSecret: '', adminGroups: lines(s.oidc.adminGroups), managerGroups: lines(s.oidc.managerGroups || []), viewerGroups: lines(s.oidc.viewerGroups || []), adminEmails: lines(s.oidc.adminEmails), adminOrigins: lines(s.oidc.adminOrigins.length ? s.oidc.adminOrigins : [s.currentOrigin]) },
        localLoginEnabled: s.localLoginEnabled,
      };
    }
    return s._form;
  },
  callbacksFor(f) {
    return String(f.oidc.adminOrigins || '').split(/[\n,]+/).map((x) => x.trim().replace(/\/$/, '')).filter(Boolean).map((o) => o + '/api/auth/oidc/callback');
  },
  async saveSso(f) {
    try {
      const r = await this.api('PUT', '/api/settings/sso', clone(f));
      f.oidc.clientSecret = '';
      this.settings = { ...r, currentOrigin: this.settings.currentOrigin, _form: f };
      await this.refreshAuth();
      this.toast('Paramètres SSO enregistrés');
    } catch (e) {
      this.toast(e.message, true);
    }
  },
  async testSso(f) {
    this.ssoTest = { loading: true };
    try {
      this.ssoTest = await this.api('POST', '/api/settings/sso/test', { issuer: f.oidc.issuer, clientId: f.oidc.clientId });
    } catch (e) {
      this.ssoTest = { error: e.message };
    }
  },
});
