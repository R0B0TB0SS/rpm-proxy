// Interface d'administration : API REST + fichiers statiques
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';
import Fastify from 'fastify';
import cookie from '@fastify/cookie';
import fstatic from '@fastify/static';
import { config } from './config.js';
import { store } from './store.js';
import * as v from './util.js';
import { applyNginx, renderProxyHost, renderRedirectionHost, renderDeadHost, renderStream, nginxCaps, rateCfg, wafCfg, wafGlobal } from './nginx.js';
import { DNS_PROVIDERS, KEY_TYPES, DEFAULT_KEY_TYPE, normalizeKeyType, freeCertName, freeCertDir, publicCert, saveCustom, requestLetsEncrypt, revokeAndDelete, jobLog, refreshExpiry } from './certs.js';
import { beginLogin, completeLogin, ssoRole, resetOidcClient, testDiscovery, allowedOrigins, callbackUrl, endSessionUrl } from './oidc.js';
import * as ssoVerify from './ssoverify.js';
import { page, btn } from './pages.js';
import { listSources, readLog } from './logs.js';
import { getStats, blockedClients } from './stats.js';
import * as blocklists from './blocklists.js';
import * as live from './live.js';
import * as geoupdate from './geoupdate.js';
import * as totp from './totp.js';
import * as waf from './waf.js';
import { helperEnabled, helperCall } from './privileged.js';
import QRCode from 'qrcode';
import { registerEdge, globalChallenge, challengeCfg, linkState, linksCompatible, newLinkToken, scheduleLinkExpiry, challengeStats, edgeKey, DIFFICULTY } from './edge.js';
import { knownCountries, countryOf as geoCountryOf, baseCountryOf, overrideOf, geoRefuses } from './geoip.js';
import { hasOwnRootLocation, hostCacheDir, CUSTOM_STATUS, ERROR_CODES, HOTLINK_DEFAULT_EXT } from './nginx.js';
import * as crowdsec from './crowdsec.js';
import net from 'node:net';
import os from 'node:os';
import { spawnSync } from 'node:child_process';
import * as updater from '../deploy/updater.mjs';
import * as ghupdate from './ghupdate.js';
import * as lockdown from './lockdown.js';
import * as hostsurge from './hostsurge.js';
import * as ct from './ct.js';
import * as notify from './notify.js';
import * as expiry from './expiry.js';
import * as sslbypass from './sslbypass.js';

const ADMIN_COOKIE = 'rpm_admin';
const STATE_COOKIE = 'rpm_oidc_state';
const publicDir = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'public');
function removeInitialPasswordFile() {
  fs.rmSync(path.join(config.dataDir, 'initial-admin.txt'), { force: true });
}
const sha = (s) => crypto.createHash('sha256').update(s).digest('hex');
const httpError = (statusCode, message) => Object.assign(new Error(message), { statusCode });

// ---------------------------------------------------------------------------
// Modifications sérialisées : on modifie, on applique nginx, sinon on annule
// ---------------------------------------------------------------------------
let lock = Promise.resolve();
function mutate(fn, { nginx = true } = {}) {
  const run = lock.then(async () => {
    const snapshot = JSON.stringify(store.data);
    let result;
    try {
      result = await fn(store.data);
      if (nginx) await applyNginx();
    } catch (err) {
      store.data = JSON.parse(snapshot);
      throw err;
    }
    store.save();
    return result;
  });
  lock = run.catch(() => {});
  return run;
}

// ---------------------------------------------------------------------------
// Normalisation des entrées
// ---------------------------------------------------------------------------
function certRef(id) {
  if (id === null || id === undefined || id === '' || id === 0) return null;
  const c = store.data.certificates.find((x) => x.id === Number(id));
  if (!c) throw new v.ValidationError('Certificat inexistant');
  return c.id;
}

function accessListRef(id) {
  if (id === null || id === undefined || id === '' || id === 0) return null;
  const a = store.data.accessLists.find((x) => x.id === Number(id));
  if (!a) throw new v.ValidationError("Liste d'accès inexistante");
  return a.id;
}

// Mot de passe au format crypt SHA-512 ($6$), compris nativement par nginx
function htpasswdHash(password) {
  const r = spawnSync('openssl', ['passwd', '-6', '-stdin'], { input: password, encoding: 'utf8' });
  if (r.status !== 0 || !r.stdout.startsWith('$6$')) throw httpError(500, 'Impossible de chiffrer le mot de passe (openssl absent ?)');
  return r.stdout.trim();
}

const USERNAME_RE = /^[A-Za-z0-9._@+-]{1,64}$/;
function accessListInput(b, existing) {
  const name = String(b.name || '').replace(/[\x00-\x1f]/g, '').trim();
  if (!name || name.length > 100) throw new v.ValidationError('Nom de la liste requis (100 caractères max)');
  const old = new Map((existing?.items || []).map((i) => [i.username, i.hash]));
  const items = [];
  for (const it of Array.isArray(b.items) ? b.items : []) {
    const username = String(it.username || '').trim();
    const password = String(it.password || '');
    if (!username && !password) continue;
    if (!USERNAME_RE.test(username)) throw new v.ValidationError(`Nom d'utilisateur invalide : ${username || '(vide)'} (lettres, chiffres, . _ @ + - uniquement)`);
    if (items.some((x) => x.username === username)) throw new v.ValidationError(`Utilisateur en double : ${username}`);
    if (password) {
      if (password.length < 8) throw new v.ValidationError(`Mot de passe de ${username} : 8 caractères minimum`);
      if (/[\r\n]/.test(password)) throw new v.ValidationError('Caractère interdit dans le mot de passe');
      items.push({ username, hash: htpasswdHash(password) });
    } else if (old.has(username)) {
      items.push({ username, hash: old.get(username) });
    } else {
      throw new v.ValidationError(`Mot de passe requis pour ${username}`);
    }
  }
  const clients = [];
  for (const c of Array.isArray(b.clients) ? b.clients : []) {
    const address = String(c.address || '').trim();
    if (!address) continue;
    const directive = c.directive === 'deny' ? 'deny' : c.directive === 'allow' ? 'allow' : null;
    if (!directive) throw new v.ValidationError('Règle invalide (autoriser / refuser)');
    if (!validCidr(address)) throw new v.ValidationError(`Adresse IP ou plage invalide : ${address} (ex. 192.168.1.0/24)`);
    clients.push({ directive, address });
  }
  if (!items.length && !clients.length) throw new v.ValidationError('Ajoutez au moins un utilisateur ou une règle IP');
  const deniedAction = b.deniedAction === 'default' ? 'default' : '403';
  return { name, satisfyAny: v.bool(b.satisfyAny), passAuth: v.bool(b.passAuth), deniedAction, items, clients };
}

function assertDomainsFree(domains, kind, selfId) {
  const owners = [
    ...store.data.proxyHosts.map((h) => ['proxyHosts', h]),
    ...store.data.redirectionHosts.map((h) => ['redirectionHosts', h]),
    ...store.data.deadHosts.map((h) => ['deadHosts', h]),
  ];
  for (const d of domains) {
    for (const [k, h] of owners) {
      if (k === kind && h.id === selfId) continue;
      if (h.domains.includes(d)) throw new v.ValidationError(`${d} est déjà utilisé (${{ proxyHosts: 'hôte proxy', redirectionHosts: 'hôte de redirection', deadHosts: 'hôte 404' }[k]} #${h.id})`);
    }
  }
}

// Blocage par pays d'un hôte : { mode: off|allow|deny, countries: ['BE', 'FR'] }
function countryList(value, field = 'Pays') {
  const known = new Set(knownCountries());
  const list = v.stringList(value).map((c) => c.toUpperCase());
  for (const c of list) if (!known.has(c)) throw new v.ValidationError(`${field} : code pays inconnu « ${c} » (code ISO à 2 lettres, ex. BE)`);
  return list;
}
function geoInput(g) {
  if (!g || typeof g !== 'object') return { mode: 'off', countries: [], ignoreGlobal: false };
  const mode = ['off', 'allow', 'deny'].includes(g.mode) ? g.mode : 'off';
  const countries = countryList(g.countries);
  if (mode !== 'off' && !countries.length) throw new v.ValidationError('Blocage par pays : choisissez au moins un pays');
  // ignoreGlobal : l'hôte n'applique pas le blocage par pays de Paramètres
  return { mode, countries, ignoreGlobal: v.bool(g.ignoreGlobal) };
}
// Corrections de localisation : [{ cidr, country, note }] (IP seule acceptée, convertie en /32 ou /128)
function geoOverridesInput(list) {
  if (!Array.isArray(list)) throw new v.ValidationError('Corrections de localisation : liste attendue');
  if (list.length > 500) throw new v.ValidationError('Corrections de localisation : 500 au maximum');
  const known = new Set(knownCountries());
  const seen = new Set();
  return list.map((o, i) => {
    let cidr = String(o?.cidr || '').trim();
    if (net.isIP(cidr)) cidr += net.isIP(cidr) === 4 ? '/32' : '/128';
    if (!validCidr(cidr) || cidr === 'all') throw new v.ValidationError(`Correction n° ${i + 1} : adresse ou plage invalide « ${o?.cidr || ''} » (ex. 203.0.113.7 ou 203.0.113.0/24)`);
    const bits = Number(cidr.split('/')[1]);
    // IPv4 : adresse ramenée au début de la plage (203.0.113.7/24 → 203.0.113.0/24)
    if (net.isIP(cidr.split('/')[0]) === 4) {
      const n = cidr.split('/')[0].split('.').reduce((a, x) => a * 256 + Number(x), 0);
      const size = 2 ** (32 - bits);
      const st = Math.floor(n / size) * size;
      cidr = `${[st >>> 24, (st >>> 16) & 255, (st >>> 8) & 255, st & 255].join('.')}/${bits}`;
    }
    if ((net.isIP(cidr.split('/')[0]) === 4 && bits < 8) || (net.isIP(cidr.split('/')[0]) === 6 && bits < 16)) throw new v.ValidationError(`Correction n° ${i + 1} : plage trop large (${cidr})`);
    const country = String(o?.country || '').trim().toUpperCase();
    if (!known.has(country)) throw new v.ValidationError(`Correction n° ${i + 1} : choisissez un pays`);
    if (seen.has(cidr)) throw new v.ValidationError(`Correction en double : ${cidr}`);
    seen.add(cidr);
    return { cidr, country, note: String(o?.note || '').trim().slice(0, 80) };
  });
}
// Blocage par pays global (Paramètres) : { mode, countries, panel }
function geoBlockInput(g, clientIp) {
  const { mode, countries } = geoInput(g);
  const panel = mode !== 'off' && v.bool(g?.panel);
  // Garde-fou : ne pas se fermer soi-même la porte du panel
  const ip = String(clientIp || '').replace(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/, '$1');
  const cc = geoCountryOf(ip);
  if (panel && geoRefuses({ mode, countries }, cc)) {
    throw new v.ValidationError(`Cette règle vous bloquerait l'accès au panel : votre adresse ${ip} est ${cc ? `située dans le pays ${cc}` : "d'un pays inconnu"}. Ajustez la liste ou décochez « Appliquer aussi au panel ».`);
  }
  return { mode, countries, panel };
}
// SSO intégré (forward auth) d'un hôte proxy
function forwardAuthInput(fa, advancedConfig) {
  if (!fa || typeof fa !== 'object' || !v.bool(fa.enabled)) return { enabled: false, provider: fa?.provider === 'authelia' ? 'authelia' : 'authentik', url: String(fa?.url || '').trim().slice(0, 300), excludePaths: [] };
  const provider = fa.provider === 'authelia' ? 'authelia' : 'authentik';
  const url = String(fa.url || '').trim().replace(/\/+$/, '');
  let u;
  try {
    u = new URL(url);
  } catch {
    throw new v.ValidationError(`SSO intégré : adresse ${provider === 'authelia' ? "d'Authelia" : "de l'avant-poste Authentik"} invalide (ex. http://192.168.1.10:9000)`);
  }
  if (!['http:', 'https:'].includes(u.protocol) || /[\s"';{}$\\]/.test(url) || u.search || u.hash || u.username) throw new v.ValidationError('SSO intégré : adresse invalide (http(s)://hôte:port, sans paramètres)');
  if (hasOwnRootLocation(advancedConfig)) throw new v.ValidationError('SSO intégré impossible : la configuration personnalisée définit déjà son propre « location / ». Retirez-la ou désactivez le SSO intégré.');
  const excludePaths = v.stringList(fa.excludePaths).map((p) => v.urlPath(p, 'Chemin exclu du SSO'));
  return { enabled: true, provider, url, excludePaths };
}

// Limitation de débit : réglage global et réglage d'un hôte proxy
const num = (x, min, max, label) => {
  const n = Number(x);
  if (!Number.isInteger(n) || n < min || n > max) throw new v.ValidationError(`${label} : nombre entier entre ${min} et ${max}`);
  return n;
};
function rateGlobalInput(b) {
  return { mode: b?.mode === 'on' ? 'on' : 'off', rps: num(b?.rps ?? 20, 1, 1000, 'Requêtes par seconde'), burst: num(b?.burst ?? 60, 0, 5000, 'Rafale autorisée') };
}
function rateHostInput(r) {
  if (!r || typeof r !== 'object') return { mode: 'global', loginPaths: [], loginPerMin: 10 };
  const mode = ['global', 'off', 'custom'].includes(r.mode) ? r.mode : 'global';
  const out = { mode, loginPaths: v.stringList(r.loginPaths ?? '').map((p) => v.urlPath(p, 'Limitation de débit : chemin de connexion')), loginPerMin: num(r.loginPerMin ?? 10, 1, 600, 'Essais de connexion par minute') };
  if (out.loginPaths.length > 20) throw new v.ValidationError('Limitation de débit : 20 chemins de connexion au maximum');
  if (mode === 'custom') {
    out.rps = num(r.rps ?? 20, 1, 1000, 'Requêtes par seconde');
    out.burst = num(r.burst ?? 60, 0, 5000, 'Rafale autorisée');
  }
  return out;
}

// Pare-feu applicatif : réglage global et réglage d'un hôte proxy
function wafGlobalInput(b) {
  const mode = ['off', 'detect', 'block'].includes(b?.mode) ? b.mode : 'off';
  const paranoia = num(b?.paranoia ?? 1, 1, 4, 'Niveau de paranoïa');
  const threshold = num(b?.threshold ?? 5, 2, 100, "Seuil d'anomalie");
  return { mode, paranoia, threshold };
}
function wafHostInput(w) {
  if (!w || typeof w !== 'object') return { mode: 'global', excludeRules: [], excludePaths: [] };
  const mode = ['global', 'off', 'detect', 'block'].includes(w.mode) ? w.mode : 'global';
  const excludeRules = [...new Set(v.stringList(w.excludeRules ?? '').flatMap((x) => x.split(/[\s,;]+/)).filter(Boolean))].map((x) => {
    if (!/^\d{3,7}$/.test(x)) throw new v.ValidationError(`Pare-feu applicatif : numéro de règle invalide « ${x} »`);
    return x;
  });
  const excludePaths = v.stringList(w.excludePaths ?? '').map((p) => v.urlPath(p, 'Pare-feu applicatif : chemin exclu'));
  if (excludeRules.length > 200 || excludePaths.length > 50) throw new v.ValidationError('Pare-feu applicatif : trop d\'exclusions');
  return { mode, excludeRules, excludePaths };
}

// Onglet CrowdSec d'un hôte : protection active, adresses, chemins et détections exclus
function crowdsecHostInput(c) {
  if (!c || typeof c !== 'object') return { enabled: true, excludeIps: [], excludePaths: [], excludeScenarios: [] };
  const excludeIps = v.stringList(c.excludeIps ?? '');
  for (const x of excludeIps) {
    if (!crowdsec.validIpOrCidr(x)) throw new v.ValidationError(`CrowdSec : adresse exclue invalide « ${x} » (IP ou plage CIDR)`);
    if (/\/0+$/.test(x)) throw new v.ValidationError(`CrowdSec : la plage ${x} couvre tout Internet, désactivez plutôt la protection de l'hôte`);
  }
  const excludePaths = v.stringList(c.excludePaths ?? '').map((p) => v.urlPath(p, 'CrowdSec : chemin exclu'));
  if (excludeIps.length > 100 || excludePaths.length > 50) throw new v.ValidationError('CrowdSec : 100 adresses et 50 chemins exclus au maximum');
  const excludeScenarios = crowdsec.HOST_SCENARIOS.filter((k) => v.stringList(c.excludeScenarios ?? '').includes(k));
  return { enabled: c.enabled === undefined ? true : v.bool(c.enabled), excludeIps, excludePaths, excludeScenarios };
}

// Défi anti-robots d'un hôte proxy
const CHALLENGE_HOURS = [1, 6, 24, 72, 168, 720];
function challengeInput(c, global = false) {
  if (!c || typeof c !== 'object') return { mode: 'off', countries: [], difficulty: 'normal', hours: 24, excludePaths: [], allowBots: true, ...(global ? {} : { ignoreGlobal: false }) };
  const mode = ['all', 'countries'].includes(c.mode) ? c.mode : 'off';
  const countries = countryList(c.countries, 'Défi anti-robots : pays dispensés');
  if (mode === 'countries' && !countries.length) throw new v.ValidationError('Défi anti-robots : choisissez au moins un pays dispensé du défi');
  const hours = Number(c.hours || 24);
  if (!CHALLENGE_HOURS.includes(hours)) throw new v.ValidationError('Défi anti-robots : durée de validité invalide');
  const excludePaths = v.stringList(c.excludePaths).map((p) => v.urlPath(p, 'Défi anti-robots : chemin exclu'));
  if (excludePaths.length > 30) throw new v.ValidationError('Défi anti-robots : 30 chemins exclus au maximum');
  const out = { mode, countries, difficulty: DIFFICULTY[c.difficulty] ? c.difficulty : 'normal', hours, excludePaths, allowBots: c.allowBots !== false && c.allowBots !== 'false' };
  // Hôte : ne pas appliquer la règle globale de Paramètres
  if (!global) out.ignoreGlobal = v.bool(c.ignoreGlobal);
  return out;
}

// Règles de redirection par chemin (hôtes proxy et hôtes de redirection)
const TARGET_RE = /^(https?:\/\/[A-Za-z0-9.\-:\[\]]+)?\/?[A-Za-z0-9._~\-\/%@+=:,?&#!*()]*$/;
function redirectsInput(list) {
  if (!Array.isArray(list)) return [];
  if (list.length > 50) throw new v.ValidationError('50 règles de redirection au maximum');
  return list.map((r, i) => {
    const n = `Règle de redirection ${i + 1}`;
    const match = r.match === 'exact' ? 'exact' : 'prefix';
    const path = v.urlPath(r.path, `${n} : chemin`);
    const target = String(r.target || '').trim();
    if (!target || target.length > 500 || !TARGET_RE.test(target) || !(target.startsWith('/') || /^https?:\/\//.test(target))) throw new v.ValidationError(`${n} : destination invalide (URL complète https://… ou chemin commençant par /)`);
    const code = Number(r.code || 301);
    if (![301, 302, 307, 308].includes(code)) throw new v.ValidationError(`${n} : code de redirection invalide`);
    const keepQuery = v.bool(r.keepQuery);
    if (keepQuery && target.includes('?')) throw new v.ValidationError(`${n} : la destination contient déjà des paramètres (?), décochez « conserver les paramètres »`);
    return { match, path, target, code, keepPath: match === 'prefix' && v.bool(r.keepPath), keepQuery };
  });
}
// Cache d'un hôte proxy : off | static (ressources) | all (toutes les réponses autorisées par l'application)
function cacheInput(c, b) {
  if (!c || typeof c !== 'object') return b.cachingEnabled ? { mode: 'static', minutes: 30, exclude: [], force: false } : { mode: 'off', minutes: 30, exclude: [], force: false };
  const mode = ['off', 'static', 'all'].includes(c.mode) ? c.mode : 'off';
  const minutes = Number(c.minutes || 30);
  if (!Number.isInteger(minutes) || minutes < 1 || minutes > 43200) throw new v.ValidationError('Durée de cache invalide (1 minute à 30 jours)');
  const exclude = v.stringList(c.exclude).map((p) => v.urlPath(p, 'Chemin exclu du cache'));
  if (mode === 'all' && b.forwardAuth?.enabled) throw new v.ValidationError('Le cache de toutes les réponses est incompatible avec le SSO intégré (une page privée pourrait être servie à un autre utilisateur). Choisissez « ressources statiques ».');
  return { mode, minutes, exclude, force: mode === 'all' && v.bool(c.force) };
}

// Tags d'un hôte : 10 au plus, lettres, chiffres, espaces, . _ -
function tagsInput(list) {
  const tags = v.stringList(Array.isArray(list) ? list : String(list || '').split(',')).map((t) => t.slice(0, 24));
  for (const t of tags) if (!/^[\p{L}\p{N}][\p{L}\p{N} ._-]*$/u.test(t)) throw new v.ValidationError(`Tag invalide « ${t} » (lettres, chiffres, espaces, . _ -)`);
  if (tags.length > 10) throw new v.ValidationError('10 tags au maximum par hôte');
  return tags;
}
// Page d'erreur de l'hôte (service amont en panne)
function errorPageInput(e) {
  if (!e || typeof e !== 'object') return { enabled: false, html: '', codes: [502, 503, 504] };
  const html = String(e.html || '').replace(/\0/g, '');
  if (Buffer.byteLength(html) > 100 * 1024) throw new v.ValidationError('Page d\'erreur trop grande (100 Ko au plus)');
  const codes = [...new Set((Array.isArray(e.codes) ? e.codes : []).map(Number))].filter((c) => ERROR_CODES.includes(c)).sort();
  const enabled = v.bool(e.enabled);
  if (enabled && !html.trim()) throw new v.ValidationError('Page d\'erreur : collez le code HTML de la page');
  if (enabled && !codes.length) throw new v.ValidationError('Page d\'erreur : choisissez au moins un code (502, 503…)');
  return { enabled, html, codes: codes.length ? codes : [502, 503, 504], noGlobal: v.bool(e.noGlobal) };
}
// Anti-hotlinking : extensions protégées, sites autorisés en plus de l'hôte lui-même
const REFERER_RE = /^(\*\.)?([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/;
function hotlinkInput(c) {
  if (!c || typeof c !== 'object') return { enabled: false, extensions: [...HOTLINK_DEFAULT_EXT], allowed: [], allowEmpty: true };
  const extensions = v.stringList(c.extensions).map((x) => x.toLowerCase().replace(/^\./, ''));
  for (const x of extensions) if (!/^[a-z0-9]{1,8}$/.test(x)) throw new v.ValidationError(`Anti-hotlinking : extension invalide « ${x} »`);
  if (extensions.length > 40) throw new v.ValidationError('Anti-hotlinking : 40 extensions au maximum');
  const allowed = v.stringList(c.allowed).map((x) => x.toLowerCase().replace(/^https?:\/\//, '').replace(/\/.*$/, ''));
  for (const x of allowed) if (!REFERER_RE.test(x)) throw new v.ValidationError(`Anti-hotlinking : site autorisé invalide « ${x} » (ex. exemple.fr ou *.exemple.fr)`);
  if (allowed.length > 30) throw new v.ValidationError('Anti-hotlinking : 30 sites autorisés au maximum');
  const enabled = v.bool(c.enabled);
  if (enabled && !extensions.length) throw new v.ValidationError('Anti-hotlinking : indiquez au moins une extension');
  return { enabled, extensions: extensions.length ? extensions : [...HOTLINK_DEFAULT_EXT], allowed, allowEmpty: c.allowEmpty !== false && c.allowEmpty !== 'false' };
}
// Bande passante : Mbit/s par connexion, plein débit pour les premiers Mo, connexions par visiteur
function bandwidthInput(c) {
  if (!c || typeof c !== 'object') return { enabled: false, mbps: 10, burstMb: 0, maxConn: 0 };
  const mbps = Number(c.mbps || 0);
  const burstMb = Number(c.burstMb || 0);
  const maxConn = Number(c.maxConn || 0);
  if (!(mbps >= 0 && mbps <= 10000)) throw new v.ValidationError('Bande passante : débit invalide (0 à 10 000 Mbit/s)');
  if (!Number.isInteger(burstMb) || burstMb < 0 || burstMb > 100000) throw new v.ValidationError('Bande passante : plein débit initial invalide (0 à 100 000 Mo)');
  if (!Number.isInteger(maxConn) || maxConn < 0 || maxConn > 1000) throw new v.ValidationError('Bande passante : connexions par visiteur invalides (0 à 1000)');
  const enabled = v.bool(c.enabled);
  if (enabled && !(mbps > 0) && !maxConn) throw new v.ValidationError('Bande passante : indiquez un débit ou un nombre de connexions');
  return { enabled, mbps: Math.round(mbps * 100) / 100, burstMb, maxConn };
}

function proxyHostInput(b, selfId) {
  const domains = v.domainList(b.domains);
  assertDomainsFree(domains, 'proxyHosts', selfId);
  const h = {
    domains,
    forwardScheme: v.scheme(b.forwardScheme),
    forwardHost: v.hostValue(b.forwardHost, 'Hôte de destination'),
    forwardPort: v.port(b.forwardPort, 'Port de destination'),
    certificateId: certRef(b.certificateId),
    accessListId: accessListRef(b.accessListId),
    sslForced: v.bool(b.sslForced),
    http2: b.http2 === undefined ? true : v.bool(b.http2),
    hsts: v.bool(b.hsts),
    hstsSubdomains: v.bool(b.hstsSubdomains),
    websockets: v.bool(b.websockets),
    blockExploits: v.bool(b.blockExploits),
    cachingEnabled: v.bool(b.cachingEnabled),
    advancedConfig: v.rawConfig(b.advancedConfig),
    geo: geoInput(b.geo),
    locations: (Array.isArray(b.locations) ? b.locations : []).map((l) => {
      // Comme NPM : « 192.168.1.5/chemin/ » dans le champ hôte = hôte + chemin de destination
      const raw = String(l.forwardHost || '').trim();
      const slash = raw.indexOf('/');
      const hostPart = slash >= 0 ? raw.slice(0, slash) : raw;
      const pathPart = slash >= 0 ? raw.slice(slash) : '';
      const forwardPath = l.forwardPath || pathPart;
      return {
        path: v.urlPath(l.path, 'Chemin de location'),
        forwardScheme: v.scheme(l.forwardScheme),
        forwardHost: v.hostValue(hostPart, 'Hôte de la location'),
        forwardPort: v.port(l.forwardPort, 'Port de la location'),
        forwardPath: forwardPath ? v.urlPath(forwardPath, 'Chemin de destination') : '',
        advancedConfig: v.rawConfig(l.advancedConfig),
      };
    }),
    enabled: b.enabled === undefined ? true : v.bool(b.enabled),
  };
  h.forwardAuth = forwardAuthInput(b.forwardAuth, h.advancedConfig);
  h.cache = cacheInput(b.cache, b);
  h.challenge = challengeInput(b.challenge);
  h.rateLimit = rateHostInput(b.rateLimit);
  h.waf = wafHostInput(b.waf);
  h.http3 = v.bool(b.http3);
  h.cachingEnabled = h.cache.mode === 'static';
  h.redirects = redirectsInput(b.redirects);
  // Absents de la requête (ancien client, intégration) : la valeur actuelle est conservée à la modification
  if (b.tags !== undefined || !selfId) h.tags = tagsInput(b.tags);
  if (b.errorPage !== undefined || !selfId) h.errorPage = errorPageInput(b.errorPage);
  if (b.hotlink !== undefined || !selfId) h.hotlink = hotlinkInput(b.hotlink);
  if (b.bandwidth !== undefined || !selfId) h.bandwidth = bandwidthInput(b.bandwidth);
  if (b.crowdsec !== undefined || !selfId) h.crowdsec = crowdsecHostInput(b.crowdsec);
  scheduleField(h, b, 'proxyHosts', selfId);
  return h;
}

function redirectionInput(b, selfId) {
  const domains = v.domainList(b.domains);
  assertDomainsFree(domains, 'redirectionHosts', selfId);
  const code = Number(b.forwardCode || 301);
  if (![301, 302, 307, 308].includes(code)) throw new v.ValidationError('Code HTTP de redirection invalide');
  const fs = String(b.forwardScheme || 'auto');
  if (!['auto', 'http', 'https'].includes(fs)) throw new v.ValidationError('Schéma invalide');
  const fd = String(b.forwardDomain || '').trim();
  if (!/^[A-Za-z0-9.\-:\[\]]+(\/[A-Za-z0-9._~\-\/%@+=:,]*)?$/.test(fd)) throw new v.ValidationError('Domaine de destination invalide');
  const r = {
    domains, forwardScheme: fs, forwardDomain: fd, forwardCode: code,
    preservePath: b.preservePath === undefined ? true : v.bool(b.preservePath),
    certificateId: certRef(b.certificateId), sslForced: v.bool(b.sslForced), http2: true,
    hsts: v.bool(b.hsts), hstsSubdomains: v.bool(b.hstsSubdomains), blockExploits: v.bool(b.blockExploits),
    advancedConfig: v.rawConfig(b.advancedConfig), enabled: b.enabled === undefined ? true : v.bool(b.enabled),
    geo: geoInput(b.geo),
    redirects: redirectsInput(b.redirects),
  };
  if (b.crowdsec !== undefined || !selfId) r.crowdsec = crowdsecHostInput(b.crowdsec);
  scheduleField(r, b, 'redirectionHosts', selfId);
  return r;
}

function deadHostInput(b, selfId) {
  const domains = v.domainList(b.domains);
  assertDomainsFree(domains, 'deadHosts', selfId);
  const h = {
    domains, certificateId: certRef(b.certificateId), sslForced: v.bool(b.sslForced),
    http2: b.http2 === undefined ? true : v.bool(b.http2), hsts: v.bool(b.hsts), hstsSubdomains: v.bool(b.hstsSubdomains),
    advancedConfig: v.rawConfig(b.advancedConfig), enabled: b.enabled === undefined ? true : v.bool(b.enabled),
    geo: geoInput(b.geo),
  };
  if (b.crowdsec !== undefined || !selfId) h.crowdsec = crowdsecHostInput(b.crowdsec);
  scheduleField(h, b, 'deadHosts', selfId);
  return h;
}

const RESERVED_PORTS = () => new Set([80, 443, config.adminPort, config.nginxProbePort]);
function streamInput(b, selfId) {
  const prevSni = selfId ? store.data.streams.find((x) => x.id === selfId)?.sni : null;
  // Absent de la requête (ancien client, intégration) : routes actuelles conservées, et revérifiées
  const sniReq = b.sni === undefined ? prevSni : b.sni;
  // Autres noms refusés : la destination par défaut ne sert pas, elle est facultative
  // (le panel la masque : une valeur vide ou invalide y est donc ignorée)
  const validDest = () => {
    try {
      return !!(v.hostValue(b.forwardHost, '') && v.port(b.forwardPort, ''));
    } catch {
      return false;
    }
  };
  const noDest = v.bool(sniReq?.enabled) && sniRejects(sniReq, prevSni) && !validDest();
  const s = {
    incomingPort: v.port(b.incomingPort, 'Port entrant'),
    forwardHost: noDest ? '' : v.hostValue(b.forwardHost, 'Hôte de destination'),
    forwardPort: noDest ? 0 : v.port(b.forwardPort, 'Port de destination'),
    tcp: b.tcp === undefined ? true : v.bool(b.tcp),
    udp: v.bool(b.udp),
    certificateId: certRef(b.certificateId),
    enabled: b.enabled === undefined ? true : v.bool(b.enabled),
  };
  if (!s.tcp && !s.udp) throw new v.ValidationError('Choisissez TCP, UDP ou les deux');
  if (s.certificateId && !s.tcp) throw new v.ValidationError('Le SSL ne s\'applique qu\'au TCP : activez TCP ou retirez le certificat');
  if (RESERVED_PORTS().has(s.incomingPort)) throw new v.ValidationError(`Le port ${s.incomingPort} est réservé`);
  if (store.data.streams.some((x) => x.id !== selfId && x.incomingPort === s.incomingPort)) throw new v.ValidationError('Ce port entrant est déjà utilisé par un autre stream');
  s.sni = sniInput(sniReq, s, prevSni);
  // Toujours une destination valide en mémoire (retour à une version plus ancienne, refus décoché) : la première route
  if (noDest) Object.assign(s, { forwardHost: s.sni.routes[0].forwardHost, forwardPort: s.sni.routes[0].forwardPort });
  scheduleField(s, b, 'streams', selfId);
  return s;
}

// Routage SNI d'un stream TCP : nom de domaine annoncé par le client TLS → service qui gère son propre TLS
// Refus des autres noms. Absent de la requête : réglage actuel conservé, pour ne jamais rouvrir le port sans le dire.
const sniRejects = (c, prev) => (c?.rejectOthers === undefined ? !!prev?.rejectOthers : v.bool(c.rejectOthers));
function sniInput(c, s, prev) {
  if (!c || typeof c !== 'object') return { enabled: false, rejectOthers: false, routes: [] };
  const list = Array.isArray(c.routes) ? c.routes : [];
  if (list.length > 50) throw new v.ValidationError('Routage SNI : 50 routes au maximum');
  const seen = new Set();
  const routes = list.map((r, i) => {
    const n = `Routage SNI, route ${i + 1}`;
    const domains = v.domainList(r?.domains, n);
    for (const d of domains) {
      if (seen.has(d)) throw new v.ValidationError(`Routage SNI : le domaine ${d} figure dans deux routes`);
      seen.add(d);
    }
    return { domains, forwardHost: v.hostValue(r.forwardHost, `${n} : hôte de destination`), forwardPort: v.port(r.forwardPort, `${n} : port de destination`) };
  });
  const enabled = v.bool(c.enabled);
  if (enabled) {
    if (!routes.length) throw new v.ValidationError('Routage SNI : ajoutez au moins une route (nom de domaine → destination)');
    if (!s.tcp || s.udp) throw new v.ValidationError('Le routage SNI ne concerne que le TCP : désactivez l\'UDP');
    if (s.certificateId) throw new v.ValidationError('Le routage SNI transmet le TLS sans le déchiffrer : retirez le certificat (onglet SSL)');
  }
  return { enabled, rejectOthers: sniRejects(c, prev), routes };
}

// Désactivation programmée (date et heure précises). Absente de la requête (ancien client, intégration) :
// la valeur enregistrée est conservée à la modification.
function scheduleField(x, b, key, selfId) {
  if (b.disableAt === undefined && selfId) return;
  const prev = selfId ? store.data[key].find((e) => e.id === selfId)?.disableAt : null;
  x.disableAt = expiry.disableAtInput(b.disableAt, prev);
}

// ---------------------------------------------------------------------------
// Sessions d'administration
// ---------------------------------------------------------------------------
function createSession(reply, req, user, method = 'password') {
  const raw = v.randomId(32);
  const hours = Number(store.settings.adminSessionHours) || 12;
  store.data.sessions.push({ id: sha(raw), userId: user.id, method, createdAt: Date.now(), expiresAt: Date.now() + hours * 3600e3, ip: req.ip, ua: String(req.headers['user-agent'] || '').slice(0, 200) });
  user.lastLogin = new Date().toISOString();
  store.save();
  reply.setCookie(ADMIN_COOKIE, raw, { path: '/', httpOnly: true, sameSite: 'lax', secure: req.protocol === 'https', maxAge: hours * 3600 });
}

function currentSession(req) {
  const raw = req.cookies?.[ADMIN_COOKIE];
  if (!raw) return null;
  const s = store.data.sessions.find((x) => x.id === sha(raw));
  return s && s.expiresAt >= Date.now() ? s : null;
}

// ------------------------- Double authentification --------------------------
// Obligatoire selon Paramètres (par défaut : administrateurs). Ne concerne que les connexions par mot de passe :
// le SSO gère sa propre double authentification, et les jetons d'API ne sont pas concernés.
export function mfaRequiredFor(u) {
  const rule = store.settings.mfaRequired || 'admins';
  return rule === 'all' || (rule === 'admins' && (u.role || 'admin') === 'admin');
}
// Session ouverte par mot de passe d'un compte qui doit d'abord activer la double authentification
function mfaSetupPending(req, u) {
  const s = currentSession(req);
  return !!(s && (s.method || 'password') === 'password' && mfaRequiredFor(u) && !u.totp?.enabled);
}
const MFA_SETUP_ALLOWED = [/^\/api\/me(\/2fa(\/.*)?)?$/];
const mfaTickets = new Map(); // étape 2 de la connexion : ticket → { userId, exp, tries }

function currentUser(req) {
  const raw = req.cookies?.[ADMIN_COOKIE];
  if (!raw) return null;
  const s = store.data.sessions.find((x) => x.id === sha(raw));
  if (!s || s.expiresAt < Date.now()) return null;
  const u = store.data.users.find((x) => x.id === s.userId);
  if (!u || u.disabled || expiry.accountExpired(u)) return null;
  return u;
}

// Gravatar : empreinte SHA-256 de l'e-mail (calculée ici car l'interface peut être en HTTP)
function avatarHash(email) {
  if (!store.settings.gravatar || !email || !email.includes('@')) return null;
  return crypto.createHash('sha256').update(String(email).trim().toLowerCase()).digest('hex');
}
const ownerOf = (x) => store.data.users.find((u) => u.id === x.ownerId) || store.data.users[0];
// ---------------------------------------------------------------------------
// Rôles et jetons d'API
// ---------------------------------------------------------------------------
export const ROLES = { admin: 'Administrateur', manager: 'Gestionnaire', viewer: 'Lecture seule' };
const RANK = { viewer: 1, manager: 2, admin: 3 };
// Réservé aux administrateurs : comptes, paramètres, diagnostic, application manuelle de nginx
const ADMIN_ONLY = [/^\/api\/notify(\/|$)/, /^\/api\/ct\/settings$/, /^\/api\/lockdown(\/|$)/, /^\/api\/users(\/|$)/, /^\/api\/settings(\/|$)/, /^\/api\/crowdsec\/settings$/, /^\/api\/crowdsec\/blocklists\//, /^\/api\/diagnostic$/, /^\/api\/nginx\//, /^\/api\/geo\/(update|reset)$/];
// Accessible à tous pour leur propre compte, double authentification comprise (pas avec un jeton d'API : un jeton
// volé remplacerait sinon la double authentification du compte)
const SELF = [/^\/api\/me(\/|$)/, /^\/api\/tokens(\/|$)/];

export function allowed(role, method, pathname, viaToken = false) {
  if (SELF.some((r) => r.test(pathname))) return !viaToken;
  // Mise à jour de RPM : administrateurs connectés seulement (pas avec un jeton d'API)
  if (/^\/api\/update(\/|$)/.test(pathname)) return role === 'admin' && !viaToken;
  if (role === 'admin') return true;
  if (ADMIN_ONLY.some((r) => r.test(pathname))) return false;
  if (role === 'manager') return true;
  return method === 'GET' || method === 'HEAD';
}

const TOKEN_PREFIX = 'rpm_';
function tokenFromRequest(req) {
  const h = String(req.headers.authorization || '');
  const m = /^Bearer\s+(rpm_[A-Za-z0-9_-]{20,100})$/.exec(h.trim());
  return m ? m[1] : null;
}
function userFromToken(req) {
  const raw = tokenFromRequest(req);
  if (!raw) return null;
  const t = store.data.apiTokens.find((x) => x.hash === sha(raw));
  if (!t || (t.expiresAt && Date.parse(t.expiresAt) < Date.now())) return null;
  const u = store.data.users.find((x) => x.id === t.userId);
  if (!u || u.disabled || expiry.accountExpired(u)) return null;
  // Adresses autorisées : un jeton restreint n'est accepté que depuis ces IP ou plages
  const ip = normIp(req.ip);
  if (!tokenIpAllowed(t, ip)) {
    if (!t.lastRefusedAt || Date.now() - Date.parse(t.lastRefusedAt) > 60e3 || t.lastRefusedIp !== ip) {
      t.lastRefusedAt = new Date().toISOString();
      t.lastRefusedIp = ip;
      store.audit(u.email, 'jeton d\'API refusé : adresse non autorisée', `${t.name} (${ip})`);
      store.save();
    }
    return { refused: ip };
  }
  // Dernière utilisation : enregistrée au plus une fois par minute
  if (!t.lastUsedAt || Date.now() - Date.parse(t.lastUsedAt) > 60e3) {
    t.lastUsedAt = new Date().toISOString();
    t.lastUsedIp = req.ip;
    store.save();
  }
  return { user: u, token: t };
}
// Clé de la ligne de commande (deploy : /usr/local/bin/rpm-proxy → src/cli.js)
const cliKey = () => v.cliKeyOf(store.secret);
const CLI_USER = { id: 0, email: 'ligne de commande', name: 'Ligne de commande', role: 'admin' };
function cliRequest(req) {
  const a = normIp(req.socket?.remoteAddress);
  if (!(a.startsWith('127.') || a === '::1' || localAddrs.has(a))) return false;
  const x = Buffer.from(String(req.headers['x-rpm-cli']));
  const y = Buffer.from(cliKey());
  return x.length === y.length && crypto.timingSafeEqual(x, y);
}
const normIp = (ip) => String(ip || '').replace(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/i, '$1');
const tokenIpAllowed = (t, ip) => !(t.allowedIps || []).length || t.allowedIps.some((c) => crowdsec.ipInCidr(ip, c));
// Liste d'IP ou de plages CIDR (vide : toutes les adresses)
function tokenIps(value) {
  const list = v.stringList(value).slice(0, 50);
  for (const c of list) if (!crowdsec.validIpOrCidr(c)) throw new v.ValidationError(`Adresse autorisée invalide « ${c} » (IP ou plage CIDR, ex. 192.168.1.10 ou 192.168.128.0/22)`);
  return list;
}
// Rôle effectif : celui du compte, ou « lecture seule » pour un jeton restreint
const effectiveRole = (u, t) => (t && t.readOnly ? 'viewer' : u.role || 'admin');
const publicToken = (t) => ({ id: t.id, name: t.name, prefix: t.prefix, readOnly: !!t.readOnly, allowedIps: t.allowedIps || [], lastRefusedAt: t.lastRefusedAt || null, lastRefusedIp: t.lastRefusedIp || null, regeneratedAt: t.regeneratedAt || null, createdAt: t.createdAt, expiresAt: t.expiresAt, lastUsedAt: t.lastUsedAt || null, lastUsedIp: t.lastUsedIp || null, userId: t.userId, owner: store.data.users.find((u) => u.id === t.userId)?.email || '?', ownerDisabled: !!store.data.users.find((u) => u.id === t.userId)?.disabled });

// Date et heure lisibles pour le journal d'audit
const fmtWhen = (iso) => new Date(iso).toLocaleString('fr-FR', { dateStyle: 'short', timeStyle: 'short' });
const publicUser = (u) => ({ id: u.id, role: u.role || 'admin', avatar: avatarHash(u.email), email: u.email, name: u.name, disabled: !!u.disabled, sso: !!u.oidcSub, hasPassword: !!u.passwordHash, mfa: !!u.totp?.enabled, mfaRequired: !!u.passwordHash && mfaRequiredFor(u), recoveryLeft: u.totp?.enabled ? (u.totp.recovery || []).length : null, createdAt: u.createdAt, lastLogin: u.lastLogin, ssoCheck: ssoVerify.publicSsoState(u), disableAt: u.disableAt || null, expiredAt: u.disabledBy === 'expiry' ? u.autoDisabledAt || null : null });

const failures = new Map();
const DUMMY_HASH = await v.hashPassword(v.randomId());
setInterval(() => {
  const limit = Date.now() - 10 * 60e3;
  for (const [ip, f] of failures) if (!f.some((t) => t > limit)) failures.delete(ip);
}, 60e3).unref();
function rateLimit(ip) {
  const now = Date.now();
  const f = (failures.get(ip) || []).filter((t) => t > now - 10 * 60e3);
  failures.set(ip, f);
  if (f.length >= 10) throw httpError(429, 'Trop de tentatives, réessayez dans quelques minutes.');
}

// Adresses de cette machine : nginx local s'y connecte (127.0.0.1 ou IP réseau du conteneur)
let localAddrs = new Set();
function refreshLocalAddrs() {
  const s = new Set(['127.0.0.1', '::1']);
  for (const list of Object.values(os.networkInterfaces())) for (const a of list || []) s.add(a.address.replace(/%.*$/, ''));
  localAddrs = s;
}
refreshLocalAddrs();
setInterval(refreshLocalAddrs, 60e3).unref();
function isTrustedHop(addr) {
  const a = String(addr || '').replace(/^::ffff:/, '');
  if (a.startsWith('127.') || a === '::1') return true;
  return config.trustLocalIps && localAddrs.has(a);
}

function validCidr(address) {
  if (address === 'all') return true;
  const [ip, prefix, extra] = address.split('/');
  const fam = net.isIP(ip);
  const okPrefix = prefix === undefined || (/^\d{1,3}$/.test(prefix) && Number(prefix) <= (fam === 6 ? 128 : 32));
  return !!fam && extra === undefined && okPrefix;
}

function originOf(req) {
  return `${req.protocol}://${req.host}`.toLowerCase();
}

// Chemin servant aux contrôles d'accès : le motif de la route trouvée par le routeur (ex. /api/users/:id),
// jamais l'adresse brute. Le routeur décode les %XX avant de choisir la route : sur l'adresse brute,
// « /%61pi/users » échappait au contrôle de session tout en atteignant /api/users.
const routePath = (req) => req.routeOptions?.url || '';
// Chemin brut sans les paramètres (?…)
const rawPath = (req) => String(req.raw?.url ?? req.url).split('?')[0];

// ---------------------------------------------------------------------------
export function buildAdmin() {
  const app = Fastify({ logger: false, trustProxy: (addr) => isTrustedHop(addr), bodyLimit: 1024 * 1024 });
  // Corps JSON vide accepté (POST sans paramètre envoyé avec « Content-Type: application/json »)
  // (analyseur de Fastify conservé : il refuse __proto__ et constructor.prototype)
  const jsonParser = app.getDefaultJsonParser('error', 'error');
  app.removeContentTypeParser('application/json');
  app.addContentTypeParser('application/json', { parseAs: 'string' }, (req, body, done) => {
    if (!body || !body.trim()) return done(null, {});
    jsonParser(req, body, done);
  });
  app.register(cookie);
  app.register(fstatic, { root: publicDir, index: 'index.html' });

  app.setErrorHandler((err, req, reply) => {
    const status = err.statusCode || 500;
    if (!err.statusCode) {
      console.error('[admin]', err);
      // Les erreurs inattendues ne révèlent pas de détail interne au navigateur
      return reply.code(500).send({ error: 'Erreur interne, consultez journalctl -u rpm-proxy' });
    }
    if (status >= 500) console.error('[admin]', err.message);
    reply.code(status).send({ error: err.message || 'Erreur' });
  });

  // Chemin encodé (%XX) refusé : le panel n'en utilise jamais, et le routeur le décoderait
  // (« /%61pi/… » = « /api/… »). Les paramètres après « ? » restent libres.
  app.addHook('onRequest', async (req) => {
    if (rawPath(req).includes('%')) throw httpError(400, 'Adresse invalide');
  });

  // En-têtes de sécurité sur toutes les réponses du panel
  app.addHook('onSend', async (req, reply) => {
    // Pages publiques des hôtes (défi, liens d'accès) : elles posent leur propre politique
    if (routePath(req).startsWith('/__rpm/')) return;
    reply.header('Content-Security-Policy', "default-src 'self'; script-src 'self' 'unsafe-eval'; style-src 'self' 'unsafe-inline'; img-src 'self' data: https://gravatar.com https://www.gravatar.com; connect-src 'self'; frame-ancestors 'none'; form-action 'self'; base-uri 'none'; object-src 'none'");
    reply.header('X-Frame-Options', 'DENY');
    reply.header('X-Content-Type-Options', 'nosniff');
    reply.header('Referrer-Policy', 'no-referrer');
    reply.header('Cross-Origin-Opener-Policy', 'same-origin');
    reply.header('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
    const file = rawPath(req);
    if (file.startsWith('/api/') || routePath(req).startsWith('/api/')) reply.header('Cache-Control', 'no-store');
    // Application installable : manifeste, service worker et page toujours relus (mises à jour de RPM)
    if (file === '/manifest.webmanifest') reply.header('content-type', 'application/manifest+json; charset=utf-8');
    if (file === '/sw.js' || file === '/manifest.webmanifest' || file === '/' || file === '/index.html') reply.header('Cache-Control', 'no-cache');
  });

  // CrowdSec : un client bloqué n'accède pas non plus au panel
  app.addHook('onRequest', async (req) => {
    if (crowdsec.isDenied(req.ip)) throw httpError(403, 'Accès refusé');
    // Mode urgence : panel accessible depuis le réseau local seulement
    if (lockdown.isActive() && !lockdown.exempt(req.ip)) throw httpError(403, 'Mode urgence actif : panel accessible depuis le réseau local seulement');
  });

  // Anti-CSRF : toute requête qui modifie quelque chose doit venir du panel lui-même
  app.addHook('onRequest', async (req) => {
    if (['GET', 'HEAD', 'OPTIONS'].includes(req.method) || !(routePath(req).startsWith('/api/') || rawPath(req).startsWith('/api/'))) return;
    const origin = req.headers.origin;
    const site = req.headers['sec-fetch-site'];
    if (site && !['same-origin', 'none'].includes(site)) throw httpError(403, 'Requête inter-sites refusée');
    if (origin && origin.toLowerCase() !== originOf(req)) throw httpError(403, 'Origine de la requête refusée');
  });

  // Toute requête /api/* (hors /api/auth/*) exige une session ou un jeton d'API, puis le rôle adéquat.
  // Décision prise sur la route réellement atteinte (voir routePath), pas sur l'adresse envoyée.
  app.addHook('preHandler', async (req) => {
    const pathname = routePath(req);
    if (!pathname.startsWith('/api/') || pathname.startsWith('/api/auth/')) return;
    // Ligne de commande « rpm-proxy » sur cette machine : clé dérivée de secret.key (lisible par root et
    // l'utilisateur rpm-proxy seulement), acceptée depuis une adresse locale uniquement
    if (req.headers['x-rpm-cli'] !== undefined) {
      if (!cliRequest(req)) throw httpError(401, 'Clé de la ligne de commande invalide.');
      req.user = CLI_USER;
      req.role = 'admin';
      req.cli = true;
      if (!allowed('admin', req.method, pathname, true)) throw httpError(403, 'Action impossible depuis la ligne de commande.');
      return;
    }
    let u = currentUser(req);
    if (!u && tokenFromRequest(req)) {
      const r = userFromToken(req);
      if (!r) throw httpError(401, 'Jeton d\'API invalide, expiré ou révoqué.');
      if (r.refused) throw httpError(403, `Jeton d'API non autorisé depuis l'adresse ${r.refused}.`);
      u = r.user;
      req.token = r.token;
    }
    if (!u) throw httpError(401, 'Session expirée, reconnectez-vous.');
    req.user = u;
    req.role = effectiveRole(u, req.token);
    if (!req.token && mfaSetupPending(req, u) && !MFA_SETUP_ALLOWED.some((r) => r.test(pathname))) {
      throw httpError(403, 'Activez d\'abord la double authentification (obligatoire pour votre compte).');
    }
    if (!allowed(req.role, req.method, pathname, !!req.token)) {
      throw httpError(403, req.token && SELF.some((r) => r.test(pathname)) ? 'Action impossible avec un jeton d\'API.' : `Action non autorisée pour le rôle « ${ROLES[req.role]} ».`);
    }
    // Compte SSO : vérifié auprès du fournisseur avant toute modification (Paramètres → SSO → vérification)
    if (!['GET', 'HEAD', 'OPTIONS'].includes(req.method)) {
      const refused = await ssoVerify.gate(u);
      if (refused) throw httpError(refused.status, refused.message);
      // Le rôle a pu changer chez le fournisseur : nouvelle décision avec le rôle à jour
      req.role = effectiveRole(u, req.token);
      if (!allowed(req.role, req.method, pathname, !!req.token)) throw httpError(403, `Action non autorisée pour le rôle « ${ROLES[req.role]} » (rôle mis à jour par le SSO).`);
    }
  });

  const audit = (req, action, detail) => store.audit(req.user ? `${req.user.email}${req.token ? ` (jeton « ${req.token.name} »)` : ''}` : null, action, detail);

  // Défi anti-robots et liens d'accès : pages relayées par nginx depuis les hôtes proxy
  registerEdge(app, {
    onLinkUsed: (link, h, ctx) => store.audit(null, "lien d'accès ouvert", `« ${link.label} » sur ${h.domains[0]} depuis ${ctx.ip}`),
  });

  // ------------------------------- Auth --------------------------------------
  app.get('/api/auth/status', async (req) => {
    const u = currentUser(req);
    const o = store.settings.oidc;
    return {
      authenticated: !!u,
      user: u ? publicUser(u) : null,
      mfaSetupRequired: !!u && mfaSetupPending(req, u),
      roles: ROLES,
      localLogin: store.settings.localLoginEnabled,
      oidc: o.enabled ? { label: o.buttonLabel || 'Se connecter avec le SSO' } : null,
      lockdown: u && lockdown.isActive() ? (({ since, until, auto, reason, by }) => ({ active: true, since, until, auto, reason, by }))(lockdown.state()) : null,
      ctAlerts: u ? ct.unacknowledged() : 0,
    };
  });

  app.post('/api/auth/login', async (req, reply) => {
    if (!store.settings.localLoginEnabled) throw httpError(403, 'La connexion par mot de passe est désactivée. Utilisez le SSO.');
    rateLimit(req.ip);
    const email = String(req.body?.email || '').trim().toLowerCase();
    const u = store.data.users.find((x) => x.email === email && !x.disabled && !expiry.accountExpired(x));
    // Même coût de calcul que le compte existe ou non (pas d'énumération par le temps de réponse)
    const ok = await v.verifyPassword(String(req.body?.password || ''), u?.passwordHash || DUMMY_HASH) && !!u?.passwordHash;
    if (!ok) {
      failures.get(req.ip).push(Date.now());
      store.audit(email, 'échec de connexion', req.ip);
      throw httpError(401, 'Identifiants incorrects');
    }
    // Double authentification : le mot de passe ne suffit pas, un code est demandé à l'étape suivante
    if (u.totp?.enabled) {
      const ticket = v.randomId(32);
      mfaTickets.set(sha(ticket), { userId: u.id, exp: Date.now() + 5 * 60e3, tries: 0 });
      for (const [k, t] of mfaTickets) if (t.exp < Date.now()) mfaTickets.delete(k);
      return { mfaRequired: true, ticket };
    }
    createSession(reply, req, u);
    store.audit(u.email, 'connexion', 'mot de passe');
    store.save();
    return { ok: true, mfaSetupRequired: mfaRequiredFor(u) };
  });

  app.post('/api/auth/login/2fa', async (req, reply) => {
    rateLimit(req.ip);
    const key = sha(String(req.body?.ticket || ''));
    const t = mfaTickets.get(key);
    if (!t || t.exp < Date.now()) {
      mfaTickets.delete(key);
      throw httpError(401, 'Étape expirée : reconnectez-vous avec votre mot de passe.');
    }
    const u = store.data.users.find((x) => x.id === t.userId && !x.disabled && !expiry.accountExpired(x));
    if (!u?.totp?.enabled) throw httpError(401, 'Étape expirée : reconnectez-vous avec votre mot de passe.');
    const code = String(req.body?.code || '').trim();
    let how = null;
    const counter = totp.verify(u.totp.secret, code, u.totp.lastCounter ?? -1);
    if (counter !== null) {
      u.totp.lastCounter = counter;
      how = 'mot de passe + code';
    } else if (code.replace(/[^a-z0-9]/gi, '').length === 8) {
      const h = totp.hashRecovery(code);
      const i = (u.totp.recovery || []).indexOf(h);
      if (i >= 0) {
        u.totp.recovery.splice(i, 1);
        how = `mot de passe + code de secours (${u.totp.recovery.length} restant${u.totp.recovery.length > 1 ? 's' : ''})`;
      }
    }
    if (!how) {
      failures.get(req.ip).push(Date.now());
      if (++t.tries >= 5) mfaTickets.delete(key);
      store.audit(u.email, 'échec de connexion', `code de double authentification incorrect (${req.ip})`);
      throw httpError(401, t.tries >= 5 ? 'Trop d\'essais : reconnectez-vous avec votre mot de passe.' : 'Code incorrect');
    }
    mfaTickets.delete(key);
    createSession(reply, req, u);
    store.audit(u.email, 'connexion', how);
    store.save();
    return { ok: true, recoveryLeft: u.totp.recovery.length };
  });

  app.post('/api/auth/logout', async (req, reply) => {
    const raw = req.cookies?.[ADMIN_COOKIE];
    if (raw) {
      store.data.sessions = store.data.sessions.filter((s) => s.id !== sha(raw));
      store.save();
    }
    reply.clearCookie(ADMIN_COOKIE, { path: '/' });
    return { ok: true };
  });

  const loginError = (reply, msg) => reply.redirect('/#/login?error=' + encodeURIComponent(msg));

  app.get('/api/auth/oidc/start', async (req, reply) => {
    const origin = originOf(req);
    if (!allowedOrigins().includes(origin)) {
      const httpsTwin = origin.replace(/^http:/, 'https:');
      if (origin.startsWith('http:') && allowedOrigins().includes(httpsTwin)) {
        return loginError(reply, `Vous consultez le panel en HTTP (${origin}). Ouvrez ${httpsTwin} pour vous connecter avec le SSO.`);
      }
      return loginError(reply, `L'adresse ${origin} n'est pas autorisée pour la connexion SSO. Ajoutez-la dans Paramètres → SSO → « Adresses du panel » (et l'URL de retour correspondante chez votre fournisseur).`);
    }
    try {
      const { url, state } = await beginLogin(origin);
      reply.setCookie(STATE_COOKIE, state, { path: '/api/auth/oidc', httpOnly: true, sameSite: 'lax', secure: req.protocol === 'https', maxAge: 600 });
      return reply.redirect(url);
    } catch (e) {
      return loginError(reply, e.message);
    }
  });

  app.get('/api/auth/oidc/callback', async (req, reply) => {
    const origin = originOf(req);
    reply.clearCookie(STATE_COOKIE, { path: '/api/auth/oidc' });
    let identity;
    try {
      identity = await completeLogin(new URL(req.url, origin), origin, req.cookies?.[STATE_COOKIE]);
    } catch (e) {
      return loginError(reply, e.message);
    }
    const deny = async (msg) => {
      store.audit(identity.email || identity.sub, 'refus connexion SSO', msg);
      store.save();
      const idp = await endSessionUrl();
      return reply.code(403).type('text/html').send(page('Accès refusé', msg, {
        status: '403', actions: btn('/', 'Retour') + (idp ? btn(idp, 'Changer de compte', true) : ''),
      }));
    };
    const role = ssoRole(identity);
    if (!role) {
      return deny(`${identity.name} (${identity.email || identity.sub}) n'a accès à aucun rôle.\nVérifiez les groupes (administrateurs, gestionnaires, lecture seule) ou les e-mails administrateurs dans Paramètres → SSO.`);
    }
    const users = store.data.users;
    let u = users.find((x) => x.oidcSub === identity.sub);
    if (!u && identity.email && identity.emailVerified) u = users.find((x) => x.email === identity.email);
    if (!u) {
      if (!store.settings.oidc.autoCreateAdmins) return deny(`Aucun compte administrateur n'existe pour ${identity.email || identity.sub}. Créez-le dans « Administrateurs » avec la même adresse e-mail.`);
      u = { id: store.nextIdFor('users'), email: identity.email || `${identity.sub}@oidc`, name: identity.name, role, passwordHash: null, disabled: false, createdAt: new Date().toISOString() };
      users.push(u);
      store.audit(u.email, 'compte créé via SSO', `${identity.name} — ${ROLES[role]}`);
    }
    // Date de désactivation atteinte : refusé (un administrateur doit réactiver le compte)
    if (expiry.accountExpired(u)) return deny('Ce compte a atteint sa date de désactivation.');
    // Compte désactivé par la vérification SSO (perte du groupe) : réactivé par cette connexion réussie
    if (!ssoVerify.onSsoLogin(u, identity.refreshToken, identity.sub)) return deny('Ce compte est désactivé.');
    // Le rôle suit les groupes du fournisseur à chaque connexion SSO
    if (u.role !== role) {
      store.audit(u.email, 'rôle mis à jour via SSO', `${ROLES[u.role] || '?'} → ${ROLES[role]}`);
      u.role = role;
    }
    u.oidcSub = identity.sub;
    u.name = identity.name || u.name;
    createSession(reply, req, u, 'oidc');
    store.audit(u.email, 'connexion', 'SSO OpenID');
    store.save();
    return reply.redirect('/#/');
  });

  // ----------------------------- Tableau de bord -----------------------------
  app.get('/api/dashboard', async () => {
    refreshExpiry();
    const d = store.data;
    const soon = Date.now() + 21 * 86400e3;
    return {
      proxyHosts: d.proxyHosts.length,
      redirectionHosts: d.redirectionHosts.length,
      deadHosts: d.deadHosts.length,
      accessLists: d.accessLists.length,
      streams: d.streams.length,
      certificates: d.certificates.length,
      expiringSoon: d.certificates.filter((c) => c.expiresAt && Date.parse(c.expiresAt) < soon).map((c) => ({ id: c.id, domains: c.domains, niceName: c.niceName, expiresAt: c.expiresAt })),
      certErrors: d.certificates.filter((c) => c.status === 'error').map((c) => ({ id: c.id, domains: c.domains })),
      oidcEnabled: store.settings.oidc.enabled,
      callbackUrls: allowedOrigins().map(callbackUrl),
    };
  });

  // Statistiques du trafic, lues dans les journaux d'accès nginx (cache de 60 s)
  app.get('/api/dashboard/stats', async (req) => getStats(String(req.query.range || '24h'), { fresh: req.query.fresh === '1', filters: String(req.query.filters || '[]').slice(0, 4000) }));

  // ------------------------------ Jetons d'API -------------------------------
  // Chacun gère ses jetons ; un administrateur voit et peut révoquer ceux de tous
  app.get('/api/tokens', async (req) => store.data.apiTokens.filter((t) => req.role === 'admin' || t.userId === req.user.id).map(publicToken));
  app.post('/api/tokens', async (req) => {
    const b = req.body || {};
    const name = String(b.name || '').trim().slice(0, 60);
    if (!name) throw new v.ValidationError('Donnez un nom au jeton (ex. « Home Assistant »)');
    let expiresAt = null;
    if (b.expiresDays !== undefined && b.expiresDays !== null && b.expiresDays !== '' && Number(b.expiresDays) !== 0) {
      const n = Number(b.expiresDays);
      if (!Number.isInteger(n) || n < 1 || n > 3650) throw new v.ValidationError('Durée de validité invalide');
      expiresAt = new Date(Date.now() + n * 86400e3).toISOString();
    }
    const allowedIps = tokenIps(b.allowedIps);
    const raw = TOKEN_PREFIX + crypto.randomBytes(30).toString('base64url');
    const t = { id: store.nextId(), userId: req.user.id, name, hash: sha(raw), prefix: raw.slice(0, 10), readOnly: v.bool(b.readOnly) || (req.user.role || 'admin') === 'viewer', allowedIps, createdAt: new Date().toISOString(), expiresAt };
    store.data.apiTokens.push(t);
    audit(req, 'jeton d\'API créé', `${name}${t.readOnly ? ' (lecture seule)' : ''}${allowedIps.length ? ` (adresses : ${allowedIps.join(', ')})` : ''}`);
    store.save();
    return { ...publicToken(t), token: raw };
  });
  const ownToken = (req) => {
    const t = store.data.apiTokens.find((x) => x.id === Number(req.params.id));
    if (!t || (req.role !== 'admin' && t.userId !== req.user.id)) throw httpError(404, 'Introuvable');
    return t;
  };
  // Modification : nom et adresses autorisées (les droits et l'échéance restent ceux de la création)
  app.put('/api/tokens/:id', async (req) => {
    const t = ownToken(req);
    const b = req.body || {};
    if (b.name !== undefined) {
      const name = String(b.name || '').trim().slice(0, 60);
      if (!name) throw new v.ValidationError('Donnez un nom au jeton');
      t.name = name;
    }
    if (b.allowedIps !== undefined) t.allowedIps = tokenIps(b.allowedIps);
    audit(req, 'jeton d\'API modifié', `${t.name}${t.allowedIps?.length ? ` (adresses : ${t.allowedIps.join(', ')})` : ' (toutes les adresses)'}`);
    store.save();
    return publicToken(t);
  });
  // Régénération : nouveau secret, l'ancien cesse immédiatement de fonctionner ; réglages conservés
  app.post('/api/tokens/:id/regenerate', async (req) => {
    const t = ownToken(req);
    if (t.expiresAt && Date.parse(t.expiresAt) < Date.now()) throw new v.ValidationError('Jeton expiré : créez-en un nouveau');
    const raw = TOKEN_PREFIX + crypto.randomBytes(30).toString('base64url');
    t.hash = sha(raw);
    t.prefix = raw.slice(0, 10);
    t.regeneratedAt = new Date().toISOString();
    t.lastUsedAt = null;
    t.lastUsedIp = null;
    audit(req, 'jeton d\'API régénéré', t.name);
    store.save();
    return { ...publicToken(t), token: raw };
  });
  app.delete('/api/tokens/:id', async (req) => {
    const t = store.data.apiTokens.find((x) => x.id === Number(req.params.id));
    if (!t || (req.role !== 'admin' && t.userId !== req.user.id)) throw httpError(404, 'Introuvable');
    store.data.apiTokens = store.data.apiTokens.filter((x) => x !== t);
    audit(req, 'jeton d\'API révoqué', t.name);
    store.save();
    return { ok: true };
  });

  // -------------------------------- CrowdSec ---------------------------------
  app.get('/api/crowdsec/blocked', async (req) => blockedClients(String(req.query.range || '24h'), { fresh: req.query.fresh === '1' }));
  app.get('/api/crowdsec', async (req) => ({ ...crowdsec.overview(), settings: store.settings.crowdsec, myIp: String(req.ip || '').replace(/^::ffff:/, '') }));
  // Lecture pour tous les rôles : état général affiché dans l'onglet « CrowdSec » des hôtes
  app.get('/api/crowdsec/global', async () => {
    const s = store.settings.crowdsec;
    return { enabled: s.enabled !== false, mode: s.mode, scenarios: crowdsec.HOST_SCENARIOS.map((key) => ({ key, label: crowdsec.SCENARIOS[key].label, description: crowdsec.SCENARIOS[key].description, enabled: s.scenarios[key] !== false })) };
  });
  app.put('/api/crowdsec/settings', async (req) => {
    const b = req.body || {};
    const s = store.settings.crowdsec;
    if (b.enabled !== undefined) s.enabled = v.bool(b.enabled);
    if (b.mode !== undefined) {
      if (!['ban', 'simulation'].includes(b.mode)) throw new v.ValidationError('Mode inconnu');
      s.mode = b.mode;
    }
    if (b.banMinutes !== undefined) {
      const m = Number(b.banMinutes);
      if (!Number.isFinite(m) || m < 1 || m > 525600) throw new v.ValidationError('Durée de blocage invalide (1 minute à 1 an)');
      s.banMinutes = Math.round(m);
    }
    if (b.ignoreLan !== undefined) s.ignoreLan = v.bool(b.ignoreLan);
    if (b.whitelist !== undefined) {
      const list = v.stringList(b.whitelist);
      for (const c of list) if (!crowdsec.validIpOrCidr(c)) throw new v.ValidationError(`Liste blanche : adresse invalide « ${c} » (IP ou plage CIDR)`);
      s.whitelist = list;
    }
    if (b.shield && typeof b.shield === 'object') {
      const allowPaths = v.stringList(b.shield.allowPaths ?? '').map((p) => v.urlPath(p, 'Bouclier : chemin autorisé'));
      if (allowPaths.length > 50) throw new v.ValidationError('Bouclier : 50 chemins autorisés au maximum');
      s.shield = { sensitive: v.bool(b.shield.sensitive ?? true), scanners: v.bool(b.shield.scanners ?? true), allowPaths };
    }
    if (b.scenarios && typeof b.scenarios === 'object') {
      for (const [k, val] of Object.entries(b.scenarios)) if (crowdsec.SCENARIOS[k]) s.scenarios[k] = v.bool(val);
    }
    // Compatibilité 0.4.1 : les pays bloqués partout sont désormais dans Paramètres → Blocage par pays
    if (b.blockedCountries !== undefined) {
      const list = countryList(b.blockedCountries, 'Pays bloqués partout');
      store.settings.geoBlock = list.length ? { mode: 'deny', countries: list, panel: true } : { mode: 'off', countries: [], panel: false };
    }
    let refreshLists = false;
    if (b.blocklists && typeof b.blocklists === 'object') {
      for (const [k, val] of Object.entries(b.blocklists)) {
        if (!blocklists.SOURCES[k]) continue;
        if (v.bool(val) && !s.blocklists[k]) refreshLists = true;
        s.blocklists[k] = v.bool(val);
      }
    }
    if (b.customBlocklists !== undefined) {
      const list = Array.isArray(b.customBlocklists) ? b.customBlocklists.slice(0, 20) : [];
      s.customBlocklists = list.map((c) => {
        const url = String(c.url || '').trim();
        let u;
        try {
          u = new URL(url);
        } catch {
          throw new v.ValidationError(`Liste personnalisée : adresse invalide « ${url} »`);
        }
        if (!['http:', 'https:'].includes(u.protocol)) throw new v.ValidationError('Liste personnalisée : seules les adresses http(s) sont acceptées');
        const old = (s.customBlocklists || []).find((x) => x.url === url);
        if (!old) refreshLists = true;
        return { id: old?.id || store.nextId(), name: String(c.name || '').trim().slice(0, 60) || u.hostname, url, enabled: c.enabled === undefined ? true : v.bool(c.enabled) };
      });
    }
    if (b.blocklistRefreshHours !== undefined) {
      const h = Number(b.blocklistRefreshHours);
      if (![1, 3, 6, 12, 24].includes(h)) throw new v.ValidationError('Fréquence de mise à jour invalide');
      s.blocklistRefreshHours = h;
    }
    blocklists.prune();
    if (refreshLists) blocklists.refresh().catch(() => {});
    audit(req, 'paramètres CrowdSec modifiés', `${s.enabled ? (s.mode === 'ban' ? 'blocage actif' : 'simulation') : 'désactivé'}, ${s.banMinutes} min`);
    store.save();
    await applyNginx().catch(() => {});
    return { ...crowdsec.overview(), settings: s };
  });
  // Base IP → pays : état, mise à jour, test d'une adresse
  app.get('/api/geo/status', async () => geoupdate.getStatus());
  app.post('/api/geo/update', async (req) => {
    audit(req, 'mise à jour de la base de pays demandée', '');
    return geoupdate.update({ force: true });
  });
  app.post('/api/geo/reset', async (req) => {
    audit(req, 'base de pays embarquée rétablie', '');
    return geoupdate.resetToEmbedded();
  });
  app.get('/api/geo/lookup', async (req) => {
    const ip = String(req.query?.ip || '').trim().replace(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/i, '$1');
    if (!net.isIP(ip)) throw new v.ValidationError('Adresse IP invalide');
    const base = baseCountryOf(ip);
    const fix = base === 'LAN' ? null : overrideOf(ip);
    return { ip, country: geoCountryOf(ip), base, correction: fix ? { cidr: fix.cidr, country: fix.country, note: fix.note || '' } : null };
  });
  // Règle de pays globale (lecture pour tous les rôles : affichée dans l'onglet « Sécurité » des hôtes)
  // Défi anti-robots global (lecture pour tous les rôles : affiché dans l'onglet « Sécurité » des hôtes)
  app.get('/api/challenge/global', async () => globalChallenge());
  // ------------------------- Pare-feu applicatif -------------------------
  app.get('/api/waf/global', async () => ({ ...wafGlobal(), available: nginxCaps().waf }));
  app.get('/api/waf', async (req) => {
    const hostId = req.query?.host ? Number(req.query.host) : null;
    return { available: nginxCaps().waf, global: wafGlobal(), events: waf.list({ hostId }), topRules: waf.topRules(hostId) };
  });
  app.put('/api/settings/waf', async (req) => {
    return mutate(() => {
      const w = wafGlobalInput(req.body || {});
      if (w.mode !== 'off' && !nginxCaps().waf) throw new v.ValidationError('Pare-feu applicatif indisponible : installez ModSecurity (relancez deploy/install.sh).');
      store.settings.waf = w;
      audit(req, 'pare-feu applicatif global modifié', `${{ off: 'désactivé', detect: 'surveillance', block: 'blocage' }[w.mode]}, paranoïa ${w.paranoia}, seuil ${w.threshold}`);
      return publicSettings();
    });
  });
  // Exclure une règle pour un hôte (faux positif repéré dans les alertes)
  app.post('/api/proxy-hosts/:id/waf/exclude', async (req) => {
    const ruleId = String(req.body?.ruleId || '');
    if (!/^\d{3,7}$/.test(ruleId)) throw new v.ValidationError('Numéro de règle invalide');
    return mutate((d) => {
      const h = d.proxyHosts.find((x) => x.id === Number(req.params.id));
      if (!h) throw httpError(404, 'Hôte introuvable');
      h.waf = h.waf || { mode: 'global', excludeRules: [], excludePaths: [] };
      if (!h.waf.excludeRules.includes(ruleId)) h.waf.excludeRules.push(ruleId);
      h.updatedAt = new Date().toISOString();
      audit(req, 'règle du pare-feu exclue', `${ruleId} pour ${h.domains[0]}`);
      return { ok: true, excludeRules: h.waf.excludeRules };
    });
  });

  app.get('/api/ratelimit/global', async () => ({ mode: 'off', rps: 20, burst: 60, ...(store.settings.rateLimit || {}) }));
  app.put('/api/settings/ratelimit', async (req) => {
    return mutate(() => {
      const r = rateGlobalInput(req.body || {});
      store.settings.rateLimit = r;
      audit(req, 'limitation de débit globale modifiée', r.mode === 'off' ? 'désactivée' : `${r.rps} requêtes/s, rafale ${r.burst}`);
      return publicSettings();
    });
  });
  app.put('/api/settings/challenge', async (req) => {
    return mutate(() => {
      const c = challengeInput(req.body || {}, true);
      store.settings.challengeGlobal = c;
      audit(req, 'défi anti-robots global modifié', c.mode === 'off' ? 'désactivé' : c.mode === 'all' ? 'tous les visiteurs' : `tous sauf ${c.countries.join(', ')}`);
      return publicSettings();
    });
  });
  app.get('/api/geo/global', async () => {
    const g = store.settings.geoBlock || { mode: 'off', countries: [] };
    return { mode: g.mode, countries: g.countries };
  });
  app.get('/api/geo/countries', async () => knownCountries());
  app.get('/api/live', async () => live.snapshot());
  app.post('/api/crowdsec/blocklists/refresh', async (req) => {
    audit(req, 'listes de blocage actualisées', String(req.body?.key || 'toutes'));
    return { blocklists: await blocklists.refresh(req.body?.key ? String(req.body.key) : null) };
  });
  app.post('/api/crowdsec/decisions', async (req) => {
    const b = req.body || {};
    const ip = String(b.ip || '').trim();
    if (!crowdsec.validIpOrCidr(ip)) throw new v.ValidationError('Adresse IP ou plage CIDR invalide');
    if (crowdsec.ipInCidr(String(req.ip).replace(/^::ffff:/, ''), ip.includes('/') ? ip : `${ip}`)) throw new v.ValidationError('Vous ne pouvez pas bloquer votre propre adresse');
    if ((store.settings.trustedProxies || []).some((c) => crowdsec.validIpOrCidr(c) && (crowdsec.ipInCidr(ip.split('/')[0], c) || crowdsec.ipInCidr(c.split('/')[0], ip)))) throw new v.ValidationError('Cette adresse est un proxy amont de confiance : la bloquer couperait l\'accès à tous les clients qui passent par lui');
    const minutes = b.minutes === undefined ? undefined : Number(b.minutes);
    if (minutes !== undefined && minutes !== -1 && (!Number.isFinite(minutes) || minutes < 1 || minutes > 525600)) throw new v.ValidationError('Durée invalide');
    const reason = String(b.reason || '').trim().slice(0, 200) || 'Blocage manuel';
    const d = crowdsec.decide({ ip, scenario: 'manual', reason: 'Blocage manuel', detail: reason, origin: 'manual', minutes, user: req.user.email });
    return d;
  });
  app.delete('/api/crowdsec/decisions/:id', async (req) => {
    const d = crowdsec.unban(Number(req.params.id), req.user.email);
    if (!d) throw httpError(404, 'Ce client n\'est plus bloqué');
    return { ok: true };
  });

  // ------------------------------ Proxy hosts --------------------------------
  // Dossiers de cache d'un hôte proxy (toutes versions) : supprimés à sa création (identifiant réutilisé
  // après une remise à zéro des données) et à sa suppression
  // Suppression d'un dossier de cache d'hôte (créé par nginx : par l'assistant root si RPM n'est pas root)
  const rmCacheDir = async (dir) => {
    if (helperEnabled()) await helperCall({ action: 'cache-rm', name: path.basename(dir) }).catch(() => {});
    else await fs.promises.rm(dir, { recursive: true, force: true }).catch(() => {});
  };
  const removeHostCaches = (id) => {
    const base = `${config.cacheDir}-hosts`;
    try {
      for (const f of fs.readdirSync(base)) if (f.startsWith(`h${id}-v`)) rmCacheDir(path.join(base, f));
    } catch { /* pas de cache */ }
  };
  const crud = (route, key, input, render, label) => {
    // Le nom du propriétaire est ajouté pour l'avatar affiché dans les tableaux
    app.get(`/api/${route}`, async () => store.data[key].map((x) => ({
      ...x,
      ownerName: ownerOf(x)?.name || null,
      ownerAvatar: avatarHash(ownerOf(x)?.email),
      ...(key === 'proxyHosts' ? { wafMode: wafCfg(x).mode, wafSource: wafCfg(x).source, rateSource: x.enabled === false ? null : rateCfg(x).general?.source || (rateCfg(x).login ? 'login' : null), challengeSource: x.enabled === false ? null : challengeCfg(x).source, accessLinksActive: (store.data.accessLinks || []).filter((l) => l.hostId === x.id && linkState(l) !== 'expired' && linkState(l) !== 'revoked').length, surgeLimitUntil: hostsurge.activeLimit(x.id)?.until || null } : {}),
    })));
    app.get(`/api/${route}/:id`, async (req) => {
      const x = store.data[key].find((e) => e.id === Number(req.params.id));
      if (!x) throw httpError(404, 'Introuvable');
      return x;
    });
    app.get(`/api/${route}/:id/nginx`, async (req, reply) => {
      const x = store.data[key].find((e) => e.id === Number(req.params.id));
      if (!x) throw httpError(404, 'Introuvable');
      // Les clés internes (défi anti-robots, en-tête RPM) ne sont pas affichées
      return reply.type('text/plain').send(render(x).split(edgeKey('internal')).join('••••').split(edgeKey('challenge-cookie')).join('••••'));
    });
    app.post(`/api/${route}`, async (req) => mutate((d) => {
      const x = { id: store.nextIdFor(key), ownerId: req.user.id, ...input(req.body || {}, null), createdAt: new Date().toISOString(), updatedAt: new Date().toISOString() };
      if (key === 'proxyHosts') removeHostCaches(x.id);
      d[key].push(x);
      audit(req, `${label} créé`, x.domains?.join(', ') || `port ${x.incomingPort}`);
      return x;
    }));
    app.put(`/api/${route}/:id`, async (req) => mutate((d) => {
      const i = d[key].findIndex((e) => e.id === Number(req.params.id));
      if (i < 0) throw httpError(404, 'Introuvable');
      d[key][i] = { ...d[key][i], ...input(req.body || {}, d[key][i].id), updatedAt: new Date().toISOString() };
      audit(req, `${label} modifié`, d[key][i].domains?.join(', ') || `port ${d[key][i].incomingPort}`);
      return d[key][i];
    }));
    app.post(`/api/${route}/:id/toggle`, async (req) => mutate((d) => {
      const x = d[key].find((e) => e.id === Number(req.params.id));
      if (!x) throw httpError(404, 'Introuvable');
      x.enabled = !x.enabled;
      if (x.enabled) delete x.autoDisabledAt;
      audit(req, `${label} ${x.enabled ? 'activé' : 'désactivé'}`, x.domains?.join(', ') || `port ${x.incomingPort}`);
      return x;
    }));
    // Désactivation programmée seule (ligne de commande, scripts) : { disableAt: date ISO | null }
    app.post(`/api/${route}/:id/schedule`, async (req) => mutate((d) => {
      const x = d[key].find((e) => e.id === Number(req.params.id));
      if (!x) throw httpError(404, 'Introuvable');
      x.disableAt = expiry.disableAtInput(req.body?.disableAt, x.disableAt);
      x.updatedAt = new Date().toISOString();
      audit(req, x.disableAt ? `${label} : désactivation programmée` : `${label} : désactivation programmée annulée`, `${expiry.itemName(x)}${x.disableAt ? ` le ${new Date(x.disableAt).toLocaleString('fr-FR')}` : ''}`);
      return x;
    }, { nginx: false }));
    app.delete(`/api/${route}/:id`, async (req) => mutate((d) => {
      const x = d[key].find((e) => e.id === Number(req.params.id));
      if (!x) throw httpError(404, 'Introuvable');
      d[key] = d[key].filter((e) => e !== x);
      if (key === 'proxyHosts') {
        setTimeout(() => removeHostCaches(x.id), 2000).unref();
        d.accessLinks = (d.accessLinks || []).filter((l) => l.hostId !== x.id);
      }
      audit(req, `${label} supprimé`, x.domains?.join(', ') || `port ${x.incomingPort}`);
      return { ok: true };
    }));
  };
  crud('proxy-hosts', 'proxyHosts', proxyHostInput, renderProxyHost, 'hôte proxy');

  // Expirations programmées : contrôle toutes les 15 secondes (et peu après le démarrage, pour les échéances
  // passées pendant un arrêt du service). Une seule application de nginx pour toutes les échéances atteintes.
  const runExpiry = async () => {
    if (store.data.users.some((u) => expiry.accountExpired(u))) {
      try {
        const { disabled, kept } = await mutate((d) => expiry.applyDueUsers(d), { nginx: false });
        for (const u of disabled) {
          const tokens = store.data.apiTokens.filter((t) => t.userId === u.id).length;
          store.audit('planification', 'compte désactivé (date de désactivation atteinte)', `${u.email}${tokens ? ` ; ${tokens} jeton(s) d'API inutilisable(s)` : ''}`);
          notify.emit('account.expired', { title: `Compte désactivé : ${u.email}`, message: `${u.email} a atteint sa date de désactivation. Compte désactivé, sessions coupées${tokens ? `, ${tokens} jeton(s) d'API inutilisable(s)` : ''}. Un administrateur peut le réactiver dans Utilisateurs.` });
        }
        for (const u of kept) {
          store.audit('planification', 'désactivation programmée non appliquée', `${u.email} — dernier administrateur actif`);
          notify.emit('account.expired', { title: `Compte conservé : ${u.email}`, message: `${u.email} a atteint sa date de désactivation, mais c'est le dernier administrateur actif : le compte reste actif et la date a été retirée.` });
        }
        if (disabled.length || kept.length) store.save();
      } catch (e) {
        console.warn(`[rpm-proxy] désactivation programmée des comptes : ${e.message}`);
      }
    }
    if (!expiry.due(store.data).length) return;
    try {
      const done = await mutate((d) => expiry.applyDue(d).map(({ kind, item }) => [kind.label, expiry.itemName(item)]));
      for (const [label, name] of done) store.audit('planification', `${label} désactivé (expiration programmée)`, name);
      if (done.length) store.save();
    } catch (e) {
      console.warn(`[rpm-proxy] expiration programmée : configuration nginx non appliquée, nouvel essai plus tard : ${e.message}`);
    }
  };
  setTimeout(runExpiry, 3000).unref();
  setInterval(runExpiry, Number(process.env.RPM_EXPIRY_CHECK_MS) || 15e3).unref();
  // Actions groupées sur plusieurs hôtes proxy : une seule application de la configuration nginx
  const BULK = ['enable', 'disable', 'delete', 'access-list', 'add-tag', 'remove-tag'];
  app.post('/api/proxy-hosts/bulk', async (req) => {
    const b = req.body || {};
    const ids = [...new Set((Array.isArray(b.ids) ? b.ids : []).map(Number))];
    if (!ids.length || ids.length > 500) throw new v.ValidationError('Sélectionnez au moins un hôte');
    if (!BULK.includes(b.action)) throw new v.ValidationError('Action groupée inconnue');
    const tag = ['add-tag', 'remove-tag'].includes(b.action) ? tagsInput([b.value])[0] : null;
    if (['add-tag', 'remove-tag'].includes(b.action) && !tag) throw new v.ValidationError('Indiquez le tag');
    const listId = b.action === 'access-list' ? accessListRef(b.value) : null;
    return mutate((d) => {
      const hosts = d.proxyHosts.filter((h) => ids.includes(h.id));
      if (hosts.length !== ids.length) throw httpError(404, 'Hôte introuvable');
      for (const h of hosts) {
        if (b.action === 'enable') {
          h.enabled = true;
          delete h.autoDisabledAt;
        }
        else if (b.action === 'disable') h.enabled = false;
        else if (b.action === 'access-list') h.accessListId = listId;
        else if (b.action === 'add-tag') {
          if (!(h.tags || []).includes(tag)) h.tags = [...(h.tags || []), tag];
          if (h.tags.length > 10) throw new v.ValidationError(`${h.domains[0]} : 10 tags au maximum`);
        } else if (b.action === 'remove-tag') h.tags = (h.tags || []).filter((t) => t !== tag);
        if (b.action !== 'delete') h.updatedAt = new Date().toISOString();
      }
      if (b.action === 'delete') {
        d.proxyHosts = d.proxyHosts.filter((h) => !ids.includes(h.id));
        d.accessLinks = (d.accessLinks || []).filter((l) => !ids.includes(l.hostId));
        setTimeout(() => ids.forEach((id) => removeHostCaches(id)), 2000).unref();
      }
      const what = { enable: 'activés', disable: 'désactivés', delete: 'supprimés', 'access-list': `liste d'accès : ${listId ? d.accessLists.find((a) => a.id === listId)?.name : 'aucune'}`, 'add-tag': `tag « ${tag} » ajouté`, 'remove-tag': `tag « ${tag} » retiré` }[b.action];
      audit(req, `hôtes proxy (${hosts.length}) : ${what}`, hosts.map((h) => h.domains[0]).join(', ').slice(0, 300));
      return { ok: true, count: hosts.length };
    });
  });
  // Vider le cache d'un hôte : nouveau dossier de cache, l'ancien est supprimé après rechargement
  // ------------------------- Liens d'accès temporaires -------------------------
  const LINK_HOURS = { 1: '1 heure', 24: '24 heures', 72: '3 jours', 168: '7 jours', 720: '30 jours' };
  const linkUrl = (h, l) => {
    const domain = h.domains.find((d) => !d.startsWith('*.')) || h.domains[0].replace(/^\*\./, 'www.');
    return `${h.certificateId ? 'https' : 'http'}://${domain}/.rpm-access/${l.token}`;
  };
  const publicLink = (h, l, role) => ({
    id: l.id, label: l.label, createdAt: l.createdAt, createdBy: l.createdBy, expiresAt: l.expiresAt, maxUses: l.maxUses, uses: l.uses || 0,
    lastUsedAt: l.lastUsedAt || null, lastIp: l.lastIp || null, revokedAt: l.revokedAt || null, state: linkState(l),
    // Le lien donne accès à l'hôte : jamais montré à un lecteur
    url: role === 'viewer' ? null : linkUrl(h, l),
  });
  const hostOr404 = (id) => {
    const h = store.data.proxyHosts.find((x) => x.id === Number(id));
    if (!h) throw httpError(404, 'Hôte introuvable');
    return h;
  };
  app.get('/api/proxy-hosts/:id/links', async (req) => {
    const h = hostOr404(req.params.id);
    return { compatible: linksCompatible(h), links: (store.data.accessLinks || []).filter((l) => l.hostId === h.id).sort((a, b) => b.id - a.id).map((l) => publicLink(h, l, req.role)) };
  });
  app.post('/api/proxy-hosts/:id/links', async (req) => {
    const h = hostOr404(req.params.id);
    if (!linksCompatible(h)) throw new v.ValidationError("Liens d'accès impossibles : la liste d'accès de cet hôte exige à la fois une adresse IP autorisée ET un mot de passe. Passez-la en « au moins une condition ».");
    const b = req.body || {};
    const label = String(b.label || '').trim().slice(0, 80);
    if (!label) throw new v.ValidationError('Indiquez pour qui est ce lien (ex. « Marie », « Plombier »)');
    let expires;
    if (b.expiresAt) {
      expires = Date.parse(b.expiresAt);
      if (!Number.isFinite(expires) || expires <= Date.now() + 60e3) throw new v.ValidationError("Date d'expiration invalide ou déjà passée");
      if (expires > Date.now() + 90 * 86400e3) throw new v.ValidationError("Un lien d'accès dure 90 jours au maximum");
    } else {
      const hours = Number(b.hours || 24);
      if (!LINK_HOURS[hours]) throw new v.ValidationError('Durée invalide');
      expires = Date.now() + hours * 3600e3;
    }
    const maxUses = Number(b.maxUses || 0);
    if (!Number.isInteger(maxUses) || maxUses < 0 || maxUses > 100) throw new v.ValidationError("Nombre d'appareils invalide (0 = illimité, 100 au maximum)");
    if ((store.data.accessLinks || []).filter((l) => linkState(l) === 'active').length >= 500) throw new v.ValidationError("500 liens d'accès actifs au maximum");
    return mutate((d) => {
      d.accessLinks = d.accessLinks || [];
      const l = { id: store.nextId(), hostId: h.id, label, token: newLinkToken(), createdAt: new Date().toISOString(), createdBy: req.user.email, expiresAt: new Date(expires).toISOString(), maxUses, uses: 0 };
      d.accessLinks.push(l);
      // Historique : les liens terminés depuis plus de 30 jours sont oubliés
      d.accessLinks = d.accessLinks.filter((x) => linkState(x) === 'active' || linkState(x) === 'used' || Date.now() - Date.parse(x.revokedAt || x.expiresAt) < 30 * 86400e3);
      audit(req, "lien d'accès créé", `« ${label} » pour ${h.domains[0]}, jusqu'au ${new Date(expires).toLocaleString('fr-FR')}`);
      return publicLink(h, l, req.role);
    }).finally(() => scheduleLinkExpiry(() => mutate(() => {})));
  });
  app.delete('/api/proxy-hosts/:id/links/:linkId', async (req) => {
    const h = hostOr404(req.params.id);
    return mutate((d) => {
      const l = (d.accessLinks || []).find((x) => x.id === Number(req.params.linkId) && x.hostId === h.id);
      if (!l) throw httpError(404, 'Lien introuvable');
      if (!l.revokedAt) l.revokedAt = new Date().toISOString();
      audit(req, "lien d'accès révoqué", `« ${l.label} » pour ${h.domains[0]}`);
      return publicLink(h, l, req.role);
    });
  });
  app.get('/api/challenge/stats', async () => challengeStats());
  // Fonctions disponibles selon le nginx installé (HTTP/3…)
  // Capacités de nginx et version de RPM (utilisée par l'intégration Home Assistant)
  const RPM_VERSION = JSON.parse(fs.readFileSync(new URL('../package.json', import.meta.url), 'utf8')).version;
  app.get('/api/caps', async () => ({ ...nginxCaps(), rpm: RPM_VERSION }));

  // Export de la configuration (infrastructure as code, revue, comparaison entre deux instances) :
  // hôtes, streams, listes d'accès et certificats, sans aucun secret (mots de passe, clés, jetons).
  app.get('/api/export', async () => {
    const d = store.data;
    const strip = ({ ownerId, ...x }) => x;
    return {
      rpm: RPM_VERSION,
      exportedAt: new Date().toISOString(),
      proxyHosts: d.proxyHosts.map(strip),
      redirectionHosts: d.redirectionHosts.map(strip),
      deadHosts: (d.deadHosts || []).map(strip),
      streams: d.streams.map(strip),
      accessLists: d.accessLists.map(({ ownerId, items, ...a }) => ({ ...a, users: (items || []).map((i) => i.username) })),
      certificates: d.certificates.map((c) => (({ id, niceName, provider, domains, keyType, expiresAt, status }) => ({ id, niceName, provider, domains, keyType, expiresAt, status }))(c)),
      accessLinks: (d.accessLinks || []).map(({ token, ...l }) => ({ ...l, state: linkState(l) })),
    };
  });

  // ---------------------------------------------------------------------------------------------------------
  // Mise à jour de RPM depuis le panel. L'archive est vérifiée et installée par l'assistant root
  // (deploy/updater.mjs) : seules les archives signées par une clé de confiance sont acceptées.
  // ---------------------------------------------------------------------------------------------------------
  app.addContentTypeParser(['application/octet-stream', 'application/gzip', 'application/x-gzip'], { parseAs: 'buffer', bodyLimit: 200 * 1024 * 1024 }, (req, body, done) => done(null, body));
  const updCall = async (req) => {
    if (helperEnabled()) {
      const r = await helperCall(req, 5 * 60e3);
      if (r.ok === false) throw httpError(400, r.error || 'refusé');
      return r;
    }
    // Ancienne installation (RPM en root) ou développement : le module est appelé directement
    switch (req.action) {
      case 'update-stage': {
        const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'rpm-update-'));
        try {
          fs.writeFileSync(path.join(tmp, 'a.tar.gz'), Buffer.from(req.archive, 'base64'));
          return { info: updater.stage(path.join(tmp, 'a.tar.gz'), { requireSigned: true }) };
        } catch (e) {
          throw httpError(400, e.message);
        } finally {
          fs.rmSync(tmp, { recursive: true, force: true });
        }
      }
      case 'update-apply':
        if (!updater.stagedInfo(req.id)) throw httpError(404, 'mise à jour introuvable');
        updater.launch(['__run', req.id, 'panel', req.user]);
        return {};
      case 'update-rollback': {
        const b = req.backup ? updater.listBackups().find((x) => x.id === req.backup) : updater.listBackups()[0];
        if (!b) throw httpError(400, 'aucune sauvegarde disponible');
        updater.launch(['__rollback', b.id, 'panel', req.user]);
        return { version: b.version };
      }
      case 'update-discard':
        updater.discard(req.id);
        return {};
    }
    return {};
  };
  app.get('/api/update', async () => {
    const s = updater.status();
    const staged = updater.pending();
    return { ...s, running: RPM_VERSION, staged, keys: updater.trustedKeys(path.join(path.dirname(fileURLToPath(import.meta.url)), '..')).map((k) => ({ id: k.id, name: k.name })) };
  });
  app.post('/api/update/upload', async (req) => {
    const buf = req.body;
    if (!Buffer.isBuffer(buf) || buf.length < 100) throw new v.ValidationError('Envoyez l\'archive rpm-proxy-X.Y.Z.tar.gz');
    if (buf[0] !== 0x1f || buf[1] !== 0x8b) throw new v.ValidationError('Ce fichier n\'est pas une archive .tar.gz');
    const r = await updCall({ action: 'update-stage', archive: buf.toString('base64') });
    audit(req, 'mise à jour envoyée', `${r.info.version} (signée ${r.info.keyName})`);
    return r.info;
  });
  app.post('/api/update/apply', async (req) => {
    const id = String(req.body?.id || '');
    if (!/^[a-z0-9]{8,40}$/.test(id)) throw new v.ValidationError('Mise à jour invalide');
    audit(req, 'mise à jour lancée', id);
    store.save();
    await updCall({ action: 'update-apply', id, user: req.user.email });
    return { ok: true };
  });
  app.post('/api/update/rollback', async (req) => {
    const backup = req.body?.backup ? String(req.body.backup) : null;
    const r = await updCall({ action: 'update-rollback', backup, user: req.user.email });
    audit(req, 'retour à une version précédente', r.version || backup || '');
    return { ok: true, version: r.version };
  });
  app.delete('/api/update/staged/:id', async (req) => {
    await updCall({ action: 'update-discard', id: String(req.params.id) });
    return { ok: true };
  });
  app.get('/api/update/log/:name', async (req) => {
    const name = String(req.params.name);
    if (!/^[A-Za-z0-9._-]{1,120}\.log$/.test(name)) throw httpError(400, 'Journal invalide');
    try {
      const t = fs.readFileSync(path.join(updater.P.updates, 'logs', name), 'utf8');
      return { log: t.slice(-200000) };
    } catch {
      throw httpError(404, 'Journal introuvable');
    }
  });
  // Notifications par webhook (administrateurs) : l'adresse et le secret ne sont jamais renvoyés en entier
  const maskUrl = (u) => {
    try {
      const x = new URL(u);
      const m = (t) => (t.length > 12 ? `${t.slice(0, 4)}…` : t);
      x.pathname = x.pathname.split('/').map(m).join('/');
      for (const [k, val] of [...x.searchParams]) x.searchParams.set(k, m(val));
      x.username = x.username ? '…' : '';
      x.password = '';
      return decodeURI(x.toString());
    } catch {
      return '…';
    }
  };
  const publicHook = (w) => ({ id: w.id, name: w.name, format: w.format, url: maskUrl(w.url), enabled: w.enabled, events: w.events, hasSecret: !!w.secret, status: notify.status(w.id) });
  const hookInput = (b, old) => {
    const name = String(b.name ?? old?.name ?? '').trim().slice(0, 60);
    if (!name) throw new v.ValidationError('Donnez un nom au webhook');
    const format = String(b.format ?? old?.format ?? 'json');
    if (!notify.FORMATS.includes(format)) throw new v.ValidationError('Format de webhook inconnu');
    let url = String(b.url ?? '').trim();
    if (!url && old) url = old.url;
    let parsed;
    try {
      parsed = new URL(url);
    } catch {
      throw new v.ValidationError('Adresse du webhook invalide (https://…)');
    }
    if (!/^https?:$/.test(parsed.protocol) || url.length > 1000 || /\s/.test(url)) throw new v.ValidationError('Adresse du webhook invalide (http:// ou https://)');
    const events = [...new Set(Array.isArray(b.events) ? b.events.map(String) : old?.events || [])].filter((e) => notify.EVENTS.some((x) => x.key === e));
    if (!events.length) throw new v.ValidationError('Choisissez au moins un événement');
    let secret = old?.secret || '';
    if (b.secret) secret = String(b.secret).slice(0, 200);
    if (v.bool(b.clearSecret)) secret = '';
    return { id: old?.id || crypto.randomBytes(6).toString('hex'), name, format, url, enabled: b.enabled === undefined ? old?.enabled ?? true : v.bool(b.enabled), events, secret };
  };
  const hooks = () => (store.settings.notify ||= { webhooks: [] }).webhooks;
  app.get('/api/notify', async () => ({ events: notify.EVENTS.map(({ key, group, label, severity, def }) => ({ key, group, label, severity, def })), formats: notify.FORMATS, webhooks: hooks().map(publicHook) }));
  app.post('/api/notify/webhooks', async (req) => {
    if (hooks().length >= 10) throw new v.ValidationError('10 webhooks au maximum');
    const w = hookInput(req.body || {}, null);
    hooks().push(w);
    store.save();
    audit(req, 'notification : webhook ajouté', `${w.name} (${w.format}, ${w.events.length} événement${w.events.length > 1 ? 's' : ''})`);
    return publicHook(w);
  });
  const findHook = (id) => {
    const w = hooks().find((x) => x.id === String(id));
    if (!w) throw httpError(404, 'Webhook introuvable');
    return w;
  };
  app.put('/api/notify/webhooks/:id', async (req) => {
    const old = findHook(req.params.id);
    const w = hookInput(req.body || {}, old);
    Object.assign(old, w);
    store.save();
    audit(req, 'notification : webhook modifié', `${w.name}${w.enabled ? '' : ' (désactivé)'}`);
    return publicHook(old);
  });
  app.delete('/api/notify/webhooks/:id', async (req) => {
    const w = findHook(req.params.id);
    store.settings.notify.webhooks = hooks().filter((x) => x !== w);
    notify.forget(w.id);
    store.save();
    audit(req, 'notification : webhook supprimé', w.name);
    return { ok: true };
  });
  // Essai du formulaire avant enregistrement : adresse et secret saisis (vides = ceux du webhook modifié)
  app.post('/api/notify/test', async (req) => {
    const b = req.body || {};
    const old = b.id ? findHook(b.id) : null;
    const w = hookInput({ ...b, name: b.name || 'essai', events: ['lockdown.on'] }, old);
    return notify.test({ ...w, id: null });
  });
  app.post('/api/notify/webhooks/:id/test', async (req) => {
    const w = findHook(req.params.id);
    const r = await notify.test(w);
    return { ...r, status: notify.status(w.id) };
  });

  // Surveillance Certificate Transparency : consultation et acquittement (gestionnaires), réglages (admins)
  app.get('/api/ct', async () => ct.status());
  app.post('/api/ct/check', async () => ct.check());
  app.post('/api/ct/alerts/:id/ack', async (req) => {
    const id = String(req.params.id) === 'all' ? 'all' : Number(req.params.id);
    const list = ct.acknowledge(id, { trust: v.bool(req.body?.trust) });
    if (!list) throw httpError(404, 'Alerte introuvable');
    audit(req, v.bool(req.body?.trust) ? 'certificat reconnu comme le vôtre (CT)' : 'alerte de certificat acquittée (CT)', id === 'all' ? 'toutes' : list[0].names.slice(0, 3).join(', '));
    return ct.status();
  });
  app.put('/api/ct/settings', async (req) => {
    const b = req.body || {};
    const c = ct.settings();
    const dom = (x) => {
      const n = String(x).trim().toLowerCase().replace(/^\*\./, '');
      if (!/^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/.test(n)) throw new v.ValidationError(`Domaine invalide « ${x} » (ex. exemple.be)`);
      return n;
    };
    const next = {
      enabled: b.enabled === undefined ? c.enabled : v.bool(b.enabled),
      domains: b.domains === undefined ? c.domains : v.stringList(b.domains).map(dom).slice(0, 20),
      ignore: b.ignore === undefined ? c.ignore : v.stringList(b.ignore).map((x) => (String(x).trim().startsWith('*.') ? `*.${dom(x)}` : dom(x))).slice(0, 50),
    };
    store.settings.ct = next;
    ct.onSettingsChanged();
    store.save();
    audit(req, 'surveillance des certificats modifiée', next.enabled ? `domaines : ${ct.domains().join(', ') || 'aucun'}` : 'désactivée');
    return next.enabled ? ct.check() : ct.status();
  });

  // Mode urgence (administrateurs, aussi par jeton d'API pour une automatisation Home Assistant)
  app.get('/api/lockdown', async () => ({ ...lockdown.state(), surge: lockdown.surgeStatus() }));
  app.post('/api/lockdown', async (req) => {
    const b = req.body || {};
    if (v.bool(b.active)) {
      const minutes = Number(b.minutes || 0);
      if (!lockdown._DURATIONS.includes(minutes)) throw new v.ValidationError('Durée invalide');
      await lockdown.activate({ by: req.user.email + (req.token ? ` (jeton « ${req.token.name} »)` : ''), minutes, reason: String(b.reason || '').slice(0, 200) });
    } else await lockdown.deactivate({ by: req.user.email + (req.token ? ` (jeton « ${req.token.name} »)` : '') });
    return { ...lockdown.state(), surge: lockdown.surgeStatus() };
  });
  app.put('/api/lockdown/settings', async (req) => {
    const b = req.body || {};
    const c = lockdown.surgeCfg();
    const n = (x, min, max, label) => {
      const val = Number(x);
      if (!Number.isFinite(val) || val < min || val > max) throw new v.ValidationError(`${label} : valeur entre ${min} et ${max}`);
      return val;
    };
    const next = {
      enabled: b.enabled === undefined ? c.enabled : v.bool(b.enabled),
      factor: b.factor === undefined ? c.factor : n(b.factor, 3, 100, 'Multiplicateur'),
      minReqPerMin: b.minReqPerMin === undefined ? c.minReqPerMin : Math.round(n(b.minReqPerMin, 100, 1e7, 'Requêtes par minute')),
      minMbPerMin: b.minMbPerMin === undefined ? c.minMbPerMin : Math.round(n(b.minMbPerMin, 10, 1e6, 'Mo par minute')),
      minutes: b.minutes === undefined ? c.minutes : Math.round(n(b.minutes, 5, 1440, 'Durée')),
    };
    store.settings.surge = next;
    store.save();
    audit(req, 'mode urgence automatique modifié', next.enabled ? `×${next.factor}, ${next.minReqPerMin} req/min, ${next.minMbPerMin} Mo/min, ${next.minutes} min` : 'désactivé');
    return { ...lockdown.state(), surge: lockdown.surgeStatus() };
  });

  // Pics de trafic par hôte : réglages, limitations en cours, levée manuelle (administrateurs)
  app.get('/api/lockdown/hosts', async () => hostsurge.status());
  app.put('/api/lockdown/hosts', async (req) => {
    const b = req.body || {};
    const c = hostsurge.cfg();
    const n = (x, min, max, label) => {
      if (x === undefined) return undefined;
      const val = Number(x);
      if (!Number.isFinite(val) || val < min || val > max) throw new v.ValidationError(`${label} : valeur entre ${min} et ${max}`);
      return Math.round(val);
    };
    if (b.action !== undefined && !hostsurge.ACTIONS.includes(b.action)) throw new v.ValidationError('Action inconnue (alerte ou limitation)');
    const next = {
      enabled: b.enabled === undefined ? c.enabled : v.bool(b.enabled),
      action: b.action ?? c.action,
      factor: n(b.factor, 3, 100, 'Multiplicateur') ?? c.factor,
      minReqPerMin: n(b.minReqPerMin, 10, 1e7, 'Requêtes par minute') ?? c.minReqPerMin,
      minMbPerMin: n(b.minMbPerMin, 1, 1e6, 'Mo par minute') ?? c.minMbPerMin,
      limitRps: n(b.limitRps, 1, 10000, 'Débit pendant la limitation') ?? c.limitRps,
      minutes: n(b.minutes, 5, 1440, 'Durée') ?? c.minutes,
    };
    store.settings.hostSurge = next;
    store.save();
    audit(req, 'pics de trafic par hôte modifiés', next.enabled ? `${next.action === 'limit' ? 'limitation' : 'alerte'}, ×${next.factor}, ${next.minReqPerMin} req/min, ${next.minMbPerMin} Mo/min, ${next.minutes} min` : 'désactivés');
    // Limitations en cours : nouveau débit appliqué tout de suite
    if (hostsurge.activeLimits().length) await applyNginx();
    return hostsurge.status();
  });
  app.post('/api/lockdown/hosts/:id', async (req) => {
    const h = store.data.proxyHosts.find((x) => x.id === Number(req.params.id));
    if (!h) throw httpError(404, 'Hôte introuvable');
    const minutes = Number(req.body?.minutes || hostsurge.cfg().minutes);
    if (!Number.isInteger(minutes) || minutes < 5 || minutes > 1440) throw new v.ValidationError('Durée : valeur entre 5 et 1440 minutes');
    await hostsurge.limit(h.id, { by: req.user.email, minutes, reason: 'limitation manuelle' });
    return hostsurge.status();
  });
  app.delete('/api/lockdown/hosts/:id', async (req) => {
    if (!(await hostsurge.lift(Number(req.params.id), { by: req.user.email }))) throw httpError(404, 'Aucune limitation en cours sur cet hôte');
    return hostsurge.status();
  });

  // Mises à jour publiées sur GitHub, Forgejo ou Gitea : l'archive téléchargée suit le même circuit que l'envoi manuel
  // (signature vérifiée par l'assistant root, puis confirmation de l'administrateur avant installation).
  ghupdate.start(RPM_VERSION);
  app.get('/api/update/github', async () => ghupdate.status());
  app.post('/api/update/github/check', async () => ghupdate.check());
  app.put('/api/update/github', async (req) => {
    const b = req.body || {};
    const cur = store.settings.githubUpdate || {};
    const next = { ...cur };
    if (b.enabled !== undefined) next.enabled = v.bool(b.enabled);
    if (b.repo !== undefined) {
      const src = ghupdate.parseRepo(b.repo);
      if (!src) throw new v.ValidationError('Adresse de dépôt invalide : https://serveur/propriétaire/dépôt (http seulement sur le réseau local)');
      // Le jeton appartient à un serveur : il n'est jamais envoyé à un autre
      if (src.host !== ghupdate.parseRepo(cur.repo || ghupdate.DEFAULT_REPO)?.host) next.token = '';
      next.repo = src.value;
    }
    if (b.token) {
      const t = String(b.token).trim();
      const src = ghupdate.parseRepo(next.repo || ghupdate.DEFAULT_REPO);
      if (!src || !ghupdate.validToken(src, t)) throw new v.ValidationError(src?.kind === 'forgejo' ? 'Jeton invalide pour ce dépôt (jeton Forgejo ou Gitea attendu)' : 'Jeton GitHub invalide (github_pat_… ou ghp_…)');
      next.token = t;
    }
    if (v.bool(b.clearToken)) next.token = '';
    const changed = next.repo !== cur.repo || next.token !== cur.token;
    store.settings.githubUpdate = next;
    store.save();
    audit(req, 'source des mises à jour modifiée', `${next.repo}${next.token ? ' (avec jeton)' : ''}${next.enabled ? '' : ' (vérification désactivée)'}`);
    if (changed) ghupdate.reset();
    return next.enabled ? ghupdate.check() : ghupdate.status();
  });
  app.post('/api/update/github/install', async (req) => {
    let dl;
    try {
      dl = await ghupdate.download();
    } catch (e) {
      throw new v.ValidationError(e.message);
    }
    const r = await updCall({ action: 'update-stage', archive: dl.buf.toString('base64') });
    audit(req, ghupdate.status().kind === 'forgejo' ? 'mise à jour téléchargée depuis le dépôt configuré' : 'mise à jour téléchargée depuis GitHub', `${r.info.version} (signée ${r.info.keyName})`);
    return r.info;
  });

  app.post('/api/proxy-hosts/:id/cache/purge', async (req) => {
    const h = store.data.proxyHosts.find((x) => x.id === Number(req.params.id));
    if (!h) throw httpError(404, 'Introuvable');
    const old = h.cacheVersion || 1;
    h.cacheVersion = old + 1;
    // Le dossier de la nouvelle zone doit partir vide
    await rmCacheDir(hostCacheDir(h));
    audit(req, 'cache vidé', h.domains.join(', '));
    store.save();
    await applyNginx();
    rmCacheDir(hostCacheDir(h, old));
    return { ok: true, cacheVersion: h.cacheVersion };
  });
  crud('redirection-hosts', 'redirectionHosts', redirectionInput, renderRedirectionHost, 'hôte de redirection');
  crud('streams', 'streams', streamInput, renderStream, 'stream');
  crud('dead-hosts', 'deadHosts', deadHostInput, renderDeadHost, 'hôte 404');

  // ------------------------------ Listes d'accès ------------------------------
  const publicAccessList = (a) => ({
    ...a,
    items: a.items.map((i) => ({ username: i.username })),
    usedBy: store.data.proxyHosts.filter((h) => h.accessListId === a.id).map((h) => ({ id: h.id, domain: h.domains[0], enabled: h.enabled !== false })),
    ownerName: ownerOf(a)?.name || null,
    ownerAvatar: avatarHash(ownerOf(a)?.email),
  });
  app.get('/api/access-lists', async () => store.data.accessLists.map(publicAccessList));
  app.post('/api/access-lists', async (req) => {
    const input = accessListInput(req.body || {}, null);
    return mutate((d) => {
      const a = { id: store.nextIdFor('accessLists'), ownerId: req.user.id, ...input, createdAt: new Date().toISOString(), updatedAt: new Date().toISOString() };
      d.accessLists.push(a);
      audit(req, "liste d'accès créée", a.name);
      return publicAccessList(a);
    });
  });
  app.put('/api/access-lists/:id', async (req) => {
    const cur = store.data.accessLists.find((x) => x.id === Number(req.params.id));
    if (!cur) throw httpError(404, 'Introuvable');
    const input = accessListInput(req.body || {}, cur);
    return mutate((d) => {
      const a = d.accessLists.find((x) => x.id === cur.id);
      Object.assign(a, input, { updatedAt: new Date().toISOString() });
      audit(req, "liste d'accès modifiée", a.name);
      return publicAccessList(a);
    });
  });
  app.delete('/api/access-lists/:id', async (req) => mutate((d) => {
    const id = Number(req.params.id);
    const a = d.accessLists.find((x) => x.id === id);
    if (!a) throw httpError(404, 'Introuvable');
    const used = d.proxyHosts.filter((h) => h.accessListId === id);
    if (used.length) throw httpError(409, `Liste utilisée par : ${used.map((h) => h.domains[0]).join(', ')}`);
    d.accessLists = d.accessLists.filter((x) => x !== a);
    audit(req, "liste d'accès supprimée", a.name);
    return { ok: true };
  }));

  // -------------------------------- Journaux ---------------------------------
  app.get('/api/logs/sources', async () => listSources().map(({ file, ...s }) => s));
  app.get('/api/logs', async (req) => readLog(String(req.query.source || ''), { lines: req.query.lines, query: req.query.q, day: req.query.day, gone: () => req.raw.socket?.destroyed === true }));

  // ------------------------------ Certificats --------------------------------
  app.get('/api/dns-providers', async () => DNS_PROVIDERS);
  app.get('/api/certificates', async () => {
    refreshExpiry();
    return store.data.certificates.map(publicCert);
  });
  app.get('/api/certificates/:id/log', async (req) => ({ log: jobLog(Number(req.params.id)) }));

  app.post('/api/certificates', async (req) => {
    const b = req.body || {};
    if (b.provider === 'custom') {
      return mutate((d) => {
        const id = store.nextIdFor('certificates');
        const c = { id, certDir: freeCertDir(id), provider: 'custom', niceName: String(b.niceName || '').trim() || 'Certificat importé', domains: [], status: 'valid', createdAt: new Date().toISOString() };
        saveCustom(c, String(b.certificate || ''), String(b.certificateKey || ''), String(b.intermediate || ''));
        const info = publicCert(c).onDisk;
        c.domains = info?.names || [];
        c.expiresAt = info?.expiresAt;
        d.certificates.push(c);
        audit(req, 'certificat importé', c.niceName);
        return publicCert(c);
      }, { nginx: false });
    }
    const domains = v.domainList(b.domains);
    const dnsChallenge = v.bool(b.dnsChallenge);
    if (domains.some((x) => x.startsWith('*.')) && !dnsChallenge) throw new v.ValidationError('Un certificat joker (*.domaine) exige le challenge DNS.');
    const provider = String(b.dnsProvider || '').trim().toLowerCase();
    if (dnsChallenge && !/^[a-z0-9]+(-[a-z0-9]+)*$/.test(provider)) throw new v.ValidationError('Fournisseur DNS invalide');
    // Let's Encrypt n'émet que pour des noms publics (au moins un point) : refusé ici plutôt qu'à l'émission
    const single = domains.find((x) => !x.replace(/^\*\./, '').includes('.'));
    if (single) throw new v.ValidationError(`Let's Encrypt n'accepte que des noms de domaine complets : ${single}`);
    const prop = b.propagationSeconds === undefined || b.propagationSeconds === null || b.propagationSeconds === '' ? null : Number(b.propagationSeconds);
    if (prop !== null && (!Number.isInteger(prop) || prop < 0 || prop > 3600)) throw new v.ValidationError('Délai de propagation DNS invalide (0 à 3600 secondes)');
    if (!store.settings.letsencryptEmail) throw new v.ValidationError('Renseignez d\'abord l\'e-mail Let\'s Encrypt (Paramètres → Général).');
    const c = await mutate((d) => {
      const id = store.nextIdFor('certificates');
      const c = {
        id, certName: freeCertName(id), provider: 'letsencrypt', niceName: domains[0], domains, dnsChallenge,
        dnsProvider: dnsChallenge ? provider : null, dnsCredentials: dnsChallenge ? String(b.dnsCredentials || '') : null,
        propagationSeconds: prop || null,
        staging: v.bool(b.staging), keyType: normalizeKeyType(b.keyType),
        status: 'pending', createdAt: new Date().toISOString(),
      };
      d.certificates.push(c);
      audit(req, 'certificat demandé', domains.join(', '));
      return c;
    }, { nginx: false });
    requestLetsEncrypt(c);
    return publicCert(c);
  });

  app.post('/api/certificates/:id/renew', async (req) => {
    const c = store.data.certificates.find((x) => x.id === Number(req.params.id));
    if (!c) throw httpError(404, 'Introuvable');
    if (c.provider !== 'letsencrypt') throw httpError(400, 'Seuls les certificats Let\'s Encrypt se renouvellent ici.');
    audit(req, 'renouvellement demandé', c.domains.join(', '));
    requestLetsEncrypt(c, { force: true });
    return publicCert(c);
  });

  // Changer le type de clé d'un certificat Let's Encrypt : nouvelle clé et réémission immédiate
  app.post('/api/certificates/:id/key-type', async (req) => {
    const c = store.data.certificates.find((x) => x.id === Number(req.params.id));
    if (!c) throw httpError(404, 'Introuvable');
    if (c.provider !== 'letsencrypt') throw httpError(400, 'Seuls les certificats Let\'s Encrypt peuvent changer de type de clé.');
    const k = String(req.body?.keyType || '');
    if (!KEY_TYPES[k]) throw new v.ValidationError('Type de clé inconnu');
    c.keyType = k;
    audit(req, 'type de clé modifié', `${c.domains.join(', ')} → ${KEY_TYPES[k].label}`);
    store.save();
    requestLetsEncrypt(c, { force: true });
    return publicCert(c);
  });

  // Tous les certificats Let's Encrypt à clé déconseillée (P-256, RSA 2048) passent au type recommandé
  app.post('/api/certificates/upgrade-keys', async (req) => {
    const list = store.data.certificates.filter((c) => c.provider === 'letsencrypt' && publicCert(c).weakKey);
    for (const c of list) {
      c.keyType = DEFAULT_KEY_TYPE;
      audit(req, 'type de clé modifié', `${c.domains.join(', ')} → ${KEY_TYPES[DEFAULT_KEY_TYPE].label}`);
    }
    store.save();
    for (const c of list) requestLetsEncrypt(c, { force: true });
    return { upgraded: list.length, keyType: DEFAULT_KEY_TYPE };
  });

  app.delete('/api/certificates/:id', async (req) => {
    const id = Number(req.params.id);
    const c = store.data.certificates.find((x) => x.id === id);
    if (!c) throw httpError(404, 'Introuvable');
    const users = [...store.data.proxyHosts, ...store.data.redirectionHosts, ...store.data.deadHosts].filter((h) => h.certificateId === id).map((h) => h.domains[0]);
    for (const st of store.data.streams) if (st.certificateId === id) users.push(`stream ${st.incomingPort}`);
    if (users.length) throw httpError(409, `Certificat utilisé par : ${users.join(', ')}`);
    await revokeAndDelete(c);
    await mutate((d) => {
      d.certificates = d.certificates.filter((x) => x.id !== id);
      audit(req, 'certificat supprimé', c.niceName);
    }, { nginx: false });
    return { ok: true };
  });

  // ------------------------------ Utilisateurs -------------------------------
  app.get('/api/users', async () => store.data.users.map(publicUser));
  app.post('/api/users', async (req) => {
    const b = req.body || {};
    const email = v.email(b.email);
    if (store.data.users.some((u) => u.email === email)) throw new v.ValidationError('Un utilisateur avec cet e-mail existe déjà');
    const pw = String(b.password || '');
    if (pw && pw.length < 10) throw new v.ValidationError('Mot de passe : 10 caractères minimum');
    const passwordHash = pw ? await v.hashPassword(pw) : null;
    return mutate((d) => {
      const role = ROLES[b.role] ? b.role : 'admin';
      const disableAt = expiry.disableAtInput(b.disableAt);
      const u = { id: store.nextIdFor('users'), email, name: String(b.name || email).trim(), role, passwordHash, disabled: false, createdAt: new Date().toISOString(), ...(disableAt ? { disableAt } : {}) };
      d.users.push(u);
      audit(req, 'utilisateur créé', `${email} — ${ROLES[role]}${disableAt ? ` ; désactivation programmée le ${fmtWhen(disableAt)}` : ''}`);
      return publicUser(u);
    }, { nginx: false });
  });
  app.put('/api/users/:id', async (req) => {
    const b = req.body || {};
    const pw = String(b.password || '');
    if (pw && pw.length < 10) throw new v.ValidationError('Mot de passe : 10 caractères minimum');
    const passwordHash = pw ? await v.hashPassword(pw) : undefined;
    return mutate((d) => {
      const u = d.users.find((x) => x.id === Number(req.params.id));
      if (!u) throw httpError(404, 'Introuvable');
      if (b.email !== undefined) {
        const email = v.email(b.email);
        if (d.users.some((x) => x !== u && x.email === email)) throw new v.ValidationError('E-mail déjà utilisé');
        u.email = email;
      }
      if (b.name !== undefined) u.name = String(b.name).trim();
      if (b.role !== undefined) {
        if (!ROLES[b.role]) throw new v.ValidationError('Rôle inconnu');
        if (u.id === req.user.id && b.role !== 'admin') throw new v.ValidationError('Vous ne pouvez pas retirer votre propre rôle d\'administrateur');
        if (u.role === 'admin' && b.role !== 'admin' && !d.users.some((x) => x !== u && x.role === 'admin' && !x.disabled)) throw new v.ValidationError('Il doit rester au moins un administrateur actif');
        if (u.role !== b.role) audit(req, 'rôle modifié', `${u.email} : ${ROLES[u.role]} → ${ROLES[b.role]}`);
        u.role = b.role;
      }
      if (b.disabled !== undefined) {
        if (u.id === req.user.id && v.bool(b.disabled)) throw new v.ValidationError('Vous ne pouvez pas désactiver votre propre compte');
        u.disabled = v.bool(b.disabled);
        // Décision d'un administrateur : plus de réactivation automatique par le SSO
        delete u.disabledBy;
        delete u.ssoDisabledAt;
        if (u.disabled) d.sessions = d.sessions.filter((s) => s.userId !== u.id);
        else delete u.autoDisabledAt;
      }
      // Désactivation programmée : { disableAt: date ISO | null }
      if (b.disableAt !== undefined) {
        const next = expiry.disableAtInput(b.disableAt, u.disableAt);
        if (next && u.id === req.user.id) throw new v.ValidationError('Vous ne pouvez pas programmer la désactivation de votre propre compte');
        if ((next || null) !== (u.disableAt || null)) audit(req, next ? 'désactivation du compte programmée' : 'désactivation du compte annulée', `${u.email}${next ? ` le ${fmtWhen(next)}` : ''}`);
        if (next) u.disableAt = next;
        else delete u.disableAt;
      }
      if (passwordHash || v.bool(b.removePassword)) {
        u.passwordHash = v.bool(b.removePassword) ? null : passwordHash;
        d.sessions = d.sessions.filter((s) => s.userId !== u.id);
        removeInitialPasswordFile();
      }
      if (v.bool(b.unlinkSso)) {
        u.oidcSub = null;
        delete u.ssoRefresh;
        delete u.ssoCheck;
      }
      audit(req, 'utilisateur modifié', u.email);
      return publicUser(u);
    }, { nginx: false });
  });
  app.delete('/api/users/:id', async (req) => mutate((d) => {
    const id = Number(req.params.id);
    if (id === req.user.id) throw new v.ValidationError('Vous ne pouvez pas supprimer votre propre compte');
    const u = d.users.find((x) => x.id === id);
    if (!u) throw httpError(404, 'Introuvable');
    d.users = d.users.filter((x) => x.id !== id);
    d.sessions = d.sessions.filter((s) => s.userId !== id);
    d.apiTokens = d.apiTokens.filter((t) => t.userId !== id);
    audit(req, 'utilisateur supprimé', u.email);
    return { ok: true };
  }, { nginx: false }));

  // ------------------------------- Paramètres --------------------------------
  const publicSettings = () => {
    const s = structuredClone(store.settings);
    s.oidc.hasClientSecret = !!s.oidc.clientSecret;
    delete s.oidc.clientSecret;
    if (s.githubUpdate) delete s.githubUpdate.token;
    delete s.notify; // webhooks : adresses et secrets via /api/notify seulement (masqués)
    s.callbackUrls = allowedOrigins().map(callbackUrl);
    // Hôtes exclus de la règle de pays globale (onglet « Sécurité » de l'hôte)
    s.wafExcluded = store.data.proxyHosts.filter((h) => h.waf?.mode === 'off').map((h) => h.domains[0]);
    s.rateLimitExcluded = store.data.proxyHosts.filter((h) => h.rateLimit?.mode === 'off').map((h) => h.domains[0]);
    s.challengeExcluded = store.data.proxyHosts.filter((h) => h.challenge?.ignoreGlobal).map((h) => h.domains[0]);
    s.challengeOwn = store.data.proxyHosts.filter((h) => h.challenge?.mode && h.challenge.mode !== 'off').map((h) => h.domains[0]);
    s.geoExcluded = [...store.data.proxyHosts, ...store.data.redirectionHosts, ...store.data.deadHosts].filter((h) => h.geo?.ignoreGlobal).map((h) => h.domains[0]);
    return s;
  };
  app.get('/api/settings', async (req) => {
    const ip = String(req.ip || '').replace(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/, '$1');
    return { ...publicSettings(), currentOrigin: originOf(req), client: { ip, country: geoCountryOf(ip) }, sslBypassPresets: sslbypass.presetsInfo() };
  });

  app.put('/api/settings/general', async (req) => {
    const b = req.body || {};
    return mutate(() => {
      const s = store.settings;
      if (b.letsencryptEmail !== undefined) s.letsencryptEmail = b.letsencryptEmail ? v.email(b.letsencryptEmail) : '';
      if (b.defaultSite !== undefined) {
        if (!['congratulations', '404', '444', 'redirect', 'custom'].includes(b.defaultSite)) throw new v.ValidationError('Site par défaut invalide');
        s.defaultSite = b.defaultSite;
      }
      if (b.defaultHtml !== undefined) {
        const html = String(b.defaultHtml || '').replace(/\0/g, '');
        if (Buffer.byteLength(html) > 100 * 1024) throw new v.ValidationError('Page personnalisée trop grande (100 Ko au plus)');
        s.defaultHtml = html;
      }
      if (b.defaultHtmlStatus !== undefined) {
        const code = Number(b.defaultHtmlStatus);
        if (!CUSTOM_STATUS.includes(code)) throw new v.ValidationError('Code de réponse invalide');
        s.defaultHtmlStatus = code;
      }
      if (s.defaultSite === 'custom' && !s.defaultHtml.trim() && s.defaultHtmlStatus !== 444) throw new v.ValidationError('Collez le code HTML de votre page');
      // Page d'erreur globale des hôtes proxy (service injoignable ou en erreur)
      if (b.errorPage !== undefined) {
        const e = errorPageInput(b.errorPage);
        delete e.noGlobal;
        s.errorPage = e;
      }
      if (b.defaultRedirect !== undefined) {
        const r = String(b.defaultRedirect || '').trim();
        if (r && !/^https?:\/\/[A-Za-z0-9.\-:\[\]]+(\/[A-Za-z0-9._~\-\/%@+=:,?&#]*)?$/.test(r)) throw new v.ValidationError('URL de redirection invalide');
        s.defaultRedirect = r;
      }
      if (b.trustedProxies !== undefined) {
        const list = v.stringList(b.trustedProxies);
        for (const c of list) if (c === 'all' || !validCidr(c)) throw new v.ValidationError(`Proxy de confiance invalide : ${c} (IP ou plage CIDR)`);
        s.trustedProxies = list;
      }
      if (b.sslBypass !== undefined) s.sslBypass = sslbypass.parse(b.sslBypass, v.ValidationError);
      if (b.gravatar !== undefined) s.gravatar = v.bool(b.gravatar);
      if (b.adminSessionHours !== undefined) s.adminSessionHours = Math.min(720, Math.max(1, Number(b.adminSessionHours) || 12));
      audit(req, 'paramètres généraux modifiés', '');
      return publicSettings();
    });
  });

  app.put('/api/settings/geo', async (req) => {
    return mutate(() => {
      const g = geoBlockInput(req.body || {}, req.ip);
      store.settings.geoBlock = g;
      audit(req, 'blocage par pays global modifié', g.mode === 'off' ? 'désactivé' : `${g.mode === 'allow' ? 'autoriser' : 'bloquer'} ${g.countries.join(', ')}${g.panel ? ' (panel inclus)' : ''}`);
      return publicSettings();
    });
  });

  app.put('/api/settings/geo-data', async (req) => {
    const b = req.body || {};
    return mutate(() => {
      const s = store.settings;
      if (b.overrides !== undefined) s.geoOverrides = geoOverridesInput(b.overrides);
      if (b.autoUpdate !== undefined) s.geoAutoUpdate = v.bool(b.autoUpdate);
      audit(req, 'corrections de localisation modifiées', `${s.geoOverrides.length} correction(s)`);
      return publicSettings();
    });
  });

  app.put('/api/settings/sso', async (req) => {
    const b = req.body || {};
    return mutate(async () => {
      const s = store.settings;
      const o = s.oidc;
      const bo = b.oidc || {};
      if (bo.enabled !== undefined) o.enabled = v.bool(bo.enabled);
      if (bo.issuer !== undefined) {
        // La barre oblique finale fait partie de l'émetteur chez certains fournisseurs (Authentik) : on la conserve
        const iss = String(bo.issuer).trim().replace(/\/\.well-known\/openid-configuration\/?$/, '');
        if (iss && !/^https?:\/\/\S+$/.test(iss)) throw new v.ValidationError('URL d\'émetteur invalide');
        o.issuer = iss;
      }
      if (bo.clientId !== undefined) o.clientId = String(bo.clientId).trim();
      if (bo.clientSecret) o.clientSecret = String(bo.clientSecret);
      if (v.bool(bo.clearClientSecret)) o.clientSecret = '';
      if (bo.scopes !== undefined) o.scopes = String(bo.scopes).trim() || 'openid profile email';
      if (!o.scopes.split(/\s+/).includes('openid')) o.scopes = `openid ${o.scopes}`;
      if (bo.groupsClaim !== undefined) o.groupsClaim = String(bo.groupsClaim).trim() || 'groups';
      if (bo.buttonLabel !== undefined) o.buttonLabel = String(bo.buttonLabel).trim();
      if (bo.adminGroups !== undefined) o.adminGroups = v.stringList(bo.adminGroups);
      if (bo.adminEmails !== undefined) o.adminEmails = v.stringList(bo.adminEmails).map((e) => e.toLowerCase());
      if (bo.managerGroups !== undefined) o.managerGroups = v.stringList(bo.managerGroups);
      if (bo.viewerGroups !== undefined) o.viewerGroups = v.stringList(bo.viewerGroups);
      if (bo.autoCreateAdmins !== undefined) o.autoCreateAdmins = v.bool(bo.autoCreateAdmins);
      if (bo.trustUnverifiedEmail !== undefined) o.trustUnverifiedEmail = v.bool(bo.trustUnverifiedEmail);
      if (bo.verifyAccounts !== undefined) o.verifyAccounts = v.bool(bo.verifyAccounts);
      if (bo.adminOrigins !== undefined) {
        o.adminOrigins = v.stringList(bo.adminOrigins).map((x) => x.replace(/\/$/, '').toLowerCase());
        for (const x of o.adminOrigins) if (!/^https?:\/\/[a-z0-9.\-\[\]:]+$/.test(x)) throw new v.ValidationError(`Adresse d'administration invalide : ${x} (ex. http://192.168.1.10:81)`);
      }
      if (o.enabled && (!o.issuer || !o.clientId)) throw new v.ValidationError('Émetteur et client ID requis pour activer le SSO');
      if (o.enabled && !o.adminOrigins.length) throw new v.ValidationError('Indiquez au moins une adresse du panel (ex. https://rpm.mondomaine.fr)');
      if (o.enabled && !o.adminGroups.length && !o.adminEmails.length) throw new v.ValidationError('Indiquez au moins un groupe ou un e-mail administrateur, sinon personne ne pourra se connecter via le SSO');
      if (b.localLoginEnabled !== undefined) {
        const enable = v.bool(b.localLoginEnabled);
        if (!enable && !o.enabled) throw new v.ValidationError('Impossible de désactiver la connexion locale sans SSO actif');
        if (!enable && !req.user.oidcSub) throw new v.ValidationError('Connectez-vous au moins une fois via le SSO avant de désactiver la connexion par mot de passe');
        s.localLoginEnabled = enable;
      }
      resetOidcClient();
      audit(req, 'paramètres SSO modifiés', '');
      return publicSettings();
    }, { nginx: false });
  });

  app.post('/api/settings/sso/test', async (req) => {
    const b = req.body || {};
    const issuer = String(b.issuer || store.settings.oidc.issuer || '').trim();
    if (!issuer) throw new v.ValidationError('URL d\'émetteur requise');
    try {
      return { ok: true, metadata: await testDiscovery({ issuer, clientId: b.clientId }) };
    } catch (e) {
      throw httpError(502, `Découverte OpenID impossible : ${e.message}${e.cause?.message ? ` (${e.cause.message})` : ''}`);
    }
  });

  // -------------------------------- Divers -----------------------------------
  // ------------------------- Double authentification (compte courant) -------------------------
  const meOf = (req) => store.data.users.find((x) => x.id === req.user.id);
  app.get('/api/me/2fa', async (req) => {
    const u = meOf(req);
    return { enabled: !!u.totp?.enabled, required: !!u.passwordHash && mfaRequiredFor(u), local: !!u.passwordHash, recoveryLeft: u.totp?.enabled ? u.totp.recovery.length : null, enabledAt: u.totp?.enabledAt || null };
  });
  // Étape 1 : nouveau secret (pas encore actif) et QR code à scanner
  app.post('/api/me/2fa/setup', async (req) => {
    const u = meOf(req);
    if (!u.passwordHash) throw new v.ValidationError('Compte SSO : la double authentification se règle chez votre fournisseur d\'identité.');
    const secret = totp.newSecret();
    u.totpPending = { secret, exp: Date.now() + 15 * 60e3 };
    store.save();
    const url = totp.otpauthUrl(secret, u.email, store.settings.mfaIssuer || 'RPM');
    const qr = await QRCode.toString(url, { type: 'svg', margin: 1, errorCorrectionLevel: 'M' });
    return { secret: secret.replace(/(.{4})/g, '$1 ').trim(), otpauth: url, qr };
  });
  // Étape 2 : premier code → activation, et codes de secours (affichés une seule fois)
  app.post('/api/me/2fa/enable', async (req) => {
    const u = meOf(req);
    const p = u.totpPending;
    if (!p || p.exp < Date.now()) throw new v.ValidationError('Configuration expirée : recommencez.');
    const counter = totp.verify(p.secret, req.body?.code);
    if (counter === null) throw new v.ValidationError('Code incorrect : vérifiez l\'heure de votre téléphone et réessayez.');
    const codes = totp.newRecoveryCodes();
    return mutate((d) => {
      const me = d.users.find((x) => x.id === u.id);
      const again = !!me.totp?.enabled;
      me.totp = { secret: p.secret, enabled: true, enabledAt: new Date().toISOString(), lastCounter: counter, recovery: codes.map(totp.hashRecovery) };
      delete me.totpPending;
      audit(req, again ? 'double authentification reconfigurée' : 'double authentification activée', me.email);
      return { ok: true, recoveryCodes: codes };
    }, { nginx: false });
  });
  app.post('/api/me/2fa/recovery', async (req) => {
    const u = meOf(req);
    if (!u.totp?.enabled) throw new v.ValidationError('La double authentification n\'est pas activée.');
    if (totp.verify(u.totp.secret, req.body?.code, u.totp.lastCounter ?? -1) === null) throw new v.ValidationError('Code incorrect');
    const codes = totp.newRecoveryCodes();
    return mutate((d) => {
      const me = d.users.find((x) => x.id === u.id);
      me.totp.recovery = codes.map(totp.hashRecovery);
      audit(req, 'codes de secours régénérés', me.email);
      return { ok: true, recoveryCodes: codes };
    }, { nginx: false });
  });
  app.post('/api/me/2fa/disable', async (req) => {
    const u = meOf(req);
    if (!u.totp?.enabled) return { ok: true };
    if (mfaRequiredFor(u)) throw new v.ValidationError('La double authentification est obligatoire pour votre compte : elle ne peut pas être désactivée.');
    if (!(await v.verifyPassword(String(req.body?.password || ''), u.passwordHash))) throw new v.ValidationError('Mot de passe incorrect');
    if (totp.verify(u.totp.secret, req.body?.code, u.totp.lastCounter ?? -1) === null) throw new v.ValidationError('Code incorrect');
    return mutate((d) => {
      const me = d.users.find((x) => x.id === u.id);
      delete me.totp;
      audit(req, 'double authentification désactivée', me.email);
      return { ok: true };
    }, { nginx: false });
  });
  // Administrateur : réinitialiser la double authentification d'un compte (téléphone perdu…)
  app.post('/api/users/:id/2fa/reset', async (req) => {
    return mutate((d) => {
      const u = d.users.find((x) => x.id === Number(req.params.id));
      if (!u) throw httpError(404, 'Utilisateur introuvable');
      delete u.totp;
      delete u.totpPending;
      // Ses sessions sont fermées : il devra se reconnecter (et reconfigurer si c'est obligatoire)
      d.sessions = d.sessions.filter((x) => x.userId !== u.id);
      audit(req, 'double authentification réinitialisée', u.email);
      return publicUser(u);
    }, { nginx: false });
  });
  app.put('/api/settings/security', async (req) => {
    const b = req.body || {};
    return mutate(() => {
      if (b.mfaRequired !== undefined) {
        if (!['off', 'admins', 'all'].includes(b.mfaRequired)) throw new v.ValidationError('Règle de double authentification invalide');
        store.settings.mfaRequired = b.mfaRequired;
      }
      audit(req, 'sécurité des comptes modifiée', `double authentification : ${{ off: 'facultative', admins: 'obligatoire pour les administrateurs', all: 'obligatoire pour tous' }[store.settings.mfaRequired]}`);
      return publicSettings();
    }, { nginx: false });
  });

  app.put('/api/me', async (req) => {
    const b = req.body || {};
    const u = req.user;
    if (b.newPassword) {
      if (String(b.newPassword).length < 10) throw new v.ValidationError('Mot de passe : 10 caractères minimum');
      if (u.passwordHash && !(await v.verifyPassword(String(b.currentPassword || ''), u.passwordHash))) throw new v.ValidationError('Mot de passe actuel incorrect');
    }
    const hash = b.newPassword ? await v.hashPassword(String(b.newPassword)) : null;
    const currentSid = sha(req.cookies?.[ADMIN_COOKIE] || '');
    return mutate((d) => {
      const me = d.users.find((x) => x.id === u.id);
      if (b.name !== undefined) me.name = String(b.name).trim();
      if (hash) {
        me.passwordHash = hash;
        // Les autres sessions de ce compte sont fermées
        d.sessions = d.sessions.filter((s) => s.userId !== me.id || s.id === currentSid);
        removeInitialPasswordFile();
      }
      audit(req, 'profil modifié', me.email);
      return publicUser(me);
    }, { nginx: false });
  });

  // Diagnostic : ce que le panel voit de la connexion courante (aide pour le SSO derrière un proxy)
  app.get('/api/diagnostic', async (req) => ({
    origin: originOf(req),
    protocol: req.protocol,
    host: req.host,
    clientIp: req.ip,
    peer: req.socket.remoteAddress,
    peerTrusted: isTrustedHop(req.socket.remoteAddress),
    forwarded: {
      proto: req.headers['x-forwarded-proto'] || null,
      host: req.headers['x-forwarded-host'] || null,
      for: req.headers['x-forwarded-for'] || null,
    },
    allowedOrigins: allowedOrigins(),
    originAllowed: allowedOrigins().includes(originOf(req)),
    trustedProxies: store.settings.trustedProxies,
  }));

  app.get('/api/audit', async () => store.data.audit.slice(0, 300).map((a) => ({ ...a, avatar: avatarHash(a.user) })));
  app.post('/api/nginx/apply', async (req) => mutate(() => {
    audit(req, 'configuration nginx regénérée', '');
    return { ok: true };
  }));

  return app;
}
