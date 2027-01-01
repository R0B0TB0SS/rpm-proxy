// Protection « à la CrowdSec », intégrée à RPM.
//
// Les journaux d'accès nginx des hôtes sont lus en continu. Des scénarios (scan de fichiers
// sensibles, injections, outils d'attaque, force brute…) repèrent les clients suspects ; ceux-ci
// sont bloqués par nginx (403 sur les hôtes HTTP, refus sur les streams) pendant une durée limitée.
//
// - Les robots d'indexation (Googlebot, Bingbot…) sont acceptés : vérifiés par DNS inverse
//   quand c'est possible, ils ne sont jamais bloqués.
// - Les adresses locales et la liste blanche ne sont jamais bloquées.
// - Débloquer un client le retire de la liste sans l'autoriser définitivement : il peut être
//   détecté et bloqué à nouveau ensuite.
import fs from 'node:fs';
import path from 'node:path';
import net from 'node:net';
import dns from 'node:dns';
import { config } from './config.js';
import { store } from './store.js';
import { countryOf, LAN, geoRefuses } from './geoip.js';
import { listOf, countBlocked, status as blocklistStatus } from './blocklists.js';
import * as live from './live.js';
import * as lockdown from './lockdown.js';
import * as hostsurge from './hostsurge.js';

// ------------------------------- Scénarios ---------------------------------
// Partagés avec nginx.js : blocage immédiat par nginx (« bouclier ») dès la première requête
export const SENSITIVE = /(^|\/)(\.env(\.\w+)?|\.git\/|\.svn\/|\.hg\/|\.htaccess|\.htpasswd|\.ds_store|\.aws\/|\.ssh\/|id_rsa|id_ed25519|\.bash_history|\.npmrc|\.dockercfg|docker-compose\.ya?ml|wp-config\.php(\.\w+)?|config\.php\.(bak|old|save)|web\.config|phpinfo\.php|server-status|\.vscode\/|\.idea\/|backup\.(zip|tar|tar\.gz|sql)|dump\.sql|database\.sql|\.sql(\.gz)?$|etc\/passwd|etc\/shadow|proc\/self\/environ)/i;
const CMS = /(^|\/)(wp-login\.php|xmlrpc\.php|wp-admin\/|wp-content\/plugins\/|wp-includes\/|phpmyadmin|pma\/|myadmin\/|adminer\.php|cgi-bin\/|boaform\/|hnap1|vendor\/phpunit|actuator\/|solr\/|owa\/|autodiscover\/autodiscover\.xml|manager\/html|jmx-console|invoker\/|setup\.cgi|shell\.php|cmd\.php|eval-stdin\.php|\.php7?$)/i;
// Sondes des robots qui infectent routeurs, caméras et box (Mirai et dérivés)
export const IOT = /(^|\/)(shell(\/|$)|boaform\/|gponform\/|hnap1(\/|$)|setup\.cgi|goform\/|tmunblock\.cgi|currentsetting\.htm|apply\.cgi|picsdesc\.xml|ctrlt\/|dnslookup\.cgi|login\.cgi|mainfunction\.cgi|editblacklist\.cgi|stssys\.htm|device\.rsp|wanipcn\.xml|soap\.cgi|cgi-bin\/(luci|admin\.cgi|kerbynet|nobody)|mgmt\/tm\/|\.cobalt|sdk(\/|$)|evox\/|nice%20ports|bin\/(sh|bash)(\/|$)|cgi-bin\/\.%2e)/i;
// Dossiers et fichiers internes des applications, jamais demandés directement par un vrai visiteur
export const INTERNALS = /(^|\/)(includes?\/|inc\/[^/]*\.(php|inc)$|[^/]+\.inc(\.php)?$|app\/etc\/(local|env)\.xml|composer\.(json|lock)$|vendor\/composer\/|sites\/default\/settings\.php|configuration\.php|config\/(database|settings|parameters|config)\.(ya?ml|php|json|ini)$|install\.php|installer\/|_profiler\/|telescope\/|debug\/default\/view|info\.php|test\.php|phpinfo|\.bak$|\.old$|\.swp$|~$)/i;
// Répétitions toujours bornées ({0,200}…) : sans limite, une adresse de 8 Ko faite exprès fige l'analyse
const INJECTION = [
  ['sqli', /(\bunion\b[\s\S]{0,40}\bselect\b|\bselect\b[\s\S]{0,60}\bfrom\b[\s\S]{0,40}\b(information_schema|pg_catalog|sysobjects)\b|'\s*(or|and)\s*'?\d+'?\s*=\s*'?\d+|\bsleep\s*\(\s*\d+\s*\)|\bbenchmark\s*\(|\bwaitfor\s+delay\b|;\s*drop\s+table\b)/i, 'injection SQL'],
  ['traversal', /(\.\.\/){2,}|\.\.\\|%2e%2e(%2f|\/)|\/(etc\/passwd|win\.ini|boot\.ini)/i, 'traversée de répertoires'],
  ['xss', /<\s*script\b|javascript:\s*[a-z(]|\bon(error|load|mouseover)\s*=|<\s*svg[^>]{0,500}\bonload\b/i, 'injection de script (XSS)'],
  ['rce', /(\$\{jndi:|\$\{\$\{|;\s*(wget|curl|nc|bash|sh)\s|\|\s*(wget|curl|sh|bash)\b|`[^`]{0,200}(wget|curl|id|uname)[^`]{0,200}`|\$\((wget|curl|id|uname)\b|\/bin\/(ba)?sh\b|\bcmd(\.exe)?\s*\/c\b|base64_decode\s*\(|allow_url_include|auto_prepend_file)/i, "exécution de commande / Log4Shell"],
];
export const SCANNERS = /(sqlmap|nikto|nmap|masscan|zgrab|nuclei|wpscan|dirbuster|gobuster|feroxbuster|ffuf|wfuzz|acunetix|nessus|openvas|w3af|hydra|havij|jorgee|l9explore|l9tcpid|httpx\/|nimbostratus|morfeus|zmeu|netsparker|appscan|arachni|skipfish|whatweb|xray\/|joomscan|fimap|commix|dotdotpwn)/i;

export const SCENARIOS = {
  'scanner-ua': { label: "Outil d'attaque", description: "User-Agent d'un outil de scan ou d'attaque connu (sqlmap, nikto, nuclei, wpscan, masscan…). Blocage immédiat.", threshold: 1, window: 60 },
  injection: { label: 'Tentative d\'injection', description: 'Injection SQL, XSS, traversée de répertoires, exécution de commande ou Log4Shell dans l\'URL. Blocage dès 2 tentatives en 10 minutes.', threshold: 2, window: 600 },
  'sensitive-files': { label: 'Fichiers sensibles', description: 'Demande de fichiers qui ne devraient jamais être publics (.env, .git, wp-config.php, clés SSH, sauvegardes SQL…). Blocage dès 2 demandes en 10 minutes.', threshold: 2, window: 600 },
  'cms-probing': { label: 'Recherche de failles', description: 'Applications vulnérables, dossiers internes (/includes/, /inc/…) ou sondes de routeurs absents du serveur : 5 réponses d\'erreur en 10 minutes.', threshold: 5, window: 600 },
  'unknown-host-probe': { label: 'Sonde sur le site par défaut', description: 'Chemin d\'attaque connu (/shell, /boaform, /GponForm, /includes/, phpMyAdmin, .env…) demandé sur une adresse qui n\'est aucun de vos domaines : blocage immédiat.', threshold: 1, window: 600 },
  'probing-404': { label: 'Exploration (404)', description: '25 chemins différents introuvables (404) en 1 minute : exploration automatique du site.', threshold: 25, window: 60 },
  bruteforce: { label: 'Force brute', description: '15 refus d\'authentification (401) en 2 minutes : essais de mots de passe sur une liste d\'accès ou un service.', threshold: 15, window: 120 },
  flood: { label: 'Requêtes en masse', description: 'Plus de 900 requêtes en 1 minute depuis une même adresse.', threshold: 900, window: 60 },
};

// Robots d'indexation acceptés. Avec des domaines : vérification par DNS inverse confirmé.
export const GOOD_BOTS = [
  { name: 'Googlebot', ua: /googlebot|adsbot-google|google-inspectiontool|googleother|storebot-google|mediapartners-google|feedfetcher-google/i, rdns: ['.googlebot.com', '.google.com'] },
  { name: 'Bingbot', ua: /bingbot|msnbot|bingpreview|adidxbot/i, rdns: ['.search.msn.com'] },
  { name: 'Applebot', ua: /applebot/i, rdns: ['.applebot.apple.com'] },
  { name: 'Qwantbot', ua: /qwantbot|qwantify/i, rdns: ['.qwant.com'] },
  { name: 'YandexBot', ua: /yandex(bot|images|mobilebot|metrika)/i, rdns: ['.yandex.ru', '.yandex.net', '.yandex.com'] },
  { name: 'Baiduspider', ua: /baiduspider/i, rdns: ['.baidu.com', '.baidu.jp'] },
  { name: 'PetalBot', ua: /petalbot/i, rdns: ['.petalsearch.com'] },
  { name: 'DuckDuckBot', ua: /duckduckbot|duckassistbot/i, rdns: [] },
  { name: 'Aperçus de liens (réseaux sociaux)', ua: /facebookexternalhit|meta-externalagent|twitterbot|linkedinbot|slackbot|discordbot|telegrambot|whatsapp/i, rdns: [] },
];

// Exemptions d'un robot simplement « annoncé » (non vérifiable) : comportements, pas les attaques
const CLAIMED_BOT_EXEMPT = new Set(['probing-404', 'cms-probing', 'flood']);

// ------------------------------- Adresses ----------------------------------
function ipToBig(ip) {
  if (net.isIPv4(ip)) return { v: 4, n: BigInt(ip.split('.').reduce((a, o) => a * 256 + Number(o), 0)) };
  if (!net.isIPv6(ip)) return null;
  let [head, tail = ''] = ip.toLowerCase().split('::');
  const h = head ? head.split(':') : [];
  const t = tail ? tail.split(':') : [];
  // IPv4 en fin d'adresse (::ffff:1.2.3.4)
  const last = (t.length ? t : h).at(-1);
  if (last && last.includes('.')) {
    const v4 = ipToBig(last).n;
    const arr = t.length ? t : h;
    arr.splice(-1, 1, ((v4 >> 16n) & 0xffffn).toString(16), (v4 & 0xffffn).toString(16));
  }
  const groups = ip.includes('::') ? [...h, ...Array(8 - h.length - t.length).fill('0'), ...t] : h;
  return { v: 6, n: groups.reduce((a, g) => (a << 16n) | BigInt(parseInt(g || '0', 16)), 0n) };
}

export function validIpOrCidr(s) {
  const [ip, prefix, extra] = String(s).trim().split('/');
  const fam = net.isIP(ip);
  // « fe80::1%eth0 » : valide pour Node, refusé par nginx
  return !!fam && !ip.includes('%') && extra === undefined && (prefix === undefined || (/^\d{1,3}$/.test(prefix) && Number(prefix) <= (fam === 6 ? 128 : 32)));
}

export function ipInCidr(ip, cidr) {
  const a = ipToBig(ip);
  const [base, p] = cidr.split('/');
  const b = ipToBig(base);
  if (!a || !b || a.v !== b.v) return false;
  const bits = a.v === 4 ? 32 : 128;
  const len = p === undefined ? bits : Number(p);
  const shift = BigInt(bits - len);
  return a.n >> shift === b.n >> shift;
}

const settings = () => store.settings.crowdsec;

// ---------------------------- Réglages par hôte ----------------------------
// Onglet CrowdSec d'un hôte : protection active ou non, et exclusions (adresses, chemins, détections).
// « unknown-host-probe » ne concerne que le site par défaut, qui n'est pas un hôte.
export const HOST_SCENARIOS = Object.keys(SCENARIOS).filter((k) => k !== 'unknown-host-probe');
export function hostCfg(h) {
  const c = h?.crowdsec || {};
  return { enabled: c.enabled !== false, excludeIps: c.excludeIps || [], excludePaths: c.excludePaths || [], excludeScenarios: c.excludeScenarios || [] };
}
const HOST_KEYS = { 'proxy-host': 'proxyHosts', 'redirection-host': 'redirectionHosts', 'dead-host': 'deadHosts' };
function hostOfSource(source) {
  const m = /^(proxy-host|redirection-host|dead-host)-(\d+)$/.exec(source || '');
  return m ? (store.data[HOST_KEYS[m[1]]] || []).find((h) => h.id === Number(m[2])) : null;
}
// Chemin exclu de l'hôte. nginx compare le chemin décodé une fois, le journal garde celui du client : l'adresse
// brute est coupée au « ? » avant d'être décodée (« %3f » fait partie du chemin). Un chemin ambigu n'est jamais
// exclu, sinon l'exclusion ferait échapper à la détection : octets invalides, caractères de contrôle, et segments
// qui remontent pour au moins un serveur, même après plusieurs décodages.
const HIDDEN = /[\s\p{C}\p{Z}\p{M}\p{DI}]/gu; // espaces, contrôles, caractères invisibles
// Séparateurs, avec les signes que Windows convertit en « / » ou « \ » : ⁄ ∕ ∖ ⧵ ⧸ ¥ ₩
const SEPARATORS = /[/\\;?#\u2044\u2215\u2216\u29f5\u29f8\u00a5\u20a9]/;
// Segment fait seulement de points : « .. », « ..; » (Tomcat), « .. » suivi d'espaces, de caractères invisibles ou de
// « ::$DATA » (Windows). NFKC ramène points et barres pleine chasse à « . » et « / ».
const climbs = (p) => p.normalize('NFKC').split(SEPARATORS).some((s) => /^\.+$/.test(s.split(':')[0].replace(HIDDEN, '')));
// Décodage suivant, tolérant : un octet isolé (« 50%abc ») est lu en Latin-1. null : début d'une séquence UTF-8
// surlongue (« %c0%ae » = « . » pour certains serveurs) ou « %u002e » (IIS).
function decodeAgain(p) {
  if (/%u[0-9a-f]{4}/i.test(p)) return null;
  let ambiguous = false;
  const d = p.replace(/(?:%[0-9a-f]{2})+/gi, (run) => {
    try {
      return decodeURIComponent(run);
    } catch {
      if (/%(?:c[01]|e0|f[08-f])/i.test(run)) ambiguous = true;
      return run.replace(/%(..)/g, (_, h) => String.fromCharCode(parseInt(h, 16)));
    }
  });
  return ambiguous ? null : d;
}
function pathExcluded(c, rawUri) {
  if (!c.excludePaths.length) return false;
  let seen; // chemin tel que nginx le voit
  try {
    seen = decodeURIComponent(rawUri.split('?')[0].replace(/\\x([0-9a-f]{2})/gi, '%$1'));
  } catch {
    return false;
  }
  if (!c.excludePaths.some((x) => seen.startsWith(x))) return false;
  // Un service peut décoder encore (« %252e ») : chaque niveau est contrôlé, cinq au plus
  for (let p = seen, i = 0; i < 5; i++) {
    if (/[\0-\x1f\x7f]/.test(p) || climbs(p)) return false;
    const d = decodeAgain(p);
    if (d === p) return true;
    if (d === null) return false;
    p = d;
  }
  return false;
}
const data = () => store.data.crowdsec;

function isExempt(ip) {
  const s = settings();
  if (s.ignoreLan && countryOf(ip) === LAN) return 'réseau local';
  if ((s.whitelist || []).some((c) => ipInCidr(ip, c))) return 'liste blanche';
  // Un proxy amont de confiance (Cloudflare, box…) relaie tout le monde : le bloquer couperait tout
  if ((store.settings.trustedProxies || []).some((c) => validIpOrCidr(c) && ipInCidr(ip, c))) return 'proxy de confiance';
  return null;
}

// --------------------------- Robots d'indexation ---------------------------
const botCache = new Map(); // ip -> { status: 'verified'|'fake'|'pending'|'unverifiable', name, at }
function botStatus(ip, ua) {
  const bot = GOOD_BOTS.find((b) => b.ua.test(ua || ''));
  if (!bot) return null;
  if (!bot.rdns.length) return { status: 'claimed', name: bot.name };
  const c = botCache.get(ip);
  if (c && Date.now() - c.at < 24 * 3600e3) return c.status === 'verified' ? { status: 'verified', name: bot.name } : c.status === 'fake' ? { status: 'fake', name: bot.name } : { status: 'claimed', name: bot.name };
  botCache.set(ip, { status: 'pending', name: bot.name, at: Date.now() });
  verifyBot(ip, bot).catch(() => {});
  return { status: 'claimed', name: bot.name };
}

async function verifyBot(ip, bot) {
  let status = 'unverifiable';
  try {
    const names = await dns.promises.reverse(ip);
    const host = names.find((n) => bot.rdns.some((d) => n.toLowerCase().endsWith(d)));
    if (!host) status = names.length ? 'fake' : 'unverifiable';
    else {
      // Confirmation : le nom doit renvoyer vers la même adresse
      const addrs = await dns.promises.lookup(host, { all: true });
      status = addrs.some((a) => a.address === ip) ? 'verified' : 'fake';
    }
  } catch (e) {
    status = e && e.code === 'ENOTFOUND' ? 'fake' : 'unverifiable';
  }
  botCache.set(ip, { status, name: bot.name, at: Date.now() });
  if (botCache.size > 20000) botCache.delete(botCache.keys().next().value);
}

// ------------------------------ Journaux -----------------------------------
// [time] upstream status - METHOD scheme host "uri" [Client ip] [Length n] [Gzip g] [Sent-to a] "ua" "referer"
const LINE = /^\[([^\]]+)\] (\S+) (\d{3}) - (\S+) (\S+) (\S+) "((?:[^"\\]|\\.)*)" \[Client ([^\]]+)\] \[Length \d+\] \[Gzip [^\]]*\] \[Sent-to [^\]]*\] "((?:[^"\\]|\\.)*)"/;
const ACCESS = /^((proxy-host|redirection-host|dead-host)-\d+|default-host)_access\.log$/;

function decode(s) {
  let out = s.replace(/\\x([0-9a-f]{2})/gi, (_, h) => String.fromCharCode(parseInt(h, 16)));
  for (let i = 0; i < 2; i++) {
    try {
      const d = decodeURIComponent(out.replace(/\+/g, ' '));
      if (d === out) break;
      out = d;
    } catch {
      break;
    }
  }
  return out;
}

export function parseAccess(line) {
  const m = LINE.exec(line);
  if (!m) return null;
  return { upstream: m[2], status: Number(m[3]), method: m[4], host: m[6], uri: m[7], ip: m[8], ua: m[9] };
}

// État par adresse : horodatages par scénario + échantillons
const states = new Map();
const stats = { processed: 0, lastEventAt: null, files: 0, startedAt: null };

function stateOf(ip) {
  let s = states.get(ip);
  if (!s) {
    s = { hits: {}, paths404: new Map(), samples: [], last: 0 };
    states.set(ip, s);
    if (states.size > 50000) states.delete(states.keys().next().value);
  }
  return s;
}

function hit(s, key, now, windowSec, note) {
  const arr = (s.hits[key] ||= []);
  arr.push({ t: now, note });
  const from = now - windowSec * 1000;
  while (arr.length && arr[0].t < from) arr.shift();
  if (arr.length > 1000) arr.splice(0, arr.length - 1000);
  return arr;
}

export function activeDecision(ip) {
  return data().decisions.find((d) => d.ip === ip && d.expiresAt > Date.now());
}

// Refus d'accès au panel : blocage CrowdSec, liste communautaire ou pays bloqué partout
export function isDenied(ip) {
  if (!ip) return false;
  const a = String(ip).replace(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/, '$1');
  if (isBanned(a)) return true;
  if (isExempt(a)) return false;
  const s = settings();
  if (s.enabled && s.mode === 'ban' && listOf(a)) return true;
  // Blocage par pays global, si l'option « appliquer aussi au panel » est cochée
  const g = store.settings.geoBlock;
  return !!g?.panel && geoRefuses(g, countryOf(a));
}

export function isBanned(ip) {
  const s = settings();
  if (!s.enabled || s.mode !== 'ban' || !ip) return false;
  const a = String(ip).replace(/^::ffff:(\d+\.\d+\.\d+\.\d+)$/, '$1');
  return data().decisions.some((d) => d.expiresAt > Date.now() && (d.ip === a || (d.ip.includes('/') && ipInCidr(a, d.ip))));
}

// Analyse d'une ligne de journal ; renvoie la décision prise le cas échéant
// source : journal d'origine (« default-host » pour le site par défaut)
export function processLine(line, now = Date.now(), source = null) {
  const s = settings();
  if (!s.enabled) return null;
  const e = parseAccess(line);
  if (!e) return null;
  stats.processed++;
  stats.lastEventAt = new Date(now).toISOString();
  const hc = hostCfg(hostOfSource(source));
  // Hôte sans protection, ou adresse exclue sur cet hôte : ni analyse, ni refus à compter
  if (!hc.enabled || hc.excludeIps.some((c) => ipInCidr(e.ip, c))) return null;
  // Client déjà bloqué : on compte les requêtes refusées
  const banned = data().decisions.find((d) => d.expiresAt > now && (d.ip === e.ip || (d.ip.includes('/') && ipInCidr(e.ip, d.ip))));
  if (banned) {
    if (e.status === 403 || e.status === 444) {
      banned.blocked = (banned.blocked || 0) + 1;
      dirty = true;
    }
    return null;
  }
  if (isExempt(e.ip)) return null;
  // Refus par une liste communautaire : compté pour l'onglet CrowdSec
  if (e.status === 403 && (!e.block || e.block === 'blocklist')) {
    const key = listOf(e.ip);
    if (key) {
      countBlocked(key);
      recordListHit(e, key, now);
      return null;
    }
  }
  const uri = decode(e.uri);
  const pathOnly = uri.split('?')[0];
  if (pathExcluded(hc, e.uri)) return null;
  const bot = botStatus(e.ip, e.ua);
  if (bot?.status === 'verified') return null;
  const st = stateOf(e.ip);
  st.last = now;
  st.samples.push(`${e.method} ${e.host}${e.uri.slice(0, 160)} → ${e.status}`);
  if (st.samples.length > 8) st.samples.shift();
  const enabled = (k) => s.scenarios[k] !== false && !hc.excludeScenarios.includes(k) && !(bot?.status === 'claimed' && CLAIMED_BOT_EXEMPT.has(k));
  const triggered = [];
  const check = (key, note) => {
    if (!enabled(key)) return;
    const sc = SCENARIOS[key];
    const arr = hit(st, key, now, sc.window, note);
    if (arr.length >= sc.threshold) triggered.push({ key, notes: [...new Set(arr.map((x) => x.note))].slice(0, 5), count: arr.length });
  };
  if (SCANNERS.test(e.ua)) check('scanner-ua', (SCANNERS.exec(e.ua) || [])[0]);
  for (const [, re, label] of INJECTION) {
    if (re.test(uri)) {
      check('injection', `${label}\u0000${uri.length > 90 ? `${uri.slice(0, 90)}…` : uri}`);
      break;
    }
  }
  // Site par défaut : aucun vrai visiteur n'y demande un chemin d'attaque, blocage dès la première sonde
  if (source === 'default-host' && pathOnly !== '/' && (IOT.test(pathOnly) || CMS.test(pathOnly) || INTERNALS.test(pathOnly) || SENSITIVE.test(pathOnly) || INJECTION.some(([, re]) => re.test(uri)))) {
    check('unknown-host-probe', `${e.host}${pathOnly.slice(0, 80)}`);
  }
  if (SENSITIVE.test(pathOnly)) check('sensitive-files', pathOnly.slice(0, 80));
  else if ((CMS.test(pathOnly) || IOT.test(pathOnly) || INTERNALS.test(pathOnly)) && e.status >= 400) check('cms-probing', pathOnly.slice(0, 80));
  if (e.status === 404 && enabled('probing-404')) {
    st.paths404.set(pathOnly, now);
    for (const [p, t] of st.paths404) if (t < now - SCENARIOS['probing-404'].window * 1000) st.paths404.delete(p);
    if (st.paths404.size >= SCENARIOS['probing-404'].threshold) triggered.push({ key: 'probing-404', notes: [...st.paths404.keys()].slice(-5), count: st.paths404.size });
  }
  if (e.status === 401) check('bruteforce', `${e.host}`);
  check('flood', e.host);
  if (!triggered.length) return null;
  const t = triggered[0];
  const sc = SCENARIOS[t.key];
  let detail = describe(t, e);
  if (bot?.status === 'fake') detail += ` (se fait passer pour ${bot.name})`;
  else if (bot) detail += ` (annoncé comme ${bot.name})`;
  return decide({ ip: e.ip, scenario: t.key, reason: sc.label, detail, host: e.host, samples: [...st.samples], origin: 'auto' });
}

// Texte lisible de la raison d'un blocage
function describe(t, e) {
  const n = t.count;
  const list = (arr) => arr.join(', ');
  switch (t.key) {
    case 'scanner-ua':
      return `Outil identifié par son User-Agent : ${t.notes[0]}`;
    case 'injection': {
      const kinds = [...new Set(t.notes.map((x) => x.split('\u0000')[0]))];
      const uris = [...new Set(t.notes.map((x) => x.split('\u0000')[1]))];
      return `${n} tentatives (${kinds.join(', ')}) : ${list(uris)}`;
    }
    case 'sensitive-files':
      return `${n} demandes de fichiers sensibles : ${list(t.notes)}`;
    case 'cms-probing':
      return `${n} chemins vulnérables sondés : ${list(t.notes)}`;
    case 'unknown-host-probe':
      return `Sonde sur le site par défaut : ${list(t.notes)}`;
    case 'probing-404':
      return `${n} chemins introuvables en 1 minute, dont ${list(t.notes)}`;
    case 'bruteforce':
      return `${n} refus d'authentification (401) en 2 minutes sur ${e.host}`;
    case 'flood':
      return `${n} requêtes en 1 minute sur ${e.host}`;
    default:
      return `${n} détections`;
  }
}

// ------------------------------ Décisions ----------------------------------
let dirty = false;
let applyTimer = null;
let applyFn = async () => {};
let retryMs = 30e3;
let retrying = false;
export function setApplier(fn, { retry = 30e3 } = {}) {
  applyFn = fn;
  retryMs = retry;
}

function scheduleApply(delay = 1500, isRetry = false) {
  if (applyTimer) {
    if (!retrying || isRetry) return;
    clearTimeout(applyTimer); // nouveau blocage : sans attendre le prochain essai
  }
  retrying = isRetry;
  applyTimer = setTimeout(async () => {
    applyTimer = null;
    try {
      await applyFn();
    } catch (err) {
      console.error('[rpm-proxy] CrowdSec : application des blocages impossible :', err.message);
      // Configuration refusée un moment (nom de serveur qui ne se résout plus…) : sans nouvel essai, le client
      // détecté resterait servi jusqu'au prochain changement
      scheduleApply(retryMs, true);
    }
  }, delay);
  applyTimer.unref?.();
}

// Blocage manuel sans fin (minutes = -1) : date d'expiration au 31/12/9999
export const FOREVER = Date.UTC(9999, 11, 31);
export function decide({ ip, scenario, reason, detail, host = null, samples = [], origin = 'auto', minutes, user = null }) {
  const s = settings();
  const now = Date.now();
  const forever = Number(minutes) === -1 && origin === 'manual';
  const dur = forever ? FOREVER - now : Math.max(1, Number(minutes) || s.banMinutes) * 60e3;
  const simulation = origin === 'auto' && s.mode !== 'ban';
  const alert = {
    id: store.nextAlertId(),
    ip,
    country: ip.includes('/') ? null : countryOf(ip),
    scenario,
    reason,
    detail,
    host,
    samples: samples.slice(-8),
    origin,
    user,
    createdAt: new Date(now).toISOString(),
    expiresAt: simulation ? null : now + dur,
    status: simulation ? 'simulation' : 'active',
  };
  data().alerts.unshift(alert);
  if (data().alerts.length > 2000) data().alerts.length = 2000;
  states.delete(ip);
  if (simulation) {
    store.audit('CrowdSec', 'détection (simulation)', `${ip} — ${reason}`);
    store.save();
    return { ...alert, simulated: true };
  }
  const d = { id: alert.id, ip, country: alert.country, scenario, reason, detail, host, samples: alert.samples, origin, user, createdAt: alert.createdAt, expiresAt: now + dur, blocked: 0 };
  data().decisions = data().decisions.filter((x) => x.ip !== ip);
  data().decisions.unshift(d);
  store.audit(user || 'CrowdSec', origin === 'auto' ? 'client bloqué' : 'client bloqué manuellement', `${ip} — ${reason}${detail ? ` (${detail.slice(0, 120)})` : ''}`);
  store.save();
  scheduleApply();
  return d;
}

// Débloque : retire la décision et oublie l'historique récent de l'adresse, sans liste blanche
export function unban(id, user) {
  const d = data().decisions.find((x) => x.id === id);
  if (!d) return null;
  data().decisions = data().decisions.filter((x) => x.id !== id);
  const a = data().alerts.find((x) => x.id === id);
  if (a) Object.assign(a, { status: 'removed', endedAt: new Date().toISOString(), endedBy: user, blocked: d.blocked });
  states.delete(d.ip);
  store.audit(user, 'client débloqué', `${d.ip} (peut être bloqué à nouveau s'il récidive)`);
  store.save();
  scheduleApply();
  return d;
}

export function unbanIp(ip, user) {
  const list = data().decisions.filter((x) => ip === 'all' || x.ip === ip);
  for (const d of list) unban(d.id, user);
  return list.length;
}

function expire() {
  const now = Date.now();
  const gone = data().decisions.filter((d) => d.expiresAt <= now);
  if (gone.length) {
    data().decisions = data().decisions.filter((d) => d.expiresAt > now);
    for (const d of gone) {
      const a = data().alerts.find((x) => x.id === d.id);
      if (a) Object.assign(a, { status: 'expired', endedAt: new Date(d.expiresAt).toISOString(), blocked: d.blocked });
    }
    store.save();
    scheduleApply();
  } else if (dirty) store.save();
  dirty = false;
  // État en mémoire des adresses inactives depuis 15 minutes
  for (const [ip, s] of states) if (s.last < now - 15 * 60e3) states.delete(ip);
}

// Adresses à bloquer dans nginx
export function bannedList() {
  const s = settings();
  if (!s.enabled || s.mode !== 'ban') return [];
  const now = Date.now();
  return [...new Set(data().decisions.filter((d) => d.expiresAt > now).map((d) => d.ip))];
}

// ------------------------- Lecture continue des journaux --------------------
const tails = new Map(); // fichier -> { ino, offset, rest, old: [{ ino, offset, rest, until }] }
const OLD_MS = 60e3; // nginx écrit encore un instant dans le journal archivé, jusqu'à ce qu'il rouvre ses journaux
const MAX_READ = 8 * 1024 * 1024;
let first = true;

// Lignes complètes ajoutées à un journal depuis la dernière lecture
function newLines(file, t, size) {
  if (size <= t.offset) return [];
  const buf = Buffer.alloc(Math.min(size - t.offset, MAX_READ));
  let fd;
  let n = 0;
  try {
    fd = fs.openSync(file, 'r');
    // Fichier renommé entre-temps : ce n'est plus le même journal, il sera lu au prochain passage
    if (fs.fstatSync(fd).ino !== t.ino) return [];
    n = fs.readSync(fd, buf, 0, buf.length, t.offset);
  } catch {
    return [];
  } finally {
    if (fd !== undefined) fs.closeSync(fd);
  }
  t.offset += n;
  const lines = (t.rest + buf.toString('utf8', 0, n)).split('\n');
  t.rest = lines.pop();
  return lines;
}

function analyse(lines, key) {
  for (const l of lines) {
    if (!l) continue;
    live.record(l, key); // visiteurs en direct
    lockdown.record(l); // détection des pics de trafic (mode urgence automatique)
    hostsurge.record(l, key); // pics de trafic par hôte
    processLine(l, Date.now(), key);
  }
}

export function poll() {
  let names = [];
  try {
    names = fs.readdirSync(config.logDir);
  } catch {
    return;
  }
  const files = names.filter((f) => ACCESS.test(f));
  stats.files = files.length;
  for (const f of files) {
    const file = path.join(config.logDir, f);
    let st;
    try {
      st = fs.statSync(file);
    } catch {
      continue;
    }
    const key = ACCESS.exec(f)[1];
    let t = tails.get(file);
    // Au démarrage, on part de la fin (l'historique a déjà été vu) ; un nouveau fichier est lu entier
    if (!t) tails.set(file, (t = { ino: st.ino, offset: first ? st.size : 0, rest: '', old: [] }));
    if (st.ino !== t.ino) {
      // Archivage : la fin de l'ancien journal reste à lire
      t.old.push({ ino: t.ino, offset: t.offset, rest: t.rest, until: Date.now() + OLD_MS });
      Object.assign(t, { ino: st.ino, offset: 0, rest: '' });
      // Numéro d'une archive déjà supprimée, repris par le nouveau journal : l'ancien suivi le lirait une seconde fois
      t.old = t.old.filter((o) => o.ino !== st.ino);
    } else if (st.size < t.offset) Object.assign(t, { offset: 0, rest: '' }); // vidé sur place
    if (t.old.length) {
      const archives = [];
      for (const n of names) {
        if (n === f || !n.startsWith(f) || n.endsWith('.gz')) continue;
        const a = path.join(config.logDir, n);
        try {
          const s = fs.statSync(a);
          archives.push({ file: a, ino: s.ino, size: s.size });
        } catch {
          /* renommé entre-temps : retrouvé au prochain passage */
        }
      }
      t.old = t.old.filter((o) => {
        const a = archives.find((x) => x.ino === o.ino);
        if (a) analyse(newLines(a.file, o, a.size), key);
        return Date.now() < o.until || (a && o.offset < a.size && Date.now() < o.until + 10 * OLD_MS);
      });
    }
    analyse(newLines(file, t, st.size), key);
  }
  first = false;
}

let timers = [];
export function start() {
  stop();
  stats.startedAt = new Date().toISOString();
  first = true;
  poll();
  timers = [setInterval(poll, 2000), setInterval(expire, 15000)];
  for (const t of timers) t.unref();
}
export function stop() {
  for (const t of timers) clearInterval(t);
  timers = [];
}

export function status() {
  const s = settings();
  return { enabled: s.enabled, mode: s.mode, watchedFiles: stats.files, processed: stats.processed, lastEventAt: stats.lastEventAt, startedAt: stats.startedAt, tracked: states.size };
}

// --------------- Historique : requêtes refusées par une liste communautaire ---------------
// Une entrée par adresse, par liste et par jour (compteur + exemples), conservées à part des détections
// (1 000 au plus) pour ne pas les évincer.
let listSaveTimer = null;
function recordListHit(e, key, now) {
  const d = data();
  d.listHits = d.listHits || [];
  const dayAgo = now - 86400e3;
  let h = d.listHits.find((x) => x.ip === e.ip && x.listKey === key && Date.parse(x.createdAt) >= dayAgo);
  const sample = `${e.method} ${e.host}${String(e.uri).slice(0, 160)} → ${e.status}`;
  if (!h) {
    const label = blocklistStatus().find((x) => x.key === key)?.label || key;
    h = {
      id: store.nextAlertId(),
      ip: e.ip,
      country: countryOf(e.ip),
      scenario: 'blocklist',
      listKey: key,
      reason: `Liste communautaire : ${label}`,
      detail: '',
      host: e.host,
      samples: [],
      origin: 'blocklist',
      status: 'listed',
      createdAt: new Date(now).toISOString(),
      blocked: 0,
    };
    d.listHits.unshift(h);
    if (d.listHits.length > 1000) d.listHits.length = 1000;
  }
  h.blocked++;
  h.lastAt = new Date(now).toISOString();
  h.detail = `${h.blocked} requête${h.blocked > 1 ? 's' : ''} refusée${h.blocked > 1 ? 's' : ''} · dernier hôte : ${e.host}`;
  h.samples.push(sample);
  if (h.samples.length > 8) h.samples.shift();
  // Écriture groupée (une liste très active ne réécrit pas les données à chaque requête)
  if (!listSaveTimer) listSaveTimer = setTimeout(() => {
    listSaveTimer = null;
    store.save();
  }, 5000);
  listSaveTimer.unref?.();
}

// Vue d'ensemble pour l'onglet CrowdSec
export function overview() {
  expire();
  const now = Date.now();
  const d = data();
  const since30 = now - 30 * 86400e3;
  const recent = d.alerts.filter((a) => Date.parse(a.createdAt) >= since30 && a.status !== 'simulation');
  // Par pays : clients distincts au total, et par source (CrowdSec, listes communautaires) pour la carte bicolore
  const byCountry = new Map(); // cc -> { count, crowdsec, lists }
  const bump = (cc, field) => {
    let c = byCountry.get(cc);
    if (!c) byCountry.set(cc, (c = { count: 0, crowdsec: 0, lists: 0 }));
    c[field]++;
  };
  const seen = new Set();
  for (const a of recent) {
    if (seen.has(a.ip)) continue;
    seen.add(a.ip);
    bump(a.country || '??', 'count');
    bump(a.country || '??', 'crowdsec');
  }
  const bannedIps30d = seen.size;
  // Clients refusés par les listes communautaires (30 jours) : ajoutés à la carte et à la liste des pays
  const listRecent = (d.listHits || []).filter((h) => Date.parse(h.lastAt || h.createdAt) >= since30);
  const listIps = new Set();
  for (const h of listRecent) {
    if (listIps.has(h.ip)) continue;
    listIps.add(h.ip);
    bump(h.country || '??', 'lists');
    if (seen.has(h.ip)) continue;
    seen.add(h.ip);
    bump(h.country || '??', 'count');
  }
  const day = now - 86400e3;
  const list24 = (d.listHits || []).filter((h) => Date.parse(h.lastAt || h.createdAt) >= day);
  const byScenario = {};
  for (const a of recent) byScenario[a.scenario] = (byScenario[a.scenario] || 0) + 1;
  const active = d.decisions.filter((x) => x.expiresAt > now);
  return {
    status: status(),
    stats: {
      active: active.length,
      alerts24h: d.alerts.filter((a) => Date.parse(a.createdAt) >= now - 86400e3).length,
      blockedRequests: active.reduce((n, x) => n + (x.blocked || 0), 0),
      bannedIps30d,
      blockedIps30d: seen.size, // CrowdSec et listes communautaires
      listIps30d: listIps.size,
      listIps24h: new Set(list24.map((h) => h.ip)).size,
      countries: [...byCountry.entries()].sort((a, b) => b[1].count - a[1].count).map(([cc, c]) => ({ cc, ...c })),
      scenarios: byScenario,
    },
    decisions: active.map((x) => ({ ...x, expiresAt: new Date(x.expiresAt).toISOString() })),
    // Détections et requêtes refusées par les listes communautaires, de la plus récente à la plus ancienne
    alerts: [...d.alerts.slice(0, 200), ...(d.listHits || []).slice(0, 200)]
      .sort((a, b) => Date.parse(b.lastAt || b.createdAt) - Date.parse(a.lastAt || a.createdAt))
      .map((a) => ({ ...a, expiresAt: a.expiresAt ? new Date(a.expiresAt).toISOString() : null })),
    scenarios: Object.entries(SCENARIOS).map(([key, sc]) => ({ key, label: sc.label, description: sc.description, enabled: settings().scenarios[key] !== false })),
    goodBots: GOOD_BOTS.map((b) => ({ name: b.name, verified: b.rdns.length > 0 })),
    blocklists: blocklistStatus(),
  };
}
