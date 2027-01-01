// Génération et application de la configuration nginx
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFile, exec } from 'node:child_process';
import { promisify } from 'node:util';
import crypto from 'node:crypto';
import { config } from './config.js';
import { store } from './store.js';
import { isActive as lockdownActive } from './lockdown.js';
import { activeLimit, cfg as hostSurgeCfg } from './hostsurge.js';
import * as notify from './notify.js';
import { bannedList, hostCfg as csHostCfg, SENSITIVE, SCANNERS } from './crowdsec.js';
import { allEntries as blocklistEntries } from './blocklists.js';
import { rangesForCountries, LAN_V4_RANGES, LAN_V6_CIDRS } from './geoip.js';
import { certFiles } from './certs.js';
import { rangesOf as sslBypassRanges } from './sslbypass.js';
import { helperEnabled, helperCall } from './privileged.js';
import { checkFiles, defaultRoots } from './nginxguard.js';
import { edgeConf, edgeServerParts, guardedDeny, guestVar, anyChallenge, challengeCountries } from './edge.js';
import { RPM_ERROR_CODES, errorPageHtml, errorPageCodesIn, interceptsErrors, rpmErrorLines, locationErrorLines } from './errorpages.js';

const execFileP = promisify(execFile);
const execP = promisify(exec);

let nginxVersion = [1, 26, 0];
const ipv6 = fs.existsSync('/proc/net/if_inet6');

// Modules optionnels de nginx (lus dans « nginx -V ») ; RPM_FORCE_HTTP3=1 pour les tests de génération
const caps = { http3: false, waf: false };
export const nginxCaps = () => ({ ...caps, version: nginxVersion.join('.') });

export async function detectNginx() {
  try {
    const { stderr, stdout } = await execFileP(config.nginxBin, ['-V']);
    const m = /nginx\/(\d+)\.(\d+)\.(\d+)/.exec(stderr + stdout);
    if (m) nginxVersion = m.slice(1).map(Number);
    caps.http3 = /--with-http_v3_module/.test(stderr + stdout) && atLeast(1, 25, 0);
  } catch {
    /* nginx absent (développement) */
  }
  if (process.env.RPM_FORCE_HTTP3 === '1') caps.http3 = true;
  // Pare-feu applicatif : module ModSecurity chargé par nginx et réglages de RPM installés
  try {
    const mods = fs.readdirSync(path.join(path.dirname(config.nginxConf), 'modules-enabled'));
    caps.waf = mods.some((f) => /modsecurity/i.test(f)) && fs.existsSync(config.wafBase);
  } catch {
    caps.waf = false;
  }
  return nginxVersion.join('.');
}

// HTTP/3 : « reuseport » ne peut figurer qu'une fois par adresse dans toute la configuration
let quicReuse = { v4: false, v6: false };
export const http3Active = (h) => caps.http3 && !!h?.http3;

const atLeast = (a, b, c) => {
  const [x, y, z] = nginxVersion;
  return x !== a ? x > a : y !== b ? y > b : z >= c;
};

const D = () => config.nginxDir; // chemin final (les fichiers référencent ce chemin)

// ---------------------------------------------------------------------------
// Fragments communs
// ---------------------------------------------------------------------------
function snippets() {
  const s = {};
  s['snippets/acme.conf'] = `location ^~ /.well-known/acme-challenge/ {
    auth_request off;
    default_type text/plain;
    root ${config.acmeWebroot};
    try_files $uri =404;
}
`;
  s['snippets/ssl.conf'] = `ssl_protocols TLSv1.2 TLSv1.3;
ssl_prefer_server_ciphers off;
ssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305;
`;
  s['snippets/proxy-headers.conf'] = `proxy_http_version 1.1;
proxy_set_header Host $host;
proxy_set_header X-Real-IP $remote_addr;
proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
proxy_set_header X-Forwarded-Proto $rpm_forwarded_proto;
proxy_set_header X-Forwarded-Host $host;
proxy_set_header X-Forwarded-Port $rpm_forwarded_port;
`;
  s['snippets/websockets.conf'] = `proxy_set_header Upgrade $http_upgrade;
proxy_set_header Connection $rpm_connection_upgrade;
proxy_read_timeout 3600s;
proxy_send_timeout 3600s;
`;
  s['snippets/block-exploits.conf'] = `# Filtrage basique des requêtes malveillantes (inspiré de Nginx Proxy Manager)
set $rpm_block 0;
if ($query_string ~ "\\.\\./") { set $rpm_block 1; }
if ($query_string ~ "(<|%3C).*script.*(>|%3E)") { set $rpm_block 1; }
if ($query_string ~ "GLOBALS(=|\\[|%[0-9A-Z]{0,2})") { set $rpm_block 1; }
if ($query_string ~ "_REQUEST(=|\\[|%[0-9A-Z]{0,2})") { set $rpm_block 1; }
if ($query_string ~ "proc/self/environ") { set $rpm_block 1; }
if ($query_string ~ "base64_(en|de)code\\(.*\\)") { set $rpm_block 1; }
if ($query_string ~* "union.*select.*\\(") { set $rpm_block 1; }
if ($query_string ~* "(concat|information_schema).*\\(") { set $rpm_block 1; }
if ($http_user_agent ~* "(libwww-perl|nikto|sqlmap|masscan|zgrab)") { set $rpm_block 1; }
if ($rpm_block = 1) { return 403; }
`;
  return s;
}

// Directives de niveau http souhaitées par RPM. Elles ne sont écrites que si la
// configuration nginx du système ne les définit pas déjà (sinon nginx refuse le doublon).
const GLOBAL_DIRECTIVES = [
  ['server_tokens', 'off'],
  // requêtes illisibles (robots) rejetées avant que RPM ne prépare ses variables : pas d'avertissement
  ['uninitialized_variable_warn', 'off'],
  ['client_max_body_size', '2000m'],
  ['server_names_hash_bucket_size', '128'],
  ['proxy_headers_hash_bucket_size', '128'],
  ['ssl_session_cache', 'shared:RpmSSL:10m'],
  ['ssl_session_timeout', '1d'],
  ['ssl_session_tickets', 'off'],
];
// Directives écrites seulement si des proxys de confiance sont déclarés (même détection de doublons)
const CONDITIONAL_DIRECTIVES = ['real_ip_header', 'real_ip_recursive'];
const skippedGlobals = new Set(); // directives écartées après un refus de nginx (doublon)

// Liste les directives déjà présentes dans la configuration nginx du système
export function systemDirectives() {
  const found = new Set();
  const root = path.dirname(config.nginxConf);
  const files = [config.nginxConf];
  for (const dir of ['conf.d', 'sites-enabled']) {
    try {
      for (const f of fs.readdirSync(path.join(root, dir))) files.push(path.join(root, dir, f));
    } catch { /* dossier absent */ }
  }
  for (const f of files) {
    if (['rpm-proxy.conf', 'gardien.conf'].includes(path.basename(f))) continue;
    let text;
    try { text = fs.readFileSync(f, 'utf8'); } catch { continue; }
    text = text.replace(/#[^\n]*/g, '');
    for (const name of [...GLOBAL_DIRECTIVES.map(([n]) => n), ...CONDITIONAL_DIRECTIVES]) {
      if (new RegExp(`(^|[;{}\\s])${name}\\s`).test(text)) found.add(name);
    }
  }
  return found;
}

function globalConf() {
  const existing = systemDirectives();
  const lines = ['# Généré par RPM — ne pas modifier à la main',
    `log_format rpm_proxy '[$time_local] $upstream_status $status - $request_method $scheme $host "$request_uri" [Client $remote_addr] [Length $body_bytes_sent] [Gzip $gzip_ratio] [Sent-to $upstream_addr] "$http_user_agent" "$http_referer" [Cache $upstream_cache_status] [Block $rpm_block]';`,
    'map $http_upgrade $rpm_connection_upgrade {', '    default upgrade;', "    ''      close;", '}',
    '# « $ » littéral pour les pages personnalisées (voir nginxQuoted)', 'geo $rpm_dollar {', '    default "$";', '}',
    'map $uri $rpm_acme_path {', '    default 0;', '    "~^/\\.well-known/acme-challenge/" 1;', '}'];
  for (const [name, value] of GLOBAL_DIRECTIVES) {
    if (existing.has(name) || skippedGlobals.has(name)) lines.push(`# ${name} : déjà défini dans la configuration nginx du système`);
    else lines.push(`${name} ${value};`);
  }
  // Cache partagé des ressources statiques
  lines.push(`proxy_cache_path ${config.cacheDir} levels=1:2 keys_zone=rpm_assets:30m max_size=256m inactive=7d use_temp_path=off;`);
  // Proxys de confiance en amont : vraie IP du client et protocole d'origine (HTTPS terminé avant RPM)
  const trusted = store.settings.trustedProxies || [];
  lines.push('geo $realip_remote_addr $rpm_trusted_upstream {', '    default 0;', ...trusted.map((c) => `    ${c} 1;`), '}');
  lines.push('map "$rpm_trusted_upstream:$http_x_forwarded_proto" $rpm_forwarded_proto {', '    default $scheme;', '    "~^1:(?<rpm_xfp>https?)$" $rpm_xfp;', '}');
  lines.push('map "$rpm_trusted_upstream:$http_x_forwarded_port" $rpm_forwarded_port {', '    default $server_port;', '    "~^1:(?<rpm_xfport>[0-9]+)$" $rpm_xfport;', '}');
  // Redirection HTTPS forcée, sauf pour les challenges Let's Encrypt et les connexions venant des plages
  // exemptées (proxy qui joint RPM en HTTP, ex. Cloudflare « Flexible » : sinon boucle de redirection).
  // Adresse de la connexion TCP ($realip_remote_addr) : X-Forwarded-For ne peut pas obtenir l'exception.
  lines.push('geo $realip_remote_addr $rpm_ssl_bypass {', '    default 0;', ...sslBypassRanges(store.settings.sslBypass).map((c) => `    ${c} 1;`), '}');
  lines.push('map "$rpm_ssl_bypass:$rpm_forwarded_proto:$uri" $rpm_need_https {', '    default 0;', '    "~^0:http:(?!/\\.well-known/acme-challenge/)" 1;', '}');
  if (trusted.length) {
    for (const c of trusted) lines.push(`set_real_ip_from ${c};`);
    for (const [name, value] of [['real_ip_header', 'X-Forwarded-For'], ['real_ip_recursive', 'on']]) {
      if (existing.has(name) || skippedGlobals.has(name)) lines.push(`# ${name} : déjà défini dans la configuration nginx du système`);
      else lines.push(`${name} ${value};`);
    }
  }
  return lines.join('\n') + '\n';
}

// ---------------------------------------------------------------------------
// Blocs server
// ---------------------------------------------------------------------------
const ind = (text, n = 4) => text.split('\n').map((l) => (l ? ' '.repeat(n) + l : l)).join('\n');

function listen(httpOnly, withSsl, isDefault = false, host = null) {
  const def = isDefault ? ' default_server' : '';
  const lines = [];
  if (httpOnly || !withSsl) {
    lines.push(`listen 80${def};`);
    if (ipv6) lines.push(`listen [::]:80${def};`);
  }
  if (withSsl) {
    if (atLeast(1, 25, 1)) {
      lines.push(`listen 443 ssl${def};`);
      if (ipv6) lines.push(`listen [::]:443 ssl${def};`);
    } else {
      lines.push(`listen 443 ssl http2${def};`);
      if (ipv6) lines.push(`listen [::]:443 ssl http2${def};`);
    }
    if (http3Active(host)) {
      lines.push(`listen 443 quic${quicReuse.v4 ? '' : ' reuseport'};`);
      quicReuse.v4 = true;
      if (ipv6) {
        lines.push(`listen [::]:443 quic${quicReuse.v6 ? '' : ' reuseport'};`);
        quicReuse.v6 = true;
      }
    }
  }
  return lines;
}

// Renvoie { cert, key } si le certificat existe sur disque, sinon null
function sslFor(certificateId) {
  if (!certificateId) return null;
  const cert = store.data.certificates.find((c) => c.id === certificateId);
  if (!cert) return null;
  const files = certFiles(cert);
  if (!fs.existsSync(files.cert) || !fs.existsSync(files.key)) return null;
  if (cert.provider === 'letsencrypt') return files;
  // Certificat importé : recopié dans la configuration (nginx ne lit jamais un fichier modifiable par RPM)
  const base = `certs/custom-${cert.id}`;
  if (!treeCerts[`${base}-fullchain.pem`]) {
    try {
      treeCerts[`${base}-fullchain.pem`] = fs.readFileSync(files.cert, 'utf8');
      treeCerts[`${base}-privkey.pem`] = fs.readFileSync(files.key, 'utf8');
    } catch {
      return null;
    }
  }
  return { cert: `${D()}/${base}-fullchain.pem`, key: `${D()}/${base}-privkey.pem` };
}
let treeCerts = {};

function sslLines(files, host) {
  const l = [`ssl_certificate ${files.cert};`, `ssl_certificate_key ${files.key};`, `include ${D()}/snippets/ssl.conf;`];
  if (atLeast(1, 25, 1) && host.http2 !== false) l.push('http2 on;');
  if (http3Active(host)) l.push('http3 on;');
  l.push(...hstsHeader(host));
  return l;
}

// Construit un ou deux blocs server (HTTP→HTTPS séparé si redirection forcée)
function logLines(logName) {
  if (!logName) return [];
  return [`access_log ${config.logDir}/${logName}_access.log rpm_proxy;`, `error_log ${config.logDir}/${logName}_error.log warn;`];
}

function serverBlocks({ comment, domains, host, body, logName }) {
  const ssl = sslFor(host.certificateId);
  const names = `server_name ${domains.join(' ')};\n${logLines(logName).join('\n')}`.trim();
  const geoVar = hostGeoActive(host) ? `$rpm_geodeny_${logName.replace(/-/g, '_')}` : null;
  const globalGeo = globalGeoActive() && !host.geo?.ignoreGlobal;
  // Hôtes proxy : les invités (liens d'accès) et les pages de service passent les blocages par pays,
  // puis le défi anti-robots s'applique (sauf invités, réseau local, robots connus, chemins exclus)
  const isProxy = logName?.startsWith('proxy-host-');
  const deny = (v) => (isProxy ? guardedDeny(v, host) : `if (${v}) {\n    set $rpm_block geo;\n    return 403;\n}`);
  const edge = isProxy ? edgeServerParts(host) : { pre: [], locations: [] };
  const rl = isProxy ? [...rateLimitServerLines(host), ...wafServerLines(host)] : [];
  const errs = serverErrorLines(host, isProxy && !!wafCfg(host).mode);
  const acme = [...rl, ...errs, ...crowdsecLines(host, logName), ...(globalGeo ? [deny('$rpm_geodeny_global')] : []), ...(geoVar ? [deny(geoVar)] : []), ...edge.pre, `include ${D()}/snippets/acme.conf;`, ...edge.locations].join('\n');
  const blocks = [`# ${comment}`];
  if (host.certificateId && !ssl) blocks.push('# ATTENTION : certificat introuvable sur le disque, hôte servi en HTTP uniquement');
  if (ssl && host.sslForced) {
    const force = 'set $rpm_block "";\nif ($rpm_need_https) {\n    return 301 https://$host$request_uri;\n}';
    blocks.push(`server {\n${ind([...listen(true, true, false, host), names, ...sslLines(ssl, host), force, acme, ...body].join('\n'))}\n}`);
  } else {
    blocks.push(`server {\n${ind([...listen(true, !!ssl, false, host), names, ...(ssl ? sslLines(ssl, host) : []), acme, ...body].join('\n'))}\n}`);
  }
  return blocks.join('\n') + '\n';
}

// Pages d'erreur de nginx au thème de RPM (src/errorpages.js), au niveau du serveur : héritées par toutes les
// locations qui ne définissent pas leurs propres error_page. Les codes que la configuration avancée gère déjà
// lui restent ; aucune si elle intercepte les erreurs du service (elles seraient sinon remplacées).
function serverErrorLines(host, waf = false) {
  // Pare-feu applicatif actif : la redirection d'error_page recrée la transaction ModSecurity, et l'alerte
  // perdrait les règles déclenchées (journal du WAF vide). Ces hôtes gardent les pages de nginx.
  if (waf) return [`include ${D()}/snippets/rpm-errors.conf;`];
  const custom = [host.advancedConfig, ...(host.locations || []).map((l) => l.advancedConfig)].join('\n');
  if (interceptsErrors(custom)) return [`include ${D()}/snippets/rpm-errors.conf;`];
  return [...rpmErrorLines(errorPageCodesIn(host.advancedConfig)), `include ${D()}/snippets/rpm-errors.conf;`];
}
const rpmErrorLocations = () => ['# Pages d\'erreur de nginx au thème de RPM (générées par RPM) : le code d\'origine est conservé', ...RPM_ERROR_CODES.map((c) => [`location @rpm_e${c} {`, '    default_type text/html;', '    charset utf-8;', `    return 200 '${nginxQuoted(errorPageHtml(c))}';`, '}'].join('\n')), ''].join('\n');

// Directives d'une liste d'accès (IP autorisées/refusées + authentification HTTP)
function accessListLines(listId, h = null) {
  const al = listId && store.data.accessLists.find((x) => x.id === listId);
  if (!al) return [];
  const l = [`# Liste d'accès #${al.id}`];
  // Lien d'accès temporaire : « au moins une condition » + vérification du cookie invité.
  // (Sans objet si le SSO intégré est actif : c'est alors lui que l'invité contourne.)
  const guest = h && guestVar(h) && !forwardAuthActive(h) && !(al.items.length && al.clients.length && !al.satisfyAny);
  if (guest) l.push('satisfy any;', 'auth_request /.rpm-guest-check;');
  else if (al.items.length && al.clients.length) l.push(`satisfy ${al.satisfyAny ? 'any' : 'all'};`);
  for (const c of al.clients) l.push(`${c.directive} ${c.address};`);
  if (al.clients.length && !al.clients.some((c) => c.address === 'all')) l.push('deny all;');
  if (al.items.length) {
    l.push('auth_basic "Authentification requise";', `auth_basic_user_file ${D()}/access/${al.id}.htpasswd;`);
    if (!al.passAuth) l.push('proxy_set_header Authorization "";');
  }
  // Refus d'accès (403) : réponse du « site par défaut » au lieu de l'erreur 403
  if (al.deniedAction === 'default') l.push('error_page 403 = @rpm_denied;');
  return l;
}

// Réponse du site par défaut (Paramètres → Site par défaut), réutilisée pour les refus d'accès
export const CUSTOM_STATUS = [200, 400, 401, 403, 404, 410, 429, 444, 451, 500, 502, 503];
export function nginxQuoted(text) {
  // Sauts de ligne écrits \n, \r : la chaîne tient sur une ligne (aucune réindentation ne peut la modifier)
  return String(text).replace(/\0/g, '').replace(/\\/g, '\\\\').replace(/'/g, "\\'").replace(/\$/g, '${rpm_dollar}').replace(/\r/g, '\\r').replace(/\n/g, '\\n');
}
function defaultSiteLines() {
  const st = store.settings;
  switch (st.defaultSite) {
    case '404': return ['return 404;'];
    case '444': return ['return 444;'];
    case 'redirect': return [st.defaultRedirect ? `return 302 ${st.defaultRedirect};` : 'return 404;'];
    // Page personnalisée : le code HTML est placé dans une chaîne nginx entre apostrophes.
    // \ et ' sont échappés (la chaîne ne peut pas se terminer plus tôt), sauts de ligne en \n ; $ devient ${rpm_dollar}
    // (variable valant « $ », définie dans global.conf) pour que nginx n'interprète aucune variable.
    case 'custom': {
      const code = CUSTOM_STATUS.includes(Number(st.defaultHtmlStatus)) ? Number(st.defaultHtmlStatus) : 200;
      if (code === 444 || !st.defaultHtml) return [`return ${code === 444 ? 444 : 404};`];
      return ['default_type text/html;', 'charset utf-8;', `return ${code} '${nginxQuoted(st.defaultHtml)}';`];
    }
    // Page « Félicitations » servie par nginx lui-même : aucun fichier à lire dans les données de RPM
    // (dossier privé de l'utilisateur rpm-proxy dans l'installation sans root)
    default: return ['default_type text/html;', 'charset utf-8;', `return 200 '${CONGRATS.replace(/'/g, "\\'")}';`];
  }
}

function deniedLocation(listId) {
  const al = listId && store.data.accessLists.find((x) => x.id === listId);
  if (!al || al.deniedAction !== 'default') return null;
  return ['location @rpm_denied {', ...defaultSiteLines().map((x) => `    ${x}`), '}'].join('\n');
}

// ---------------------------- Pages d'erreur par hôte ----------------------------
// Service amont en panne ou en erreur : votre page HTML, avec le code d'origine (502, 503…) conservé.
export const ERROR_CODES = [500, 502, 503, 504];
const pageOn = (p) => !!(p?.enabled && p.html && p.codes?.length);
const globalErrorPage = () => store.settings.errorPage;
// Page effective : celle de l'hôte, sinon la page globale (Paramètres) sauf si l'hôte s'en exclut
function effectiveErrorPage(h) {
  if (pageOn(h.errorPage)) return { page: h.errorPage, name: `@rpm_err_h${h.id}` };
  if (pageOn(globalErrorPage()) && !h.errorPage?.noGlobal) return { page: globalErrorPage(), name: '@rpm_err_global', global: true };
  return null;
}
function errorPageLines(h) {
  const e = effectiveErrorPage(h);
  if (!e) return [];
  // proxy_intercept_errors : aussi pour les erreurs renvoyées par le service lui-même
  return ['proxy_intercept_errors on;', `error_page ${e.page.codes.join(' ')} ${e.name};`];
}
const errorLocation = (name, page) => [`location ${name} {`, '    default_type text/html;', '    charset utf-8;', '    add_header Cache-Control "no-store" always;', `    return 200 '${nginxQuoted(page.html)}';`, '}'].join('\n');
function errorPageLocation(h) {
  const e = effectiveErrorPage(h);
  if (!e) return null;
  // Page globale : un seul fichier partagé par tous les hôtes
  return e.global ? `include ${D()}/snippets/error-page.conf;` : errorLocation(e.name, e.page);
}

// ---------------------------- Anti-hotlinking par hôte ----------------------------
// Fichiers (images, vidéos…) refusés quand ils sont demandés depuis un autre site (en-tête Referer).
export const HOTLINK_DEFAULT_EXT = ['jpg', 'jpeg', 'png', 'gif', 'webp', 'avif', 'svg', 'mp4', 'webm', 'mp3'];
function hotlinkLines(h) {
  const c = h.hotlink;
  if (!c?.enabled || !c.extensions?.length) return [];
  return [
    '# Anti-hotlinking',
    `valid_referers ${c.allowEmpty !== false ? 'none blocked ' : ''}server_names ${(c.allowed || []).join(' ')}`.trim() + ';',
    'set $rpm_hl $invalid_referer;',
    `if ($uri ~* "\\.(${c.extensions.join('|')})$") {`,
    '    set $rpm_hl "${rpm_hl}x";',
    '}',
    'if ($rpm_hl = "1x") {',
    '    set $rpm_block hotlink;',
    '    return 403;',
    '}',
  ];
}

// ---------------------------- Bande passante par hôte ----------------------------
// Débit maximal par connexion (le réseau local n'est jamais bridé), plein débit pour les premiers Mo,
// connexions simultanées par visiteur (débit d'un visiteur ≈ débit × connexions).
export const bwCfg = (h) => (h?.bandwidth?.enabled && (h.bandwidth.mbps > 0 || h.bandwidth.maxConn > 0) ? h.bandwidth : null);
function bandwidthLines(h) {
  const b = bwCfg(h);
  if (!b) return [];
  const l = ['# Bande passante'];
  if (b.mbps > 0) {
    l.push(`limit_rate $rpm_bw_h${h.id};`);
    if (b.burstMb > 0) l.push(`limit_rate_after ${b.burstMb}m;`);
  }
  if (b.maxConn > 0) l.push(`limit_conn rpm_conn_h${h.id} ${b.maxConn};`, 'limit_conn_status 429;');
  return l;
}

function proxyLocation(pathSpec, target, host, { extra = '', noAuth = false } = {}) {
  const lines = [`location ${pathSpec} {`];
  for (const a of accessListLines(host.accessListId, host)) lines.push(`    ${a}`);
  const auth = noAuth ? [] : forwardAuthLines(host);
  for (const a of auth) lines.push(`    ${a}`);
  const cache = cacheCfg(host).mode === 'all' ? cacheLines(host) : [];
  for (const c of cache) lines.push(`    ${c}`);
  if ((auth.length && host.forwardAuth?.provider !== 'authelia') || cache.length) for (const x of hstsHeader(host)) lines.push(`    ${x}`);
  for (const x of errorPageLines(host)) lines.push(`    ${x}`);
  lines.push(`    include ${D()}/snippets/proxy-headers.conf;`);
  if (host.websockets) lines.push(`    include ${D()}/snippets/websockets.conf;`);
  if (target.forwardScheme === 'https') lines.push('    proxy_ssl_server_name on;');
  if (extra.trim()) lines.push(ind(extra.trim()));
  lines.push(`    proxy_pass ${target.forwardScheme}://${target.forwardHost}:${target.forwardPort}${target.forwardPath || ''};`);
  if (!wafCfg(host).mode) for (const x of locationErrorLines(lines.join('\n'))) lines.push(`    ${x}`);
  lines.push('}');
  return lines.join('\n');
}

// Mise en cache des ressources statiques (équivalent de l'option « Cache Assets » de NPM).
// Contrairement à NPM, la liste d'accès de l'hôte s'applique aussi à ces fichiers.
function assetsLocation(h) {
  const l = ['location ~* \\.(css|js|mjs|jpe?g|gif|png|webp|avif|woff2?|eot|ttf|otf|svg|ico|css\\.map|js\\.map)$ {'];
  for (const a of accessListLines(h.accessListId, h)) l.push(`    ${a}`);
  for (const a of forwardAuthLines(h)) l.push(`    ${a}`);
  for (const x of errorPageLines(h)) l.push(`    ${x}`);
  l.push(`    include ${D()}/snippets/proxy-headers.conf;`);
  if (h.forwardScheme === 'https') l.push('    proxy_ssl_server_name on;');
  l.push(
    `    proxy_cache ${cacheZone(h)};`,
    '    proxy_cache_key $scheme$host$request_uri;',
    ...(cacheCfg(h).exclude.length ? [`    proxy_cache_bypass $rpm_nocache_h${h.id};`, `    proxy_no_cache $rpm_nocache_h${h.id};`] : []),
    '    proxy_ignore_headers Set-Cookie Cache-Control Expires X-Accel-Expires Vary;',
    '    proxy_hide_header Set-Cookie;',
    '    proxy_hide_header Last-Modified;',
    '    proxy_hide_header Cache-Control;',
    '    proxy_hide_header Vary;',
    `    proxy_cache_valid 200 301 302 ${cacheCfg(h).minutes}m;`,
    '    proxy_cache_valid 404 1m;',
    '    proxy_cache_use_stale error timeout updating http_500 http_502 http_503 http_504;',
    '    proxy_cache_lock on;',
    '    add_header X-Cache-Status $upstream_cache_status always;',
    ...hstsHeader(h).map((x) => `    ${x}`),
    `    expires ${cacheCfg(h).minutes}m;`,
    `    proxy_pass ${h.forwardScheme}://${h.forwardHost}:${h.forwardPort};`,
  );
  if (!wafCfg(h).mode) for (const x of locationErrorLines(l.join('\n'))) l.push(`    ${x}`);
  l.push('}');
  return l.join('\n');
}

// ------------------------------- Cache par hôte -------------------------------
// Les anciens hôtes (« Mise en cache des ressources ») passent en mode « static » 30 min.
export function cacheCfg(h) {
  if (h.cache && h.cache.mode) return { mode: h.cache.mode, minutes: h.cache.minutes || 30, exclude: h.cache.exclude || [], force: !!h.cache.force };
  return { mode: h.cachingEnabled ? 'static' : 'off', minutes: 30, exclude: [], force: false };
}
// Une zone nginx ne peut pas changer de dossier : vider le cache = nouvelle zone (nom + dossier)
const cacheZone = (h) => `rpm_h${h.id}_v${h.cacheVersion || 1}`;
export const hostCacheDir = (h, version = h.cacheVersion || 1) => `${config.cacheDir}-hosts/h${h.id}-v${version}`;
function cacheLines(h) {
  const c = cacheCfg(h);
  const nocache = c.exclude.length ? ` $rpm_nocache_h${h.id}` : '';
  return [
    `# Cache de toutes les réponses (${c.minutes} min si l'application ne précise rien)`,
    `proxy_cache ${cacheZone(h)};`,
    'proxy_cache_key $scheme$host$request_uri;',
    `proxy_cache_valid 200 301 302 ${c.minutes}m;`,
    'proxy_cache_valid 404 1m;',
    'proxy_cache_use_stale error timeout updating http_500 http_502 http_503 http_504;',
    'proxy_cache_lock on;',
    // Visiteurs authentifiés (en-tête Authorization ou cookie) : jamais servis depuis le cache
    `proxy_cache_bypass $http_authorization $http_cookie $http_pragma${nocache};`,
    `proxy_no_cache $http_authorization $http_cookie${nocache};`,
    ...(c.force ? ['proxy_ignore_headers Cache-Control Expires;'] : []),
    'add_header X-Cache-Status $upstream_cache_status always;',
  ];
}
// Zones de cache (niveau http) et chemins exclus
function cacheConf() {
  const l = ['# Cache par hôte (généré par RPM)'];
  for (const h of store.data.proxyHosts) {
    if (h.enabled === false) continue;
    const c = cacheCfg(h);
    if (c.mode === 'off') continue;
    l.push(`proxy_cache_path ${hostCacheDir(h)} levels=1:2 keys_zone=${cacheZone(h)}:10m max_size=1g inactive=7d use_temp_path=off;`);
    if (c.exclude.length) l.push(`map $uri $rpm_nocache_h${h.id} {`, '    default 0;', ...c.exclude.map((p) => `    "~^${p.replace(/[.+]/g, '\\$&')}" 1;`), '}');
  }
  return l.join('\n') + '\n';
}

// ------------------------- Redirections par chemin -------------------------
// exact : « location = /chemin » ; préfixe : le chemin et tout ce qui est en dessous (location regex,
// prioritaire sur les locations classiques). Chemin et paramètres conservés au choix.
function redirectLocations(h, prefix) {
  return (h.redirects || []).map((r, i) => {
    const args = r.keepQuery ? '$is_args$args' : '';
    if (r.match === 'exact') return `location = ${r.path} {\n    return ${r.code} "${r.target}${args}";\n}`;
    const base = r.path === '/' ? '' : r.path.replace(/\/+$/, '').replace(/[.+]/g, '\\$&');
    const v = `rpm_r_${prefix}_${h.id}_${i}`;
    if (r.keepPath) return `location ~ ^${base}(?<${v}>/.*)?$ {\n    return ${r.code} "${r.target.replace(/\/+$/, '')}$${v}${args}";\n}`;
    return `location ~ ^${base}(/.*)?$ {\n    return ${r.code} "${r.target}${args}";\n}`;
  });
}

// ------------------------- SSO intégré (forward auth) -------------------------
// Authentik (avant-poste « proxy ») ou Authelia (v4.38+) devant un hôte proxy, sans configuration à écrire.
export function forwardAuthActive(h) {
  return !!(h.forwardAuth?.enabled && h.forwardAuth.url);
}
// En-têtes à répéter dans toute location qui fait ses propres add_header (sinon nginx ne les hérite pas)
function hstsHeader(h) {
  if (!sslFor(h.certificateId)) return [];
  return [
    ...(h.hsts ? [`add_header Strict-Transport-Security "max-age=63072000${h.hstsSubdomains ? '; includeSubDomains' : ''}" always;`] : []),
    // HTTP/3 : annonce au navigateur que l'hôte répond aussi en QUIC (UDP 443)
    ...(http3Active(h) ? ['add_header Alt-Svc \'h3=":443"; ma=86400\' always;'] : []),
  ];
}

function forwardAuthLines(h) {
  if (!forwardAuthActive(h)) return [];
  if (h.forwardAuth.provider === 'authelia') {
    return [
      '# SSO intégré : Authelia',
      'auth_request /internal/authelia/authz;',
      'auth_request_set $rpm_fa_user $upstream_http_remote_user;',
      'auth_request_set $rpm_fa_groups $upstream_http_remote_groups;',
      'auth_request_set $rpm_fa_name $upstream_http_remote_name;',
      'auth_request_set $rpm_fa_email $upstream_http_remote_email;',
      'proxy_set_header Remote-User $rpm_fa_user;',
      'proxy_set_header Remote-Groups $rpm_fa_groups;',
      'proxy_set_header Remote-Name $rpm_fa_name;',
      'proxy_set_header Remote-Email $rpm_fa_email;',
      'auth_request_set $rpm_fa_redirect $upstream_http_location;',
      'error_page 401 =302 $rpm_fa_redirect;',
    ];
  }
  return [
    '# SSO intégré : Authentik',
    'auth_request /outpost.goauthentik.io/auth/nginx;',
    'error_page 401 = @goauthentik_proxy_signin;',
    'auth_request_set $auth_cookie $upstream_http_set_cookie;',
    'add_header Set-Cookie $auth_cookie;',
    'auth_request_set $authentik_username $upstream_http_x_authentik_username;',
    'auth_request_set $authentik_groups $upstream_http_x_authentik_groups;',
    'auth_request_set $authentik_entitlements $upstream_http_x_authentik_entitlements;',
    'auth_request_set $authentik_email $upstream_http_x_authentik_email;',
    'auth_request_set $authentik_name $upstream_http_x_authentik_name;',
    'auth_request_set $authentik_uid $upstream_http_x_authentik_uid;',
    'proxy_set_header X-authentik-username $authentik_username;',
    'proxy_set_header X-authentik-groups $authentik_groups;',
    'proxy_set_header X-authentik-entitlements $authentik_entitlements;',
    'proxy_set_header X-authentik-email $authentik_email;',
    'proxy_set_header X-authentik-name $authentik_name;',
    'proxy_set_header X-authentik-uid $authentik_uid;',
  ];
}

// Locations propres au fournisseur (avant-poste, page de connexion) + chemins exclus du SSO
function forwardAuthServerParts(h) {
  if (!forwardAuthActive(h)) return [];
  const fa = h.forwardAuth;
  const url = fa.url.replace(/\/+$/, '');
  const tls = url.startsWith('https://') ? ['    proxy_ssl_server_name on;'] : [];
  // Lien d'accès temporaire : le contrôle SSO répond « autorisé » pour un invité
  const g = guestVar(h);
  const guestShortcut = g ? [`    if (${g}) {`, '        return 200;', '    }'] : [];
  const parts = ['# Grands en-têtes renvoyés par le fournisseur SSO', 'proxy_buffers 8 16k;', 'proxy_buffer_size 32k;', 'port_in_redirect off;'];
  if (fa.provider === 'authelia') {
    parts.push([
      'location /internal/authelia/authz {',
      '    internal;',
      ...guestShortcut,
      `    proxy_pass ${url}/api/authz/auth-request;`,
      ...tls,
      '    proxy_set_header X-Original-Method $request_method;',
      '    proxy_set_header X-Original-URL $scheme://$http_host$request_uri;',
      '    proxy_set_header X-Forwarded-For $remote_addr;',
      '    proxy_set_header Content-Length "";',
      '    proxy_set_header Connection "";',
      '    proxy_pass_request_body off;',
      '}',
    ].join('\n'));
  } else {
    parts.push([
      'location /outpost.goauthentik.io {',
      ...guestShortcut,
      `    proxy_pass ${url}/outpost.goauthentik.io;`,
      ...tls,
      '    proxy_set_header Host $host;',
      '    proxy_set_header X-Original-URL $scheme://$http_host$request_uri;',
      '    add_header Set-Cookie $auth_cookie;',
      '    auth_request_set $auth_cookie $upstream_http_set_cookie;',
      '    proxy_pass_request_body off;',
      '    proxy_set_header Content-Length "";',
      '}',
      'location @goauthentik_proxy_signin {',
      '    internal;',
      '    add_header Set-Cookie $auth_cookie;',
      '    return 302 /outpost.goauthentik.io/start?rd=$scheme://$http_host$request_uri;',
      '}',
    ].join('\n'));
  }
  // Chemins publics (API d'applications mobiles, webhooks…) : servis sans SSO
  for (const p of fa.excludePaths || []) parts.push(proxyLocation(`^~ ${p}`, h, h, { noAuth: true }));
  return parts;
}

// --------------------------- Blocage par pays (GeoIP) -------------------------
export function hostGeoActive(h) {
  return !!(h.geo && (h.geo.mode === 'allow' || h.geo.mode === 'deny') && h.geo.countries?.length);
}

// Blocage par pays de Paramètres, appliqué à tous les hôtes sauf ceux qui s'en excluent
export function globalGeoActive() {
  const g = store.settings.geoBlock;
  return !!(g && (g.mode === 'allow' || g.mode === 'deny') && g.countries?.length);
}

// Lignes d'une map « pays → refus » pour une règle allow/deny (le réseau local n'est jamais refusé)
function geoRuleLines(name, rule) {
  const allow = rule.mode === 'allow';
  return [
    `map $rpm_country $rpm_geo_${name} {`, `    default ${allow ? 1 : 0};`, '    LAN 0;', ...rule.countries.map((c) => `    ${c} ${allow ? 0 : 1};`), '}',
    `map "$rpm_geo_${name}:$uri" $rpm_geodeny_${name} {`, '    default 0;', '    "~^1:(?!/\\.well-known/acme-challenge/)" 1;', '}',
  ];
}

// Variables nginx : $rpm_country (pays ISO, « LAN » ou « ZZ » si inconnu), une variable de refus par
// hôte filtré, et $rpm_geodeny_global pour la règle de Paramètres. Le chemin ACME n'est jamais bloqué.
function geoConf() {
  const hosts = [
    ...store.data.proxyHosts.map((h) => ['proxy-host', h]),
    ...store.data.redirectionHosts.map((h) => ['redirection-host', h]),
    ...store.data.deadHosts.map((h) => ['dead-host', h]),
  ].filter(([, h]) => h.enabled !== false && hostGeoActive(h));
  const global = globalGeoActive() ? store.settings.geoBlock : null;
  const l = ['# Blocage par pays (généré par RPM)'];
  // Le défi anti-robots utilise aussi $rpm_country (réseau local, pays dispensés)
  if (!hosts.length && !global && !anyChallenge()) {
    l.push('map $remote_addr $rpm_geodeny_global { default 0; }');
    return l.join('\n') + '\n';
  }
  // Seules les plages des pays cités sont chargées : les autres pays valent « ZZ »
  const want = new Set([...(global ? global.countries : []), ...challengeCountries()]);
  for (const [, h] of hosts) for (const c of h.geo.countries) want.add(c);
  const r = rangesForCountries([...want]);
  // Boucles (et non push(...liste)) : des centaines de milliers de plages dépasseraient la pile
  l.push('geo $rpm_cc4 {', '    ranges;', '    default ZZ;', ...LAN_V4_RANGES.map((x) => `    ${x} LAN;`));
  for (const x of r.v4) l.push(`    ${x}`);
  l.push('}', 'geo $rpm_cc6 {', '    default ZZ;', ...LAN_V6_CIDRS.map((x) => `    ${x} LAN;`));
  for (const x of r.v6) l.push(`    ${x}`);
  l.push('}');
  // Corrections manuelles (Paramètres → Blocage par pays) : prioritaires sur la base, jamais sur le réseau local
  const fixes = store.settings.geoOverrides || [];
  l.push('geo $rpm_ccfix {', '    default "";', ...fixes.map((f) => `    ${f.cidr} ${f.country};`), '}');
  l.push('map "$rpm_cc4:$rpm_cc6:$rpm_ccfix" $rpm_country {', '    "~^LAN:" LAN;', '    "~^[^:]+:LAN:" LAN;', '    "~:([A-Z]{2})$" $1;', '    "~^ZZ:([^:]+):" $1;', '    "~^([^:]+):" $1;', '}');
  for (const [kind, h] of hosts) l.push(...geoRuleLines(`${kind.replace(/-/g, '_')}_${h.id}`, h.geo));
  if (global) l.push(...geoRuleLines('global', global));
  else l.push('map $remote_addr $rpm_geodeny_global { default 0; }');
  return l.join('\n') + '\n';
}

// Adresses jamais bloquées par les listes : réseau local, liste blanche, proxys de confiance
// Bouclier CrowdSec : nginx refuse dès la 1re requête les fichiers sensibles (.env, .git/, clés, sauvegardes…)
// et les outils d'attaque connus, sans attendre la détection (CrowdSec bannit ensuite l'adresse).
// Actif seulement si CrowdSec est activé en mode « bloquer ». La liste blanche n'est jamais concernée.
export function shieldActive() {
  const c = store.settings.crowdsec || {};
  return c.enabled !== false && c.mode !== 'simulation';
}
const pathRe = (p) => p.replace(/[.+?*()[\]{}|^$\\]/g, '\\$&');

// Refus CrowdSec d'un hôte (onglet CrowdSec de l'hôte). Sans réglage propre : règle commune $rpm_deny.
// Exclusions : adresse exclue = jamais refusée ici ; chemin ou détection exclus = pas de bouclier (un client
// déjà banni reste refusé).
const csOwn = (h) => {
  const c = csHostCfg(h);
  return c.enabled && (c.excludeIps.length > 0 || c.excludePaths.length > 0 || c.excludeScenarios.some((k) => k === 'sensitive-files' || k === 'scanner-ua'));
};
const denyBlock = (v) => `set $rpm_block "";\nif (${v}) {\n    set $rpm_block ${v};\n    return 403;\n}\n`;
// Mode urgence : connexion fermée pour tout ce qui ne vient pas du réseau local (sauf validations Let's Encrypt)
const lockdownBlock = () => (lockdownActive() ? '# Mode urgence\nset $rpm_ld "${rpm_rl_exempt}${rpm_acme_path}";\nif ($rpm_ld = "00") {\n    set $rpm_block lockdown;\n    return 444;\n}\n' : '');
function crowdsecLines(h, logName) {
  if (!csHostCfg(h).enabled) return [`# CrowdSec désactivé pour cet hôte\nset $rpm_block "";\n${lockdownBlock()}`.trimEnd()];
  if (csOwn(h)) return [`# CrowdSec : exclusions propres à cet hôte\n${denyBlock(`$rpm_deny_${logName.replace(/-/g, '_')}`)}${lockdownBlock()}`.trimEnd()];
  return [`include ${D()}/snippets/crowdsec.conf;`];
}
function crowdsecHostMaps() {
  const d = store.data;
  const l = [];
  for (const [kind, hosts] of [['proxy_host', d.proxyHosts], ['redirection_host', d.redirectionHosts], ['dead_host', d.deadHosts || []]]) {
    for (const h of hosts.filter((x) => x.enabled && csOwn(x))) {
      const c = csHostCfg(h);
      const n = `${kind}_${h.id}`;
      const off = (k) => c.excludeScenarios.includes(k);
      l.push(`# Exclusions CrowdSec de ${n}`,
        `geo $rpm_csx_ip_${n} {`, '    default 0;', ...c.excludeIps.map((x) => `    ${x} 1;`), '}',
        `map $uri $rpm_csx_path_${n} {`, '    default 0;', ...c.excludePaths.map((p) => `    "~^${pathRe(p)}" 1;`), '}',
        `map "$rpm_csx_ip_${n}$rpm_csx_path_${n}:$rpm_banned:$rpm_blocklisted:$rpm_shield_skip$rpm_sensitive$rpm_scanner" $rpm_deny_${n} {`, '    default "";', '    "~^0.:1:" crowdsec;', '    "~^0.:0:1:" blocklist;',
        ...(off('sensitive-files') ? [] : ['    "~^00:0:0:01" sensitive;']), ...(off('scanner-ua') ? [] : ['    "~^00:0:0:0.1" scanner;']), '}');
    }
  }
  return l;
}
function shieldConf() {
  const c = store.settings.crowdsec || {};
  const sh = c.shield || {};
  const on = shieldActive();
  const allow = (sh.allowPaths || []).map((p) => `    "~^${pathRe(p)}" 0;`);
  return [
    "# Bouclier CrowdSec : blocage immédiat par nginx (fichiers sensibles, outils d'attaque)",
    'geo $rpm_shield_skip {', '    default 0;', ...(on ? (c.whitelist || []).map((x) => `    ${x} 1;`) : []), '}',
    'map $uri $rpm_sensitive {', '    default 0;', ...(on && sh.sensitive !== false ? [...allow, `    "~*${SENSITIVE.source}" 1;`] : []), '}',
    'map $http_user_agent $rpm_scanner {', '    default 0;', ...(on && sh.scanners !== false ? [`    "~*${SCANNERS.source}" 1;`] : []), '}',
  ];
}

// ----------------------------- Limitation de débit -----------------------------
// Règle globale (Paramètres) pour tous les hôtes proxy, règle propre ou exclusion par hôte, et limite stricte
// sur les chemins de connexion. Réseau local, liste blanche et proxys de confiance ne sont jamais limités.
const RL_DEFAULT = { mode: 'off', rps: 20, burst: 60 };
export function rateCfg(h) {
  const g = { ...RL_DEFAULT, ...(store.settings.rateLimit || {}) };
  const r = h?.rateLimit || {};
  let general = null;
  if (r.mode === 'custom') general = { zone: `rpm_rl_h${h.id}`, rps: r.rps, burst: r.burst, source: 'host' };
  else if (r.mode !== 'off' && g.mode === 'on') general = { zone: 'rpm_rl_global', rps: g.rps, burst: g.burst, source: 'global' };
  const login = r.loginPaths?.length ? { zone: `rpm_rlx_h${h.id}`, perMin: r.loginPerMin || 10, paths: r.loginPaths } : null;
  return { general, login };
}
let surgeIds = new Set(); // hôtes limités pour pic de trafic, figés par rateLimitConf()
function rateLimitConf() {
  const g = { ...RL_DEFAULT, ...(store.settings.rateLimit || {}) };
  const l = ['# Limitation de débit (générée par RPM)', 'limit_req_status 429;', 'limit_req_log_level warn;'];
  l.push('geo $rpm_rl_exempt {', '    default 0;', ...exemptCidrs().map((c) => `    ${c} 1;`), '}');
  l.push('map $rpm_rl_exempt $rpm_rl_key {', '    default $binary_remote_addr;', '    1 "";', '}');
  l.push(`limit_req_zone $rpm_rl_key zone=rpm_rl_global:10m rate=${g.rps}r/s;`);
  // Pic de trafic sur un hôte : débit total de l'hôte plafonné pendant la limitation (réseau local exempté)
  const surged = store.data.proxyHosts.filter((h) => h.enabled !== false && activeLimit(h.id));
  // Mêmes hôtes pour leurs blocs server (une limitation qui expire pendant la génération ne laisse pas
  // de zone manquante, que nginx refuserait)
  surgeIds = new Set(surged.map((h) => h.id));
  if (surged.length) {
    l.push('map $rpm_rl_exempt $rpm_surge_key {', '    default $server_name;', '    1 "";', '}');
    for (const h of surged) l.push(`limit_req_zone $rpm_surge_key zone=rpm_surge_h${h.id}:1m rate=${hostSurgeCfg().limitRps}r/s;`);
  }
  for (const h of store.data.proxyHosts) {
    if (h.enabled === false) continue;
    const c = rateCfg(h);
    if (c.general?.source === 'host') l.push(`limit_req_zone $rpm_rl_key zone=${c.general.zone}:5m rate=${c.general.rps}r/s;`);
    const b = bwCfg(h);
    if (b?.mbps > 0) l.push(`map $rpm_rl_exempt $rpm_bw_h${h.id} {`, `    default ${Math.round(b.mbps * 125000)};`, '    1 0;', '}');
    if (b?.maxConn > 0) l.push(`limit_conn_zone $rpm_rl_key zone=rpm_conn_h${h.id}:2m;`);
    if (c.login) {
      const re = c.login.paths.map((p) => p.replace(/[.+?*()[\]{}|^$\\]/g, '\\$&')).join('|');
      l.push(`map "$rpm_rl_exempt:$uri" $rpm_rlx_key_h${h.id} {`, '    default "";', `    "~^0:(${re})" $binary_remote_addr;`, '}');
      l.push(`limit_req_zone $rpm_rlx_key_h${h.id} zone=${c.login.zone}:5m rate=${c.login.perMin}r/m;`);
    }
  }
  return l.join('\n') + '\n';
}
function rateLimitServerLines(h) {
  const c = rateCfg(h);
  const l = [];
  if (c.general) l.push(`limit_req zone=${c.general.zone} burst=${c.general.burst} nodelay;`);
  // Pages de connexion : quelques essais d'affilée, puis le rythme choisi (par minute)
  if (c.login) l.push(`limit_req zone=${c.login.zone} burst=3 nodelay;`);
  if (surgeIds.has(h.id)) l.push(`limit_req zone=rpm_surge_h${h.id} burst=${hostSurgeCfg().limitRps * 2} nodelay; # pic de trafic : limitation temporaire`);
  return l.length ? ['# Limitation de débit', ...l] : [];
}

// ---------------------------- Pare-feu applicatif (WAF) ----------------------------
// ModSecurity + règles OWASP CRS. Règle globale (Paramètres) pour tous les hôtes proxy, ou réglage par hôte.
// Les règles sont chargées une fois (niveau http) ; chaque hôte active le moteur en surveillance ou en blocage.
const WAF_DEFAULT = { mode: 'off', paranoia: 1, threshold: 5 };
export const wafGlobal = () => ({ ...WAF_DEFAULT, ...(store.settings.waf || {}) });
// Hôte proxy qui sert le panel de RPM (port d'administration de cette machine)
let localAddrs = null;
export function isPanelHost(h) {
  if (!h || Number(h.forwardPort) !== config.adminPort) return false;
  if (!localAddrs) {
    localAddrs = new Set(['localhost', '127.0.0.1', '::1', os.hostname().toLowerCase()]);
    for (const list of Object.values(os.networkInterfaces())) for (const a of list || []) localAddrs.add(a.address.toLowerCase());
  }
  return localAddrs.has(String(h.forwardHost || '').toLowerCase().replace(/^\[|\]$/g, ''));
}
export function wafCfg(h) {
  const w = h?.waf || {};
  const g = wafGlobal();
  let mode = null;
  let source = null;
  if (w.mode === 'detect' || w.mode === 'block') [mode, source] = [w.mode, 'host'];
  // Le panel de RPM lui-même n'hérite pas de la règle globale : ses enregistrements (adresses, chemins,
  // configuration nginx) ressemblent à des attaques pour le CRS, et il a ses propres protections
  else if (w.mode !== 'off' && g.mode !== 'off' && !isPanelHost(h)) [mode, source] = [g.mode, 'global'];
  if (!caps.waf || h?.enabled === false) mode = null;
  return { mode, source: mode ? source : null, excludeRules: w.excludeRules || [], excludePaths: w.excludePaths || [] };
}
function wafConf() {
  if (!caps.waf || !store.data.proxyHosts.some((h) => wafCfg(h).mode)) return '# Pare-feu applicatif : aucun hôte concerné\n';
  const g = wafGlobal();
  return [
    '# Pare-feu applicatif (ModSecurity + OWASP CRS), généré par RPM',
    'modsecurity off;',
    `modsecurity_rules 'SecAction "id:900000,phase:1,pass,nolog,t:none,setvar:tx.paranoia_level=${g.paranoia},setvar:tx.blocking_paranoia_level=${g.paranoia}"`,
    `SecAction "id:900110,phase:1,pass,nolog,t:none,setvar:tx.inbound_anomaly_score_threshold=${g.threshold},setvar:tx.outbound_anomaly_score_threshold=4"`,
    // Méthodes des API REST (le CRS n'accepte par défaut que GET, HEAD, POST et OPTIONS : PUT et DELETE bloqués)
    `SecAction "id:900200,phase:1,pass,nolog,t:none,setvar:\\'tx.allowed_methods=GET HEAD POST OPTIONS PUT PATCH DELETE\\'"';`,
    `modsecurity_rules_file ${config.wafBase};`,
    '',
  ].join('\n');
}
function wafServerLines(h) {
  const c = wafCfg(h);
  if (!c.mode) return [];
  const rules = [`SecRuleEngine ${c.mode === 'block' ? 'On' : 'DetectionOnly'}`];
  let id = 1000001;
  if (c.excludeRules.length) rules.push(`SecAction "id:${id++},phase:1,pass,nolog,t:none,${c.excludeRules.map((r) => `ctl:ruleRemoveById=${r}`).join(',')}"`);
  for (const p of c.excludePaths) rules.push(`SecRule REQUEST_FILENAME "@beginsWith ${p}" "id:${id++},phase:1,pass,nolog,t:none,ctl:ruleEngine=Off"`);
  return [`# Pare-feu applicatif : ${c.mode === 'block' ? 'blocage' : 'surveillance'}${c.source === 'global' ? ' (règle globale)' : ''}`, 'modsecurity on;', `modsecurity_rules '${rules.join('\n')}';`];
}

function exemptCidrs() {
  const s = store.settings;
  return [...new Set(['10.0.0.0/8', '127.0.0.0/8', '169.254.0.0/16', '172.16.0.0/12', '192.168.0.0/16', '100.64.0.0/10', ...LAN_V6_CIDRS, ...(s.crowdsec?.whitelist || []), ...(s.trustedProxies || [])])];
}

// La configuration avancée définit-elle son propre « location / » ? (comme NPM : on n'en génère pas)
export function hasOwnRootLocation(cfg) {
  return /(^|[\n;{}])\s*location\s+(=\s*)?\/\s*\{/.test(String(cfg || '').replace(/#[^\n]*/g, ''));
}

export function renderProxyHost(h) {
  const body = [];
  // Variables de NPM : les extraits prévus pour NPM (Authentik, Authelia…) fonctionnent tels quels
  body.push(`set $forward_scheme ${h.forwardScheme};`, `set $server "${h.forwardHost}";`, `set $port ${h.forwardPort};`);
  if (h.blockExploits) body.push(`include ${D()}/snippets/block-exploits.conf;`);
  body.push(...hotlinkLines(h), ...bandwidthLines(h));
  if (h.advancedConfig?.trim()) body.push('# --- Configuration avancée ---', h.advancedConfig.trim(), '# ---');
  const denied = deniedLocation(h.accessListId);
  if (denied) body.push(denied);
  const errLoc = errorPageLocation(h);
  if (errLoc) body.push(errLoc);
  body.push(...redirectLocations(h, 'p'));
  body.push(...forwardAuthServerParts(h));
  if (cacheCfg(h).mode === 'static') body.push(assetsLocation(h));
  for (const loc of h.locations || []) {
    body.push(proxyLocation(loc.path, loc, h, { extra: loc.advancedConfig || '' }));
  }
  if (!(h.locations || []).some((l) => l.path === '/') && !hasOwnRootLocation(h.advancedConfig)) body.push(proxyLocation('/', h, h));
  return serverBlocks({ comment: `Proxy host #${h.id} — ${h.domains.join(', ')}`, domains: h.domains, host: h, body, logName: `proxy-host-${h.id}` });
}

export function renderRedirectionHost(h) {
  const sch = h.forwardScheme === 'auto' ? '$scheme' : h.forwardScheme;
  const target = `${sch}://${h.forwardDomain}${h.preservePath ? '$request_uri' : ''}`;
  const body = [];
  if (h.blockExploits) body.push(`include ${D()}/snippets/block-exploits.conf;`);
  if (h.advancedConfig?.trim()) body.push(h.advancedConfig.trim());
  body.push(...redirectLocations(h, 'r'));
  body.push(`location / {\n    return ${h.forwardCode} ${target};\n}`);
  return serverBlocks({ comment: `Redirection #${h.id} — ${h.domains.join(', ')}`, domains: h.domains, host: h, body, logName: `redirection-host-${h.id}` });
}

export function renderDeadHost(h) {
  const body = [];
  if (h.advancedConfig?.trim()) body.push(h.advancedConfig.trim());
  body.push('location / {\n    return 404;\n}');
  return serverBlocks({ comment: `Hôte 404 #${h.id} — ${h.domains.join(', ')}`, domains: h.domains, host: h, body, logName: `dead-host-${h.id}` });
}

// Stream : avec un certificat, l'écoute TCP termine le TLS (comme NPM) puis transmet
// le flux en clair à la destination. L'écoute UDP n'est jamais chiffrée.
export function renderStream(s) {
  if (s.sni?.enabled && s.sni.routes?.length) return renderSniStream(s);
  const ssl = s.tcp ? sslFor(s.certificateId) : null;
  const l = [`# Stream #${s.id}`];
  if (s.certificateId && s.tcp && !ssl) l.push('# ATTENTION : certificat introuvable sur le disque, stream servi sans TLS');
  const block = (listens, withSsl) => {
    l.push('server {', ...listens.map((x) => `    ${x}`));
    if (withSsl) l.push(`    ssl_certificate ${ssl.cert};`, `    ssl_certificate_key ${ssl.key};`, `    include ${D()}/snippets/ssl.conf;`);
    l.push(`    include ${D()}/crowdsec/stream-deny.conf;`, `    proxy_pass ${s.forwardHost}:${s.forwardPort};`, '}');
  };
  const tcp = s.tcp ? [`listen ${s.incomingPort}${ssl ? ' ssl' : ''};`, ...(ipv6 ? [`listen [::]:${s.incomingPort}${ssl ? ' ssl' : ''};`] : [])] : [];
  const udp = s.udp ? [`listen ${s.incomingPort} udp;`, ...(ipv6 ? [`listen [::]:${s.incomingPort} udp;`] : [])] : [];
  if (ssl) {
    block(tcp, true);
    if (udp.length) block(udp, false);
  } else block([...tcp, ...udp], false);
  return l.join('\n') + '\n';
}

// Routage SNI (passthrough) : nginx lit le nom de domaine annoncé dans le ClientHello TLS (ssl_preread)
// sans déchiffrer, puis transmet la connexion intacte au service choisi, qui gère lui-même son TLS.
// Chaque destination est un groupe « upstream » nommé : le nom est résolu au chargement, sans resolver.
const upstreamAddr = (host, port) => `${host}:${port}`;
export function renderSniStream(s) {
  const id = `s${s.id}`;
  const l = [`# Stream #${s.id} — routage SNI : TLS transmis sans être déchiffré`];
  s.sni.routes.forEach((r, i) => l.push(`upstream rpm_sni_${id}_r${i + 1} {`, `    server ${upstreamAddr(r.forwardHost, r.forwardPort)};`, '}'));
  // Autres noms refusés : destination vide, nginx ferme la connexion sans rien transmettre à aucun service
  const reject = !!s.sni.rejectOthers;
  if (!reject) l.push(`upstream rpm_sni_${id}_def {`, `    server ${upstreamAddr(s.forwardHost, s.forwardPort)};`, '}');
  // « hostnames » : jokers *.exemple.fr acceptés ; un nom exact l'emporte sur un joker
  l.push(`map $ssl_preread_server_name $rpm_sni_${id} {`, '    hostnames;', reject ? '    default ""; # nom inconnu ou absent : connexion refusée' : `    default rpm_sni_${id}_def;`);
  s.sni.routes.forEach((r, i) => r.domains.forEach((d) => l.push(`    ${d} rpm_sni_${id}_r${i + 1};`)));
  l.push('}');
  l.push('server {', `    listen ${s.incomingPort};`, ...(ipv6 ? [`    listen [::]:${s.incomingPort};`] : []), '    ssl_preread on;', `    include ${D()}/crowdsec/stream-deny.conf;`, `    proxy_pass $rpm_sni_${id};`, '}');
  return l.join('\n') + '\n';
}

const CONGRATS = `<!doctype html><html lang="fr"><head><meta charset="utf-8"><title>RPM</title><style>body{font-family:system-ui,sans-serif;display:grid;place-items:center;height:100vh;margin:0;background:#0f172a;color:#e2e8f0}div{text-align:center}h1{font-weight:600}</style></head><body><div><h1>Félicitations !</h1><p>Le serveur RPM fonctionne. Aucun hôte n'est configuré pour ce nom de domaine.</p></div></body></html>`;

function renderDefault() {
  const st = store.settings;
  void st;
  const loc = defaultSiteLines().join('\n    ');
  const lines = ['# Serveur par défaut', 'server {', ...listen(true, false, true).map((x) => '    ' + x), '    server_name _;', ...logLines('default-host').map((x) => '    ' + x), ...rpmErrorLines().map((x) => '    ' + x), `    include ${D()}/snippets/rpm-errors.conf;`, `    include ${D()}/snippets/crowdsec.conf;`, ...(globalGeoActive() ? ['    if ($rpm_geodeny_global) {', '        set $rpm_block geo;', '        return 403;', '    }'] : []), `    include ${D()}/snippets/acme.conf;`, `    location / {\n        ${loc.replace('\n    ', '\n        ')}\n    }`, '}'];
  lines.push('server {', ...listen(false, true, true).map((x) => '    ' + x), '    server_name _;', '    ssl_reject_handshake on;', '}');
  return lines.join('\n') + '\n';
}

let generation = '';

export function renderAll() {
  quicReuse = { v4: false, v6: false };
  treeCerts = {};
  const files = { ...snippets() };
  generation = crypto.randomBytes(8).toString('hex');
  files['probe.conf'] = `# Sonde locale : permet à RPM de vérifier que nginx a bien chargé cette configuration
server {
    listen 127.0.0.1:${config.nginxProbePort};
    server_name rpm-probe;
    access_log off;
    location = /__rpm_generation {
        default_type text/plain;
        return 200 "${generation}";
    }
    location / {
        return 404;
    }
}
`;
  const d = store.data;
  files['global.conf'] = globalConf();
  // CrowdSec : clients bloqués (403 sur les hôtes HTTP, refus de connexion sur les streams)
  const banned = bannedList();
  const exempt = exemptCidrs();
  const exemptSet = new Set(exempt);
  const listed = blocklistEntries().filter((c) => !exemptSet.has(c));
  files['crowdsec/bans.conf'] = [
    '# Clients bloqués par CrowdSec (généré par RPM)', 'geo $rpm_banned {', '    default 0;', ...banned.map((ip) => `    ${ip} 1;`), '}',
    '# Listes de blocage communautaires (les exceptions, plus précises, l\'emportent)', 'geo $rpm_blocklisted {', '    default 0;', ...(listed.length ? exempt.map((c) => `    ${c} 0;`) : []), ...listed.map((c) => `    ${c} 1;`), '}',
    ...shieldConf(),
    '# Refus : blocage CrowdSec, liste communautaire, fichier sensible ou outil d\'attaque',
    // La valeur est la cause du refus, enregistrée dans le journal ([Block …]) pour les statistiques
    'map "$rpm_banned:$rpm_blocklisted:$rpm_shield_skip$rpm_sensitive$rpm_scanner" $rpm_deny {', '    default "";', '    "~^1:" crowdsec;', '    "~^0:1:" blocklist;', '    "~^0:0:01" sensitive;', '    "~^0:0:0.1" scanner;', '}', ...crowdsecHostMaps(), ''].join('\n');
  files['crowdsec/geo.conf'] = geoConf();
  files['cache.conf'] = cacheConf();
  files['edge.conf'] = edgeConf();
  files['ratelimit.conf'] = rateLimitConf();
  files['waf.conf'] = wafConf();
  // nginx crée le dossier de chaque zone, mais pas leur dossier parent
  try {
    fs.mkdirSync(`${config.cacheDir}-hosts`, { recursive: true, mode: 0o755 });
  } catch { /* signalé par nginx -t si vraiment impossible */ }
  files['crowdsec/stream-deny.conf'] = ['# Clients bloqués par CrowdSec et listes communautaires (généré par RPM)', ...banned.map((ip) => `deny ${ip};`), ...(listed.length ? exempt.map((c) => `allow ${c};`) : []), ...listed.map((c) => `deny ${c};`), ''].join('\n');
  // $rpm_block : cause d'un refus, écrite dans le journal (vide = requête non bloquée)
  // Page d'erreur globale (Paramètres), incluse par les hôtes qui l'utilisent
  files['snippets/rpm-errors.conf'] = rpmErrorLocations();
  files['snippets/error-page.conf'] = pageOn(globalErrorPage()) ? errorLocation('@rpm_err_global', globalErrorPage()) + '\n' : '# Page d\'erreur globale désactivée\n';
  files['snippets/crowdsec.conf'] = denyBlock('$rpm_deny') + lockdownBlock();
  for (const al of d.accessLists || []) {
    files[`access/${al.id}.htpasswd`] = al.items.map((i) => `${i.username}:${i.hash}`).join('\n') + '\n';
  }
  files['default.conf'] = renderDefault();
  for (const h of d.proxyHosts.filter((x) => x.enabled)) files[`proxy_host/${h.id}.conf`] = renderProxyHost(h);
  for (const h of d.redirectionHosts.filter((x) => x.enabled)) files[`redirection_host/${h.id}.conf`] = renderRedirectionHost(h);
  for (const h of (d.deadHosts || []).filter((x) => x.enabled)) files[`dead_host/${h.id}.conf`] = renderDeadHost(h);
  for (const s of d.streams.filter((x) => x.enabled)) files[`stream/${s.id}.conf`] = renderStream(s);
  files['http.conf'] = `# Point d'entrée inclus depuis /etc/nginx/conf.d/rpm-proxy.conf
include ${D()}/global.conf;
include ${D()}/cache.conf;
include ${D()}/crowdsec/geo.conf;
include ${D()}/edge.conf;
include ${D()}/ratelimit.conf;
include ${D()}/waf.conf;
include ${D()}/crowdsec/bans.conf;
include ${D()}/probe.conf;
include ${D()}/default.conf;
include ${D()}/proxy_host/*.conf;
include ${D()}/redirection_host/*.conf;
include ${D()}/dead_host/*.conf;
`;
  // Cache de sessions TLS des streams (zone distincte de celle du bloc http)
  const streamSsl = d.streams.some((x) => x.enabled && x.tcp && sslFor(x.certificateId));
  const sni = d.streams.some((x) => x.enabled && x.sni?.enabled);
  files['stream.conf'] = `# Inclus au niveau principal de /etc/nginx/nginx.conf
stream {
${streamSsl ? '    ssl_session_cache shared:RpmStreamSSL:10m;\n    ssl_session_timeout 1d;\n' : ''}${sni ? '    map_hash_bucket_size 512; # noms de domaine longs (routage SNI)\n' : ''}    include ${D()}/stream/*.conf;
}
`;
  Object.assign(files, treeCerts);
  return files;
}

// Groupe des processus nginx (lecture des fichiers htpasswd sans les rendre publics)
let nginxGid = null;
let nginxUid = null;
try {
  const pw = fs.readFileSync('/etc/passwd', 'utf8').split('\n').find((l) => l.startsWith('www-data:'));
  if (pw) nginxUid = Number(pw.split(':')[2]);
} catch { /* pas de /etc/passwd */ }
try {
  const line = fs.readFileSync('/etc/group', 'utf8').split('\n').find((l) => l.startsWith('www-data:'));
  if (line) nginxGid = Number(line.split(':')[2]);
} catch { /* pas de /etc/group */ }

function writeTree(dir, files) {
  fs.rmSync(dir, { recursive: true, force: true });
  for (const sub of ['snippets', 'proxy_host', 'redirection_host', 'dead_host', 'stream', 'access', 'crowdsec', 'certs']) fs.mkdirSync(path.join(dir, sub), { recursive: true });
  for (const [rel, content] of Object.entries(files)) {
    const file = path.join(dir, rel);
    if (rel.endsWith('-privkey.pem')) {
      fs.writeFileSync(file, content, { mode: 0o600 });
    } else if (rel.startsWith('access/')) {
      fs.writeFileSync(file, content, { mode: 0o640 });
      try {
        if (nginxGid !== null) fs.chownSync(file, 0, nginxGid);
        else fs.chmodSync(file, 0o644);
      } catch { fs.chmodSync(file, 0o644); }
    } else {
      fs.writeFileSync(file, content);
    }
  }
}

// Applique toute la configuration ; en cas d'échec de `nginx -t`, restaure l'ancienne.
let applying = Promise.resolve();
export function applyNginx() {
  const run = applying.then(doApply, doApply);
  applying = run.catch(() => {});
  run.catch((e) => notify.emit('nginx.failed', { title: 'Configuration nginx refusée', message: `L'ancienne configuration reste en place.\n${String(e.message).slice(0, 900)}`, once: String(e.message).slice(0, 200), onceFor: 600e3 }));
  return run;
}

async function doApply() {
  const files = renderAll();
  // Dossiers créés par l'installation ; sans root, RPM ne peut pas les créer (nginx -t signalera un manque)
  for (const d of [config.acmeWebroot, config.logDir, config.cacheDir]) {
    try {
      fs.mkdirSync(d, { recursive: true });
    } catch { /* installation sans root */ }
  }
  if (nginxUid !== null) {
    try { fs.chownSync(config.cacheDir, nginxUid, nginxGid ?? nginxUid); } catch { /* best effort */ }
  }
  if (config.dryRun) {
    writeTree(config.nginxDir, files);
    return { ok: true, dryRun: true };
  }
  if (helperEnabled()) return applyViaHelper(files);
  // Même contrôle que l'assistant root, aussi quand RPM tourne encore en root
  const refused = checkFiles(files, defaultRoots(config));
  if (refused.length) {
    const e = new Error(`Configuration refusée par le contrôle de sécurité, rien n'a été modifié :\n${refused.slice(0, 20).join('\n')}`);
    e.statusCode = 422;
    throw e;
  }
  const dir = config.nginxDir;
  const next = `${dir}.next`;
  const prev = `${dir}.prev`;
  fs.rmSync(prev, { recursive: true, force: true });
  const hadCurrent = fs.existsSync(dir);
  if (hadCurrent) fs.renameSync(dir, prev);
  let current = files;
  // Plusieurs essais : un doublon avec nginx.conf dans global.conf est retiré automatiquement
  for (let attempt = 0; ; attempt++) {
    writeTree(next, current);
    fs.rmSync(dir, { recursive: true, force: true });
    fs.renameSync(next, dir);
    try {
      await execFileP(config.nginxBin, ['-t']);
      break;
    } catch (err) {
      const stderr = String(err.stderr || err.message);
      const dup = /"([a-z_0-9]+)" directive is duplicate in [^\n]*global\.conf/.exec(stderr);
      if (dup && [...GLOBAL_DIRECTIVES.map(([n]) => n), ...CONDITIONAL_DIRECTIVES].includes(dup[1]) && !skippedGlobals.has(dup[1]) && attempt < 12) {
        skippedGlobals.add(dup[1]);
        console.warn(`[rpm-proxy] « ${dup[1]} » est déjà défini ailleurs dans nginx : RPM ne le redéfinit pas.`);
        current = renderAll();
        continue;
      }
      fs.rmSync(dir, { recursive: true, force: true });
      if (hadCurrent) fs.renameSync(prev, dir);
      const out = stderr
        .split('\n')
        .filter((l) => l && !/syntax is ok|test failed/.test(l))
        .join('\n');
      const e = new Error(`nginx a refusé la configuration, rien n'a été modifié :\n${out}`);
      e.statusCode = 422;
      throw e;
    }
  }
  const restorePrevious = () => {
    fs.rmSync(dir, { recursive: true, force: true });
    if (hadCurrent) fs.renameSync(prev, dir);
  };
  const logOffset = errorLogSize();
  try {
    await execP(config.nginxReload);
  } catch (err) {
    restorePrevious();
    const e = new Error(`Configuration valide mais le rechargement de nginx a échoué : ${err.stderr || err.message}`);
    e.statusCode = 500;
    throw e;
  }
  // « nginx -t » ne voit pas tout (port déjà utilisé, cache déplacé…) : nginx peut refuser le
  // rechargement et garder l'ancienne configuration. On vérifie qu'il sert bien la nouvelle génération.
  if (!(await waitForGeneration(generation))) {
    const refused = await reloadErrors(logOffset);
    restorePrevious();
    const e = new Error(`nginx a refusé de recharger la configuration (l'ancienne reste active, rien n'a été modifié)${refused.length ? ' :\n' + refused.join('\n') : '.'}`);
    e.statusCode = 422;
    throw e;
  }
  return { ok: true };
}

// Installation sans root : RPM prépare la configuration, l'assistant root la contrôle, la teste et recharge nginx
async function applyViaHelper(files) {
  let current = files;
  for (let attempt = 0; ; attempt++) {
    // La configuration est transmise par le socket : l'assistant ne lit aucun fichier modifiable par RPM
    const logOffset = errorLogSize();
    const r = await helperCall({ action: 'apply', files: current });
    if (r.ok) {
      if (!(await waitForGeneration(generation))) {
        const refused = await reloadErrors(logOffset);
        await helperCall({ action: 'rollback' }).catch(() => {});
        const e = new Error(`nginx a refusé de recharger la configuration (l'ancienne reste active, rien n'a été modifié)${refused.length ? ' :\n' + refused.join('\n') : '.'}`);
        e.statusCode = 422;
        throw e;
      }
      return { ok: true };
    }
    if (r.nginxTest) {
      const stderr = r.nginxTest;
      const dup = /"([a-z_0-9]+)" directive is duplicate in [^\n]*global\.conf/.exec(stderr);
      if (dup && [...GLOBAL_DIRECTIVES.map(([n]) => n), ...CONDITIONAL_DIRECTIVES].includes(dup[1]) && !skippedGlobals.has(dup[1]) && attempt < 12) {
        skippedGlobals.add(dup[1]);
        console.warn(`[rpm-proxy] « ${dup[1]} » est déjà défini ailleurs dans nginx : RPM ne le redéfinit pas.`);
        current = renderAll();
        continue;
      }
      const out = stderr.split('\n').filter((l) => l && !/syntax is ok|test failed/.test(l)).join('\n');
      const e = new Error(`nginx a refusé la configuration, rien n'a été modifié :\n${out}`);
      e.statusCode = 422;
      throw e;
    }
    const e = new Error(r.reloadError ? `Configuration valide mais le rechargement de nginx a échoué : ${r.reloadError}` : r.error || "l'assistant root a refusé la configuration");
    e.statusCode = r.reloadError ? 500 : 422;
    throw e;
  }
}

function errorLogSize() {
  try {
    return fs.statSync(config.nginxErrorLog).size;
  } catch {
    return null;
  }
}

async function waitForGeneration(expected, timeoutMs = 4000) {
  const end = Date.now() + timeoutMs;
  // Plusieurs réponses à jour d'affilée : juste après un rechargement, un ancien worker peut encore
  // accepter quelques connexions (et servir l'ancienne configuration, l'ancienne zone de cache…)
  let ok = 0;
  while (Date.now() < end) {
    try {
      const res = await fetch(`http://127.0.0.1:${config.nginxProbePort}/__rpm_generation`, { signal: AbortSignal.timeout(1000), headers: { connection: 'close' } });
      if ((await res.text()).trim() === expected) {
        if (++ok >= 4) return true;
        await new Promise((r) => setTimeout(r, 40));
        continue;
      }
    } catch { /* nginx en cours de rechargement */ }
    ok = 0;
    await new Promise((r) => setTimeout(r, 100));
  }
  return ok > 0;
}

async function reloadErrors(offset) {
  if (offset === null) return [];
  try {
    const fd = fs.openSync(config.nginxErrorLog, 'r');
    try {
      const size = fs.fstatSync(fd).size;
      if (size <= offset) return [];
      const len = Math.min(size - offset, 64 * 1024);
      const buf = Buffer.alloc(len);
      fs.readSync(fd, buf, 0, len, size - len);
      return buf.toString('utf8').split('\n').filter((l) => /\[emerg\]/.test(l)).map((l) => l.replace(/^\S+ \S+ \[emerg\] \d+#\d+: /, '')).slice(-5);
    } finally {
      fs.closeSync(fd);
    }
  } catch {
    return [];
  }
}

// Test d'une configuration candidate sans l'appliquer (utilisé avant enregistrement)
export async function testCandidate(mutator) {
  const snapshot = JSON.stringify(store.data);
  try {
    mutator(store.data);
    await applyNginx();
  } catch (err) {
    store.data = JSON.parse(snapshot);
    throw err;
  }
}
