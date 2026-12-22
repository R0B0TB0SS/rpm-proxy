// Pages d'erreur de nginx au thème de RPM : génération et priorités (sans nginx).
// Les erreurs produites par nginx (refus, hôte 404, débit, service injoignable) affichent la page de RPM ;
// les pages personnalisées (hôte, globale, configuration avancée) et les erreurs des services restent intactes.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'rpm-errpages-'));
process.env.RPM_DATA_DIR = dir;
// nginx simulé avec ModSecurity (pare-feu applicatif disponible)
fs.mkdirSync(path.join(dir, 'etc-nginx', 'modules-enabled'), { recursive: true });
fs.writeFileSync(path.join(dir, 'etc-nginx', 'modules-enabled', '50-mod-http-modsecurity.conf'), '');
fs.writeFileSync(path.join(dir, 'crs.conf'), '');
process.env.RPM_NGINX_CONF = path.join(dir, 'etc-nginx', 'nginx.conf');
process.env.RPM_WAF_BASE = path.join(dir, 'crs.conf');
const { store } = await import('../src/store.js');
const { renderAll, detectNginx, nginxCaps } = await import('../src/nginx.js');
const { RPM_ERROR_CODES, errorPageHtml, errorPageCodesIn, interceptsErrors } = await import('../src/errorpages.js');
const { checkFiles, parse } = await import('../src/nginxguard.js');
store.load();
await detectNginx();

let ok = 0;
let ko = 0;
const check = (name, cond) => {
  if (cond) ok++;
  else ko++;
  console.log(`${cond ? '✔' : '✘'} ${name}`);
};

const host = (id, extra = {}) => ({ id, domains: [`h${id}.test.lan`], forwardScheme: 'http', forwardHost: '127.0.0.1', forwardPort: 9000, enabled: true, locations: [], ...extra });
store.data.accessLists.push({ id: 50, name: 'refus', satisfyAny: false, passAuth: false, deniedAction: 'default', items: [], clients: [{ directive: 'allow', address: '192.168.1.0/24' }] });
store.data.proxyHosts.push(
  host(1),
  host(2, { advancedConfig: 'error_page 404 /perso-404.html;\nlocation = /perso-404.html { return 200 "x"; }' }),
  host(3, { advancedConfig: 'proxy_intercept_errors on;' }),
  host(4, { errorPage: { enabled: true, html: '<p>panne</p>', codes: [502, 503] } }),
  host(5, { accessListId: 50 }),
  host(6, { forwardAuth: { enabled: true, provider: 'authelia', url: 'http://192.168.1.10:9091', excludePaths: [] } }),
  host(7, { cache: { mode: 'static', minutes: 30, exclude: [] }, errorPage: { enabled: true, html: '<p>panne</p>', codes: [502] } }),
  host(9, { waf: { mode: 'block', excludeRules: [], excludePaths: [] }, accessListId: 50 }),
  host(10, { waf: { mode: 'detect', excludeRules: [], excludePaths: [] } }),
  host(8, { locations: [{ path: '/api', forwardScheme: 'http', forwardHost: '127.0.0.1', forwardPort: 9001, forwardPath: '', advancedConfig: 'error_page 418 =200 /teapot;' }] }),
);
store.data.deadHosts.push({ id: 20, domains: ['mort.test.lan'], enabled: true });
const files = renderAll();
const all = Object.values(files).join('\n');
const srv = (id) => Object.values(files).find((v) => v.includes(`Proxy host #${id} `)) || '';
// Directives error_page au niveau du serveur (indentation de 4 espaces exactement)
const serverCodes = (text) => new Set([...text.matchAll(/^ {4}error_page (\d{3}) @rpm_e\d{3};$/gm)].map((m) => Number(m[1])));
const locBlock = (text, spec) => {
  const i = text.indexOf(`location ${spec} {`);
  return i < 0 ? '' : text.slice(i, text.indexOf('\n    }', i) + 6);
};

// Les pages
check('12 codes couverts, sans 400 ni 414 (adresse vide : nginx répondrait 500)', RPM_ERROR_CODES.length === 12 && ![400, 414].some((c) => RPM_ERROR_CODES.includes(c)) && [401, 403, 404, 429, 502, 503, 504].every((c) => RPM_ERROR_CODES.includes(c)));
check('pages : code, titre, thème RPM, sans script ni ressource externe', RPM_ERROR_CODES.every((c) => {
  const h = errorPageHtml(c);
  return h.includes(`<p class="code">${c}</p>`) && h.includes('#ff4b2b') && h.includes('#ff416c') && !/<script|src=|url\((?!#)|https?:/i.test(h) && !h.includes('$');
}));
check('403 : texte en français et en anglais, lien vers l\'accueil', errorPageHtml(403).includes('Accès refusé') && errorPageHtml(403).includes('Access denied') && errorPageHtml(403).includes('href="/"'));

// Fichier des locations nommées
const snip = files['snippets/rpm-errors.conf'] || '';
check('snippet : une location nommée par code, code d\'origine conservé (return 200 + error_page sans « = »)', RPM_ERROR_CODES.every((c) => snip.includes(`location @rpm_e${c} {`)) && (snip.match(/return 200 '/g) || []).length === 12);
check('snippet : syntaxe nginx valide', parse(snip).errors.length === 0);
check('toute la configuration acceptée par le contrôle de sécurité (nginxguard)', checkFiles(files, { include: ['/var/lib/rpm-proxy/nginx', '/etc/nginx'], log: ['/var/log/nginx/rpm', '/var/log/nginx'], file: ['/var/lib/rpm-proxy/nginx', '/etc/letsencrypt', '/etc/ssl', '/etc/nginx'], modsec: ['/etc/modsecurity'], cache: ['/var/cache/nginx'], live: path.join(dir, 'nginx') }).filter((e) => !/hors des dossiers autorisés/.test(e)).length === 0);
check('toute la configuration : syntaxe valide', Object.entries(files).filter(([k]) => k.endsWith('.conf')).every(([, v]) => parse(v).errors.length === 0));

// Serveurs
check('hôte proxy simple : tous les codes au niveau du serveur + locations nommées incluses', serverCodes(srv(1)).size === 12 && srv(1).includes('snippets/rpm-errors.conf;'));
check('hôte 404 : page de RPM pour le 404', serverCodes(Object.values(files).find((v) => v.includes('Hôte 404 #20')) || '').has(404));
check('serveur par défaut : pages de RPM', /server_name _;[\s\S]*error_page 404 @rpm_e404;[\s\S]*rpm-errors\.conf/.test(all));
check('configuration avancée avec error_page 404 : son 404 lui reste, les autres codes à RPM', !serverCodes(srv(2)).has(404) && serverCodes(srv(2)).has(403) && serverCodes(srv(2)).size === 13);
check('configuration avancée qui intercepte les erreurs du service : aucune page de RPM', serverCodes(srv(3)).size === 0);

// Locations qui définissent leurs propres error_page (elles n'héritent plus de celles du serveur)
const l4 = locBlock(srv(4), '/');
check('page d\'erreur de l\'hôte (interception du service) : sa page prime, aucune page de RPM dans la location', l4.includes('proxy_intercept_errors on;') && l4.includes('@rpm_err_h4') && !/@rpm_e\d/.test(l4));
const l5 = locBlock(srv(5), '/');
check('liste d\'accès « site par défaut » : 403 vers @rpm_denied, autres codes vers RPM', l5.includes('error_page 403 = @rpm_denied;') && !l5.includes('error_page 403 @rpm_e403') && l5.includes('error_page 404 @rpm_e404;') && l5.includes('error_page 401 @rpm_e401;'));
const l6 = locBlock(srv(6), '/');
check('SSO Authelia : 401 → redirection conservée, autres codes vers RPM', l6.includes('error_page 401 =302 $rpm_fa_redirect;') && !l6.includes('@rpm_e401') && l6.includes('error_page 403 @rpm_e403;'));
const l7 = srv(7).slice(srv(7).indexOf('location ~* \\.(css'));
check('cache des ressources + page de l\'hôte : aucune page de RPM dans la location des ressources', l7.includes('@rpm_err_h7') && !/@rpm_e\d/.test(l7.slice(0, l7.indexOf('\n    }'))));
const l8 = locBlock(srv(8), '/api');
check('location personnalisée avec son error_page : ses codes lui restent, les autres à RPM', l8.includes('error_page 418 =200 /teapot;') && l8.includes('error_page 403 @rpm_e403;'));

// Pare-feu applicatif : la redirection d'error_page ferait perdre les règles déclenchées dans son journal
check('pare-feu applicatif disponible (simulé)', nginxCaps().waf === true);
check('hôte avec pare-feu en blocage : aucune page de RPM (serveur ni location), son refus @rpm_denied conservé', serverCodes(srv(9)).size === 0 && !/@rpm_e\d/.test(srv(9)) && srv(9).includes('error_page 403 = @rpm_denied;'));
check('hôte avec pare-feu en surveillance : aucune page de RPM', serverCodes(srv(10)).size === 0 && !/@rpm_e\d/.test(srv(10)));
check('hôtes sans pare-feu : pages de RPM inchangées', serverCodes(srv(1)).size === 12);

// Lecture des error_page existants
check('lecture des codes error_page', [...errorPageCodesIn('error_page 500 502 =200 /x;\nlocation / { error_page 404 @y; }')].sort().join() === '404,500,502');
check('interception détectée', interceptsErrors('  proxy_intercept_errors   on;') && !interceptsErrors('proxy_intercept_errors off;') && !interceptsErrors('# proxy_intercept_errors_x on;'));

fs.rmSync(dir, { recursive: true, force: true });
console.log(`${ok} réussis, ${ko} échoués`);
process.exit(ko ? 1 : 0);
