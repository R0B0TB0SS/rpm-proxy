// Tests unitaires du moteur CrowdSec (sans nginx) : node tests/crowdsec-unit.mjs
// Tests unitaires du moteur (sans nginx)
process.env.RPM_DATA_DIR = '/tmp/rpm-cs-unit'; process.env.RPM_LOG_DIR = '/tmp/rpm-cs-unit-logs';
const { store } = await import('../src/store.js');
const fs = await import('node:fs'); fs.rmSync('/tmp/rpm-cs-unit', { recursive: true, force: true });
store.load();
const cs = await import('../src/crowdsec.js');
const L = (ip, uri, status = 404, ua = 'Mozilla/5.0', host = 'app.test.lan') => `[11/Dec/2026:03:10:00 +0100] - ${status} - GET https ${host} "${uri}" [Client ${ip}] [Length 10] [Gzip -] [Sent-to 127.0.0.1:9000] "${ua}" "-"`;
let fails = 0;
const t = (name, ok) => { if (!ok) fails++; console.log(ok ? '  ✔' : '  ✘', name); };
let d;
t('1 seul .env : pas de blocage', !cs.processLine(L('203.0.113.50', '/.env')));
d = cs.processLine(L('203.0.113.50', '/.git/config'));
t('2 fichiers sensibles : bloqué (sensitive-files)', d?.scenario === 'sensitive-files' && /\.env/.test(d.detail));
t('UA sqlmap : bloqué immédiatement', cs.processLine(L('198.51.100.20', '/', 200, 'sqlmap/1.7.2#stable'))?.scenario === 'scanner-ua');
cs.processLine(L('198.51.100.21', "/item?id=1%27%20UNION%20SELECT%20password%20FROM%20users", 200));
t('injection SQL encodée x2 : bloqué', cs.processLine(L('198.51.100.21', '/q?x=1 union select 1,2', 200))?.scenario === 'injection');
t('Log4Shell x2 : bloqué', (cs.processLine(L('198.51.100.22', '/${jndi:ldap://x/a}', 400)), cs.processLine(L('198.51.100.22', '/a?b=${jndi:ldap://x/a}', 400)))?.scenario === 'injection');
let r; for (let i = 0; i < 25; i++) r = cs.processLine(L('198.51.100.23', `/page-${i}`));
t('25 chemins 404 en 1 min : bloqué (probing-404)', r?.scenario === 'probing-404');
r = null; for (let i = 0; i < 30; i++) r = r || cs.processLine(L('198.51.100.24', `/p-${i}`, 404, 'Mozilla/5.0 (compatible; DuckDuckBot-Https/1.1; https://duckduckgo.com/duckduckbot)'));
t('robot annoncé (DuckDuckBot) : exploration 404 tolérée', !r);
r = null; for (let i = 0; i < 2; i++) r = cs.processLine(L('198.51.100.24', i ? '/.git/HEAD' : '/.env', 404, 'DuckDuckBot/1.1'));
t('… mais pas les fichiers sensibles', r?.scenario === 'sensitive-files');
r = null; for (let i = 0; i < 40; i++) r = r || cs.processLine(L('192.168.1.50', `/.env${i}`));
t('réseau local jamais bloqué', !r);
store.settings.crowdsec.whitelist = ['203.0.113.0/28'];
r = null; for (let i = 0; i < 3; i++) r = r || cs.processLine(L('203.0.113.9', '/.env'));
t('liste blanche (CIDR) jamais bloquée', !r);
r = null; for (let i = 0; i < 4; i++) r = r || cs.processLine(L('198.51.100.25', '/wp-login.php', 200));
t('wp-login qui répond 200 (vrai WordPress) : pas compté', !r);
r = null; for (let i = 0; i < 15; i++) r = r || cs.processLine(L('198.51.100.26', '/admin', 401));
t('15 refus 401 : force brute', r?.scenario === 'bruteforce');
t('isBanned', cs.isBanned('203.0.113.50') && !cs.isBanned('203.0.113.51'));
const before = cs.activeDecision('203.0.113.50').blocked;
cs.processLine(L('203.0.113.50', '/', 403)); cs.processLine(L('203.0.113.50', '/x', 403));
t('requêtes bloquées comptées', cs.activeDecision('203.0.113.50').blocked === before + 2);
const id = cs.activeDecision('203.0.113.50').id;
cs.unban(id, 'test');
t('débloqué : plus bloqué, pas en liste blanche', !cs.isBanned('203.0.113.50') && !store.settings.crowdsec.whitelist.includes('203.0.113.50'));
t('… pas re-bloqué sur l\'ancien historique', !cs.processLine(L('203.0.113.50', '/.env')));
t('… mais re-bloqué s\'il récidive', cs.processLine(L('203.0.113.50', '/.git/config'))?.scenario === 'sensitive-files');
t('alerte marquée « débloqué »', store.data.crowdsec.alerts.some((a) => a.id === id && a.status === 'removed'));
store.settings.crowdsec.mode = 'simulation';
const sim = cs.processLine(L('198.51.100.30', '/', 200, 'nikto/2.5'));
t('mode simulation : alerte sans blocage', sim?.simulated && !cs.isBanned('198.51.100.30'));
store.settings.crowdsec.mode = 'ban';
t('IPv6 + CIDR', cs.ipInCidr('2a01:cb00::12', '2a01:cb00::/32') && !cs.ipInCidr('2a02::1', '2a01::/16') && cs.ipInCidr('10.1.2.3', '10.0.0.0/8'));
t('nginx : liste de blocage', cs.bannedList().includes('198.51.100.20') && !cs.bannedList().includes('198.51.100.30'));
const o = cs.overview(); t('vue d\'ensemble (pays, scénarios)', o.stats.active >= 6 && o.stats.countries.length > 0 && o.scenarios.length === 8);
store.settings.trustedProxies = ['198.51.100.200/32'];
r = null; for (let i = 0; i < 3; i++) r = r || cs.processLine(L('198.51.100.200', '/.env'));
t('proxy amont de confiance jamais bloqué', !r);
// Site par défaut : sondes bloquées dès la première requête
const D = (ip, uri, status = 444) => L(ip, uri, status, 'Mozilla/5.0', '81.246.0.10');
t('site par défaut : /shell → bloqué immédiatement', cs.processLine(D('203.0.113.80', '/shell?cd+/tmp;rm+-rf+*'), Date.now(), 'default-host')?.scenario === 'unknown-host-probe');
t('site par défaut : /boaform/admin/formLogin → bloqué', cs.processLine(D('203.0.113.81', '/boaform/admin/formLogin'), Date.now(), 'default-host')?.scenario === 'unknown-host-probe');
t('site par défaut : /includes/config.php → bloqué', cs.processLine(D('203.0.113.82', '/includes/config.php'), Date.now(), 'default-host')?.scenario === 'unknown-host-probe');
t('site par défaut : / , /robots.txt, /favicon.ico → pas de blocage', !cs.processLine(D('203.0.113.83', '/'), Date.now(), 'default-host') && !cs.processLine(D('203.0.113.83', '/robots.txt'), Date.now(), 'default-host') && !cs.processLine(D('203.0.113.83', '/favicon.ico'), Date.now(), 'default-host'));
t('site par défaut : réseau local jamais bloqué', !cs.processLine(D('192.168.1.50', '/shell'), Date.now(), 'default-host'));
t('vrai site : /shell une fois (404) → pas de blocage immédiat', !cs.processLine(L('203.0.113.84', '/shell'), Date.now(), 'proxy-host-1'));
r = null; for (const u of ['/includes/', '/inc/db.inc', '/includes/functions.php', '/app/etc/local.xml', '/composer.json']) r = r || cs.processLine(L('203.0.113.85', u, 404), Date.now(), 'proxy-host-1');
t('vrai site : 5 dossiers internes introuvables → recherche de failles', r?.scenario === 'cms-probing');
r = null; for (let i = 0; i < 6; i++) r = r || cs.processLine(L('203.0.113.86', `/includes/js/app${i}.js`, 200), Date.now(), 'proxy-host-1');
t('vrai site : /includes/ servi normalement (200) → jamais bloqué', !r);
t('wp-includes servi normalement : non concerné', !cs.processLine(D('203.0.113.87', '/wp-includes/js/jquery.js', 200), Date.now(), 'proxy-host-1'));

t('adresse IPv6 avec zone refusée', !cs.validIpOrCidr('fe80::1%eth0') && cs.validIpOrCidr('fe80::1'));
// Configuration refusée par nginx : nouvel essai, sans attendre un autre blocage
{
  let calls = 0;
  const wait = (ms) => new Promise((res) => { setTimeout(res, ms); });
  const log = console.error;
  console.error = () => {};
  cs.setApplier(async () => { if (++calls === 1) throw new Error('refusé'); }, { retry: 100 });
  cs.decide({ ip: '198.51.100.90', scenario: 'manual', reason: 'test', origin: 'manual', minutes: 5 });
  await wait(2200);
  console.error = log;
  t('application refusée : réessayée une fois, puis plus après le succès', calls === 2);
  cs.setApplier(async () => {});
}

// Réglages CrowdSec par hôte
{
  store.data.proxyHosts = [
    { id: 41, domains: ['off.lan'], enabled: true, crowdsec: { enabled: false } },
    { id: 42, domains: ['excl.lan'], enabled: true, crowdsec: { enabled: true, excludeIps: ['203.0.113.128/28'], excludePaths: ['/api/'], excludeScenarios: ['sensitive-files'] } },
    { id: 43, domains: ['std.lan'], enabled: true },
    { id: 44, domains: ['scan.lan'], enabled: true, crowdsec: { excludeScenarios: ['scanner-ua'] } },
  ];
  store.data.redirectionHosts = [{ id: 41, domains: ['redir.lan'], enabled: true, crowdsec: { enabled: false } }];
  store.data.deadHosts = [];
  for (const h of store.data.proxyHosts) Object.assign(h, { forwardScheme: 'http', forwardHost: '127.0.0.1', forwardPort: 9000, certificateId: null, accessListId: null, advancedConfig: '', locations: [], redirects: [] });
  const on = (src, ip, uri, status = 404, ua) => cs.processLine(L(ip, uri, status, ua), Date.now(), src);
  const SQL = '/x?a=1 union select 1,2';
  t('hôte désactivé : outil d\'attaque non analysé (proxy et redirection)', !on('proxy-host-41', '198.51.100.60', '/', 200, 'sqlmap/1.7') && !on('redirection-host-41', '198.51.100.60', '/', 200, 'sqlmap/1.7'));
  t('… mais détecté sur un autre hôte', on('proxy-host-43', '198.51.100.60', '/', 200, 'sqlmap/1.7')?.scenario === 'scanner-ua');
  t('adresse exclue sur l\'hôte seulement', !on('proxy-host-42', '203.0.113.130', '/', 200, 'sqlmap/1.7') && on('proxy-host-43', '203.0.113.130', '/', 200, 'sqlmap/1.7')?.scenario === 'scanner-ua');
  t('chemin exclu : non analysé', !on('proxy-host-42', '198.51.100.61', '/api/x', 200, 'sqlmap/1.7'));
  t('chemin exclu : pas de contournement par « .. », même encodé', on('proxy-host-42', '198.51.100.62', '/api/../x', 200, 'sqlmap/1.7')?.scenario === 'scanner-ua' && on('proxy-host-42', '198.51.100.63', '/api/%2e%2e/x', 200, 'sqlmap/1.7')?.scenario === 'scanner-ua');
  const bypass = ['/api/%3f/../../login', '/api/%253f/%2e%2e/%2e%2e/login', '/api/%2e%2e/login%ff', '/api/..;/login', '/api/%252e%252e/login', '/api/..%5clogin', '//api/x', '/api/..%20/login', '/api/..%00/login', '/api/...//login', '/api/%20../login', '/api/%25ff/%252e%252e/login', '/api/%EF%BC%8E%EF%BC%8E/login',
    '/api/%25EF%25BC%258E%25EF%25BC%258E/login', '/api/%25c0%25ae%25c0%25ae/login', '/api/%25u002e%25u002e/login', '/api/..%C2%85/login', '/api/..%E2%80%8B/login', '/api/%C2%AD../login', '/api/..::$DATA/login', '/%2561pi/login',
    '/api/..%E2%88%95login', '/api/..%E2%81%84login', '/api/..%E2%88%96login', '/api/..%C2%A5login', '/api/%25252e%25252e%25252flogin', '/api/%25e0%2580%25ae%25e0%2580%25ae/login', '/api/..%2585/login'];
  t('chemin exclu : pas de contournement par %3f, octet invalide, « ..; » ou double encodage', bypass.every((u, i) => on('proxy-host-42', `192.0.3.${i + 1}`, u, 200, 'sqlmap/1.7')?.scenario === 'scanner-ua'));
  t('chemin exclu : « % » littéral et fichiers cachés acceptés', ['/api/50%25', '/api/50%2525', '/api/.well-known/x', '/api/a..b/x', '/api/a%20b', '/api/url/https%253A%252F%252Fx.fr%252Fa', '/api/v1.2...3/x', '/api/a:b', '/api/50%25abc', '/api/%25C3%25A9t%25C3%25A9', '/api/prix%C2%A5'].every((u) => !on('proxy-host-42', '198.51.100.61', u, 200, 'sqlmap/1.7')));
  t('chemin exclu : accents et paramètres acceptés', !on('proxy-host-42', '198.51.100.61', '/api/%C3%A9t%C3%A9?x=../a', 200, 'sqlmap/1.7'));
  r = null; for (let i = 0; i < 4; i++) r = r || on('proxy-host-42', '198.51.100.64', '/.env');
  t('détection exclue : fichiers sensibles ignorés, les autres détections restent', !r && (on('proxy-host-42', '198.51.100.64', SQL, 200), on('proxy-host-42', '198.51.100.64', SQL, 200))?.scenario === 'injection');
  const nginx = await import('../src/nginx.js');
  const conf = (id) => nginx.renderProxyHost(store.data.proxyHosts.find((h) => h.id === id));
  t('nginx : hôte désactivé sans refus CrowdSec, hôte normal avec la règle commune', !/rpm_deny|snippets\/crowdsec/.test(conf(41)) && /set \$rpm_block "";/.test(conf(41)) && /snippets\/crowdsec\.conf/.test(conf(43)));
  t('nginx : hôte avec exclusions, règle propre', /if \(\$rpm_deny_proxy_host_42\)/.test(conf(42)) && !/snippets\/crowdsec/.test(conf(42)));
  t('nginx : détection exclue, bouclier levé aussi', /if \(\$rpm_deny_proxy_host_44\)/.test(conf(44)));
}

// Adresses de 8 Ko faites pour ralentir les expressions de détection : l'analyse ne doit jamais figer le panel
{
  const heavy = ['`' + 'id'.repeat(4000), '`id'.repeat(2700), '<svg'.repeat(2000), '<svg ' + 'onloa'.repeat(1600), "'".repeat(8000), 'select '.repeat(1100), 'union '.repeat(1300), 'select from '.repeat(660), '../'.repeat(1) + 'a/'.repeat(4000), 'inc/'.repeat(2000), '%2520'.repeat(1600), '..%20'.repeat(1600), '<'.repeat(8000)];
  const slow = heavy.map((p, i) => {
    const t0 = performance.now();
    for (let k = 0; k < 20; k++) cs.processLine(L(`192.0.4.${i + 1}`, `/api/x${k}?${p}`, 200), Date.now(), 'proxy-host-42');
    for (let k = 0; k < 20; k++) cs.processLine(L(`192.0.5.${i + 1}`, `/x${k}/${p}`, 200), Date.now(), 'proxy-host-43');
    return (performance.now() - t0) / 40;
  });
  t(`adresses de 8 Ko : moins de 10 ms chacune (${Math.max(...slow).toFixed(1)} ms au pire)`, Math.max(...slow) < 10);
  t('injections toujours détectées : <svg … onload> et commande entre accents graves', ['/?a=<svg/x=1 onload=1>', '/?a=`curl x`'].every((u, i) => (cs.processLine(L(`192.0.6.${i + 1}`, u, 200), Date.now(), 'proxy-host-43'), cs.processLine(L(`192.0.6.${i + 1}`, u, 200), Date.now(), 'proxy-host-43'))?.scenario === 'injection'));
}

// Archivage quotidien : la fin de l'ancien journal est lue, puis le nouveau
{
  const { config } = await import('../src/config.js');
  const fs = await import('node:fs');
  const path = await import('node:path');
  const os = await import('node:os');
  const before = config.logDir;
  config.logDir = fs.mkdtempSync(path.join(os.tmpdir(), 'rpm-tail-'));
  const f = path.join(config.logDir, 'proxy-host-43_access.log');
  const seen = () => cs.status().processed;
  const l = (i) => `${L('192.0.2.95', `/p${i}`, 200)}\n`;
  fs.writeFileSync(f, l(0));
  cs.start(); // l'historique n'est pas relu
  const n0 = seen();
  fs.appendFileSync(f, l(1));
  fs.renameSync(f, `${f}.1`);
  fs.writeFileSync(f, l(2));
  cs.poll();
  t('archivage : dernières lignes de l\'ancien journal et nouveau journal analysés', seen() - n0 === 2);
  fs.appendFileSync(`${f}.1`, l(3)); // nginx n'a pas encore rouvert ses journaux
  cs.poll();
  cs.poll();
  t('archivage : lignes écrites dans l\'archive juste après, analysées une seule fois', seen() - n0 === 3);
  fs.truncateSync(f);
  fs.appendFileSync(f, l(4).slice(0, 40));
  cs.poll();
  fs.appendFileSync(f, l(4).slice(40));
  cs.poll();
  // Numéro de fichier réutilisé : trois archivages rapprochés avec suppression de l'archive précédente
  const n1 = seen();
  for (let i = 0; i < 6; i++) {
    fs.rmSync(`${f}.1`, { force: true });
    fs.renameSync(f, `${f}.1`);
    fs.writeFileSync(f, l(10 + i));
    cs.poll();
    fs.appendFileSync(f, l(20 + i));
    cs.poll();
  }
  t('archivages rapprochés : aucune ligne analysée deux fois', seen() - n1 === 12);
  t('journal vidé sur place et ligne écrite en deux fois : lue une fois', n1 - n0 === 4);
  cs.stop();
  fs.rmSync(config.logDir, { recursive: true, force: true });
  config.logDir = before;
}

// Listes communautaires dans les statistiques de l'onglet (carte bicolore : clients par source et par pays)
{
  const now = new Date().toISOString();
  const old = new Date(Date.now() - 40 * 86400e3).toISOString();
  store.data.crowdsec.listHits = [
    { ip: '198.18.0.1', country: 'DE', listKey: 'x', status: 'listed', createdAt: now, lastAt: now, blocked: 4 },
    { ip: '198.18.0.1', country: 'DE', listKey: 'y', status: 'listed', createdAt: now, lastAt: now, blocked: 1 }, // même IP, autre liste
    { ip: '198.18.0.2', country: 'ZZ', listKey: 'x', status: 'listed', createdAt: now, lastAt: now, blocked: 2 },
    { ip: '198.18.0.3', country: 'DE', listKey: 'x', status: 'listed', createdAt: old, lastAt: old, blocked: 9 }, // > 30 jours
  ];
  const s = cs.overview().stats;
  const de = s.countries.find((c) => c.cc === 'DE');
  t('listes : clients distincts sur 30 jours (doublons et anciens exclus)', s.listIps30d === 2 && s.listIps24h === 2);
  t('listes : pays compté une fois par client, avec la part des listes', de && de.lists === 1 && de.count >= 1);
  t('carte : total = clients CrowdSec + 2 nouveaux clients des listes', s.blockedIps30d === s.bannedIps30d + 2 && s.countries.reduce((n, c) => n + c.count, 0) === s.blockedIps30d);
  t('pays : champs par source présents', s.countries.every((c) => typeof c.crowdsec === 'number' && typeof c.lists === 'number' && c.count >= Math.max(c.crowdsec, c.lists)));
}

{
  // Numérotation : un blocage ne consomme plus le numéro du prochain hôte
  const next = store.data.nextId;
  const ids = ['198.51.100.91', '198.51.100.92'].map((ip) => {
    cs.decide({ ip, scenario: 'manual', reason: 'test', origin: 'manual', minutes: 5 });
    return cs.activeDecision(ip).id;
  });
  t('blocages : numéros à part, uniques, numéro du prochain hôte inchangé', store.data.nextId === next && ids[1] === ids[0] + 1 && ids[0] >= 1e9);
  const all = [...store.data.crowdsec.alerts, ...(store.data.crowdsec.listHits || [])].filter((a) => a.id >= 1e9).map((a) => a.id);
  t('détections et listes : aucun numéro en double', all.length > 2 && new Set(all).size === all.length);
  cs.unban(ids[0], 'test');
  t('déblocage par ce numéro', !cs.isBanned('198.51.100.91') && cs.isBanned('198.51.100.92'));
}

console.log(fails ? `${fails} échec(s)` : 'Tous les tests unitaires CrowdSec passent');
process.exit(fails ? 1 : 0);
