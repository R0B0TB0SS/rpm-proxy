// Tests unitaires : contrôle de la configuration nginx (assistant root) et double authentification (TOTP)
import { parse, checkDirectives, checkModsec, checkCertbotArgs, checkFile } from '../src/nginxguard.js';
import * as totp from '../src/totp.js';
import { nginxQuoted } from '../src/nginx.js';

let ok = 0;
let ko = 0;
const check = (name, cond) => {
  if (cond) ok++;
  else ko++;
  console.log(`${cond ? '✔' : '✘'} ${name}`);
};
const roots = { include: ['/etc/nginx/rpm-proxy', '/etc/nginx'], log: ['/var/log/nginx'], file: ['/etc/nginx/rpm-proxy', '/etc/letsencrypt', '/etc/modsecurity'], modsec: ['/etc/modsecurity'], cache: ['/var/cache/nginx'], live: '/etc/nginx/rpm-proxy' };
const errs = (conf) => checkDirectives(parse(conf), 'test.conf', roots);

// --- Analyse de la configuration
const d = parse('server { # commentaire ; pas une directive\n  add_header X "a;b";\n  location / { proxy_pass http://x; }\n}');
check('analyse : guillemets, commentaires, blocs', d.length === 4 && d[1].name === 'add_header' && d[1].args[1] === 'a;b');
// --- Ce qui doit être refusé
check('load_module refusé', errs('load_module /tmp/x.so;').length === 1);
check('user / pid / env refusés', errs('user root; pid /tmp/x; env A=1;').length === 3);
check('lua / perl / njs refusés', errs('content_by_lua_block { return 1; }').some((e) => e.includes('content_by_lua_block')) && errs('perl_set $x "sub{}"; js_import x.js;').length === 2);
check('access_log vers /etc refusé', errs('access_log /etc/cron.d/x;').length === 1);
check('access_log avec ../ refusé', errs('access_log /var/log/nginx/../../../etc/cron.d/x;').length === 1);
check('error_log vers /root refusé', errs('error_log /root/x.log;').length === 1);
check('include hors des dossiers refusé', errs('include /tmp/*.conf;').length === 1);
check('auth_basic_user_file /etc/shadow refusé', errs('auth_basic_user_file /etc/shadow;').length === 1);
check('proxy_cache_path hors /var/cache/nginx refusé', errs('proxy_cache_path /etc/x keys_zone=a:1m;').length === 1);
check('dossiers temporaires refusés', errs('client_body_temp_path /etc/x;').length === 1);
check('nom de directive entre guillemets refusé aussi', errs('"load_module" /tmp/x.so;').length === 1);
// --- Pages HTML personnalisées (site par défaut, pages d'erreur) placées dans une chaîne nginx
const evil = "<p>prix $5 \\ \"x\" ' ; } server { listen 9999; load_module /tmp/x.so; return 200 '\n</p>";
const pageConf = `location @p {\n    return 503 '${nginxQuoted(evil)}';\n}`;
const pd = parse(pageConf);
check('page HTML piégée : une seule directive return, rien d\'injecté', pd.length === 2 && pd[1].name === 'return' && pd[1].args.length === 2 && errs(pageConf).length === 0);
check('page HTML : une seule ligne, $ neutralisé', !nginxQuoted('a\nb\r\n').includes('\n') && nginxQuoted('$host').startsWith('${rpm_dollar}'));
// --- Syntaxe : le contrôle lit la configuration exactement comme nginx (relecture indépendante)
check('« a}# » ne cache pas la directive suivante', errs('set $x a}# ; access_log /tmp/x.log;').some((e) => e.includes('/tmp/x.log')));
check("« a}' » ne cache pas les lignes suivantes", errs("set $y a}' ;\ninclude /etc/shadow;\n#'\n;").some((e) => e.includes('/etc/shadow')));
check('« \\ » protège le caractère suivant comme dans nginx', parse('set $a b\\;c; return 200;').length === 2 && parse('set $a b\\;c; return 200;')[0].args[1] === 'b\\;c' && parse('set $a "x\\"y"; return 200;')[0].args[1] === 'x"y');
check('« ${ » ne commence pas de bloc', parse('set $a "${b}"; return 200;').length === 2);
check('syntaxe que nginx refuse : refusée', errs('return 200 "a"b;').length === 1 && errs('server {').length === 1);
check('ModSecurity : \\n décodé, SecAuditLog caché refusé', errs('modsecurity_rules "SecRuleEngine On\\nSecAuditLog /etc/cron.d/x";').length === 1);
check('ModSecurity : lecture de fichier refusée (@pmFromFile, @inspectFile)', checkModsec('SecRule ARGS "@pmFromFile /etc/shadow" "id:1"', 'x').length === 1 && checkModsec('SecRule FILES_TMPNAMES "@inspectFile /bin/x" "id:1"', 'x').length === 1);
check('ModSecurity : continuation de ligne « \\ » suivie', checkModsec('SecRuleEngine On \\\nSecAuditLog /x', 'x').length === 0 && checkModsec('SecRuleEngine On\nSecRuleScript /x.lua', 'x').length >= 1);
check('ssl_conf_command et ssl_key_log refusés', errs('ssl_conf_command PrivateKey /etc/shadow; ssl_key_log /etc/x;').length === 2);
check('include : fichier non .conf du dossier de RPM refusé', errs('include /etc/nginx/rpm-proxy/access/1.htpasswd;').length === 1 && errs('include /etc/nginx/rpm-proxy/proxy_host/*.conf;').length === 0);
check('modsecurity_rules_file hors /etc/modsecurity refusé', errs('modsecurity_rules_file /var/lib/rpm-proxy/certs/r;').length === 1);
check('fichiers : seuls .conf, .htpasswd et certificats PEM acceptés', checkFile('evil.txt', 'x', roots).length === 1 && checkFile('access/1.htpasswd', 'bob:$6$abc$def\n', roots).length === 0 && checkFile('access/1.htpasswd', 'load_module /x;', roots).length === 1 && checkFile('../x.conf', '#', roots).length === 1);
// --- Ce qui doit passer
check('configuration générée habituelle acceptée', errs('access_log /var/log/nginx/rpm/a.log rpm_proxy; error_log /var/log/nginx/rpm/a_error.log warn; include /etc/nginx/rpm-proxy/snippets/x.conf; ssl_certificate /etc/letsencrypt/live/npm-1/fullchain.pem; ssl_certificate_key /etc/nginx/rpm-proxy/certs/custom-2-privkey.pem; proxy_cache_path /var/cache/nginx/rpm-hosts/h1-v1 keys_zone=a:10m; access_log off; modsecurity_rules_file /etc/modsecurity/rpm-proxy-crs.conf;').length === 0);
check('certificat en ligne (data:) accepté', errs('ssl_certificate data:$cert;').length === 0);
// --- ModSecurity
check('ModSecurity : SecAuditLog refusé', checkModsec('SecRuleEngine On\nSecAuditLog /etc/cron.d/x', 'x').length === 1);
check('ModSecurity : Include refusé', checkModsec('Include /etc/shadow', 'x').length === 1);
check('ModSecurity : action exec refusée', checkModsec('SecRule ARGS "@rx x" "id:1,exec:/tmp/x.lua"', 'x').length === 1);
check('ModSecurity : exclusions générées acceptées', checkModsec('SecRuleEngine On\nSecAction "id:1000001,phase:1,pass,nolog,ctl:ruleRemoveById=942100"\nSecRule REQUEST_FILENAME "@beginsWith /include/" "id:1000002,phase:1,pass,nolog,ctl:ruleEngine=Off"', 'x').length === 0);
// --- certbot
const cb = (a) => checkCertbotArgs(a, { letsencryptDir: '/etc/letsencrypt', acmeWebroot: '/var/lib/rpm-proxy-acme', dnsCredDir: '/var/lib/rpm-proxy/dns-credentials' });
check('certbot : demande normale acceptée', cb(['certonly', '--non-interactive', '--agree-tos', '--cert-name', 'npm-3', '--email', 'a@b.fr', '--config-dir', '/etc/letsencrypt', '--key-type', 'ecdsa', '--elliptic-curve', 'secp256r1', '--webroot', '-w', '/var/lib/rpm-proxy-acme', '-d', 'a.exemple.fr', '-d', '*.exemple.fr']).length === 0);
check('certbot : DNS normal accepté', cb(['certonly', '--authenticator', 'dns-ovh', '--dns-ovh-credentials', '/var/lib/rpm-proxy/dns-credentials/npm-3.ini', '--dns-ovh-propagation-seconds', '60', '-d', 'a.fr']).length === 0);
check('certbot : crochets refusés', cb(['certonly', '--deploy-hook', 'id']).length > 0 && cb(['certonly', '--manual-auth-hook', 'id']).length > 0 && cb(['certonly', '--pre-hook=id']).length > 0);
check('certbot : domaine commençant par « - » refusé', cb(['certonly', '-d', '--deploy-hook']).length > 0);
check('certbot : autre commande refusée', cb(['renew', '--deploy-hook', 'id']).length > 0 && cb(['plugins']).length > 0);
check('certbot : noms réels de RPM (rpm-N) acceptés', cb(['certonly', '--cert-name', 'rpm-3', '--authenticator', 'dns-cloudflare', '--dns-cloudflare-credentials', '/var/lib/rpm-proxy/dns-credentials/rpm-3.ini', '-d', '*.robotboss.be', '-d', 'robotboss.be', '--force-renewal']).length === 0 && cb(['--cert-name', 'evil-3']).length > 0 && cb(['--authenticator', 'dns-ovh', '--dns-ovh-credentials', '/var/lib/rpm-proxy/dns-credentials/../x/rpm-3.ini']).length > 0);
check('certbot : suppression normale acceptée', cb(['delete', '--non-interactive', '--cert-name', 'npm-3', '--config-dir', '/etc/letsencrypt']).length === 0);

// --- TOTP (vecteurs de la RFC 6238, secret « 12345678901234567890 », 6 chiffres)
const secret = totp.base32Encode(Buffer.from('12345678901234567890'));
check('TOTP : vecteur RFC 6238 (t = 59 s → 287082)', totp.codeAt(secret, Math.floor(59 / 30)) === '287082');
check('TOTP : vecteur RFC 6238 (t = 1111111109 → 081804)', totp.codeAt(secret, Math.floor(1111111109 / 30)) === '081804');
check('base32 : aller-retour', totp.base32Decode(totp.base32Encode(Buffer.from('rpm-proxy!'))).toString() === 'rpm-proxy!');
const s2 = totp.newSecret();
const now = Date.now();
const k = totp.verify(s2, totp.codeAt(s2, totp.counterNow(now)), -1, now);
check('TOTP : code courant accepté', k === totp.counterNow(now));
check('TOTP : rejeu refusé', totp.verify(s2, totp.codeAt(s2, totp.counterNow(now)), k, now) === null);
check('TOTP : décalage d un pas toléré, deux refusés', totp.verify(s2, totp.codeAt(s2, totp.counterNow(now) - 1), -1, now) !== null && totp.verify(s2, totp.codeAt(s2, totp.counterNow(now) - 2), -1, now) === null);
check('TOTP : format invalide refusé', totp.verify(s2, '12345', -1) === null && totp.verify(s2, 'abcdef', -1) === null);
const rc = totp.newRecoveryCodes();
check('codes de secours : 10 codes xxxx-xxxx, empreinte insensible au tiret', rc.length === 10 && rc.every((c) => /^[a-z2-9]{4}-[a-z2-9]{4}$/.test(c)) && totp.hashRecovery(rc[0]) === totp.hashRecovery(rc[0].replace('-', '').toUpperCase()));

console.log(`\n${ok} réussis, ${ko} échoués`);
process.exit(ko ? 1 : 0);
