// Exception au « Forcer SSL » (src/sslbypass.js) : validation, préréglages et configuration nginx générée.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'rpm-sslbypass-'));
process.env.RPM_DATA_DIR = dir;
process.env.RPM_CUSTOM_CERT_DIR = path.join(dir, 'custom_ssl');
const { store } = await import('../src/store.js');
const { config } = await import('../src/config.js');
const { detectNginx, renderAll } = await import('../src/nginx.js');
const sb = await import('../src/sslbypass.js');
store.load();
await detectNginx();

let ok = 0;
let ko = 0;
const check = (name, cond) => {
  if (cond) ok++;
  else ko++;
  console.log(`${cond ? '✔' : '✘'} ${name}`);
};
const throws = (fn, re) => {
  try {
    fn();
    return false;
  } catch (e) {
    return re.test(e.message);
  }
};

// Validation
check('défaut : rien d\'exempté', sb.rangesOf(store.settings.sslBypass).length === 0);
check('texte multi-lignes accepté, doublons retirés', JSON.stringify(sb.parse({ ranges: '203.0.113.0/24\n203.0.113.0/24, 2001:db8::/32' }).ranges) === '["203.0.113.0/24","2001:db8::/32"]');
check('injection nginx refusée', throws(() => sb.parse({ ranges: '10.0.0.0/8 1; } server {' }), /Plage invalide/));
check('« all » refusé', throws(() => sb.parse({ ranges: 'all' }), /Plage invalide/));
check('préfixe trop grand refusé', throws(() => sb.parse({ ranges: '10.0.0.0/33' }), /Plage invalide/));
check('0.0.0.0/0 et ::/0 refusés', throws(() => sb.parse({ ranges: '0.0.0.0/0' }), /tout Internet/) && throws(() => sb.parse({ ranges: '::/0' }), /tout Internet/));
check('préréglage inconnu refusé', throws(() => sb.parse({ presets: ['cloudflare', 'evil'] }), /inconnu/));
check('« __proto__ » n\'est pas un préréglage', throws(() => sb.parse({ presets: ['__proto__'] }), /inconnu/));
check('trop de plages refusé', throws(() => sb.parse({ ranges: Array.from({ length: 501 }, (_, i) => `10.${i >> 8}.${i & 255}.0/24`) }), /Trop de plages/));
check('préréglages remis dans l\'ordre et dédoublonnés', JSON.stringify(sb.parse({ presets: ['lan', 'cloudflare', 'lan'] }).presets) === '["cloudflare","lan"]');
check('toutes les plages des préréglages sont valides', Object.values(sb.PRESETS).every((p) => p.ranges.length && p.ranges.every(sb.validRange)));
check('Cloudflare : IPv4 et IPv6', sb.PRESETS.cloudflare.ranges.includes('104.16.0.0/13') && sb.PRESETS.cloudflare.ranges.includes('2606:4700::/32'));
check('préréglages + plages fusionnés sans doublon', (() => {
  const r = sb.rangesOf({ presets: ['lan'], ranges: ['10.0.0.0/8', '203.0.113.7'] });
  return r.filter((x) => x === '10.0.0.0/8').length === 1 && r.includes('203.0.113.7');
})());
check('plage invalide stockée ignorée à la génération', sb.rangesOf({ ranges: ['bad;', '0.0.0.0/0', '198.51.100.0/24'] }).join() === '198.51.100.0/24');

// Configuration nginx
const cdir = path.join(config.customCertDir, 'custom-1');
fs.mkdirSync(cdir, { recursive: true });
fs.writeFileSync(path.join(cdir, 'fullchain.pem'), 'x');
fs.writeFileSync(path.join(cdir, 'privkey.pem'), 'x');
store.data.certificates.push({ id: 1, provider: 'other', niceName: 'test', domains: ['a.test.lan'] });
store.data.proxyHosts.push({ id: 10, domains: ['a.test.lan'], forwardScheme: 'http', forwardHost: '127.0.0.1', forwardPort: 9000, certificateId: 1, sslForced: true, enabled: true, locations: [] });

let g = renderAll()['global.conf'];
check('sans exception : geo vide (default 0)', /geo \$realip_remote_addr \$rpm_ssl_bypass \{\n {4}default 0;\n\}/.test(g));
check('carte : seule une connexion non exemptée en HTTP est redirigée', g.includes('map "$rpm_ssl_bypass:$rpm_forwarded_proto:$uri" $rpm_need_https {') && g.includes('"~^0:http:(?!/\\.well-known/acme-challenge/)" 1;'));
const host = Object.entries(renderAll()).find(([, v]) => v.includes('a.test.lan'))?.[1] || '';
check('hôte forcé : redirection toujours conditionnée par $rpm_need_https', host.includes('if ($rpm_need_https) {') && host.includes('return 301 https://$host$request_uri;'));

store.settings.sslBypass = { presets: ['cloudflare'], ranges: ['203.0.113.0/24'] };
g = renderAll()['global.conf'];
check('préréglage Cloudflare et plage perso dans le geo', g.includes('    173.245.48.0/20 1;') && g.includes('    2606:4700::/32 1;') && g.includes('    203.0.113.0/24 1;'));
check('geo sur l\'adresse de connexion, pas sur X-Forwarded-For', g.includes('geo $realip_remote_addr $rpm_ssl_bypass {') && !/rpm_ssl_bypass[^\n]*forwarded_for/.test(g));

// Comportement de la carte (même expression régulière que nginx, PCRE ≈ JS ici)
const re = /^0:http:(?!\/\.well-known\/acme-challenge\/)/;
check('HTTP non exempté → redirigé', re.test('0:http:/x'));
check('HTTP exempté → servi', !re.test('1:http:/x'));
check('HTTPS → jamais redirigé', !re.test('0:https:/x'));
check('challenge Let\'s Encrypt → servi', !re.test('0:http:/.well-known/acme-challenge/abc'));

fs.rmSync(dir, { recursive: true, force: true });
console.log(`\n${ok} réussis, ${ko} échoués`);
process.exit(ko ? 1 : 0);
