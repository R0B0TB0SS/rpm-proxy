// Génération de la configuration HTTP/3 (le nginx de test n'a pas forcément le module) :
// RPM_FORCE_HTTP3=1 simule un nginx compilé avec --with-http_v3_module.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'rpm-h3-'));
process.env.RPM_DATA_DIR = dir;
process.env.RPM_CUSTOM_CERT_DIR = path.join(dir, 'custom_ssl');
process.env.RPM_FORCE_HTTP3 = '1';
const { store } = await import('../src/store.js');
const { config } = await import('../src/config.js');
const { detectNginx, renderAll, nginxCaps } = await import('../src/nginx.js');
store.load();
await detectNginx();

let ok = 0;
let ko = 0;
const check = (name, cond) => {
  if (cond) ok++;
  else ko++;
  console.log(`${cond ? '✔' : '✘'} ${name}`);
};

// Un certificat importé (fichiers factices) et trois hôtes
const cdir = path.join(config.customCertDir, 'custom-1');
fs.mkdirSync(cdir, { recursive: true });
fs.writeFileSync(path.join(cdir, 'fullchain.pem'), 'x');
fs.writeFileSync(path.join(cdir, 'privkey.pem'), 'x');
store.data.certificates.push({ id: 1, provider: 'other', niceName: 'test', domains: ['*.test.lan'] });
const host = (id, d, extra) => ({ id, domains: [d], forwardScheme: 'http', forwardHost: '127.0.0.1', forwardPort: 9000, certificateId: 1, enabled: true, locations: [], ...extra });
store.data.proxyHosts.push(host(10, 'a.test.lan', { http3: true, hsts: true }), host(11, 'b.test.lan', { http3: true, cache: { mode: 'static', minutes: 30 } }), host(12, 'c.test.lan', { http3: false }), host(13, 'd.test.lan', { http3: true, certificateId: null }));

check('module HTTP/3 détecté (forcé)', nginxCaps().http3 === true);
const files = renderAll();
const conf = (id) => files[`proxy_host/${id}.conf`] || Object.entries(files).find(([k, v]) => k.includes('proxy') && v.includes(`#${id} `))?.[1] || '';
const all = Object.values(files).join('\n');
const reuse = (all.match(/listen 443 quic reuseport;/g) || []).length;
check('« reuseport » une seule fois pour toute la configuration', reuse === 1);
check('hôte A : listen 443 quic + http3 on', /listen 443 quic( reuseport)?;/.test(conf(10)) && conf(10).includes('http3 on;'));
check('hôte A : Alt-Svc annoncé', conf(10).includes('add_header Alt-Svc \'h3=":443"; ma=86400\' always;'));
check('hôte B : Alt-Svc répété dans la location du cache', (conf(11).match(/Alt-Svc/g) || []).length >= 2);
check('hôte C (désactivé) : pas de QUIC', !conf(12).includes('quic') && !conf(12).includes('Alt-Svc'));
check('hôte D (sans certificat) : pas de QUIC', !conf(13).includes('quic'));
process.env.RPM_FORCE_HTTP3 = '0';
fs.rmSync(dir, { recursive: true, force: true });
console.log(`\n${ok} réussis, ${ko} échoués`);
process.exit(ko ? 1 : 0);
