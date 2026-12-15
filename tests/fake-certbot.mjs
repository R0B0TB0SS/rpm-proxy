#!/usr/bin/env node
// certbot simulé pour les tests : mêmes arguments, mêmes fichiers et mêmes droits que le vrai certbot
// (live/ et archive/ en 700, clé privée en 600), certificat auto-signé valable 90 jours.
// Chaque appel est ajouté à $FAKE_CERTBOT_LOG (une ligne JSON).
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';

const argv = process.argv.slice(2);
const logFile = process.env.FAKE_CERTBOT_LOG || '/tmp/fake-certbot.log';
const fail = (msg) => {
  console.error(msg);
  process.exit(1);
};
const cmd = argv[0];
const opts = { d: [] };
const FLAGS = new Set(['--non-interactive', '--agree-tos', '--keep-until-expiring', '--expand', '--force-renewal', '--test-cert', '--webroot']);
for (let i = 1; i < argv.length; i++) {
  const a = argv[i];
  if (FLAGS.has(a)) opts[a] = true;
  else if (a === '-d') opts.d.push(argv[++i]);
  else if (a.startsWith('-')) opts[a] = argv[++i];
  else fail(`certbot: error: unrecognized arguments: ${a}`);
}
let entry = { cmd, args: argv, uid: process.getuid() };
const configDir = opts['--config-dir'] || '/etc/letsencrypt';
// Verrou global comme le vrai certbot : une seule exécution à la fois
fs.mkdirSync(configDir, { recursive: true, mode: 0o700 });
const lock = path.join(configDir, '.certbot.lock');
try {
  fs.writeFileSync(lock, String(process.pid), { flag: 'wx' });
} catch {
  fail('Another instance of Certbot is already running.');
}
process.on('exit', () => fs.rmSync(lock, { force: true }));
Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 400); // durée d'une vraie demande (raccourcie)
const name = opts['--cert-name'];
if (!name) fail('certbot: --cert-name requis dans ce simulateur');

if (cmd === 'delete') {
  for (const sub of ['live', 'archive']) fs.rmSync(path.join(configDir, sub, name), { recursive: true, force: true });
  fs.rmSync(path.join(configDir, 'renewal', `${name}.conf`), { force: true });
  fs.appendFileSync(logFile, JSON.stringify(entry) + '\n');
  console.log(`Deleted all files relating to certificate ${name}.`);
  process.exit(0);
}
if (cmd !== 'certonly') fail(`certbot: commande inconnue ${cmd}`);
if (!opts.d.length) fail('certbot: aucun domaine (-d)');
if (!/@/.test(opts['--email'] || '')) fail('certbot: --email requis');

// Validation comme Let's Encrypt
const auth = opts['--authenticator'];
if (auth) {
  const p = auth.replace(/^dns-/, '');
  const cred = opts[`--dns-${p}-credentials`];
  if (!cred) fail(`certbot: --dns-${p}-credentials manquant`);
  let content;
  try {
    content = fs.readFileSync(cred, 'utf8');
  } catch (e) {
    fail(`Unable to read credentials file ${cred}: ${e.message}`);
  }
  if (!/^dns_[a-z0-9_]+\s*=\s*\S+/m.test(content)) fail(`Missing property in credentials configuration file ${cred}`);
  entry.credentials = content.trim().split('\n')[0].replace(/=.*/, '= ***');
} else if (opts['--webroot']) {
  const w = opts['-w'];
  if (!w) fail('certbot: -w requis avec --webroot');
  if (opts.d.some((d) => d.startsWith('*.'))) fail('Client with the currently selected authenticator does not support any combination of challenges that will satisfy the CA. You may need to use an authenticator plugin that can do challenges over DNS.');
  const dir = path.join(w, '.well-known', 'acme-challenge');
  fs.mkdirSync(dir, { recursive: true });
  const tok = path.join(dir, `fake-${process.pid}`);
  fs.writeFileSync(tok, 'ok');
  entry.webroot = w;
  // Let's Encrypt vérifierait http://<domaine>/.well-known/acme-challenge/<jeton> : on vérifie au moins que le fichier existe
  const ok = fs.existsSync(tok);
  fs.rmSync(tok, { force: true });
  if (!ok) fail('Challenge failed');
} else fail('certbot: aucun authentificateur');

const live = path.join(configDir, 'live', name);
const archive = path.join(configDir, 'archive', name);
if (fs.existsSync(path.join(live, 'cert.pem')) && opts['--keep-until-expiring'] && !opts['--force-renewal']) {
  entry.kept = true;
  fs.appendFileSync(logFile, JSON.stringify(entry) + '\n');
  console.log('Certificate not yet due for renewal; no action taken.');
  process.exit(0);
}
for (const d of [path.join(configDir, 'live'), path.join(configDir, 'archive')]) {
  if (!fs.existsSync(d)) fs.mkdirSync(d, { recursive: true, mode: 0o700 });
}
fs.mkdirSync(archive, { recursive: true, mode: 0o755 });
fs.mkdirSync(live, { recursive: true, mode: 0o755 });
fs.mkdirSync(path.join(configDir, 'renewal'), { recursive: true, mode: 0o755 });
const n = fs.readdirSync(archive).filter((f) => f.startsWith('cert')).length + 1;
const keyArgs = opts['--key-type'] === 'rsa' ? ['-newkey', `rsa:${opts['--rsa-key-size'] || 2048}`] : ['-newkey', 'ec', '-pkeyopt', `ec_paramgen_curve:${opts['--elliptic-curve'] === 'secp384r1' ? 'P-384' : 'P-256'}`];
const key = path.join(archive, `privkey${n}.pem`);
const crt = path.join(archive, `cert${n}.pem`);
execFileSync('openssl', ['req', '-x509', ...keyArgs, '-nodes', '-keyout', key, '-out', crt, '-days', '90', '-subj', `/CN=${opts.d[0]}`, '-addext', `subjectAltName=${opts.d.map((d) => `DNS:${d}`).join(',')}`], { stdio: 'ignore' });
fs.chmodSync(key, 0o600);
fs.copyFileSync(crt, path.join(archive, `chain${n}.pem`));
fs.writeFileSync(path.join(archive, `fullchain${n}.pem`), fs.readFileSync(crt));
for (const f of ['cert', 'chain', 'fullchain', 'privkey']) {
  const l = path.join(live, `${f}.pem`);
  fs.rmSync(l, { force: true });
  fs.symlinkSync(path.join('..', '..', 'archive', name, `${f}${n}.pem`), l);
}
fs.writeFileSync(path.join(configDir, 'renewal', `${name}.conf`), `# renouvellement simulé\narchive_dir = ${archive}\n[renewalparams]\nauthenticator = ${auth || 'webroot'}\n`);
fs.appendFileSync(logFile, JSON.stringify(entry) + '\n');
console.log('Successfully received certificate.');
console.log(`Certificate is saved at: ${live}/fullchain.pem`);
