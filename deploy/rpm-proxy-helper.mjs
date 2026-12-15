#!/usr/bin/env node
// Assistant root de RPM. RPM tourne sous l'utilisateur « rpm-proxy », sans privilèges ; les quelques opérations
// qui exigent root passent par ce programme, lancé par systemd à chaque demande (rpm-proxy-helper.socket),
// et accessible seulement au groupe rpm-proxy. Il ne sait faire que ceci, avec des entrées vérifiées :
//   apply     : contrôler la configuration nginx transmise par RPM (src/nginxguard.js), l'écrire dans un
//               dossier root, la tester (nginx -t) et recharger nginx — retour arrière en cas d'échec.
//               La configuration arrive dans la requête : l'assistant ne lit aucun fichier modifiable par RPM ;
//   rollback  : revenir à la configuration précédente ;
//   certbot   : obtenir / supprimer un certificat (arguments en liste blanche, aucun crochet) ;
//   cache-rm  : supprimer le dossier de cache d'un hôte (vidage du cache).
// Une requête = une ligne JSON ; une réponse = une ligne JSON.
import fs from 'node:fs';
import os from 'node:os';
import net from 'node:net';
import path from 'node:path';
import { execFile, spawn } from 'node:child_process';
import { promisify } from 'node:util';
import { config } from '../src/config.js';
import { checkFiles, checkCertbotArgs, defaultRoots, REL_PATH } from '../src/nginxguard.js';
import * as updater from './updater.mjs';

const execFileP = promisify(execFile);
const RPM_USER = process.env.RPM_USER || 'rpm-proxy';
const idOf = (file, name) => {
  try {
    const l = fs.readFileSync(file, 'utf8').split('\n').find((x) => x.startsWith(`${name}:`));
    return l ? Number(l.split(':')[2]) : null;
  } catch {
    return null;
  }
};
const NGINX_GID = idOf('/etc/group', 'www-data') ?? 0;
const RPM_GID = idOf('/etc/group', RPM_USER);

// Dossiers que la configuration nginx a le droit de référencer
const ROOTS = defaultRoots(config);

// Écrit la configuration (déjà contrôlée) dans un dossier neuf appartenant à root, groupe nginx ;
// clés privées lisibles par root seulement
function writeConfig(files, dst) {
  fs.mkdirSync(dst, { mode: 0o750 });
  fs.chownSync(dst, 0, NGINX_GID);
  for (const [rel, content] of Object.entries(files)) {
    if (!REL_PATH.test(rel)) throw new Error(`${rel} : nom de fichier refusé`);
    const parts = rel.split('/');
    let dir = dst;
    for (const p of parts.slice(0, -1)) {
      dir = path.join(dir, p);
      if (!fs.existsSync(dir)) {
        fs.mkdirSync(dir, { mode: 0o750 });
        fs.chownSync(dir, 0, NGINX_GID);
      }
    }
    const file = path.join(dst, rel);
    const key = rel.endsWith('-privkey.pem');
    const fd = fs.openSync(file, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_NOFOLLOW, key ? 0o600 : 0o640);
    fs.writeSync(fd, content);
    fs.fchownSync(fd, 0, key ? 0 : NGINX_GID);
    fs.closeSync(fd);
  }
}

async function nginxTest() {
  try {
    await execFileP(config.nginxBin, ['-t']);
    return null;
  } catch (e) {
    return String(e.stderr || e.message);
  }
}
async function reload() {
  const [cmd, ...args] = config.nginxReload.split(/\s+/);
  await execFileP(cmd, args);
}

// nginx doit inclure la configuration active (après une mise à jour restée sur l'ancien emplacement, par exemple).
// Renvoie une fonction qui annule le changement.
function pointIncludes(live) {
  const files = [config.nginxConf, path.join(path.dirname(config.nginxConf), 'conf.d', 'rpm-proxy.conf')];
  const before = files.map((f) => (fs.existsSync(f) ? fs.readFileSync(f, 'utf8') : null));
  const want = [
    (t) => t.replace(/include [^;\n]*\/stream\.con\[f\];/, `include ${live}/stream.con[f];`),
    () => `include ${live}/http.con[f];\n`,
  ];
  files.forEach((f, i) => {
    if (before[i] === null) return;
    const after = want[i](before[i]);
    if (after !== before[i]) fs.writeFileSync(f, after);
  });
  return () => files.forEach((f, i) => before[i] !== null && fs.writeFileSync(f, before[i]));
}

async function apply(req) {
  const files = req.files;
  if (!files || typeof files !== 'object' || Array.isArray(files) || !files['http.conf'] || !files['stream.conf']) return { ok: false, error: 'configuration absente' };
  const errs = checkFiles(files, ROOTS);
  if (errs.length) return { ok: false, error: `Configuration refusée par le contrôle de sécurité :\n${errs.slice(0, 20).join('\n')}` };
  const live = config.nginxDir;
  const next = `${live}.next`;
  const prev = `${live}.prev`;
  fs.rmSync(next, { recursive: true, force: true });
  try {
    writeConfig(files, next);
  } catch (e) {
    fs.rmSync(next, { recursive: true, force: true });
    return { ok: false, error: `Configuration refusée : ${e.message}` };
  }
  fs.rmSync(prev, { recursive: true, force: true });
  const had = fs.existsSync(live);
  if (had) fs.renameSync(live, prev);
  fs.renameSync(next, live);
  const undoIncludes = pointIncludes(live);
  const restore = () => {
    fs.rmSync(live, { recursive: true, force: true });
    if (had) fs.renameSync(prev, live);
    undoIncludes();
  };
  const testErr = await nginxTest();
  if (testErr) {
    restore();
    return { ok: false, nginxTest: testErr };
  }
  try {
    await reload();
  } catch (e) {
    restore();
    return { ok: false, reloadError: String(e.stderr || e.message) };
  }
  return { ok: true };
}

async function rollback() {
  const live = config.nginxDir;
  const prev = `${live}.prev`;
  if (!fs.existsSync(prev)) return { ok: false, error: 'aucune configuration précédente' };
  fs.rmSync(live, { recursive: true, force: true });
  fs.renameSync(prev, live);
  try {
    await reload();
  } catch { /* nginx garde sa configuration */ }
  return { ok: true };
}

// Certificats Let's Encrypt lisibles par RPM (dates d'expiration) ; les clés privées restent root seulement
function letsencryptPerms() {
  if (RPM_GID === null) return;
  // Dossier de configuration traversable par le groupe rpm-proxy (certbot peut le créer en 700)
  try {
    const st = fs.lstatSync(config.letsencryptDir);
    if (st.isDirectory() && !(st.mode & 0o001) && !(st.gid === RPM_GID && st.mode & 0o010)) {
      fs.chownSync(config.letsencryptDir, st.uid, RPM_GID);
      fs.chmodSync(config.letsencryptDir, (st.mode & 0o7777) | 0o010);
    }
  } catch { /* absent */ }
  for (const sub of ['live', 'archive']) {
    const base = path.join(config.letsencryptDir, sub);
    if (!fs.existsSync(base)) continue;
    for (const d of [base, ...fs.readdirSync(base).map((x) => path.join(base, x))]) {
      try {
        if (!fs.lstatSync(d).isDirectory()) continue;
        fs.chownSync(d, 0, RPM_GID);
        fs.chmodSync(d, 0o750);
      } catch { /* suivant */ }
    }
  }
}

function runCertbot(args) {
  return new Promise((resolve) => {
    const out = [];
    const child = spawn(config.certbotBin, args, { stdio: ['ignore', 'pipe', 'pipe'] });
    const onData = (b) => out.push(...b.toString().split('\n').filter(Boolean));
    child.stdout.on('data', onData);
    child.stderr.on('data', onData);
    const timer = setTimeout(() => child.kill('SIGTERM'), 15 * 60e3);
    child.on('error', (e) => {
      clearTimeout(timer);
      resolve({ code: 127, output: [`Erreur : ${e.message}`] });
    });
    child.on('close', (code) => {
      clearTimeout(timer);
      resolve({ code, output: out.slice(-400) });
    });
  });
}

async function certbot(req) {
  const args = Array.isArray(req.args) ? req.args.map(String) : [];
  const errs = checkCertbotArgs(args, { letsencryptDir: config.letsencryptDir, acmeWebroot: config.acmeWebroot, dnsCredDir: config.dnsCredDir });
  if (errs.length) return { code: 1, output: [`Demande certbot refusée : ${errs.join(', ')}`] };
  // Identifiants DNS : contenu transmis dans la requête, écrit dans un fichier root temporaire
  // (l'assistant ne lit aucun fichier de RPM)
  let tmp = null;
  const i = args.findIndex((x) => /^--dns-.+-credentials$/.test(x));
  if (i >= 0) {
    if (typeof req.credentials !== 'string' || req.credentials.length > 16384 || req.credentials.includes('\0')) return { code: 1, output: ['Identifiants DNS manquants ou invalides'] };
    tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'rpm-dns-'));
    const copy = path.join(tmp, path.basename(args[i + 1]));
    fs.writeFileSync(copy, req.credentials, { mode: 0o600, flag: 'wx' });
    args[i + 1] = copy;
  }
  // Dossier du défi HTTP : appartient à root (RPM ne peut pas y poser de lien)
  fs.mkdirSync(config.acmeWebroot, { recursive: true, mode: 0o755 });
  try {
    return await runCertbot(args);
  } finally {
    if (tmp) fs.rmSync(tmp, { recursive: true, force: true });
    letsencryptPerms();
  }
}

function updateStage(req) {
  if (typeof req.archive !== 'string' || !req.archive) return { ok: false, error: 'archive absente' };
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'rpm-update-'));
  const file = path.join(tmp, 'archive.tar.gz');
  try {
    fs.writeFileSync(file, Buffer.from(req.archive, 'base64'), { mode: 0o600, flag: 'wx' });
    return { ok: true, info: updater.stage(file, { requireSigned: true }) };
  } catch (e) {
    return { ok: false, error: e.message };
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
}

function cacheRm(req) {
  const name = String(req.name || '');
  if (!/^h\d+-v\d+$/.test(name)) return { ok: false, error: 'nom de cache invalide' };
  fs.rmSync(path.join(`${config.cacheDir}-hosts`, name), { recursive: true, force: true });
  return { ok: true };
}

async function handle(line) {
  let req;
  try {
    req = JSON.parse(line);
  } catch {
    return { ok: false, error: 'requête invalide' };
  }
  try {
    switch (req.action) {
      case 'apply': return await apply(req);
      case 'rollback': return await rollback();
      case 'certbot': return await certbot(req);
      case 'cache-rm': return cacheRm(req);
      case 'le-perms': letsencryptPerms(); return { ok: true };
      // Mise à jour depuis le panel : seules les archives signées par une clé de confiance sont acceptées
      case 'update-stage': return updateStage(req);
      case 'update-apply': {
        if (!updater.stagedInfo(req.id)) return { ok: false, error: 'mise à jour introuvable' };
        updater.launch(['__run', String(req.id), 'panel', String(req.user || '').slice(0, 120)]);
        return { ok: true };
      }
      case 'update-rollback': {
        const b = req.backup ? updater.listBackups().find((x) => x.id === req.backup) : updater.listBackups()[0];
        if (!b) return { ok: false, error: 'aucune sauvegarde disponible' };
        updater.launch(['__rollback', b.id, 'panel', String(req.user || '').slice(0, 120)]);
        return { ok: true, version: b.version };
      }
      case 'update-discard': updater.discard(req.id); return { ok: true };
      default: return { ok: false, error: `action inconnue : ${req.action}` };
    }
  } catch (e) {
    return { ok: false, error: e.message };
  }
}

function serve(input, output, done) {
  let buf = '';
  input.setEncoding('utf8');
  input.on('data', async (chunk) => {
    buf += chunk;
    if (buf.length > 300 * 1024 * 1024) {
      output.end(JSON.stringify({ ok: false, error: 'requête trop longue' }) + '\n');
      return done?.();
    }
    const nl = buf.indexOf('\n');
    if (nl < 0) return;
    input.pause();
    const res = await handle(buf.slice(0, nl));
    output.end(JSON.stringify(res) + '\n');
    done?.();
  });
}

const listenAt = process.argv.indexOf('--listen');
if (listenAt > 0) {
  // Mode serveur (tests, ou système sans activation par socket)
  const sock = process.argv[listenAt + 1];
  fs.rmSync(sock, { force: true });
  const srv = net.createServer((c) => serve(c, c));
  srv.listen(sock, () => {
    const gid = RPM_GID ?? 0;
    fs.chownSync(sock, 0, gid);
    fs.chmodSync(sock, 0o660);
    console.log(`Assistant RPM à l'écoute sur ${sock}`);
  });
} else {
  // Activation par socket systemd (Accept=yes) : la connexion est sur l'entrée et la sortie standard
  serve(process.stdin, process.stdout, () => setTimeout(() => process.exit(0), 50));
}
