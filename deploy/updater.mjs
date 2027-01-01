#!/usr/bin/env node
// Mise à jour de RPM (en root) : vérification de la signature, sauvegarde, installation, contrôle et retour arrière.
//
// Utilisé de deux façons indépendantes :
//   - en ligne de commande : rpm-proxy update <archive.tar.gz> | rpm-proxy rollback | rpm-proxy update-status
//     (ne dépend ni du service RPM ni de l'assistant root) ;
//   - par l'assistant root, pour la mise à jour depuis le panel (archive envoyée par RPM).
//
// Ce fichier n'utilise que des modules intégrés à Node : il est recopié et lancé seul pendant l'installation
// (l'ancien dossier /opt/rpm-proxy est remplacé pendant qu'il tourne).
//
// Signature : l'archive contient rpm-proxy/MANIFEST (empreinte SHA-256 de chaque fichier et cible de chaque
// lien) et rpm-proxy/SIGNATURE (signature Ed25519 du manifeste). Clés de confiance : deploy/update-keys/*.pub
// (livrées avec RPM) et /etc/rpm-proxy/update-keys/*.pub (ajoutées par l'administrateur en root).
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import crypto from 'node:crypto';
import { spawn, spawnSync } from 'node:child_process';
import { fileURLToPath, pathToFileURL } from 'node:url';

const E = process.env;
export const P = {
  app: E.RPM_APP_DIR || '/opt/rpm-proxy',
  data: E.RPM_DATA_DIR || '/var/lib/rpm-proxy',
  env: E.RPM_ENV_FILE || '/etc/rpm-proxy/rpm-proxy.env',
  updates: E.RPM_UPDATES_DIR || '/var/lib/rpm-proxy-updates',
  extraKeys: E.RPM_UPDATE_KEYS_DIR || '/etc/rpm-proxy/update-keys',
  // Tests : commande d'installation, contrôle de santé et redémarrage remplaçables
  install: E.RPM_UPDATE_INSTALL || '',
  health: E.RPM_UPDATE_HEALTH_URL || `http://127.0.0.1:${E.RPM_ADMIN_PORT || 81}/api/auth/status`,
  healthTimeout: Number(E.RPM_UPDATE_HEALTH_TIMEOUT || 90),
};
const MAX_ARCHIVE = 200 * 1024 * 1024; // compressée
const MAX_UNPACKED = 1024 * 1024 * 1024; // décompressée
const KEEP_BACKUPS = 3;
const SELF = fileURLToPath(import.meta.url);

const dir = (...p) => path.join(P.updates, ...p);
const now = () => new Date().toISOString();
const readJson = (f, d) => {
  try {
    return JSON.parse(fs.readFileSync(f, 'utf8'));
  } catch {
    return d;
  }
};
// Fichiers d'état lisibles par RPM (panel), jamais modifiables par lui
function writeJson(f, v) {
  const tmp = `${f}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(v, null, 2), { mode: 0o644 });
  fs.renameSync(tmp, f);
}
function ensureDirs() {
  fs.mkdirSync(P.updates, { recursive: true, mode: 0o755 });
  fs.chmodSync(P.updates, 0o755);
  for (const d of ['staged', 'backups', 'logs']) fs.mkdirSync(dir(d), { recursive: true, mode: 0o700 });
  fs.chmodSync(dir('logs'), 0o755);
}

// ---------------------------------------------------------------------------------------------------------
// Signature
// ---------------------------------------------------------------------------------------------------------
export function keyId(pubPem) {
  const der = crypto.createPublicKey(pubPem).export({ type: 'spki', format: 'der' });
  return crypto.createHash('sha256').update(der).digest('hex').slice(0, 16);
}
export function trustedKeys(appDir = P.app) {
  const out = [];
  for (const d of [path.join(appDir, 'deploy', 'update-keys'), P.extraKeys]) {
    let files = [];
    try {
      files = fs.readdirSync(d).filter((f) => f.endsWith('.pub'));
    } catch {
      continue;
    }
    for (const f of files) {
      try {
        const pem = fs.readFileSync(path.join(d, f), 'utf8');
        const key = crypto.createPublicKey(pem);
        if (key.asymmetricKeyType !== 'ed25519') continue;
        out.push({ id: keyId(pem), name: f.replace(/\.pub$/, ''), key });
      } catch { /* clé illisible : ignorée */ }
    }
  }
  return out;
}

// Liste de tous les fichiers et liens d'un dossier (sans suivre les liens), triée
function walk(root) {
  const out = [];
  const rec = (rel) => {
    const abs = path.join(root, rel);
    for (const name of fs.readdirSync(abs).sort()) {
      const r = rel ? `${rel}/${name}` : name;
      const st = fs.lstatSync(path.join(root, r));
      if (st.isSymbolicLink()) out.push({ type: 'l', path: r, target: fs.readlinkSync(path.join(root, r)) });
      else if (st.isDirectory()) rec(r);
      else if (st.isFile()) out.push({ type: 'f', path: r, mode: st.mode, size: st.size });
      else out.push({ type: '?', path: r });
    }
  };
  rec('');
  return out;
}
const sha256File = (f) => crypto.createHash('sha256').update(fs.readFileSync(f)).digest('hex');
const OWN = new Set(['MANIFEST', 'SIGNATURE']);

// Manifeste : « rpm-proxy <version> », puis une ligne par fichier (f <sha256> <x|-> <chemin>) ou lien (l <cible> -> <chemin>)
export function buildManifest(root) {
  const version = readJson(path.join(root, 'package.json'), {}).version || '?';
  const lines = [`rpm-proxy ${version}`];
  for (const e of walk(root)) {
    if (OWN.has(e.path)) continue;
    if (e.type === 'f') lines.push(`f ${sha256File(path.join(root, e.path))} ${e.mode & 0o111 ? 'x' : '-'} ${e.path}`);
    else if (e.type === 'l') lines.push(`l ${Buffer.from(e.target).toString('base64')} ${e.path}`);
    else throw new Error(`fichier spécial refusé : ${e.path}`);
  }
  return lines.join('\n') + '\n';
}
export function signTree(root, privPem) {
  const manifest = buildManifest(root);
  const key = crypto.createPrivateKey(privPem);
  const pub = crypto.createPublicKey(key).export({ type: 'spki', format: 'pem' });
  const sig = crypto.sign(null, Buffer.from(manifest), key).toString('base64');
  fs.writeFileSync(path.join(root, 'MANIFEST'), manifest);
  fs.writeFileSync(path.join(root, 'SIGNATURE'), `${keyId(pub)} ${sig}\n`);
  return { keyId: keyId(pub), files: manifest.split('\n').length - 2 };
}

// Vérifie un dossier extrait : signature d'une clé de confiance ET contenu identique au manifeste
// (aucun fichier en plus, en moins ou modifié). Renvoie { signed, keyId, keyName, version } ou une erreur.
export function verifyTree(root, keys = trustedKeys()) {
  const mf = path.join(root, 'MANIFEST');
  const sf = path.join(root, 'SIGNATURE');
  if (!fs.existsSync(mf) || !fs.existsSync(sf)) return { signed: false, reason: 'archive non signée (MANIFEST ou SIGNATURE absent)' };
  const manifest = fs.readFileSync(mf, 'utf8');
  const [kid, sig] = fs.readFileSync(sf, 'utf8').trim().split(/\s+/);
  const key = keys.find((k) => k.id === kid);
  if (!key) return { signed: false, reason: `signée par une clé inconnue (${kid || '?'})` };
  if (!crypto.verify(null, Buffer.from(manifest), key.key, Buffer.from(sig || '', 'base64'))) return { signed: false, reason: 'signature invalide' };
  if (manifest !== buildManifestSafe(root)) return { signed: false, reason: 'contenu différent du manifeste signé (fichier modifié, ajouté ou supprimé)' };
  // Liens : uniquement vers l'intérieur de l'archive
  for (const e of walk(root)) {
    if (e.type !== 'l') continue;
    const t = path.resolve(path.dirname(path.join(root, e.path)), e.target);
    if (!(t === root || t.startsWith(root + path.sep))) return { signed: false, reason: `lien vers l'extérieur refusé : ${e.path}` };
  }
  return { signed: true, keyId: key.id, keyName: key.name, version: manifest.split('\n')[0].replace(/^rpm-proxy /, '') };
}
function buildManifestSafe(root) {
  try {
    return buildManifest(root);
  } catch (e) {
    return `invalide : ${e.message}`;
  }
}

// ---------------------------------------------------------------------------------------------------------
// Préparation : extraction contrôlée dans un dossier root, vérification, nouveautés
// ---------------------------------------------------------------------------------------------------------
function currentVersion() {
  return readJson(path.join(P.app, 'package.json'), {}).version || null;
}
// Numéro de version : X.Y.Z, suivi éventuellement d'une lettre pour une petite mise à jour (0.7.11b)
export const VERSION_RE = /^\d+\.\d+\.\d+[a-z]?$/;
// Ordre : 0.7.11 < 0.7.11a < 0.7.11b < 0.7.12
export function cmpVersion(a, b) {
  const parse = (v) => String(v).split(/[.-]/).map((x) => {
    const m = /^(\d*)([a-z]*)/i.exec(x);
    return [parseInt(m[1], 10) || 0, m[2].toLowerCase()];
  });
  const pa = parse(a);
  const pb = parse(b);
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
    const [na, sa] = pa[i] || [0, ''];
    const [nb, sb] = pb[i] || [0, ''];
    if (na !== nb) return na - nb;
    if (sa !== sb) return sa.length !== sb.length ? sa.length - sb.length : (sa < sb ? -1 : 1);
  }
  return 0;
}
// Sections du CHANGELOG plus récentes que la version installée
function changelogSince(text, from) {
  const out = [];
  let cur = null;
  for (const line of String(text || '').split('\n')) {
    const m = /^##\s+\[?(\d+\.\d+\.\d+[a-z]?)\]?(.*)$/.exec(line);
    if (m) {
      cur = from && cmpVersion(m[1], from) <= 0 ? null : { version: m[1], title: m[2].replace(/^\s*[—–-]\s*/, '').trim(), lines: [] };
      if (cur) out.push(cur);
    } else if (cur && line.trim()) cur.lines.push(line.replace(/^\s*[-*]\s+/, '').trim());
  }
  return out.slice(0, 20);
}

export function stage(archivePath, { requireSigned = true } = {}) {
  ensureDirs();
  const st = fs.statSync(archivePath);
  if (!st.isFile() || st.size > MAX_ARCHIVE) throw new Error('archive invalide ou trop grosse (200 Mo au plus)');
  // Taille décompressée et noms des entrées contrôlés avant extraction
  const list = spawnSync('tar', ['-tzvf', archivePath], { encoding: 'utf8', maxBuffer: 256 * 1024 * 1024 });
  if (list.status !== 0) throw new Error('archive illisible (tar.gz attendu)');
  let total = 0;
  for (const line of list.stdout.split('\n').filter(Boolean)) {
    const parts = line.trim().split(/\s+/);
    total += Number(parts[2]) || 0;
    const name = parts.slice(5).join(' ').split(' -> ')[0];
    if (!/^[bcp]/.test(parts[0]) && (name.startsWith('/') || name.split('/').includes('..') || !/^rpm-proxy(\/|$)/.test(name))) {
      throw new Error(`archive refusée : chemin inattendu ${name.slice(0, 80)}`);
    }
    if (/^[bcp]/.test(parts[0])) throw new Error('archive refusée : fichier spécial');
  }
  if (total > MAX_UNPACKED) throw new Error('archive refusée : trop volumineuse une fois décompressée');
  const id = `${Date.now().toString(36)}${crypto.randomBytes(4).toString('hex')}`;
  const dst = dir('staged', id);
  fs.mkdirSync(dst, { mode: 0o700 });
  const x = spawnSync('tar', ['-xzf', archivePath, '-C', dst, '--no-same-owner', '--no-same-permissions', '--no-overwrite-dir'], { encoding: 'utf8' });
  if (x.status !== 0) {
    fs.rmSync(dst, { recursive: true, force: true });
    throw new Error(`extraction impossible : ${(x.stderr || '').trim().slice(0, 200)}`);
  }
  const root = path.join(dst, 'rpm-proxy');
  if (!fs.existsSync(path.join(root, 'deploy', 'install.sh')) || !fs.existsSync(path.join(root, 'package.json'))) {
    fs.rmSync(dst, { recursive: true, force: true });
    throw new Error('ce n\'est pas une archive de RPM (rpm-proxy/deploy/install.sh absent)');
  }
  const v = verifyTree(root);
  if (requireSigned && !v.signed) {
    fs.rmSync(dst, { recursive: true, force: true });
    throw new Error(`mise à jour refusée : ${v.reason}`);
  }
  const pkg = readJson(path.join(root, 'package.json'), {});
  const current = currentVersion();
  let changelog = '';
  try {
    changelog = fs.readFileSync(path.join(root, 'CHANGELOG.md'), 'utf8');
  } catch { /* pas de journal des nouveautés */ }
  const info = {
    id,
    version: pkg.version || '?',
    current,
    direction: current ? Math.sign(cmpVersion(pkg.version || '0', current)) : 1,
    signed: v.signed,
    keyId: v.keyId || null,
    keyName: v.keyName || null,
    reason: v.reason || null,
    changes: changelogSince(changelog, current),
    stagedAt: now(),
  };
  writeJson(path.join(dst, 'info.json'), info);
  // Copie lisible par le panel (le dossier préparé reste réservé à root)
  writeJson(dir('pending.json'), info);
  // Une seule mise à jour en attente : les précédentes sont supprimées
  for (const old of fs.readdirSync(dir('staged'))) if (old !== id) fs.rmSync(dir('staged', old), { recursive: true, force: true });
  return info;
}
export function stagedInfo(id) {
  if (!/^[a-z0-9]{8,40}$/.test(String(id))) return null;
  return readJson(dir('staged', id, 'info.json'), null);
}
export function discard(id) {
  if (!/^[a-z0-9]{8,40}$/.test(String(id))) return;
  fs.rmSync(dir('staged', id), { recursive: true, force: true });
  if (readJson(dir('pending.json'), {}).id === id) fs.rmSync(dir('pending.json'), { force: true });
}
// Mise à jour préparée en attente de confirmation (null si aucune)
export function pending() {
  return readJson(dir('pending.json'), null);
}

// ---------------------------------------------------------------------------------------------------------
// État, historique, sauvegardes
// ---------------------------------------------------------------------------------------------------------
export function status() {
  const st = readJson(dir('status.json'), { state: 'idle' });
  return {
    ...st,
    current: currentVersion(),
    history: readJson(dir('history.json'), []).slice(0, 30),
    backups: listBackups(),
  };
}
function setStatus(s) {
  ensureDirs();
  writeJson(dir('status.json'), { ...s, updatedAt: now() });
}
function addHistory(h) {
  const list = readJson(dir('history.json'), []);
  list.unshift({ ...h, at: now() });
  writeJson(dir('history.json'), list.slice(0, 100));
}
export function listBackups() {
  let names = [];
  try {
    names = fs.readdirSync(dir('backups'));
  } catch {
    return [];
  }
  return names
    .map((n) => readJson(dir('backups', n, 'backup.json'), null))
    .filter(Boolean)
    .sort((a, b) => (a.at < b.at ? 1 : -1));
}
function backup(reason) {
  const version = currentVersion() || 'inconnue';
  const id = `${new Date().toISOString().replace(/[:.]/g, '-')}-${version}`;
  const b = dir('backups', id);
  fs.mkdirSync(b, { recursive: true, mode: 0o700 });
  // Code (copie complète, liens conservés) puis données et configuration
  const cp = spawnSync('cp', ['-a', P.app, path.join(b, 'app')], { encoding: 'utf8' });
  if (cp.status !== 0) throw new Error(`sauvegarde du code impossible : ${cp.stderr}`);
  const parts = [P.data, path.dirname(P.env)].filter((p) => fs.existsSync(p));
  const t = spawnSync('tar', ['-czf', path.join(b, 'data.tar.gz'), '--absolute-names', '--exclude', path.join(P.data, 'backups'), ...parts], { encoding: 'utf8' });
  if (t.status !== 0) throw new Error(`sauvegarde des données impossible : ${t.stderr.slice(0, 200)}`);
  const meta = { id, version, at: now(), reason };
  writeJson(path.join(b, 'backup.json'), meta);
  // Les plus anciennes sont supprimées
  for (const old of listBackups().slice(KEEP_BACKUPS)) fs.rmSync(dir('backups', old.id), { recursive: true, force: true });
  return meta;
}

// Sauvegarde complète demandée par une autre commande root (deploy/renumber.mjs)
export function backupNow(reason) {
  ensureDirs();
  return backup(reason);
}

// ---------------------------------------------------------------------------------------------------------
// Installation, contrôle, retour arrière (exécuté par un processus détaché : RPM et l'assistant redémarrent)
// ---------------------------------------------------------------------------------------------------------
function logTo(file) {
  const fd = fs.openSync(file, 'a', 0o644);
  return (msg) => fs.writeSync(fd, `[${new Date().toLocaleTimeString('fr-BE')}] ${msg}\n`);
}
function runInstall(srcRoot, log, logFile) {
  return new Promise((resolve) => {
    const cmd = P.install ? ['bash', '-c', P.install, 'install', srcRoot] : ['bash', path.join(srcRoot, 'deploy', 'install.sh')];
    log(`$ ${cmd.join(' ')}`);
    const out = fs.openSync(logFile, 'a');
    const child = spawn(cmd[0], cmd.slice(1), { cwd: srcRoot, stdio: ['ignore', out, out], env: { ...process.env, RPM_UPDATE: '1' } });
    child.on('close', (code) => resolve(code));
    child.on('error', () => resolve(127));
  });
}
async function healthy(expected, log) {
  const deadline = Date.now() + P.healthTimeout * 1000;
  let last = '';
  while (Date.now() < deadline) {
    try {
      const r = await fetch(P.health, { signal: AbortSignal.timeout(3000) });
      if (r.ok) {
        const v = currentVersion();
        if (!expected || v === expected) {
          const t = P.install ? { status: 0 } : spawnSync('nginx', ['-t'], { encoding: 'utf8' });
          if (t.status === 0) return true;
          last = 'nginx -t refuse la configuration';
        } else last = `version installée ${v}, attendue ${expected}`;
      } else last = `panel : HTTP ${r.status}`;
    } catch (e) {
      last = `panel injoignable (${e.cause?.code || e.message})`;
    }
    await new Promise((r) => setTimeout(r, 2000));
  }
  log(`contrôle échoué : ${last}`);
  return false;
}
async function restore(b, log, logFile) {
  log(`retour à la version ${b.version} (sauvegarde ${b.id})`);
  if (!P.install) spawnSync('systemctl', ['stop', 'rpm-proxy']);
  // Renumérotation (deploy/renumber.mjs) interrompue : terminée avant de remplacer les données
  let renum = null;
  const renumDirs = { dataDir: P.data, logDir: E.RPM_LOG_DIR || '/var/log/nginx/rpm', updates: P.updates };
  try {
    const mod = path.join(P.app, 'deploy', 'renumber.mjs');
    if (fs.existsSync(mod)) {
      renum = await import(pathToFileURL(mod).href);
      const m = renum.recover(renumDirs);
      if (m) log(m);
      renum.beforeRestore(renumDirs);
    }
  } catch (e) {
    log(`renumérotation interrompue non terminée : ${e.message}`);
  }
  const t = spawnSync('tar', ['-xzf', dir('backups', b.id, 'data.tar.gz'), '--absolute-names', '-C', '/'], { encoding: 'utf8' });
  if (t.status !== 0) log(`restauration des données : ${t.stderr.slice(0, 200)}`);
  // Sauvegarde d'avant « rpm-proxy renumber » : les journaux retrouvent aussi leurs anciens numéros
  try {
    if (t.status === 0 && renum) for (const m of renum.undoAfterRestore(renumDirs)) log(m);
  } catch (e) {
    log(`numéros des journaux non rétablis : ${e.message}`);
  }
  // L'installation de la sauvegarde remet aussi les services et l'assistant de cette version
  const code = await runInstall(dir('backups', b.id, 'app'), log, logFile);
  return code === 0 && (await healthy(b.version, log));
}

export async function run(id, { source = 'panel', user = null } = {}) {
  ensureDirs();
  const info = stagedInfo(id);
  if (!info) throw new Error('mise à jour introuvable (déjà installée ou annulée)');
  const root = dir('staged', id, 'rpm-proxy');
  const logFile = dir('logs', `${info.stagedAt.replace(/[:.]/g, '-')}-${info.version}.log`);
  const log = logTo(logFile);
  const base = { from: info.current, to: info.version, source, user, log: path.basename(logFile) };
  fs.rmSync(dir('pending.json'), { force: true });
  setStatus({ state: 'running', step: 'sauvegarde', ...base });
  log(`mise à jour ${info.current} → ${info.version} (${source}${user ? `, ${user}` : ''})`);
  // Le contenu est revérifié juste avant l'installation (rien ne doit avoir changé depuis la préparation)
  const v = verifyTree(root);
  if (info.signed && !v.signed) {
    log(`refusée : ${v.reason}`);
    setStatus({ state: 'failed', step: 'vérification', error: v.reason, ...base });
    addHistory({ ...base, result: 'refusée', error: v.reason });
    return false;
  }
  let b;
  try {
    b = backup(`avant ${info.version}`);
    log(`sauvegarde ${b.id}`);
  } catch (e) {
    log(e.message);
    setStatus({ state: 'failed', step: 'sauvegarde', error: e.message, ...base });
    addHistory({ ...base, result: 'échec', error: e.message });
    return false;
  }
  setStatus({ state: 'running', step: 'installation', backup: b.id, ...base });
  const code = await runInstall(root, log, logFile);
  setStatus({ state: 'running', step: 'contrôle', backup: b.id, ...base });
  const ok = code === 0 && (await healthy(info.version, log));
  if (ok) {
    log('mise à jour réussie');
    setStatus({ state: 'done', step: 'terminé', backup: b.id, ...base });
    addHistory({ ...base, result: 'réussie', backup: b.id });
    discard(id);
    return true;
  }
  const why = code !== 0 ? `l'installation a échoué (code ${code})` : 'RPM ne répond pas correctement après l\'installation';
  setStatus({ state: 'running', step: 'retour arrière', backup: b.id, error: why, ...base });
  const back = await restore(b, log, logFile);
  log(back ? `retour arrière réussi : version ${b.version} rétablie` : 'RETOUR ARRIÈRE ÉCHOUÉ : voir ce journal');
  setStatus({ state: back ? 'rolledback' : 'failed', step: back ? 'retour arrière' : 'échec', backup: b.id, error: why, ...base });
  addHistory({ ...base, result: back ? 'annulée (retour arrière)' : 'échec', error: why, backup: b.id });
  return false;
}

export async function rollback(backupId, { source = 'panel', user = null } = {}) {
  ensureDirs();
  const list = listBackups();
  const b = backupId ? list.find((x) => x.id === backupId) : list[0];
  if (!b) throw new Error('aucune sauvegarde disponible');
  const logFile = dir('logs', `${now().replace(/[:.]/g, '-')}-retour-${b.version}.log`);
  const log = logTo(logFile);
  const base = { from: currentVersion(), to: b.version, source, user, log: path.basename(logFile), rollback: true };
  setStatus({ state: 'running', step: 'retour arrière', ...base });
  const ok = await restore(b, log, logFile);
  setStatus({ state: ok ? 'done' : 'failed', step: ok ? 'terminé' : 'échec', ...base, error: ok ? null : 'retour arrière échoué : voir le journal' });
  addHistory({ ...base, result: ok ? 'retour arrière réussi' : 'échec du retour arrière' });
  return ok;
}

// Lance run/rollback dans un processus séparé qui survit au redémarrage de RPM et de l'assistant
export function launch(args) {
  ensureDirs();
  const runner = dir('runner.mjs');
  fs.copyFileSync(SELF, runner);
  fs.chmodSync(runner, 0o700);
  const st = readJson(dir('status.json'), {});
  if (st.state === 'running' && Date.parse(st.updatedAt) > Date.now() - 15 * 60e3) throw new Error('une mise à jour est déjà en cours');
  setStatus({ state: 'running', step: 'démarrage', to: args[0] === '__run' ? stagedInfo(args[1])?.version || null : null, rollback: args[0] === '__rollback' });
  const hasSystemd = !P.install && spawnSync('systemctl', ['is-system-running'], { encoding: 'utf8' }).status !== null && fs.existsSync('/run/systemd/system');
  if (hasSystemd) {
    // Unité systemd séparée : elle survit à l'arrêt de RPM et de l'assistant pendant l'installation
    const r = spawnSync('systemd-run', ['--unit', `rpm-proxy-update-${Date.now()}`, '--collect', '--quiet', `--property=EnvironmentFile=-${P.env}`, process.execPath, runner, ...args], { encoding: 'utf8' });
    if (r.status === 0) return;
  }
  const child = spawn(process.execPath, [runner, ...args], { detached: true, stdio: 'ignore', env: process.env });
  child.unref();
}

// ---------------------------------------------------------------------------------------------------------
// Ligne de commande
// ---------------------------------------------------------------------------------------------------------
async function ask(q) {
  process.stdout.write(q);
  return new Promise((res) => {
    process.stdin.once('data', (d) => res(String(d).trim().toLowerCase()));
  });
}
function printInfo(i) {
  console.log(`Version installée : ${i.current || 'inconnue'}`);
  console.log(`Nouvelle version  : ${i.version}${i.direction < 0 ? '  (PLUS ANCIENNE que la version installée)' : i.direction === 0 ? '  (même version)' : ''}`);
  console.log(i.signed ? `Signature         : valide (clé ${i.keyName} ${i.keyId})` : `Signature         : AUCUNE — ${i.reason}`);
  for (const c of i.changes) {
    console.log(`\n  ${c.version}${c.title ? ` — ${c.title}` : ''}`);
    for (const l of c.lines.slice(0, 12)) console.log(`   • ${l}`);
  }
  console.log('');
}
async function cli(argv) {
  const [cmd, ...rest] = argv;
  const flags = new Set(rest.filter((a) => a.startsWith('--')));
  const args = rest.filter((a) => !a.startsWith('--'));
  if (process.getuid?.() !== 0 && !E.RPM_UPDATE_TEST) {
    console.error('Lancez cette commande en root.');
    return 1;
  }
  switch (cmd) {
    case 'update': {
      if (!args[0]) {
        console.error('Usage : rpm-proxy update <rpm-proxy-X.Y.Z.tar.gz> [--oui] [--non-signee]');
        return 1;
      }
      let info;
      try {
        info = stage(path.resolve(args[0]), { requireSigned: !flags.has('--non-signee') });
      } catch (e) {
        console.error(`Erreur : ${e.message}`);
        if (/non signée|clé inconnue/.test(e.message)) console.error('Pour installer quand même une archive dont vous êtes sûr : ajoutez --non-signee');
        return 1;
      }
      printInfo(info);
      if (!flags.has('--oui')) {
        const a = await ask(info.signed ? 'Installer cette version ? [o/N] ' : 'Archive NON SIGNÉE : installer quand même ? Tapez « oui » : ');
        if (info.signed ? !['o', 'oui', 'y', 'yes'].includes(a) : a !== 'oui') {
          discard(info.id);
          console.log('Annulé.');
          return 1;
        }
      }
      console.log('Sauvegarde, installation et contrôle en cours (journal : ' + P.updates + '/logs/)…');
      const ok = await run(info.id, { source: 'commande', user: E.SUDO_USER || 'root' });
      const st = status();
      console.log(ok ? `Mise à jour réussie : RPM ${st.current}.` : `Mise à jour non appliquée (${st.error}). État : ${st.state === 'rolledback' ? `version ${st.current} rétablie` : 'voir le journal'} — ${P.updates}/logs/${st.log}`);
      return ok ? 0 : 1;
    }
    case 'rollback': {
      const list = listBackups();
      if (!list.length) {
        console.error('Aucune sauvegarde disponible.');
        return 1;
      }
      const b = args[0] ? list.find((x) => x.id === args[0] || x.version === args[0]) : list[0];
      if (!b) {
        console.error(`Sauvegarde introuvable. Disponibles : ${list.map((x) => `${x.version} (${x.id})`).join(', ')}`);
        return 1;
      }
      if (!flags.has('--oui')) {
        const a = await ask(`Revenir à la version ${b.version} (sauvegarde du ${b.at}) ? Les données reviennent à cet instant. [o/N] `);
        if (!['o', 'oui', 'y', 'yes'].includes(a)) return 1;
      }
      const ok = await rollback(b.id, { source: 'commande', user: E.SUDO_USER || 'root' });
      console.log(ok ? `Version ${b.version} rétablie.` : 'Retour arrière échoué : voir le journal dans ' + P.updates + '/logs/');
      return ok ? 0 : 1;
    }
    case 'update-status': {
      const s = status();
      console.log(`Version installée : ${s.current}`);
      console.log(`Dernière opération : ${s.state}${s.step ? ` (${s.step})` : ''}${s.error ? ` — ${s.error}` : ''}`);
      console.log('Sauvegardes :', s.backups.map((b) => `${b.version} (${b.at})`).join(', ') || 'aucune');
      for (const h of s.history.slice(0, 10)) console.log(`  ${h.at}  ${h.from} → ${h.to}  ${h.result}  [${h.source}]`);
      return 0;
    }
    case 'trust-key': {
      if (!args[0]) {
        console.error('Usage : rpm-proxy trust-key <cle.pub>');
        return 1;
      }
      const pem = fs.readFileSync(args[0], 'utf8');
      const id = keyId(pem);
      fs.mkdirSync(P.extraKeys, { recursive: true, mode: 0o755 });
      fs.writeFileSync(path.join(P.extraKeys, `${path.basename(args[0], '.pub')}.pub`), pem, { mode: 0o644 });
      console.log(`Clé ${id} ajoutée aux clés de confiance.`);
      return 0;
    }
    // Interne : processus détaché lancé par launch()
    case '__run': {
      const ok = await run(args[0], { source: args[1] || 'panel', user: args[2] || null });
      return ok ? 0 : 1;
    }
    case '__rollback': {
      const ok = await rollback(args[0] || null, { source: args[1] || 'panel', user: args[2] || null });
      return ok ? 0 : 1;
    }
    case 'sign': {
      // Pour publier une version : node deploy/updater.mjs sign <dossier rpm-proxy> <cle-privee.pem>
      const r = signTree(path.resolve(args[0]), fs.readFileSync(args[1], 'utf8'));
      console.log(`Signé avec la clé ${r.keyId} (${r.files} fichiers).`);
      return 0;
    }
    default:
      console.error('Commandes : update <archive> [--oui] [--non-signee] | rollback [version] [--oui] | update-status | trust-key <cle.pub>');
      return 1;
  }
}

if (process.argv[1] && path.resolve(process.argv[1]) === SELF) {
  cli(process.argv.slice(2)).then((c) => process.exit(c), (e) => {
    console.error(`Erreur : ${e.message}`);
    process.exit(1);
  });
}
