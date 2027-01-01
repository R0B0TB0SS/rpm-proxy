#!/usr/bin/env node
// Renumérotation des éléments (en root) : rpm-proxy renumber [--apercu] [--oui]
//
// Avant la 1.0.3, tous les éléments et les blocages CrowdSec partageaient un seul compteur : un nouvel hôte pouvait
// porter le n° 929. Cette commande donne à chaque type d'élément ses propres numéros (1, 2, 3…), dans l'ordre de
// création, et corrige tout ce qui dépend d'un numéro : liens entre éléments, journaux, cache.
//
// Le service est arrêté pendant l'opération ; nginx continue de servir les sites. Une sauvegarde complète est faite
// avant (« rpm-proxy rollback » y revient). Si nginx refuse la configuration, tout est remis comme avant ; après une
// coupure, l'opération est terminée au démarrage suivant de RPM.
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

export const TYPES = [
  ['proxyHosts', 'Hôte proxy'], ['redirectionHosts', 'Redirection'], ['deadHosts', 'Hôte 404'], ['streams', 'Stream'],
  ['certificates', 'Certificat'], ['accessLists', "Liste d'accès"], ['users', 'Utilisateur'],
];
const LOG_KINDS = { 'proxy-host': 'proxyHosts', 'redirection-host': 'redirectionHosts', 'dead-host': 'deadHosts' };
// Éléments supprimés dont il reste des traces (journaux) : numéro repoussé très loin, jamais celui d'un élément actuel
export const FAR = 1e6;

const nameOf = (key, x) => x.domains?.[0] || x.niceName || x.name || x.email || (x.incomingPort ? `port ${x.incomingPort}` : '');

// Ancien numéro → nouveau numéro, par type, dans l'ordre de création
export function plan(data) {
  const maps = {};
  const changes = [];
  for (const [key, label] of TYPES) {
    const list = [...(data[key] || [])];
    const seen = new Set();
    for (const x of list) {
      if (!Number.isSafeInteger(x.id) || x.id < 1 || x.id >= 1e9 || seen.has(x.id)) throw new Error(`numéro invalide ou en double : ${label} #${x.id}`);
      seen.add(x.id);
    }
    maps[key] = {};
    list.sort((a, b) => a.id - b.id).forEach((x, i) => {
      maps[key][x.id] = i + 1;
      if (x.id !== i + 1) changes.push({ key, label, from: x.id, to: i + 1, name: nameOf(key, x) });
    });
  }
  return { maps, changes };
}

// Données renumérotées (copie). Une référence vers un élément disparu reste une référence vers rien.
export function remap(data, maps) {
  const d = structuredClone(data);
  const ref = (x, field, key) => {
    if (x[field]) x[field] = maps[key][x[field]] ?? Number(x[field]) + FAR;
  };
  // Les fichiers d'un certificat portent l'ancien numéro (nom chez certbot, dossier d'un certificat importé) : ce nom
  // est figé, rien n'est déplacé
  for (const c of d.certificates || []) {
    if (c.provider === 'letsencrypt') c.certName ||= `rpm-${c.id}`;
    else c.certDir ||= `custom-${c.id}`;
  }
  // Rappels d'expiration déjà envoyés, notés par numéro de certificat
  for (const k of Object.keys(d.notifyOnce || {})) if (k.startsWith('cert-')) delete d.notifyOnce[k];
  // Nouveaux dossiers de cache : aucun reste de l'ancienne numérotation n'est relu
  const cacheVersion = Math.max(0, ...(d.proxyHosts || []).map((h) => h.cacheVersion || 1)) + 1;
  for (const h of d.proxyHosts || []) h.cacheVersion = cacheVersion;
  for (const [key] of TYPES) {
    for (const x of d[key] || []) {
      x.id = maps[key][x.id];
      ref(x, 'ownerId', 'users');
      ref(x, 'certificateId', 'certificates');
      ref(x, 'accessListId', 'accessLists');
    }
  }
  for (const l of d.accessLinks || []) ref(l, 'hostId', 'proxyHosts');
  for (const l of d.surgeLimits || []) ref(l, 'hostId', 'proxyHosts');
  for (const s of d.sessions || []) ref(s, 'userId', 'users');
  for (const t of d.apiTokens || []) ref(t, 'userId', 'users');
  d.nextIds = Object.fromEntries(TYPES.map(([key]) => [key, (d[key] || []).length + 1]));
  d.numbering = (Number(data.numbering) || 0) + 1;
  return d;
}

const ls = (dir) => {
  try {
    return fs.readdirSync(dir);
  } catch (e) {
    if (e.code === 'ENOENT') return [];
    throw e;
  }
};

// ------------------------------------------------ Données ------------------------------------------------
// Elles appartiennent à « rpm-proxy » : root les lit et les écrit par un programme lancé sous cette identité (celle du
// dossier, dont le parent est à root), pour qu'un lien posé là ne puisse jamais faire lire ou écrire root ailleurs.
// (process.seteuid ne convient pas : Node 20 le refuse quand io_uring peut être actif, CVE-2024-22017.)
// Écriture : si la commande est tuée pendant l'envoi, ce programme reçoit une fin de fichier normale. Il ne remplace donc
// db.json que si l'empreinte de ce qu'il a reçu est celle annoncée.
export const DB_IO = `
const fs = require('node:fs');
const [file, tmp, sum] = process.argv.slice(1);
try {
  if (tmp) {
    const data = fs.readFileSync(0);
    if (require('node:crypto').createHash('sha256').update(data).digest('hex') !== sum) throw new Error('écriture interrompue, db.json inchangé');
    const fd = fs.openSync(tmp, 'wx', 0o600);
    fs.writeFileSync(fd, data);
    fs.fsyncSync(fd);
    fs.closeSync(fd);
    fs.renameSync(tmp, file);
  } else {
    if (!fs.lstatSync(file).isFile()) throw new Error("db.json n'est pas un fichier ordinaire");
    const data = fs.readFileSync(file);
    for (let o = 0; o < data.length;) o += fs.writeSync(1, data, o);
  }
} catch (e) {
  fs.writeSync(2, e.message);
  process.exit(1);
}`;
function dbIo(dataDir, text) {
  const st = fs.lstatSync(dataDir);
  const file = path.join(path.resolve(dataDir), 'db.json');
  const args = ['-e', DB_IO, '--', file];
  if (text !== undefined) args.push(`${file}.${crypto.randomBytes(6).toString('hex')}.tmp`, sha(text));
  const as = process.geteuid?.() === 0 && st.uid !== 0 ? { uid: st.uid, gid: st.gid } : {};
  const r = spawnSync(process.execPath, args, { ...as, cwd: path.parse(file).root, input: text ?? '', encoding: 'utf8', maxBuffer: 1 << 30 });
  if (r.status !== 0) throw new Error(`données de RPM : ${(r.stderr || r.error?.message || `arrêt ${r.signal || r.status}`).trim().slice(-400)}`);
  return r.stdout;
}
const readDb = (dataDir) => dbIo(dataDir);
const writeDb = (dataDir, text) => dbIo(dataDir, text);
const writeRoot = (file, value) => {
  const tmp = `${file}.tmp`;
  fs.writeFileSync(tmp, typeof value === 'string' ? value : JSON.stringify(value), { mode: 0o600 });
  fs.renameSync(tmp, file);
};
const sha = (text) => crypto.createHash('sha256').update(text).digest('hex');
const numberingOf = (text) => Number(JSON.parse(text).numbering) || 0;

// ------------------------------------------------ Journaux ------------------------------------------------
const LOG_RE = /^(proxy-host|redirection-host|dead-host)-(\d{1,15})(_(?:access|error)\.log.*)$/;
const TMP = '.rpm-renum-';

// Plan complet des journaux. Les numéros présents sur le disque mais absents du plan (éléments supprimés) sont
// repoussés au-delà de FAR.
function logMap(dir, byKind) {
  const all = {};
  for (const name of ls(dir)) {
    const m = LOG_RE.exec(name);
    if (m) (all[m[1]] ??= { map: { ...(byKind[m[1]] || {}) }, lost: new Set() }).lost.add(Number(m[2]));
  }
  const out = {};
  for (const [kind, { map, lost }] of Object.entries(all)) {
    const used = new Set(Object.values(map));
    const ids = [...lost].filter((id) => map[id] === undefined);
    const put = (id, to) => {
      map[id] = to;
      used.add(to);
    };
    for (const id of ids) if (id >= FAR && !used.has(id)) put(id, id);
    for (const id of ids.filter((x) => map[x] === undefined)) {
      let to = id + FAR;
      while (used.has(to)) to += FAR;
      put(id, to);
    }
    out[kind] = map;
  }
  return out;
}

// Renommage. nginx tourne pendant ce temps et peut avoir recréé un journal (rotation, rechargement, redémarrage de la
// machine après une coupure) : son contenu est alors ajouté à la suite, jamais perdu ni bloquant (deux .gz mis bout à
// bout forment un .gz valide).
function moveLog(from, to) {
  if (!fs.existsSync(to)) return fs.renameSync(from, to);
  const a = fs.openSync(from, 'r');
  const b = fs.openSync(to, 'a');
  try {
    const buf = Buffer.alloc(1 << 20);
    for (let n = fs.readSync(a, buf); n > 0; n = fs.readSync(a, buf)) for (let o = 0; o < n;) o += fs.writeSync(b, buf, o, n - o);
  } finally {
    fs.closeSync(a);
    fs.closeSync(b);
  }
  return fs.rmSync(from);
}
// Deux temps, car un nouveau numéro peut être l'ancien d'un autre élément : 1) ancien nom → nom provisoire, qui porte
// le nouveau numéro ; 2) nom provisoire → nouveau nom. Le dossier est relu à chaque fois : reprendre après une coupure
// revient à continuer.
function moveLogs(dir, job, save) {
  let count = 0;
  if (job.phase !== 2) {
    for (const name of ls(dir)) {
      const m = LOG_RE.exec(name);
      const to = m && job.logs[m[1]]?.[m[2]];
      if (!to || to === Number(m[2])) continue;
      moveLog(path.join(dir, name), path.join(dir, `${TMP}${m[1]}-${to}${m[3]}`));
      count++;
    }
    job.phase = 2;
    save();
  }
  for (const name of ls(dir)) if (name.startsWith(TMP) && LOG_RE.test(name.slice(TMP.length))) moveLog(path.join(dir, name), path.join(dir, name.slice(TMP.length)));
  return count;
}

// ------------------------------------------------ Opération ------------------------------------------------
// pending.json (dossier root) décrit l'opération en cours :
//   forward : données puis journaux vers les nouveaux numéros. db.json est le point de bascule : tant qu'il n'est pas
//             écrit, il n'y a rien à défaire ; une fois écrit, on termine les journaux et on ne revient jamais sur les
//             données, qui peuvent avoir changé depuis.
//   restore : « rpm-proxy rollback » remplace les données ; les journaux suivent.
//   undo    : retour aux anciens numéros (nginx a refusé la configuration, ou « rpm-proxy rollback »).
const files = (updates) => {
  const work = path.join(updates, 'renumber');
  return { work, pending: path.join(work, 'pending.json'), before: path.join(work, 'before.json'), done: (n) => path.join(work, `${n}.json`) };
};
const inverse = (logs) => Object.fromEntries(Object.entries(logs).map(([kind, m]) => [kind, Object.fromEntries(Object.entries(m).map(([a, b]) => [b, Number(a)]))]));

export const isPending = ({ updates }) => fs.existsSync(files(updates).pending);

// Termine une opération interrompue. Appelé au démarrage de RPM (en root, avant le service), par « renumber » et par
// « rollback ». Rend une phrase, ou null s'il n'y avait rien à faire.
export function recover({ dataDir, logDir, updates }) {
  const F = files(updates);
  if (!fs.existsSync(F.pending)) return null;
  const job = JSON.parse(fs.readFileSync(F.pending, 'utf8'));
  const save = () => writeRoot(F.pending, job);
  const finish = (msg) => {
    fs.rmSync(F.pending);
    fs.rmSync(F.before, { force: true });
    return msg;
  };
  if (job.kind === 'restore') {
    undoAfterRestore({ dataDir, logDir, updates });
    return 'Retour à une sauvegarde interrompu : journaux vérifiés.';
  }
  if (job.kind === 'forward') {
    if (numberingOf(readDb(dataDir)) < job.n) {
      fs.rmSync(F.done(job.n), { force: true });
      return finish('Renumérotation interrompue avant tout changement : rien à reprendre.');
    }
    moveLogs(logDir, job, save);
    return finish('Renumérotation interrompue : terminée.');
  }
  if (job.restore && fs.existsSync(F.before)) {
    const now = readDb(dataDir);
    if (numberingOf(now) === job.n) {
      // Données modifiées depuis : copie de ce qui va être remplacé, rien n'est jamais perdu
      if (sha(now) !== job.sha) writeRoot(path.join(F.work, `remplace-${Date.now()}.db.json`), now);
      writeDb(dataDir, fs.readFileSync(F.before, 'utf8'));
    }
  }
  moveLogs(logDir, job, save);
  fs.rmSync(F.done(job.n), { force: true });
  return finish('Retour aux anciens numéros : terminé.');
}

// Juste avant que « rpm-proxy rollback » remplace les données : une coupure entre les données et les journaux se reprend
export function beforeRestore({ updates }) {
  const F = files(updates);
  if (ls(F.work).some((f) => /^\d+\.json$/.test(f))) writeRoot(F.pending, { kind: 'restore' });
}

// Après « rpm-proxy rollback » vers une sauvegarde antérieure : les données ont retrouvé leurs anciens numéros, les
// journaux (hors sauvegarde) doivent les retrouver aussi.
export function undoAfterRestore(dirs) {
  const F = files(dirs.updates);
  const done = ls(F.work).map((f) => Number(/^(\d+)\.json$/.exec(f)?.[1])).filter(Boolean).sort((a, b) => b - a);
  if (!done.length) return [];
  const current = numberingOf(readDb(dirs.dataDir));
  const out = [];
  for (const n of done.filter((x) => x > current)) {
    const logs = logMap(dirs.logDir, inverse(JSON.parse(fs.readFileSync(F.done(n), 'utf8')).logs));
    writeRoot(F.pending, { kind: 'undo', n, phase: 1, logs });
    recover(dirs);
    out.push('journaux : anciens numéros rétablis');
  }
  fs.rmSync(F.pending, { force: true });
  return out;
}

// dirs : { dataDir, logDir, cacheDir, updates } ; hooks : { stop, start, apply, backup, log }
export function execute(dirs, hooks) {
  const F = files(dirs.updates);
  fs.mkdirSync(F.work, { recursive: true, mode: 0o700 });
  let version = 0;
  try {
    hooks.stop();
    const resumed = recover(dirs);
    if (resumed) hooks.log(resumed);
    for (const m of undoAfterRestore(dirs)) hooks.log(m);
    const text = readDb(dirs.dataDir);
    const data = JSON.parse(text);
    const { maps, changes } = plan(data);
    const s = changes.length > 1 ? 's' : '';
    const next = remap(data, maps);
    next.audit = [{ ts: new Date().toISOString(), user: 'ligne de commande', action: 'éléments renumérotés', detail: `${changes.length} numéro${s} changé${s}` }, ...(next.audit || [])].slice(0, 1000);
    hooks.backup();
    const logs = logMap(dirs.logDir, Object.fromEntries(Object.entries(LOG_KINDS).map(([kind, key]) => [kind, maps[key]])));
    writeRoot(F.before, text);
    writeRoot(F.pending, { kind: 'forward', n: next.numbering, phase: 1, logs });
    writeRoot(F.done(next.numbering), { logs });
    const written = JSON.stringify(next, null, 2);
    writeDb(dirs.dataDir, written);
    const job = JSON.parse(fs.readFileSync(F.pending, 'utf8'));
    moveLogs(dirs.logDir, job, () => writeRoot(F.pending, job));
    try {
      // pending.json reste jusqu'au bout : après une coupure ici, relancer « renumber » applique et redémarre RPM
      hooks.apply();
      fs.rmSync(F.pending);
    } catch (e) {
      writeRoot(F.pending, { kind: 'undo', restore: true, sha: sha(written), n: next.numbering, phase: 1, logs: logMap(dirs.logDir, inverse(logs)) });
      recover(dirs);
      try {
        hooks.apply();
      } catch { /* la configuration active n'a pas changé */ }
      throw e;
    }
    fs.rmSync(F.before, { force: true });
    version = next.proxyHosts?.[0]?.cacheVersion || 0;
    return { changes };
  } finally {
    hooks.start();
    // Anciens dossiers de cache (les nouveaux portent la nouvelle version) : sans importance en cas d'échec
    try {
      for (const f of ls(`${dirs.cacheDir}-hosts`)) {
        const m = /^h\d+-v(\d+)$/.exec(f);
        if (m && Number(m[1]) < version) fs.rmSync(path.join(`${dirs.cacheDir}-hosts`, f), { recursive: true, force: true });
      }
    } catch { /* supprimés plus tard, avec l'hôte */ }
  }
}

// Programme en cours (nom exact), sans dépendre de pgrep
const running = (name) => ls('/proc').some((p) => {
  if (!/^\d+$/.test(p)) return false;
  try {
    return fs.readFileSync(`/proc/${p}/comm`, 'utf8').trim() === name;
  } catch {
    return false;
  }
});

async function main(argv) {
  const known = ['--apercu', '--oui', '--reprise'];
  const bad = argv.find((a) => !known.includes(a));
  if (bad) {
    console.log('Usage : rpm-proxy renumber [--apercu] [--oui]\n  --apercu  montre les changements sans rien modifier\n  --oui     ne demande pas de confirmation');
    return bad === '--help' ? 0 : 1;
  }
  if (process.getuid?.() !== 0) {
    console.error('Lancez cette commande en root.');
    return 1;
  }
  const { config } = await import('../src/config.js');
  const updater = await import('./updater.mjs');
  const dirs = { dataDir: config.dataDir, logDir: config.logDir, cacheDir: config.cacheDir, updates: updater.P.updates };
  // Interne : lancé en root par systemd avant le service, seulement si une opération a été interrompue
  if (argv.includes('--reprise')) {
    console.log(recover(dirs) || 'Rien à reprendre.');
    return 0;
  }
  const interrupted = isPending(dirs);
  if (interrupted) console.log("Une renumérotation a été interrompue : elle sera d'abord terminée (ou l'est au redémarrage de RPM).\n");
  const data = JSON.parse(readDb(dirs.dataDir));
  const { changes } = plan(data);
  if (!interrupted && !changes.length && data.numbering) {
    console.log('Les numéros sont déjà en ordre : rien à faire.');
    return 0;
  }
  for (const c of changes) console.log(`  ${c.label.padEnd(14)} #${String(c.from).padEnd(6)} → #${String(c.to).padEnd(5)} ${c.name}`);
  console.log(`\n${changes.length} numéro(s) à changer. Les sites restent en ligne ; le panel est arrêté quelques secondes.`);
  console.log("À adapter ensuite : vos scripts ou intégrations qui utilisent un numéro dans l'API.");
  if (argv.includes('--apercu')) return 0;
  if (!argv.includes('--oui')) {
    process.stdout.write('Renuméroter maintenant ? [o/N] ');
    const a = await new Promise((r) => {
      process.stdin.once('data', (x) => r(String(x).trim().toLowerCase()));
      process.stdin.once('end', () => r(''));
    });
    if (!['o', 'oui', 'y', 'yes'].includes(a)) {
      console.log('Annulé.');
      return 1;
    }
  }
  const up = updater.status();
  if (up.state === 'running' && Date.parse(up.updatedAt) > Date.now() - 15 * 60e3) throw new Error('une mise à jour de RPM est en cours : réessayez ensuite');
  for (const p of ['logrotate', 'certbot']) if (running(p)) throw new Error(`${p} est en cours : réessayez dans quelques minutes`);
  // Terminal fermé ou Ctrl+C : l'opération va à son terme
  for (const s of ['SIGINT', 'SIGTERM', 'SIGHUP']) process.on(s, () => {});
  const sh = (cmd, args) => {
    const r = spawnSync(cmd, args, { encoding: 'utf8' });
    if (r.status !== 0) throw new Error(`${cmd} ${args.join(' ')} : ${(r.stderr || r.stdout || r.error?.message || '').trim().slice(-600)}`);
  };
  let started = true;
  const r = execute(dirs, {
    stop: () => sh('systemctl', ['stop', 'rpm-proxy']),
    // Un échec ici ne dit rien de la renumérotation, déjà faite ou annulée : signalé à part
    start: () => {
      try {
        sh('systemctl', ['start', 'rpm-proxy']);
      } catch (e) {
        started = false;
        console.error(`RPM n'a pas redémarré (${e.message}). Lancez : systemctl start rpm-proxy`);
      }
    },
    apply: () => sh('/usr/local/bin/rpm-proxy', ['apply']),
    backup: () => console.log(`Sauvegarde : ${updater.backupNow('avant renumérotation').id}`),
    log: (m) => console.log(m),
  });
  console.log(`Terminé : ${r.changes.length} numéro(s) changé(s). Pour revenir en arrière : rpm-proxy rollback`);
  return started ? 0 : 1;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main(process.argv.slice(2)).then((c) => process.exit(c), (e) => {
    console.error(`Erreur : ${e.message}\nLes numéros n'ont pas été changés.`);
    process.exit(1);
  });
}
