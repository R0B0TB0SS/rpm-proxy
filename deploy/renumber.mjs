#!/usr/bin/env node
// Renumérotation des éléments (en root) : rpm-proxy renumber [--apercu] [--oui]
//
// Avant la 1.0.3, tous les éléments et les blocages CrowdSec partageaient un seul compteur : un nouvel hôte pouvait
// porter le n° 929. Cette commande donne à chaque type d'élément ses propres numéros (1, 2, 3…), dans l'ordre de
// création, et corrige tout ce qui dépend d'un numéro : liens entre éléments, journaux, certificats importés, cache.
//
// Le service est arrêté pendant l'opération ; nginx continue de servir les sites. Une sauvegarde complète est faite
// avant (« rpm-proxy rollback » y revient). Au moindre échec, tout est remis comme avant.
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
  // Certbot connaît un certificat par son nom, tiré de l'ancien numéro : ce nom est figé
  for (const c of d.certificates || []) if (c.provider === 'letsencrypt' && !c.certName) c.certName = `rpm-${c.id}`;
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
// Renommages à faire dans un dossier. « parse » rend [type, numéro, fin du nom] ou null. Les numéros présents sur le
// disque mais absents du plan (éléments supprimés) sont repoussés au-delà de FAR ; « all » contient alors tout le plan.
export function fileOps(dir, parse, build, maps) {
  const files = ls(dir).map((name) => ({ name, p: parse(name) })).filter((f) => f.p);
  const all = {};
  for (const kind of new Set(files.map((f) => f.p[0]))) {
    const map = { ...(maps[kind] || {}) };
    const used = new Set(Object.values(map));
    const lost = [...new Set(files.filter((f) => f.p[0] === kind && map[f.p[1]] === undefined).map((f) => f.p[1]))];
    for (const id of lost.filter((x) => x >= FAR && !used.has(x))) {
      map[id] = id;
      used.add(id);
    }
    for (const id of lost.filter((x) => map[x] === undefined)) {
      let to = id + FAR;
      while (used.has(to)) to += FAR;
      map[id] = to;
      used.add(to);
    }
    all[kind] = map;
  }
  const ops = [];
  files.forEach((f, i) => {
    const to = all[f.p[0]][f.p[1]];
    if (to !== f.p[1]) ops.push({ from: path.join(dir, f.name), tmp: path.join(dir, `.rpm-renum-${i}-${f.name}`), to: path.join(dir, build(f.p[0], to, f.p[2])) });
  });
  return { ops, all };
}
const LOG_RE = /^(proxy-host|redirection-host|dead-host)-(\d{1,15})(_(?:access|error)\.log.*)$/;
const logOps = (dir, byKind) => fileOps(dir, (n) => {
  const m = LOG_RE.exec(n);
  return m && [m[1], Number(m[2]), m[3]];
}, (kind, id, rest) => `${kind}-${id}${rest}`, byKind);
const certOps = (dir, map) => fileOps(dir, (n) => {
  const m = /^custom-(\d{1,15})$/.exec(n);
  return m && ['custom', Number(m[1]), ''];
}, (kind, id) => `custom-${id}`, { custom: map });

// Les données appartiennent à « rpm-proxy » : root y agit sous cette identité, pour qu'un lien posé dans ce dossier
// ne puisse jamais faire écrire root ailleurs.
function asOwner(owner, fn) {
  if (!owner || process.geteuid?.() !== 0 || owner.uid === 0) return fn();
  process.setegid(owner.gid);
  process.seteuid(owner.uid);
  try {
    return fn();
  } finally {
    process.seteuid(0);
    process.setegid(0);
  }
}
const writeRoot = (file, value) => {
  const tmp = `${file}.tmp`;
  fs.writeFileSync(tmp, typeof value === 'string' ? value : JSON.stringify(value), { mode: 0o600 });
  fs.renameSync(tmp, file);
};
function writeDb(file, text, owner) {
  asOwner(owner, () => {
    const tmp = `${file}.${crypto.randomBytes(6).toString('hex')}.tmp`;
    fs.writeFileSync(tmp, text, { mode: 0o600, flag: 'wx' });
    fs.renameSync(tmp, file);
  });
}

// Deux temps (ancien nom → nom provisoire → nouveau nom) : un nouveau numéro peut être l'ancien d'un autre élément.
// L'avancement est noté sur le disque : une opération coupée net (panne) est annulée au lancement suivant.
const move = (op, a, b, owner) => {
  const go = () => {
    if (fs.existsSync(b)) throw new Error(`le fichier existe déjà : ${b}`);
    fs.renameSync(a, b);
  };
  return op.own ? asOwner(owner, go) : go();
};
function runOps(ops, owner, phase) {
  for (const op of ops) move(op, op.from, op.tmp, owner);
  phase(2);
  for (const op of ops) move(op, op.tmp, op.to, owner);
}
function undoOps(state, owner, phase) {
  if (state.phase === 2) {
    for (const op of state.ops) if (!fs.existsSync(op.tmp) && fs.existsSync(op.to)) move(op, op.to, op.tmp, owner);
    phase(1);
  }
  for (const op of state.ops) if (fs.existsSync(op.tmp)) move(op, op.tmp, op.from, owner);
}

// Après « rpm-proxy rollback » vers une sauvegarde antérieure : les données ont retrouvé leurs anciens numéros, les
// journaux (hors sauvegarde) doivent les retrouver aussi.
export function undoAfterRestore({ dataDir, logDir, updates }) {
  const dir = path.join(updates, 'renumber');
  const done = ls(dir).map((f) => Number(/^(\d+)\.json$/.exec(f)?.[1])).filter(Boolean).sort((a, b) => b - a);
  if (!done.length) return [];
  const current = Number(JSON.parse(fs.readFileSync(path.join(dataDir, 'db.json'), 'utf8')).numbering) || 0;
  const out = [];
  for (const n of done.filter((x) => x > current)) {
    const file = path.join(dir, `${n}.json`);
    const { logs } = JSON.parse(fs.readFileSync(file, 'utf8'));
    const inverse = Object.fromEntries(Object.entries(logs).map(([kind, m]) => [kind, Object.fromEntries(Object.entries(m).map(([a, b]) => [b, Number(a)]))]));
    const { ops } = logOps(logDir, inverse);
    runOps(ops, null, () => {});
    fs.rmSync(file);
    out.push(`journaux : anciens numéros rétablis (${ops.length} fichier${ops.length > 1 ? 's' : ''})`);
  }
  return out;
}

// dirs : { dataDir, logDir, cacheDir, updates } ; hooks : { stop, start, apply, backup, log }
export function execute(dirs, hooks) {
  const dbFile = path.join(dirs.dataDir, 'db.json');
  const work = path.join(dirs.updates, 'renumber');
  const pendingFile = path.join(work, 'pending.json');
  const beforeFile = path.join(work, 'before.json');
  fs.mkdirSync(work, { recursive: true, mode: 0o700 });
  const st = fs.statSync(dbFile);
  const owner = { uid: st.uid, gid: st.gid };
  const abort = () => {
    const state = JSON.parse(fs.readFileSync(pendingFile, 'utf8'));
    undoOps(state, owner, (p) => writeRoot(pendingFile, { ...state, phase: p }));
    writeDb(dbFile, fs.readFileSync(beforeFile, 'utf8'), owner);
    fs.rmSync(path.join(work, `${state.n}.json`), { force: true });
    fs.rmSync(pendingFile);
    fs.rmSync(beforeFile, { force: true });
  };
  hooks.stop();
  let done = false;
  try {
    if (fs.existsSync(pendingFile)) {
      abort();
      hooks.log('Une renumérotation interrompue a été annulée.');
    }
    const text = asOwner(owner, () => fs.readFileSync(dbFile, 'utf8'));
    const data = JSON.parse(text);
    const { maps, changes } = plan(data);
    const next = remap(data, maps);
    next.audit = [{ ts: new Date().toISOString(), user: 'ligne de commande', action: 'éléments renumérotés', detail: `${changes.length} numéro${changes.length > 1 ? 's' : ''} changé${changes.length > 1 ? 's' : ''}` }, ...(next.audit || [])].slice(0, 1000);
    hooks.backup();
    const logs = logOps(dirs.logDir, Object.fromEntries(Object.entries(LOG_KINDS).map(([kind, key]) => [kind, maps[key]])));
    const certs = certOps(path.join(dirs.dataDir, 'certs'), maps.certificates);
    const ops = [...logs.ops, ...certs.ops.map((o) => ({ ...o, own: true }))];
    writeRoot(beforeFile, text);
    writeRoot(pendingFile, { n: next.numbering, phase: 1, ops });
    try {
      runOps(ops, owner, (p) => writeRoot(pendingFile, { n: next.numbering, phase: p, ops }));
      writeDb(dbFile, JSON.stringify(next, null, 2), owner);
      writeRoot(path.join(work, `${next.numbering}.json`), { logs: logs.all });
      hooks.apply();
    } catch (e) {
      abort();
      try {
        hooks.apply();
      } catch { /* la configuration active n'a pas changé */ }
      throw e;
    }
    fs.rmSync(pendingFile);
    fs.rmSync(beforeFile, { force: true });
    done = true;
    // Anciens dossiers de cache (les nouveaux portent la nouvelle version)
    const v = next.proxyHosts?.[0]?.cacheVersion || 0;
    const caches = `${dirs.cacheDir}-hosts`;
    for (const f of ls(caches)) {
      const m = /^h\d+-v(\d+)$/.exec(f);
      if (m && Number(m[1]) < v) fs.rmSync(path.join(caches, f), { recursive: true, force: true });
    }
    return { changes, files: ops.length };
  } catch (e) {
    // Nettoyage du cache seulement : la renumérotation est faite
    if (done) return { changes: [], files: 0, warning: e.message };
    throw e;
  } finally {
    hooks.start();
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
  const known = ['--apercu', '--oui'];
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
  const interrupted = fs.existsSync(path.join(dirs.updates, 'renumber', 'pending.json'));
  const data = JSON.parse(fs.readFileSync(path.join(dirs.dataDir, 'db.json'), 'utf8'));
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
  const r = execute(dirs, {
    stop: () => sh('systemctl', ['stop', 'rpm-proxy']),
    start: () => sh('systemctl', ['start', 'rpm-proxy']),
    apply: () => sh('/usr/local/bin/rpm-proxy', ['apply']),
    backup: () => console.log(`Sauvegarde : ${updater.backupNow('avant renumérotation').id}`),
    log: (m) => console.log(m),
  });
  if (r.warning) console.log(`Ancien cache non supprimé : ${r.warning}`);
  console.log(`Terminé : ${changes.length} numéro(s) changé(s). Pour revenir en arrière : rpm-proxy rollback`);
  return 0;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main(process.argv.slice(2)).then((c) => process.exit(c), (e) => {
    console.error(`Erreur : ${e.message}\nRien n'a été changé, sauf indication contraire ci-dessus.`);
    process.exit(1);
  });
}
