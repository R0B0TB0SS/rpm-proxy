// Source des mises à jour par adresse complète (src/ghupdate.js) : GitHub, Forgejo ou Gitea.
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import zlib from 'node:zlib';

process.env.RPM_DATA_DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'rpm-repo-'));
const { store } = await import('../src/store.js');
store.load();

const TOKEN = 'f'.repeat(40);
const relArchive = zlib.gzipSync(crypto.randomBytes(4096));
const brArchive = zlib.gzipSync(crypto.randomBytes(5000));
const hits = [];
// Forgejo simulé : compte obligatoire (jeton exigé partout), release et/ou branche « release »
let mode = {};
let gate = null;
const fake = async (q, r) => {
  hits.push({ url: q.url, auth: q.headers.authorization || null });
  if (gate) await gate;
  if (mode.html) return r.end('<html>Connexion</html>');
  if (mode.auth !== false && q.headers.authorization !== `token ${TOKEN}`) {
    r.statusCode = 403;
    return r.end('{"message":"Only signed in user is allowed to call APIs."}');
  }
  const api = '/api/v1/repos/moi/rpm-proxy';
  const json = (x) => r.end(JSON.stringify(x));
  if (q.url === `${api}/releases/latest` && mode.release) {
    const v = mode.release;
    // Adresse annoncée volontairement étrangère : RPM ne doit pas la suivre
    return json({ tag_name: `v${v}`, name: `RPM ${v}`, published_at: '2026-12-28T10:00:00Z', html_url: 'https://pirate.example/x', body: '- Nouveauté **release**\ntexte', assets: mode.noAsset ? [] : [{ id: 7, name: `rpm-proxy-${v}.tar.gz`, size: relArchive.length, browser_download_url: 'https://pirate.example/a.tar.gz' }] });
  }
  if (q.url === `${api}/contents?ref=release` && mode.dirStatus) {
    r.statusCode = mode.dirStatus;
    return r.end('{}');
  }
  if (q.url === `${api}/contents?ref=release` && mode.dirCut) return q.socket.destroy();
  if (q.url === `${api}/contents?ref=release` && mode.branch) return json([{ name: '.github', type: 'dir', size: 0 }, { name: 'notes.md', type: 'file', size: 10 }, { name: `rpm-proxy-${mode.branch}.tar.gz`, type: 'file', size: brArchive.length }]);
  if (q.url === `${api}/raw/notes.md?ref=release` && mode.branch) return r.end('- Nouveauté `branche`\n\n---\nArchive signée');
  if (q.url === `${api}/raw/rpm-proxy-${mode.branch}.tar.gz?ref=release`) return r.end(brArchive);
  if (q.url === `/moi/rpm-proxy/releases/download/v${mode.release}/rpm-proxy-${mode.release}.tar.gz`) return r.end(relArchive);
  r.statusCode = 404;
  r.end('{"message":"not found"}');
};
const srv = http.createServer(fake);
await new Promise((ok) => srv.listen(0, '127.0.0.1', ok));
const base = `http://127.0.0.1:${srv.address().port}`;
const gh = await import('../src/ghupdate.js');
gh.start('1.0.0');

let ok = 0;
let ko = 0;
const check = async (name, fn) => {
  try {
    await fn();
    ok++;
    console.log(`✔ ${name}`);
  } catch (e) {
    ko++;
    console.log(`✘ ${name}\n   ${e.message}`);
  }
};
const use = (m, token = TOKEN, repo = `${base}/moi/rpm-proxy`) => {
  mode = m;
  hits.length = 0;
  store.settings.githubUpdate = { enabled: true, repo, token };
  gh.reset();
};

await check('GitHub : forme courte et adresse complète donnent la même source', () => {
  for (const x of ['R0B0TB0SS/rpm-proxy', 'https://github.com/R0B0TB0SS/rpm-proxy', 'https://github.com/R0B0TB0SS/rpm-proxy.git', 'https://github.com/R0B0TB0SS/rpm-proxy/', ' https://GitHub.com/R0B0TB0SS/rpm-proxy/releases/tag/v1.0.0 ']) {
    const s = gh.parseRepo(x);
    assert.equal(s?.kind, 'github', x);
    assert.equal(s.value, 'R0B0TB0SS/rpm-proxy', x);
    assert.equal(s.web, 'https://github.com/R0B0TB0SS/rpm-proxy', x);
  }
});
await check('Forgejo : adresse, port, sous-dossier, .git et page du dépôt', () => {
  const v = (x) => gh.parseRepo(x)?.value;
  assert.equal(v('https://git.exemple.be/moi/rpm-proxy'), 'https://git.exemple.be/moi/rpm-proxy');
  assert.equal(v('https://git.exemple.be:3000/moi/rpm-proxy.git'), 'https://git.exemple.be:3000/moi/rpm-proxy');
  assert.equal(v('https://git.exemple.be/moi/rpm-proxy/releases'), 'https://git.exemple.be/moi/rpm-proxy');
  assert.equal(v('https://git.exemple.be/moi/rpm-proxy/src/branch/main?x=1#y'), 'https://git.exemple.be/moi/rpm-proxy');
  const s = gh.parseRepo('https://exemple.be/git/moi/rpm-proxy');
  assert.equal(s.host, 'https://exemple.be/git');
  assert.equal(s.repo, 'moi/rpm-proxy');
});
await check('adresses refusées : incomplète, identifiants, autre protocole, caractères interdits, « .. »', () => {
  for (const x of ['', 'pas un depot', 'https://git.exemple.be', 'https://git.exemple.be/moi', 'https://a:b@git.exemple.be/moi/rpm', 'ftp://git.exemple.be/moi/rpm', 'file:///etc/passwd', 'https://git.exemple.be/moi/r%20pm', 'https://git.exemple.be/moi/%2e%2e%2fx', 'moi/..', 'https://github.com/a/b/c']) assert.equal(gh.parseRepo(x), null, x);
});
await check('http:// : réseau local seulement', () => {
  for (const x of ['192.168.1.10:3000', '10.0.0.2', '172.31.0.1', '100.64.0.1', '[::1]:3000', '[fd00::1]', 'forgejo:3000', 'git.lan', 'localhost:3000']) assert.ok(gh.parseRepo(`http://${x}/moi/rpm`), x);
  for (const x of ['git.exemple.be', '8.8.8.8', '172.32.0.1', '100.128.0.1', '[2001:db8::1]']) assert.equal(gh.parseRepo(`http://${x}/moi/rpm`), null, x);
});
await check('jetons : un jeton GitHub n\'est pas accepté pour Forgejo, et inversement', () => {
  const g = gh.parseRepo('a/b');
  const f = gh.parseRepo('https://git.exemple.be/a/b');
  const pat = 'github_pat_TEST0000000000000000000000';
  assert.ok(gh.validToken(g, pat) && gh.validToken(f, TOKEN));
  assert.ok(!gh.validToken(g, TOKEN) && !gh.validToken(f, pat) && !gh.validToken(f, 'motdepasse') && !gh.validToken(f, `${TOKEN}\r\nx: y`));
});
await check('compte obligatoire, sans jeton : message clair', async () => {
  use({ release: '9.0.0' }, '');
  const s = await gh.check();
  assert.match(s.error, /demande un compte/);
  assert.equal(s.available, false);
});
await check('jeton refusé : message clair', async () => {
  use({ release: '9.0.0' }, 'a'.repeat(40));
  assert.match((await gh.check()).error, /jeton expiré ou sans droit/);
});
await check('release Forgejo : version, nouveautés, archive ; adresse annoncée par le serveur ignorée', async () => {
  use({ release: '9.0.0' });
  const s = await gh.check();
  assert.equal(s.error, null);
  assert.equal(s.available, true);
  assert.equal(s.kind, 'forgejo');
  assert.deepEqual(s.latest.notes, ['Nouveauté release']);
  assert.equal(s.latest.url, `${base}/moi/rpm-proxy/releases/tag/v9.0.0`);
  const d = await gh.download();
  assert.equal(d.version, '9.0.0');
  assert.ok(d.buf.equals(relArchive));
  assert.equal(hits.at(-1).auth, `token ${TOKEN}`);
  assert.ok(!JSON.stringify(gh.status()).includes(TOKEN));
});
await check('miroir sans release : archive et nouveautés lues dans la branche « release »', async () => {
  use({ branch: '9.1.0a' });
  const s = await gh.check();
  assert.equal(s.error, null);
  assert.equal(s.latest.version, '9.1.0a');
  assert.equal(s.latest.asset.size, brArchive.length);
  assert.deepEqual(s.latest.notes, ['Nouveauté branche']);
  assert.ok((await gh.download()).buf.equals(brArchive));
});
await check('miroir avec une ancienne release : la branche plus récente l\'emporte, et inversement', async () => {
  use({ release: '9.0.0', branch: '9.0.1' });
  assert.equal((await gh.check()).latest.version, '9.0.1');
  use({ release: '9.0.1', branch: '9.0.0' });
  assert.equal((await gh.check()).latest.version, '9.0.1');
  use({ release: '9.0.0', branch: '9.0.0' });
  assert.equal((await gh.check()).latest.via, undefined);
  use({ release: '9.0.2', noAsset: true, branch: '9.0.1' });
  assert.equal((await gh.check()).latest.version, '9.0.1');
});
await check('release sans archive : rien à proposer ; étiquette invalide signalée ; dépôt vide signalé', async () => {
  use({ release: '9.0.0', noAsset: true });
  assert.equal((await gh.check()).available, false);
  await assert.rejects(gh.download(), /ne contient pas/);
  use({ release: '1.2' });
  assert.match((await gh.check()).error, /inattendue/);
  use({});
  assert.match((await gh.check()).error, /introuvable/);
});
await check('panne à la lecture de la branche : signalée, au lieu de « dépôt introuvable »', async () => {
  use({ dirStatus: 500 });
  assert.match((await gh.check()).error, /a répondu 500/);
  use({ dirCut: true });
  assert.match((await gh.check()).error, /injoignable/);
  use({ dirStatus: 500, release: '9.0.0' }); // une release suffit
  const s = await gh.check();
  assert.equal(s.error, null);
  assert.equal(s.latest.version, '9.0.0');
});
await check('version plus ancienne : rien à proposer', async () => {
  use({ release: '0.9.0', branch: '1.0.0' });
  const s = await gh.check();
  assert.equal(s.error, null);
  assert.equal(s.available, false);
});
await check('page de connexion à la place de l\'API : message clair', async () => {
  use({ html: true });
  assert.match((await gh.check()).error, /page de connexion/);
});
await check('dépôt injoignable : message clair', async () => {
  use({}, '', 'http://127.0.0.1:1/moi/rpm-proxy');
  assert.match((await gh.check()).error, /injoignable/);
});
await check('source changée pendant une vérification : l\'ancien résultat est ignoré', async () => {
  let open;
  gate = new Promise((r) => { open = r; });
  use({ release: '9.0.0' });
  const old = gh.check();
  await new Promise((r) => setTimeout(r, 100));
  gh.reset();
  store.settings.githubUpdate.repo = 'pas valide';
  assert.match((await gh.check()).error, /invalide/);
  gate = null;
  open();
  await old;
  assert.equal(gh.status().latest, null);
  assert.match(gh.status().error, /invalide/);
});

srv.closeAllConnections();
srv.close();
console.log(`Résultat : ${ok} réussis, ${ko} échoués`);
process.exitCode = ko ? 1 : 0;
