// Mises à jour GitHub (src/ghupdate.js) : secours par les pages publiques quand l'API est limitée.
// Avant la 0.7.18b, une limite de requêtes de l'API (60/h par adresse, partagée par toutes les machines
// derrière la même adresse publique) bloquait la vérification avec « ajoutez un jeton ».
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import zlib from 'node:zlib';

process.env.RPM_DATA_DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'rpm-gh-'));
const { store } = await import('../src/store.js');
store.load();

const archive = zlib.gzipSync(crypto.randomBytes(4096));
const hits = [];
let apiStatus = 403;
let webLatest = '/R0B0TB0SS/rpm-proxy/releases/tag/v9.1.2a';
const srv = http.createServer((q, r) => {
  hits.push(`${q.method} ${q.url} auth=${q.headers.authorization ? 'oui' : 'non'}`);
  if (q.url.startsWith('/api/')) {
    r.statusCode = apiStatus;
    return r.end(apiStatus === 200 ? JSON.stringify({ tag_name: 'v9.1.2a', assets: [{ id: 5, name: 'rpm-proxy-9.1.2a.tar.gz', size: archive.length }] }) : '{"message":"API rate limit exceeded"}');
  }
  if (q.url === '/R0B0TB0SS/rpm-proxy/releases/latest') {
    r.writeHead(webLatest ? 302 : 404, webLatest ? { location: `https://github.com${webLatest}` } : {});
    return r.end();
  }
  if (q.url === '/R0B0TB0SS/rpm-proxy/releases.atom') {
    r.setHeader('content-type', 'application/atom+xml');
    return r.end(`<?xml version="1.0"?><feed><entry><updated>2026-12-21T17:54:44Z</updated><link rel="alternate" href="https://github.com/R0B0TB0SS/rpm-proxy/releases/tag/v9.1.2a"/>
<content type="html">&lt;ul&gt;&lt;li&gt;&lt;strong&gt;Graphique&lt;/strong&gt; des clients &amp;amp; listes&lt;/li&gt;&lt;li&gt;Bouton corrigé&lt;/li&gt;&lt;/ul&gt;</content></entry>
<entry><link rel="alternate" href="https://github.com/R0B0TB0SS/rpm-proxy/releases/tag/v9.1.1"/><content type="html">&lt;ul&gt;&lt;li&gt;Ancienne&lt;/li&gt;&lt;/ul&gt;</content></entry></feed>`);
  }
  if (q.url === '/R0B0TB0SS/rpm-proxy/releases/download/v9.1.2a/rpm-proxy-9.1.2a.tar.gz') {
    r.setHeader('content-length', archive.length);
    return r.end(q.method === 'HEAD' ? undefined : archive);
  }
  r.statusCode = 404;
  r.end();
});
await new Promise((ok) => srv.listen(0, '127.0.0.1', ok));
const base = `http://127.0.0.1:${srv.address().port}`;
process.env.RPM_GITHUB_API = `${base}/api`;
process.env.RPM_GITHUB_WEB = base;
const gh = await import('../src/ghupdate.js');
gh.start('0.7.18');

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
const setToken = (token) => {
  store.settings.githubUpdate = { enabled: true, repo: 'R0B0TB0SS/rpm-proxy', token };
  gh.reset();
};

await check('API limitée (403) sans jeton : version lue sur les pages publiques', async () => {
  setToken('');
  const s = await gh.check();
  assert.equal(s.error, null);
  assert.equal(s.latest.version, '9.1.2a');
  assert.equal(s.available, true);
  assert.equal(s.latest.asset.size, archive.length);
  assert.equal(s.latest.url, 'https://github.com/R0B0TB0SS/rpm-proxy/releases/tag/v9.1.2a');
});
await check('nouveautés lues dans le flux Atom (entrée de la bonne étiquette, HTML retiré)', async () => {
  const s = gh.status();
  assert.deepEqual(s.latest.notes, ['Graphique des clients & listes', 'Bouton corrigé']);
  assert.equal(s.latest.publishedAt, '2026-12-21T17:54:44Z');
});
await check('téléchargement par le lien public, sans en-tête Authorization', async () => {
  hits.length = 0;
  const { buf, version } = await gh.download();
  assert.equal(version, '9.1.2a');
  assert.ok(buf.equals(archive));
  assert.ok(hits.some((h) => h.startsWith('GET /R0B0TB0SS/rpm-proxy/releases/download/v9.1.2a/') && h.endsWith('auth=non')));
});
await check('API limitée (429) : même secours', async () => {
  apiStatus = 429;
  setToken('');
  assert.equal((await gh.check()).latest.version, '9.1.2a');
});
await check('avec un jeton : pas de secours, message de l\'API conservé', async () => {
  apiStatus = 403;
  setToken('github_pat_TEST0000000000000000000000');
  hits.length = 0;
  const s = await gh.check();
  assert.match(s.error, /droits du jeton ou limite/);
  assert.ok(!hits.some((h) => h.includes('/releases/latest') && !h.includes('/api/')));
});
await check('API introuvable (404) : pas de secours (dépôt privé ou sans release)', async () => {
  apiStatus = 404;
  setToken('');
  const s = await gh.check();
  assert.match(s.error, /introuvable/);
});
await check('pages publiques sans release : message clair, pas de version inventée', async () => {
  apiStatus = 403;
  webLatest = null;
  setToken('');
  const s = await gh.check();
  assert.ok(s.error && !s.latest);
});
await check('étiquette web invalide refusée', async () => {
  webLatest = '/R0B0TB0SS/rpm-proxy/releases/tag/v1.2';
  setToken('');
  const s = await gh.check();
  assert.match(s.error, /inattendue/);
});
await check('API normale (200) : chemin habituel inchangé', async () => {
  apiStatus = 200;
  setToken('');
  const s = await gh.check();
  assert.equal(s.latest.version, '9.1.2a');
  assert.equal(s.latest.asset.id, 5);
  assert.equal(s.latest.asset.url, undefined);
});

srv.closeAllConnections();
srv.close();
console.log(`Résultat : ${ok} réussis, ${ko} échoués`);
process.exitCode = ko ? 1 : 0;
