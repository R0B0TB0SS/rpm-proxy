import fs from 'node:fs';
// Service amont de test : renvoie les en-têtes reçus
import http from 'node:http';
const PORT = Number(process.env.ECHO_PORT || 9000);
http.createServer((req, res) => {
  // Simulation d'un avant-poste Authentik (forward auth) pour les tests
  if (req.url.startsWith('/outpost.goauthentik.io/auth/nginx')) {
    const ok = /(^|;\s*)ak_session=ok/.test(req.headers.cookie || '');
    res.writeHead(ok ? 200 : 401, ok ? { 'x-authentik-username': 'robotboss', 'x-authentik-email': 'robot@boss.be' } : {});
    return res.end();
  }
  if (req.url.startsWith('/outpost.goauthentik.io/start')) {
    res.writeHead(302, { location: 'https://auth.example.org/if/flow/default-authentication-flow/' });
    return res.end();
  }
  // Simulation d'Authelia (point d'accès /api/authz/auth-request, v4.38+)
  if (req.url.startsWith('/api/authz/auth-request')) {
    const ok = /(^|;\s*)authelia_session=ok/.test(req.headers.cookie || '');
    if (ok) res.writeHead(200, { 'remote-user': 'robotboss', 'remote-groups': 'admins', 'remote-email': 'robot@boss.be', 'remote-name': 'Robot Boss' });
    else res.writeHead(401, { location: `https://auth.example.org/?rd=${encodeURIComponent(req.headers['x-original-url'] || '')}` });
    return res.end();
  }
  // Fausse base DB-IP mensuelle (tests/make-dbip.mjs), absente pour le mois « 1999-01 »
  if (/^\/dbip-\d{4}-\d{2}\.csv\.gz$/.test(req.url) && fs.existsSync('/tmp/e2e/dbip.csv.gz')) {
    res.writeHead(200, { 'content-type': 'application/gzip' });
    return fs.createReadStream('/tmp/e2e/dbip.csv.gz').pipe(res);
  }
  // Liste de blocage de test
  if (req.url === '/blocklist.txt') {
    res.writeHead(200, { 'content-type': 'text/plain' });
    return res.end('# liste de test\n45.83.64.10\n10.0.0.0/8\n198.51.100.0/24\n2a0b:4140::/29 ; v6\n');
  }
  // Gros fichier (bande passante) : /big?mb=N
  if (req.url.startsWith('/big')) {
    const mb = Number(new URL(req.url, 'http://x').searchParams.get('mb') || 1);
    res.writeHead(200, { 'content-type': 'application/octet-stream', 'content-length': mb * 1048576 });
    return res.end(Buffer.alloc(mb * 1048576));
  }
  // Erreur renvoyée par le service lui-même : /status/503
  const st = /^\/status\/(\d{3})/.exec(req.url);
  if (st) {
    res.writeHead(Number(st[1]), { 'content-type': 'text/plain' });
    return res.end(`erreur ${st[1]} du service`);
  }
  // Récepteur de webhooks : /hook/<nom> enregistre chaque notification (adresse, en-têtes, corps)
  if (req.url.startsWith('/hook/')) {
    let body = '';
    req.on('data', (c) => (body += c));
    req.on('end', () => {
      const name = req.url.split('/')[2].split('?')[0].replace(/[^a-z0-9-]/gi, '');
      fs.appendFileSync(`/tmp/e2e/hook-${name}.log`, JSON.stringify({ url: req.url, headers: req.headers, body }) + '\n');
      res.writeHead(name === 'panne' ? 500 : 200, { 'content-type': 'application/json' });
      res.end('{}');
    });
    return;
  }
  // Faux Cert Spotter : /ct/v1/issuances (liste dans /tmp/e2e/ct.json, filtrée par « after »)
  if (req.url.startsWith('/ct/v1/issuances')) {
    const q = new URL(req.url, 'http://x').searchParams;
    let list = [];
    try { list = JSON.parse(fs.readFileSync('/tmp/e2e/ct.json', 'utf8')); } catch {}
    const after = Number(q.get('after') || 0);
    list = list.filter((c) => Number(c.id) > after && (c.dns_names || []).some((n) => n === q.get('domain') || n.endsWith(`.${q.get('domain')}`)));
    res.writeHead(200, { 'content-type': 'application/json' });
    return res.end(JSON.stringify(list));
  }
  res.writeHead(200, { 'content-type': 'application/json' });
  res.end(JSON.stringify({ path: req.url, headers: req.headers }));
}).listen(PORT, '127.0.0.1');
