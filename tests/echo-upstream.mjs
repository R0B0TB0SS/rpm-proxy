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
  res.writeHead(200, { 'content-type': 'application/json' });
  res.end(JSON.stringify({ path: req.url, headers: req.headers }));
}).listen(PORT, '127.0.0.1');
