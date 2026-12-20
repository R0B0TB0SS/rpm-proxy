// Service worker de RPM : permet d'installer le panel comme une application (PWA) et de l'ouvrir
// instantanément. Seule l'interface est mise en cache : les données (/api/) ne le sont jamais.
const VERSION = new URL(self.location.href).searchParams.get('v') || 'dev';
const CACHE = `rpm-${VERSION}`;
const SHELL = ['/', '/i18n-en.js', '/i18n.js', '/app.js', '/custom.css', '/editor.js', '/responsive.js', '/select.js', '/datepicker.js', '/suggest.js', '/logo.svg', '/manifest.webmanifest', '/vendor/alpine.min.js', '/vendor/tabler.min.css', '/vendor/tabler.min.js', '/vendor/tabler-icons.min.css', '/icons/icon-192.png'];

self.addEventListener('install', (e) => {
  e.waitUntil(caches.open(CACHE).then((c) => c.addAll(SHELL.map((u) => new Request(u, { cache: 'reload' })))).then(() => self.skipWaiting()));
});

self.addEventListener('activate', (e) => {
  // Anciennes versions supprimées
  e.waitUntil(caches.keys().then((keys) => Promise.all(keys.filter((k) => k.startsWith('rpm-') && k !== CACHE).map((k) => caches.delete(k)))).then(() => self.clients.claim()));
});

const OFFLINE = `<!doctype html><html lang="fr"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>RPM hors ligne</title>
<body style="margin:0;min-height:100vh;display:grid;place-items:center;background:#0a0a0b;color:#e8eaed;font:16px system-ui,sans-serif;text-align:center;padding:1rem">
<div><div style="font-size:3rem">📡</div><h1 style="font-size:1.3rem">RPM est injoignable</h1><p style="color:#9aa1ad">Vérifiez votre connexion ou le VPN vers votre réseau, puis réessayez.</p>
<button onclick="location.reload()" style="margin-top:1rem;padding:.6rem 1.2rem;border:0;border-radius:8px;background:#ff4b2b;color:#fff;font-size:1rem">Réessayer</button></div></body></html>`;

self.addEventListener('fetch', (e) => {
  const req = e.request;
  const url = new URL(req.url);
  if (req.method !== 'GET' || url.origin !== self.location.origin) return;
  // Données et pages de service : toujours le réseau, jamais de cache
  if (url.pathname.startsWith('/api/') || url.pathname.startsWith('/__rpm/') || url.pathname === '/sw.js') return;

  // Ressources fixes (bibliothèques, polices, icônes, carte) : cache d'abord
  if (/^\/(vendor|icons)\//.test(url.pathname) || url.pathname === '/world.json') {
    e.respondWith(
      caches.match(req).then((hit) => hit || fetch(req).then((res) => {
        if (res.ok) caches.open(CACHE).then((c) => c.put(req, res.clone()));
        return res;
      })),
    );
    return;
  }
  // Interface : réseau d'abord (mises à jour immédiates), cache si le serveur est injoignable
  e.respondWith(
    fetch(req)
      .then((res) => {
        if (res.ok && res.type === 'basic') {
          const copy = res.clone();
          caches.open(CACHE).then((c) => c.put(req.mode === 'navigate' ? '/' : req, copy));
        }
        return res;
      })
      .catch(async () => (await caches.match(req.mode === 'navigate' ? '/' : req)) || (req.mode === 'navigate' ? new Response(OFFLINE, { headers: { 'content-type': 'text/html; charset=utf-8' } }) : Response.error())),
  );
});
