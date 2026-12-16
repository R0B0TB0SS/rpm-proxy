// Fonctions « en bordure » servies par RPM sur les hôtes proxy eux-mêmes :
//   - défi anti-robots : page de preuve de travail (le navigateur calcule un SHA-256), puis cookie signé
//     vérifié par nginx seul (module secure_link) : RPM n'est pas sollicité à chaque requête ;
//   - liens d'accès temporaires : un lien https://hôte/.rpm-access/<jeton> pose un cookie que nginx compare
//     aux jetons valides de l'hôte. Il contourne les listes d'accès, le SSO, les pays et le défi.
// nginx relaie ces pages vers RPM (/__rpm/…) avec un en-tête secret : elles ne sont pas accessibles autrement.
import crypto from 'node:crypto';
import { config } from './config.js';
import { store } from './store.js';

// --------------------------------- Secrets -----------------------------------
export const edgeKey = (name) => crypto.createHmac('sha256', store.secret).update(`rpm-edge:${name}`).digest('hex');
const safeEq = (a, b) => {
  const x = Buffer.from(String(a));
  const y = Buffer.from(String(b));
  return x.length === y.length && crypto.timingSafeEqual(x, y);
};
// Adresse du panel vue depuis nginx
export function adminUpstream() {
  const h = config.adminHost;
  const host = !h || h === '0.0.0.0' || h === '::' ? '127.0.0.1' : h.includes(':') ? `[${h}]` : h;
  return `http://${host}:${config.adminPort}`;
}

// ------------------------------ Défi anti-robots ------------------------------
export const DIFFICULTY = { low: 14, normal: 17, high: 20 }; // bits à zéro du SHA-256
export const KNOWN_BOTS = 'googlebot|bingbot|applebot|duckduckbot|yandex(bot)?|baiduspider|qwantbot|petalbot|slurp|facebookexternalhit|twitterbot|linkedinbot|discordbot|telegrambot|whatsapp|slackbot';

const normCfg = (c = {}) => ({
  mode: ['all', 'countries'].includes(c.mode) ? c.mode : 'off',
  countries: c.countries || [],
  difficulty: DIFFICULTY[c.difficulty] ? c.difficulty : 'normal',
  hours: c.hours || 24,
  excludePaths: c.excludePaths || [],
  allowBots: c.allowBots !== false,
});
// Règle globale (Paramètres → Défi anti-robots)
export const globalChallenge = () => normCfg(store.settings.challengeGlobal);

// Règle effective d'un hôte proxy : la sienne si elle est active, sinon la règle globale
// (sauf s'il s'en exclut). Les chemins exclus de l'hôte s'ajoutent à ceux de la règle globale.
export function challengeCfg(h) {
  const own = normCfg(h?.challenge);
  if (own.mode !== 'off') return { ...own, source: 'host' };
  const g = globalChallenge();
  if (g.mode !== 'off' && !h?.challenge?.ignoreGlobal) return { ...g, excludePaths: [...new Set([...g.excludePaths, ...own.excludePaths])], source: 'global' };
  return { ...own, source: null };
}
export const challengeActive = (h) => h?.enabled !== false && challengeCfg(h).mode !== 'off';
// Pays dont les plages doivent être chargées par nginx (mode « sauf ces pays »)
export function challengeCountries() {
  const out = new Set();
  for (const h of store.data.proxyHosts) if (challengeActive(h) && challengeCfg(h).mode === 'countries') for (const c of challengeCfg(h).countries) out.add(c);
  return [...out];
}
export const anyChallenge = () => store.data.proxyHosts.some(challengeActive);

// ---------------------------- Liens d'accès temporaires -----------------------
export function linkState(l, now = Date.now()) {
  if (l.revokedAt) return 'revoked';
  if (Date.parse(l.expiresAt) <= now) return 'expired';
  if (l.maxUses && l.uses >= l.maxUses) return 'used'; // plus d'activation, mais les appareils déjà activés gardent l'accès
  return 'active';
}
// Liens dont le cookie donne encore accès (non révoqués, non expirés)
export const validLinks = (hostId, now = Date.now()) => (store.data.accessLinks || []).filter((l) => l.hostId === hostId && !l.revokedAt && Date.parse(l.expiresAt) > now);
export const guestActive = (h) => h?.enabled !== false && validLinks(h.id).length > 0;
export const guestVar = (h) => (guestActive(h) ? `$rpm_guest_h${h.id}` : null);
export const newLinkToken = () => crypto.randomBytes(24).toString('base64url');

// Les liens d'accès ne savent pas contourner une liste d'accès « IP ET mot de passe » (satisfy all)
export function linksCompatible(h) {
  const al = h.accessListId && store.data.accessLists.find((x) => x.id === h.accessListId);
  return !(al && al.items.length && al.clients.length && !al.satisfyAny);
}

// ------------------------------ Configuration nginx ---------------------------
const esc = (p) => p.replace(/[.+?*()[\]{}|^$\\]/g, '\\$&');

// Niveau http : chemins de service, robots, variables par hôte
export function edgeConf() {
  const l = ['# Défi anti-robots et liens d\'accès temporaires (généré par RPM)'];
  l.push('map $uri $rpm_svc_path {', '    default 0;', '    "~^/\\.rpm-(challenge|access)/" 1;', '    "~^/\\.well-known/acme-challenge/" 1;', '}');
  l.push('map $http_user_agent $rpm_chx_bot {', '    default 1;', `    "~*(${KNOWN_BOTS})" 0;`, '}');
  for (const h of store.data.proxyHosts) {
    if (challengeActive(h)) {
      const c = challengeCfg(h);
      // 1 = le visiteur doit passer le défi
      l.push(`map $rpm_country $rpm_chx_cc_h${h.id} {`, '    default 1;', '    LAN 0;', ...(c.mode === 'countries' ? c.countries.map((x) => `    ${x} 0;`) : []), '}');
      l.push(`map $uri $rpm_chx_path_h${h.id} {`, '    default 1;', ...c.excludePaths.map((p) => `    "~^${esc(p)}" 0;`), '}');
    }
    const links = h.enabled === false ? [] : validLinks(h.id);
    if (links.length) l.push(`map $cookie_rpm_guest $rpm_guest_h${h.id} {`, '    default 0;', ...links.map((x) => `    "${x.token}" 1;`), '}');
  }
  return l.join('\n') + '\n';
}

// Variable nginx dans une chaîne : $nom → ${nom}
const iv = (v) => `\${${v.replace(/^\$/, '')}}`;

// Une vérification « refus 403 » au niveau server, qu'un invité (lien d'accès) et les pages de service contournent
export function guardedDeny(varName, h) {
  const g = guestVar(h);
  if (!g && !challengeActive(h)) return `if (${varName}) {\n    set $rpm_block geo;\n    return 403;\n}`;
  return `set $rpm_chk "${iv(varName)}${g ? iv(g) : '0'}${iv('rpm_svc_path')}";\nif ($rpm_chk = "100") {\n    set $rpm_block geo;\n    return 403;\n}`;
}

const internalHeaders = (u) => [
  `    proxy_set_header X-RPM-Internal ${edgeKey('internal')};`,
  '    proxy_set_header X-RPM-Host $host;',
  '    proxy_set_header X-RPM-IP $remote_addr;',
  '    proxy_set_header X-RPM-Scheme $scheme;',
  ...(u ? ['    proxy_set_header X-RPM-URI $request_uri;'] : []),
  '    proxy_set_header X-Forwarded-For "";',
  '    proxy_set_header Cookie $http_cookie;',
  '    proxy_hide_header Content-Security-Policy-Report-Only;',
];

// Lignes du bloc server d'un hôte proxy : contrôle du défi (après les blocages) et locations de service
export function edgeServerParts(h) {
  const pre = [];
  const locations = [];
  const g = guestVar(h);
  const up = adminUpstream();
  if (challengeActive(h)) {
    const c = challengeCfg(h);
    pre.push(
      '# Défi anti-robots : cookie signé vérifié par nginx (expiration, adresse IP, domaine)',
      'secure_link $cookie_rpm_ch,$cookie_rpm_ce;',
      `secure_link_md5 "$secure_link_expires$remote_addr$host ${edgeKey('challenge-cookie')}";`,
      'error_page 418 = @rpm_challenge;',
      `set $rpm_chx "${g ? iv(g) : '0'}${iv('rpm_svc_path')}${iv(`rpm_chx_cc_h${h.id}`)}${iv(`rpm_chx_path_h${h.id}`)}${c.allowBots ? iv('rpm_chx_bot') : '1'}${iv('secure_link')}";`,
      'if ($rpm_chx ~ "^00111(0)?$") {\n    set $rpm_block challenge;\n    return 418;\n}',
    );
    locations.push(['location @rpm_challenge {', '    rewrite ^ /__rpm/challenge break;', ...internalHeaders(true), '    proxy_method GET;', '    proxy_pass_request_body off;', '    proxy_set_header Content-Length "";', `    proxy_pass ${up};`, '}'].join('\n'));
    locations.push(['location ^~ /.rpm-challenge/ {', ...internalHeaders(false), `    proxy_pass ${up}/__rpm/challenge/;`, '}'].join('\n'));
  }
  if (g || (store.data.accessLinks || []).some((l) => l.hostId === h.id)) {
    // Toujours présente si l'hôte a eu des liens : un lien expiré affiche une page claire
    locations.push(['location ^~ /.rpm-access/ {', ...internalHeaders(false), `    proxy_pass ${up}/__rpm/access/;`, '}'].join('\n'));
  }
  if (g) {
    locations.push([`location = /.rpm-guest-check {`, '    internal;', `    if (${g}) {`, '        return 204;', '    }', '    return 403;', '}'].join('\n'));
  }
  return { pre, locations };
}

// ------------------------------- Pages publiques -------------------------------
function hostFor(domain) {
  const d = String(domain || '').toLowerCase();
  return store.data.proxyHosts.find((h) => h.domains.some((x) => x === d || (x.startsWith('*.') && d.endsWith(x.slice(1)) && d.length > x.length - 1)));
}

const usedChallenges = new Map(); // anti-rejeu : défi → expiration
const counters = new Map(); // hostId → { shown, solved }
const count = (id, k) => {
  const c = counters.get(id) || { shown: 0, solved: 0, since: new Date().toISOString() };
  c[k]++;
  counters.set(id, c);
};
export const challengeStats = () => Object.fromEntries(counters);

function sign(payload, ip, host) {
  return crypto.createHmac('sha256', edgeKey('challenge')).update(`${payload}|${ip}|${host}`).digest('base64url').slice(0, 32);
}
export function makeChallenge(ip, host, bits) {
  const payload = `${crypto.randomBytes(12).toString('base64url')}.${Math.floor(Date.now() / 1000)}.${bits}`;
  return `${payload}.${sign(payload, ip, host)}`;
}
export function leadingZeroBits(buf) {
  let n = 0;
  for (const b of buf) {
    if (b === 0) {
      n += 8;
      continue;
    }
    n += Math.clz32(b) - 24;
    break;
  }
  return n;
}
// Vérifie une solution ; renvoie null si valable, sinon la raison
export function checkSolution(c, nonce, ip, host) {
  const parts = String(c || '').split('.');
  if (parts.length !== 4) return 'défi invalide';
  const [, ts, bits, sig] = parts;
  if (!safeEq(sig, sign(parts.slice(0, 3).join('.'), ip, host))) return 'défi invalide';
  const age = Date.now() / 1000 - Number(ts);
  if (!(age >= 0 && age < 600)) return 'défi expiré';
  if (!/^[0-9a-z]{1,16}$/i.test(String(nonce))) return 'solution invalide';
  if (usedChallenges.has(c)) return 'défi déjà utilisé';
  const h = crypto.createHash('sha256').update(`${c}:${nonce}`).digest();
  if (leadingZeroBits(h) < Number(bits)) return 'solution incorrecte';
  usedChallenges.set(c, Date.now() + 600e3);
  if (usedChallenges.size > 5000) for (const [k, exp] of usedChallenges) if (exp < Date.now()) usedChallenges.delete(k);
  return null;
}
// Cookie vérifié par nginx : md5(expiration + IP + domaine + clé) en base64url
export function challengeCookie(ip, host, hours) {
  const exp = Math.floor(Date.now() / 1000) + Math.round(hours * 3600);
  const hash = crypto.createHash('md5').update(`${exp}${ip}${host} ${edgeKey('challenge-cookie')}`).digest('base64url');
  return { exp, hash };
}

const page = (title, body, nonce, status) => `<!doctype html>
<html lang="fr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex">
<title>${title}</title>
<style nonce="${nonce}">
:root{color-scheme:light dark;--bg:#f6f7f9;--card:#fff;--fg:#1d2433;--mut:#667085;--acc:#e8562a;--bd:#e3e6eb}
@media(prefers-color-scheme:dark){:root{--bg:#121417;--card:#1b1e23;--fg:#e8eaed;--mut:#9aa1ad;--bd:#2b3038}}
*{box-sizing:border-box}body{margin:0;min-height:100vh;display:grid;place-items:center;background:var(--bg);color:var(--fg);font:16px/1.5 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;padding:1rem}
.card{background:var(--card);border:1px solid var(--bd);border-radius:14px;max-width:440px;width:100%;padding:2rem;text-align:center;box-shadow:0 8px 30px rgba(0,0,0,.08)}
h1{font-size:1.25rem;margin:.75rem 0 .5rem}p{color:var(--mut);margin:.25rem 0}.host{font-weight:600;color:var(--fg)}
.spin{width:44px;height:44px;border-radius:50%;border:4px solid var(--bd);border-top-color:var(--acc);margin:0 auto;animation:s 1s linear infinite}@keyframes s{to{transform:rotate(360deg)}}
.bar{height:6px;background:var(--bd);border-radius:3px;overflow:hidden;margin:1.25rem 0 .5rem}.bar i{display:block;height:100%;width:0;background:var(--acc);transition:width .2s}
.ico{font-size:2.5rem;line-height:1}.small{font-size:.8rem;margin-top:1.25rem}a{color:var(--acc)}
</style></head><body><main class="card" data-status="${status}">${body}</main></body></html>`;

// Calcul côté navigateur : SHA-256 en JavaScript pur (plus rapide que crypto.subtle appel par appel)
const SOLVER = `(()=>{const K=new Uint32Array([0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2]);
const W=new Uint32Array(64);function h0(s){const b=[];for(let i=0;i<s.length;i++)b.push(s.charCodeAt(i));const l=b.length;b.push(128);while(b.length%64!==56)b.push(0);const bl=l*8;b.push(0,0,0,0,(bl>>>24)&255,(bl>>>16)&255,(bl>>>8)&255,bl&255);
let a0=0x6a09e667,b0=0xbb67ae85,c0=0x3c6ef372,d0=0xa54ff53a,e0=0x510e527f,f0=0x9b05688c,g0=0x1f83d9ab,k0=0x5be0cd19;for(let o=0;o<b.length;o+=64){for(let i=0;i<16;i++)W[i]=(b[o+4*i]<<24)|(b[o+4*i+1]<<16)|(b[o+4*i+2]<<8)|b[o+4*i+3];
for(let i=16;i<64;i++){const x=W[i-15],y=W[i-2];W[i]=(((x>>>7)|(x<<25))^((x>>>18)|(x<<14))^(x>>>3))+W[i-16]+(((y>>>17)|(y<<15))^((y>>>19)|(y<<13))^(y>>>10))+W[i-7]|0}
let a=a0,bb=b0,c=c0,d=d0,e=e0,f=f0,g=g0,h=k0;for(let i=0;i<64;i++){const t1=h+(((e>>>6)|(e<<26))^((e>>>11)|(e<<21))^((e>>>25)|(e<<7)))+((e&f)^(~e&g))+K[i]+W[i]|0;const t2=(((a>>>2)|(a<<30))^((a>>>13)|(a<<19))^((a>>>22)|(a<<10)))+((a&bb)^(a&c)^(bb&c))|0;h=g;g=f;f=e;e=d+t1|0;d=c;c=bb;bb=a;a=t1+t2|0}
a0=a0+a|0;b0=b0+bb|0;c0=c0+c|0;d0=d0+d|0;e0=e0+e|0;f0=f0+f|0;g0=g0+g|0;k0=k0+h|0}return [a0>>>0,b0>>>0]}
function zb(w){let n=0;for(const x of w){if(x===0){n+=32;continue}n+=Math.clz32(x);break}return n}
const el=document.querySelector('[data-c]'),C=el.dataset.c,B=+el.dataset.b,bar=document.querySelector('.bar i'),exp=Math.pow(2,B);let n=0;const t0=Date.now();
function step(){const end=performance.now()+40;while(performance.now()<end){for(let k=0;k<500;k++){const s=n.toString(36);if(zb(h0(C+':'+s))>=B){return done(s)}n++}}bar.style.width=Math.min(95,100*(1-Math.exp(-n/exp)))+'%';setTimeout(step,0)}
function done(s){bar.style.width='100%';fetch('/.rpm-challenge/verify',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({c:C,n:s}),credentials:'same-origin'}).then(r=>{if(r.ok){setTimeout(()=>location.reload(),Math.max(0,600-(Date.now()-t0)))}else{r.json().catch(()=>({})).then(j=>{document.querySelector('h1').textContent='Vérification échouée';document.querySelector('p').textContent=(j.error||('Erreur '+r.status))+'. Rechargez la page pour réessayer.'})}}).catch(()=>{document.querySelector('p').textContent='Connexion impossible. Rechargez la page.'})}
setTimeout(step,50)})();`;

function guard(req, reply) {
  const remote = req.socket.remoteAddress || '';
  const local = remote === '127.0.0.1' || remote === '::1' || remote === '::ffff:127.0.0.1' || remote === config.adminHost;
  if (!local || !safeEq(req.headers['x-rpm-internal'] || '', edgeKey('internal'))) {
    reply.code(404).send({ error: 'Introuvable' });
    return null;
  }
  return {
    host: String(req.headers['x-rpm-host'] || '').toLowerCase(),
    ip: String(req.headers['x-rpm-ip'] || ''),
    https: req.headers['x-rpm-scheme'] === 'https',
  };
}
const htmlReply = (reply, status, html, nonce) =>
  reply
    .code(status)
    .header('content-type', 'text/html; charset=utf-8')
    .header('cache-control', 'no-store')
    .header('x-robots-tag', 'noindex')
    .header('Content-Security-Policy', `default-src 'none'; script-src 'nonce-${nonce}'; style-src 'nonce-${nonce}'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'`)
    .send(html);

export function registerEdge(app, { onLinkUsed } = {}) {
  // Page du défi (réponse 403 : les robots ne l'indexent pas)
  app.get('/__rpm/challenge', async (req, reply) => {
    const ctx = guard(req, reply);
    if (!ctx) return reply;
    const h = hostFor(ctx.host);
    const bits = DIFFICULTY[challengeCfg(h).difficulty];
    if (h) count(h.id, 'shown');
    const c = makeChallenge(ctx.ip, ctx.host, bits);
    const nonce = crypto.randomBytes(16).toString('base64');
    const body = `<div class="spin" aria-hidden="true"></div>
<h1>Vérification de votre navigateur…</h1>
<p>Une courte vérification protège <span class="host">${ctx.host.replace(/[<>&"]/g, '')}</span> contre les robots. Elle se fait automatiquement en quelques secondes.</p>
<div class="bar" data-c="${c}" data-b="${bits}"><i></i></div>
<noscript><p><b>Activez JavaScript</b> pour accéder à ce site.</p></noscript>
<p class="small">Protégé par RPM</p>
<script nonce="${nonce}">${SOLVER}</script>`;
    return htmlReply(reply, 403, page('Vérification en cours', body, nonce, 'challenge'), nonce);
  });

  app.post('/__rpm/challenge/verify', async (req, reply) => {
    const ctx = guard(req, reply);
    if (!ctx) return reply;
    const h = hostFor(ctx.host);
    if (!h || !challengeActive(h)) return reply.code(404).send({ error: 'Défi inconnu' });
    const err = checkSolution(req.body?.c, req.body?.n, ctx.ip, ctx.host);
    if (err) return reply.code(400).send({ error: err.charAt(0).toUpperCase() + err.slice(1) });
    count(h.id, 'solved');
    const { exp, hash } = challengeCookie(ctx.ip, ctx.host, challengeCfg(h).hours);
    const attrs = `Path=/; Max-Age=${exp - Math.floor(Date.now() / 1000)}; HttpOnly; SameSite=Lax${ctx.https ? '; Secure' : ''}`;
    reply.header('set-cookie', [`rpm_ch=${hash}; ${attrs}`, `rpm_ce=${exp}; ${attrs}`]);
    return { ok: true };
  });

  // Activation d'un lien d'accès temporaire
  app.get('/__rpm/access/:token', async (req, reply) => {
    const ctx = guard(req, reply);
    if (!ctx) return reply;
    const nonce = crypto.randomBytes(16).toString('base64');
    const fail = (title, msg) => htmlReply(reply, 410, page(title, `<div class="ico" aria-hidden="true">🔗</div><h1>${title}</h1><p>${msg}</p><p class="small">Demandez un nouveau lien à la personne qui vous l'a envoyé.</p>`, nonce, 'link-error'), nonce);
    const token = String(req.params.token || '').replace(/[^A-Za-z0-9_-]/g, '');
    const h = hostFor(ctx.host);
    const link = token && (store.data.accessLinks || []).find((l) => safeEq(l.token, token));
    if (!link || !h || link.hostId !== h.id) return fail('Lien invalide', "Ce lien d'accès n'existe pas ou ne correspond pas à ce site.");
    const st = linkState(link);
    if (st === 'revoked') return fail('Lien révoqué', "Ce lien d'accès a été désactivé.");
    if (st === 'expired') return fail('Lien expiré', "Ce lien d'accès n'est plus valable.");
    // Appareil déjà activé : il garde l'accès même si le nombre d'activations est atteint
    const already = req.cookies?.rpm_guest && safeEq(req.cookies.rpm_guest, link.token);
    if (st === 'used' && !already) return fail('Lien déjà utilisé', `Ce lien a déjà été ouvert sur ${link.maxUses} appareil${link.maxUses > 1 ? 's' : ''}, le maximum prévu.`);
    if (!already) {
      link.uses = (link.uses || 0) + 1;
      link.lastUsedAt = new Date().toISOString();
      link.lastIp = ctx.ip;
      store.save();
      onLinkUsed?.(link, h, ctx);
    }
    const maxAge = Math.max(60, Math.floor((Date.parse(link.expiresAt) - Date.now()) / 1000));
    reply.header('set-cookie', `rpm_guest=${link.token}; Path=/; Max-Age=${maxAge}; HttpOnly; SameSite=Lax${ctx.https ? '; Secure' : ''}`);
    return reply.code(302).header('location', '/').header('cache-control', 'no-store').send();
  });
}

// Régénère la configuration nginx quand un lien expire (le jeton doit disparaître des maps)
let expiryTimer = null;
export function scheduleLinkExpiry(apply) {
  clearTimeout(expiryTimer);
  const now = Date.now();
  const next = (store.data.accessLinks || []).filter((l) => !l.revokedAt && Date.parse(l.expiresAt) > now).map((l) => Date.parse(l.expiresAt)).sort((a, b) => a - b)[0];
  if (!next) return;
  expiryTimer = setTimeout(async () => {
    try {
      await apply();
    } catch (e) {
      console.warn(`Liens d'accès : nginx non régénéré à l'expiration : ${e.message}`);
    }
    scheduleLinkExpiry(apply);
  }, Math.min(next - now + 1000, 2 ** 31 - 1));
  expiryTimer.unref?.();
}
