// Tests unitaires du défi anti-robots et des liens d'accès (src/edge.js)
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'rpm-edge-'));
process.env.RPM_DATA_DIR = dir;
const { store } = await import('../src/store.js');
const edge = await import('../src/edge.js');
store.load();

let ok = 0;
let ko = 0;
const check = (name, cond) => {
  if (cond) ok++;
  else ko++;
  console.log(`${cond ? '✔' : '✘'} ${name}`);
};
const solve = (c, bits) => {
  let n = 0;
  while (edge.leadingZeroBits(crypto.createHash('sha256').update(`${c}:${n.toString(36)}`).digest()) < bits) n++;
  return n.toString(36);
};

// --- Preuve de travail
check('bits à zéro : 0x00 0x0f → 12', edge.leadingZeroBits(Buffer.from([0, 0x0f, 0xff])) === 12);
check('bits à zéro : 0x80 → 0', edge.leadingZeroBits(Buffer.from([0x80])) === 0);
const c = edge.makeChallenge('203.0.113.5', 'a.test.lan', 10);
const n = solve(c, 10);
check('solution correcte acceptée', edge.checkSolution(c, n, '203.0.113.5', 'a.test.lan') === null);
check('solution rejouée refusée', edge.checkSolution(c, n, '203.0.113.5', 'a.test.lan') === 'défi déjà utilisé');
const c2 = edge.makeChallenge('203.0.113.5', 'a.test.lan', 10);
check('défi présenté par une autre IP refusé', edge.checkSolution(c2, solve(c2, 10), '203.0.113.6', 'a.test.lan') === 'défi invalide');
const c3 = edge.makeChallenge('203.0.113.5', 'a.test.lan', 10);
check('difficulté modifiée (signature) refusée', edge.checkSolution(c3.replace('.10.', '.1.'), '0', '203.0.113.5', 'a.test.lan') === 'défi invalide');
const parts = c3.split('.');
parts[1] = String(Math.floor(Date.now() / 1000) - 3600);
check('défi trop ancien refusé', edge.checkSolution(parts.join('.'), '0', '203.0.113.5', 'a.test.lan') === 'défi invalide');
check('nonce farfelu refusé', edge.checkSolution(edge.makeChallenge('1.2.3.4', 'a', 1), '../../x', '1.2.3.4', 'a') === 'solution invalide');

// --- Cookie : même calcul que secure_link_md5 de nginx
const { exp, hash } = edge.challengeCookie('203.0.113.5', 'a.test.lan', 24);
const expected = crypto.createHash('md5').update(`${exp}203.0.113.5a.test.lan ${edge.edgeKey('challenge-cookie')}`).digest('base64url');
check('cookie : md5 base64url sans « = » (format secure_link)', hash === expected && !hash.includes('=') && hash.length === 22);
check('cookie : expiration à 24 h', Math.abs(exp - (Date.now() / 1000 + 86400)) < 5);

// --- Liens
const now = Date.now();
store.data.proxyHosts.push({ id: 1, domains: ['a.test.lan'], enabled: true }, { id: 2, domains: ['b.test.lan'], enabled: false });
store.data.accessLinks = [
  { id: 10, hostId: 1, label: 'actif', token: 'tokActif', expiresAt: new Date(now + 3600e3).toISOString(), maxUses: 0, uses: 3 },
  { id: 11, hostId: 1, label: 'expiré', token: 'tokExpire', expiresAt: new Date(now - 1000).toISOString(), maxUses: 0, uses: 0 },
  { id: 12, hostId: 1, label: 'révoqué', token: 'tokRevoque', expiresAt: new Date(now + 3600e3).toISOString(), revokedAt: new Date().toISOString(), maxUses: 0, uses: 0 },
  { id: 13, hostId: 1, label: 'épuisé', token: 'tokEpuise', expiresAt: new Date(now + 3600e3).toISOString(), maxUses: 2, uses: 2 },
  { id: 14, hostId: 2, label: 'hôte désactivé', token: 'tokOff', expiresAt: new Date(now + 3600e3).toISOString(), maxUses: 0, uses: 0 },
];
const st = Object.fromEntries(store.data.accessLinks.map((l) => [l.label, edge.linkState(l)]));
check('états : actif / expiré / révoqué / appareils atteints', st.actif === 'active' && st['expiré'] === 'expired' && st['révoqué'] === 'revoked' && st['épuisé'] === 'used');
const conf = edge.edgeConf();
check('nginx : jetons actifs et épuisés acceptés (appareils déjà activés)', conf.includes('"tokActif" 1;') && conf.includes('"tokEpuise" 1;'));
check('nginx : jetons expirés et révoqués absents', !conf.includes('tokExpire') && !conf.includes('tokRevoque'));
check('nginx : hôte désactivé sans map invité', !conf.includes('tokOff') && !conf.includes('rpm_guest_h2'));
check('jeton : 32 caractères base64url', /^[A-Za-z0-9_-]{32}$/.test(edge.newLinkToken()));
check('refus 403 contournable par un invité', edge.guardedDeny('$rpm_geodeny_global', store.data.proxyHosts[0]).includes('${rpm_guest_h1}'));

// Expiration : nginx régénéré automatiquement
let applied = 0;
store.data.accessLinks.push({ id: 15, hostId: 1, label: 'bientôt', token: 'tokBientot', expiresAt: new Date(Date.now() + 300).toISOString(), maxUses: 0, uses: 0 });
store.data.accessLinks = store.data.accessLinks.filter((l) => l.id !== 10 && l.id !== 13);
edge.scheduleLinkExpiry(async () => {
  applied++;
});
await new Promise((r) => setTimeout(r, 1800));
check('expiration d un lien → configuration régénérée', applied >= 1 && !edge.edgeConf().includes('tokBientot'));

fs.rmSync(dir, { recursive: true, force: true });
console.log(`\n${ok} réussis, ${ko} échoués`);
process.exit(ko ? 1 : 0);
