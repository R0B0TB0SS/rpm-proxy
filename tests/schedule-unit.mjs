// Tests unitaires de la 0.7.15 : expirations programmées, routage SNI (configuration nginx),
// ligne de commande (dates, options, tableau).
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

process.env.RPM_DATA_DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'rpm-schedule-'));
const { store } = await import('../src/store.js');
store.load();
const expiry = await import('../src/expiry.js');
const { renderStream } = await import('../src/nginx.js');
const { parseNginx } = { parseNginx: (await import('../src/nginxguard.js')).parse };
const cli = await import('../src/cli.js');

let pass = 0;
let fail = 0;
const check = (name, ok) => {
  console.log(`  ${ok ? '✔' : '✘'} ${name}`);
  ok ? pass++ : fail++;
};
const throws = (fn, re) => {
  try {
    fn();
    return false;
  } catch (e) {
    return re.test(e.message);
  }
};

console.log('== Expirations programmées');
const NOW = Date.UTC(2026, 11, 17, 12, 0, 0);
check('vide → aucune désactivation', expiry.disableAtInput('', null, NOW) === null && expiry.disableAtInput(undefined, null, NOW) === null && expiry.disableAtInput(null, null, NOW) === null);
check('date future acceptée, normalisée en ISO', expiry.disableAtInput('2026-12-24T18:00:00+01:00', null, NOW) === '2026-12-24T17:00:00.000Z');
check('date passée refusée', throws(() => expiry.disableAtInput('2026-12-17T11:00:00Z', null, NOW), /déjà passée/));
check('moins d\'une minute dans le futur refusé', throws(() => expiry.disableAtInput(new Date(NOW + 30e3).toISOString(), null, NOW), /déjà passée/));
check('plus de 5 ans refusé', throws(() => expiry.disableAtInput('2033-01-01T00:00:00Z', null, NOW), /trop lointaine/));
check('texte invalide refusé (erreur de saisie, code 400)', throws(() => expiry.disableAtInput('demain', null, NOW), /invalide/) && new expiry.ExpiryError('x') instanceof (await import('../src/util.js')).ValidationError);
check('valeur déjà enregistrée acceptée même échue (désactivation au prochain contrôle)', expiry.disableAtInput('2026-12-17T11:59:30.000Z', '2026-12-17T11:59:30.000Z', NOW) === '2026-12-17T11:59:30.000Z');

const data = {
  proxyHosts: [
    { id: 1, domains: ['a.lan'], enabled: true, disableAt: '2026-12-17T11:59:00.000Z' },
    { id: 2, domains: ['b.lan'], enabled: true, disableAt: '2026-12-18T00:00:00.000Z' },
    { id: 3, domains: ['c.lan'], enabled: false, disableAt: '2026-12-17T10:00:00.000Z' },
    { id: 4, domains: ['d.lan'], enabled: true },
  ],
  redirectionHosts: [{ id: 5, domains: ['r.lan'], enabled: true, disableAt: '2026-12-17T12:00:00.000Z' }],
  deadHosts: [],
  streams: [{ id: 6, incomingPort: 2222, enabled: true, disableAt: '2026-12-17T11:00:00.000Z' }],
};
check('prochaine échéance', expiry.nextDue(data) === Date.parse('2026-12-17T10:00:00.000Z'));
check('échéances atteintes trouvées (hôtes, redirections, streams)', expiry.due(data, NOW).map((x) => x.item.id).sort().join() === '1,3,5,6');
const done = expiry.applyDue(data, NOW);
check('éléments actifs échus désactivés', done.map((x) => x.item.id).sort().join() === '1,5,6' && !data.proxyHosts[0].enabled && !data.redirectionHosts[0].enabled && !data.streams[0].enabled);
check('trace de la désactivation automatique, date effacée', data.proxyHosts[0].autoDisabledAt === new Date(NOW).toISOString() && data.proxyHosts[0].disableAt === null);
check('élément déjà désactivé : date seulement effacée (pas de surprise à la réactivation)', data.proxyHosts[2].disableAt === null && !data.proxyHosts[2].autoDisabledAt && !done.some((x) => x.item.id === 3));
check('élément non échu intact', data.proxyHosts[1].enabled && data.proxyHosts[1].disableAt === '2026-12-18T00:00:00.000Z' && data.proxyHosts[3].enabled);
check('second passage : rien à faire', expiry.applyDue(data, NOW).length === 0);
check('nom lisible (domaines ou port)', expiry.itemName(data.proxyHosts[0]) === 'a.lan' && expiry.itemName(data.streams[0]) === 'port 2222');

console.log('== Routage SNI');
const sni = { id: 7, incomingPort: 8443, forwardHost: '10.0.0.9', forwardPort: 443, tcp: true, udp: false, enabled: true, sni: { enabled: true, routes: [{ domains: ['cloud.exemple.fr'], forwardHost: '10.0.0.2', forwardPort: 443 }, { domains: ['*.photos.exemple.fr', 'photos.exemple.fr'], forwardHost: 'immich.lan', forwardPort: 2283 }] } };
const conf = renderStream(sni);
const dirs = parseNginx(conf);
check('configuration lisible par nginx (syntaxe)', dirs.errors.length === 0);
check('ssl_preread activé, sans certificat ni déchiffrement', conf.includes('ssl_preread on;') && !/ssl_certificate|listen 8443 ssl/.test(conf));
check('un groupe amont par route et un par défaut', conf.includes('upstream rpm_sni_s7_r1 {\n    server 10.0.0.2:443;') && conf.includes('upstream rpm_sni_s7_r2 {\n    server immich.lan:2283;') && conf.includes('upstream rpm_sni_s7_def {\n    server 10.0.0.9:443;'));
check('nom → groupe : exact et joker (hostnames), défaut', /map \$ssl_preread_server_name \$rpm_sni_s7 \{\n    hostnames;\n    default rpm_sni_s7_def;/.test(conf) && conf.includes('    cloud.exemple.fr rpm_sni_s7_r1;') && conf.includes('    *.photos.exemple.fr rpm_sni_s7_r2;') && conf.includes('    photos.exemple.fr rpm_sni_s7_r2;'));
check('blocages CrowdSec appliqués, transmission vers la variable', conf.includes('crowdsec/stream-deny.conf;') && conf.includes('proxy_pass $rpm_sni_s7;'));
const strict = renderStream({ ...sni, sni: { ...sni.sni, rejectOthers: true } });
check('autres noms refusés : destination vide, plus de groupe par défaut, routes inchangées', parseNginx(strict).errors.length === 0 && strict.includes('    default ""; ') && !strict.includes('_def') && !strict.includes('10.0.0.9') && strict.includes('    cloud.exemple.fr rpm_sni_s7_r1;') && strict.includes('proxy_pass $rpm_sni_s7;') && strict.includes('crowdsec/stream-deny.conf;'));
check('refus enregistré mais routage désactivé : stream classique', renderStream({ ...sni, sni: { ...sni.sni, enabled: false, rejectOthers: true } }).includes('proxy_pass 10.0.0.9:443;'));
const plain = renderStream({ ...sni, sni: { enabled: false, routes: sni.sni.routes } });
check('routage désactivé : stream classique (routes gardées mais ignorées)', !plain.includes('ssl_preread') && plain.includes('proxy_pass 10.0.0.9:443;'));

console.log('== Ligne de commande');
const at = Date.UTC(2026, 11, 17, 12, 0, 0);
check('durées relatives', cli.parseWhen('+30m', at) === '2026-12-17T12:30:00.000Z' && cli.parseWhen('+6h', at) === '2026-12-17T18:00:00.000Z' && cli.parseWhen('+2d', at) === '2026-12-19T12:00:00.000Z' && cli.parseWhen('+1w', at) === '2026-12-24T12:00:00.000Z');
const local = cli.parseWhen('2026-12-24 18:00');
check('date locale « AAAA-MM-JJ HH:MM » (heure du serveur)', new Date(local).getHours() === 18 && new Date(local).getDate() === 24);
check('fuseau explicite respecté', cli.parseWhen('2026-12-24T18:00:00Z') === '2026-12-24T18:00:00.000Z');
check('date impossible ou texte refusés', throws(() => cli.parseWhen('2026-02-30 10:00'), /invalide/) && throws(() => cli.parseWhen('demain'), /invalide/) && throws(() => cli.parseWhen('+3x'), /invalide/));
const a = cli.parseArgs(['host', 'list', '--type', 'proxy', '--json', '--url=http://x:81']);
check('options : --nom valeur, --nom=valeur, drapeaux', a.pos.join() === 'host,list' && a.opt.type === 'proxy' && a.opt.json === true && a.opt.url === 'http://x:81');
check('option sans valeur refusée', throws(() => cli.parseArgs(['link', 'create', 'a.lan', '--label']), /Valeur manquante/));
check('tableau aligné', cli.table([[1, 'a.lan'], [22, 'b']], ['ID', 'NOM']) === 'ID  NOM\n1   a.lan\n22  b');
const out = [];
check('aide sans argument', (await cli.run([], { out: (x) => out.push(x) })) === 0 && out[0].includes('rpm-proxy host list'));

console.log(`\nRésultat : ${pass} réussis, ${fail} échoués`);
process.exit(fail ? 1 : 0);
