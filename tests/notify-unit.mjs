// Tests unitaires des notifications : formats, événements choisis, regroupement, anti-répétition.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import http from 'node:http';

process.env.RPM_DATA_DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'rpm-notify-'));
process.env.RPM_NOTIFY_BATCH_MS = '300';
const { store } = await import('../src/store.js');
store.load();
const notify = await import('../src/notify.js');

let pass = 0;
let fail = 0;
const check = (name, ok) => {
  console.log(`  ${ok ? '✔' : '✘'} ${name}`);
  ok ? pass++ : fail++;
};
const got = [];
const srv = http.createServer((req, res) => {
  let b = '';
  req.on('data', (c) => (b += c)).on('end', () => {
    got.push({ url: req.url, headers: req.headers, body: b });
    res.end('{}');
  });
}).listen(0, '127.0.0.1');
await new Promise((r) => srv.once('listening', r));
const base = `http://127.0.0.1:${srv.address().port}`;
const wait = (ms) => new Promise((r) => setTimeout(r, ms));

// Formats
const n = { event: 'lockdown.on', severity: 'critical', title: 'Mode urgence activé', message: 'pic de trafic' };
const d = notify.build({ format: 'discord', url: 'https://x/y' }, n);
check('Discord : embed avec titre, description et couleur rouge', d.body.embeds[0].title === n.title && d.body.embeds[0].color === 0xe03131);
const t = notify.build({ format: 'ntfy', url: 'https://ntfy.sh/sujet' }, n);
check('ntfy : titre et priorité 5 dans l\'adresse, texte brut', /title=RPM/.test(t.url) && /priority=5/.test(t.url) && t.raw === 'pic de trafic');
const g = notify.build({ format: 'gotify', url: 'https://g/message?token=a' }, n);
check('Gotify : priorité 9 pour un événement critique', g.body.priority === 9 && g.url.includes('token=a'));
const s = notify.build({ format: 'slack', url: 'https://s' }, n);
check('Slack : texte avec titre en gras', s.body.text.startsWith('*RPM · Mode urgence activé*'));
const j = notify.build({ format: 'json', url: 'https://j' }, n);
check('JSON : event, severity, version', j.body.event === 'lockdown.on' && j.body.severity === 'critical' && 'rpm' in j.body);

// Événements choisis et regroupement
store.settings.notify = { webhooks: [
  { id: 'a', name: 'A', format: 'json', url: `${base}/a`, enabled: true, events: ['crowdsec.ban', 'update.available'], secret: '' },
  { id: 'b', name: 'B', format: 'json', url: `${base}/b`, enabled: true, events: ['lockdown.on'], secret: '' },
] };
notify.start('9.9.9');
store.audit('CrowdSec', 'client bloqué', '45.83.64.10 — sonde');
store.audit('CrowdSec', 'client bloqué', '45.83.64.11 — sonde');
store.audit('CrowdSec', 'client bloqué', '45.83.64.12 — sonde');
await wait(100);
check('regroupement : rien envoyé avant la fin de la fenêtre', got.length === 0);
await wait(500);
const ban = got.filter((x) => x.url === '/a').map((x) => JSON.parse(x.body));
check('regroupement : un seul message pour 3 blocages', ban.length === 1 && ban[0].title === '3 clients bloqués par CrowdSec' && ban[0].message.split('\n').length === 3);
check('événement non choisi par B : rien reçu sur B', !got.some((x) => x.url === '/b'));
got.length = 0;
store.audit('admin@example.com', 'mode urgence activé', 'pour 1 h');
await wait(200);
check('mode urgence : reçu par B seulement', got.length === 1 && got[0].url === '/b' && JSON.parse(got[0].body).event === 'lockdown.on');

// Anti-répétition gardée dans db.json (nouvelle version annoncée une seule fois)
got.length = 0;
notify.emit('update.available', { title: 'RPM 9.9.10', message: 'x', once: '9.9.10', onceFor: 3600e3 });
notify.emit('update.available', { title: 'RPM 9.9.10', message: 'x', once: '9.9.10', onceFor: 3600e3 });
await wait(200);
check('nouvelle version : un seul envoi, mémorisé', got.length === 1 && Object.keys(store.data.notifyOnce).some((k) => k === 'update.available|9.9.10'));

// Webhook désactivé
store.settings.notify.webhooks[1].enabled = false;
got.length = 0;
store.audit('admin@example.com', 'mode urgence activé', 'pour 1 h');
await wait(200);
check('webhook désactivé : rien envoyé', got.length === 0);

// État du dernier envoi, échec signalé
store.settings.notify.webhooks.push({ id: 'c', name: 'C', format: 'json', url: 'http://127.0.0.1:9/nulle-part', enabled: true, events: ['lockdown.on'], secret: '' });
const r = await notify.test(store.settings.notify.webhooks[2]);
check('échec d\'envoi : erreur enregistrée', !r.ok && notify.status('c')?.ok === false);

srv.close();
console.log(`${pass} réussis, ${fail} échoués`);
fs.rmSync(process.env.RPM_DATA_DIR, { recursive: true, force: true });
process.exit(fail ? 1 : 0);
