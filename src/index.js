#!/usr/bin/env node
// RPM — gestionnaire de proxy inverse nginx avec SSO OpenID Connect
import * as crowdsec from './crowdsec.js';
import * as blocklists from './blocklists.js';
import * as geoupdate from './geoupdate.js';
import * as lockdown from './lockdown.js';
import * as hostsurge from './hostsurge.js';
import * as ct from './ct.js';
import * as notify from './notify.js';
import * as updater from '../deploy/updater.mjs';
import { scheduleLinkExpiry } from './edge.js';
import * as waf from './waf.js';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { config } from './config.js';
import { store } from './store.js';
import { hashPassword } from './util.js';
import { applyNginx, detectNginx } from './nginx.js';
import { refreshExpiry } from './certs.js';
import { buildAdmin } from './admin.js';
import { captureConsole } from './logs.js';

const cmd = process.argv[2] || 'serve';

function randomPassword() {
  return crypto.randomBytes(12).toString('base64url');
}

async function ensureInitialAdmin() {
  if (store.data.users.length) return;
  const password = randomPassword();
  store.data.users.push({ id: store.nextIdFor('users'), email: 'admin@example.com', name: 'Administrateur', passwordHash: await hashPassword(password), disabled: false, createdAt: new Date().toISOString() });
  store.save();
  const file = path.join(config.dataDir, 'initial-admin.txt');
  fs.writeFileSync(file, `E-mail : admin@example.com\nMot de passe : ${password}\n(Changez-le après la première connexion puis supprimez ce fichier.)\n`, { mode: 0o600 });
  console.log(`[rpm-proxy] Compte initial créé : admin@example.com — mot de passe dans ${file}`);
}

const mfaRequiredNote = (u) => ((store.settings.mfaRequired || 'admins') === 'all' || ((store.settings.mfaRequired || 'admins') === 'admins' && (u.role || 'admin') === 'admin') ? ' Elle sera à reconfigurer à la prochaine connexion.' : '');

async function resetAdmin() {
  store.load();
  const email = (process.argv[3] || 'admin@example.com').toLowerCase();
  const password = randomPassword();
  let u = store.data.users.find((x) => x.email === email);
  if (!u) {
    u = { id: store.nextIdFor('users'), email, name: 'Administrateur', createdAt: new Date().toISOString() };
    store.data.users.push(u);
  }
  u.passwordHash = await hashPassword(password);
  u.disabled = false;
  u.role = 'admin';
  // Téléphone perdu : la double authentification est réinitialisée (à reconfigurer à la connexion)
  delete u.totp;
  delete u.totpPending;
  store.settings.localLoginEnabled = true;
  store.audit('cli', 'réinitialisation administrateur', email);
  store.save();
  console.log(`Connexion par mot de passe réactivée.\nE-mail : ${email}\nMot de passe : ${password}\nRedémarrez le service : systemctl restart rpm-proxy`);
}

async function serve() {
  captureConsole();
  store.load();
  await ensureInitialAdmin();
  const version = await detectNginx();
  console.log(`[rpm-proxy] nginx ${version}, données dans ${config.dataDir}`);
  refreshExpiry();
  try {
    await applyNginx();
    console.log('[rpm-proxy] configuration nginx appliquée');
  } catch (e) {
    console.error('[rpm-proxy] ÉCHEC de l\'application de la configuration nginx :', e.message);
  }

  // CrowdSec : lecture continue des journaux et blocage des clients suspects
  crowdsec.setApplier(() => applyNginx());
  crowdsec.start();
  // Listes de blocage communautaires : cache local puis mises à jour périodiques
  blocklists.setApplier(() => applyNginx());
  blocklists.start();
  // Base IP → pays : mise à jour mensuelle depuis DB-IP
  geoupdate.setApplier(() => applyNginx());
  geoupdate.start();
  // Liens d'accès temporaires : nginx régénéré à chaque expiration
  scheduleLinkExpiry(() => applyNginx());
  // Alertes du pare-feu applicatif (journal d'audit ModSecurity)
  waf.start();
  // Mode urgence : fin des périodes limitées et déclenchement automatique sur pic de trafic
  lockdown.setApplier(() => applyNginx());
  lockdown.start();
  // Pics de trafic par hôte : alerte ou limitation temporaire du seul hôte concerné
  hostsurge.setApplier(() => applyNginx());
  hostsurge.start();
  // Certificate Transparency : certificats émis pour vos domaines ailleurs que par RPM
  ct.start();
  // Notifications par webhook, et résultat de la dernière mise à jour
  notify.start(JSON.parse(fs.readFileSync(new URL('../package.json', import.meta.url), 'utf8')).version);
  try {
    notify.updateResult(updater.status());
  } catch { /* état de mise à jour illisible */ }

  const admin = buildAdmin();
  await admin.listen({ host: config.adminHost, port: config.adminPort });
  console.log(`[rpm-proxy] administration sur http://${config.adminHost}:${config.adminPort}`);

  // Rafraîchit les dates d'expiration (certbot.timer gère le renouvellement)
  setInterval(() => refreshExpiry(), 6 * 3600e3).unref();
  // Vérification périodique des comptes SSO auprès du fournisseur (si activée dans Paramètres → SSO)
  const { sweep: ssoSweep, SWEEP_MS } = await import('./ssoverify.js');
  const ssoTick = () => ssoSweep().catch((e) => console.error('[rpm-proxy] vérification SSO :', e.message));
  setTimeout(ssoTick, 60e3).unref();
  setInterval(ssoTick, SWEEP_MS).unref();
  // Purge des sessions d'administration expirées
  setInterval(() => {
    const n = store.data.sessions.length;
    store.data.sessions = store.data.sessions.filter((s) => s.expiresAt > Date.now());
    if (store.data.sessions.length !== n) store.save();
  }, 3600e3).unref();

  const stop = async () => {
    await admin.close();
    process.exit(0);
  };
  process.on('SIGTERM', stop);
  process.on('SIGINT', stop);
}

switch (cmd) {
  case 'serve':
    await serve();
    break;
  case 'reset-admin':
    await resetAdmin();
    break;
  case 'reset-2fa': {
    // Secours : réinitialiser la double authentification d'un compte (téléphone perdu)
    store.load();
    const email = String(process.argv[3] || '').toLowerCase();
    const u = store.data.users.find((x) => x.email === email);
    if (!u) {
      console.error(`Compte introuvable : ${email || '(aucun e-mail donné)'}\nUsage : rpm-proxy reset-2fa <e-mail>`);
      process.exit(1);
    }
    delete u.totp;
    delete u.totpPending;
    store.data.sessions = store.data.sessions.filter((x) => x.userId !== u.id);
    store.audit('cli', 'double authentification réinitialisée', email);
    store.save();
    console.log(`Double authentification réinitialisée pour ${email}.${mfaRequiredNote(u)}\nRedémarrez le service : systemctl restart rpm-proxy`);
    break;
  }
  case 'apply':
    store.load();
    await detectNginx();
    await applyNginx();
    console.log('Configuration nginx appliquée.');
    break;
  case 'lockdown-off': {
    // Secours : désactiver le mode urgence (service arrêté par l'outil « rpm-proxy »)
    store.load();
    store.settings.lockdown = { active: false, endedAt: new Date().toISOString(), endedBy: 'commande' };
    store.audit('commande', 'mode urgence désactivé', 'rpm-proxy lockdown-off');
    store.save();
    await detectNginx();
    await applyNginx();
    console.log('Mode urgence désactivé.');
    break;
  }
  case 'sso-verify-off': {
    // Secours : arrêter la vérification des comptes SSO (fournisseur sans offline_access, panne prolongée…)
    const { spawnSync } = await import('node:child_process');
    const active = process.getuid?.() === 0 && spawnSync('systemctl', ['is-active', '--quiet', 'rpm-proxy']).status === 0;
    if (active) spawnSync('systemctl', ['stop', 'rpm-proxy'], { stdio: 'inherit' });
    store.load();
    store.settings.oidc.verifyAccounts = false;
    store.audit('ligne de commande', 'vérification des comptes SSO désactivée', 'rpm-proxy sso-verify-off');
    store.save();
    if (active) spawnSync('systemctl', ['start', 'rpm-proxy'], { stdio: 'inherit' });
    console.log(`Vérification des comptes SSO désactivée.${active ? ' Service redémarré.' : ''}`);
    break;
  }
  case 'geo-off': {
    // Secours : désactiver le blocage par pays global (si l'on s'est fermé la porte du panel)
    const { spawnSync } = await import('node:child_process');
    // Sans root (installation normale), l'outil « rpm-proxy » arrête et relance le service lui-même
    const active = process.getuid?.() === 0 && spawnSync('systemctl', ['is-active', '--quiet', 'rpm-proxy']).status === 0;
    if (active) spawnSync('systemctl', ['stop', 'rpm-proxy'], { stdio: 'inherit' });
    store.load();
    store.settings.geoBlock = { mode: 'off', countries: [], panel: false };
    store.save();
    await detectNginx();
    await applyNginx();
    if (active) spawnSync('systemctl', ['start', 'rpm-proxy'], { stdio: 'inherit' });
    console.log(`Blocage par pays global désactivé.${active ? ' Service redémarré.' : ''}`);
    break;
  }
  case 'crowdsec-unban': {
    // Secours : débloquer une adresse (ou toutes) sans passer par le panel
    const ip = process.argv[3];
    if (!ip) {
      console.log('Usage : rpm-proxy crowdsec-unban <ip|all>');
      process.exit(1);
    }
    // Le service garde ses données en mémoire : on l'arrête le temps de la modification
    const { spawnSync } = await import('node:child_process');
    // Sans root (installation normale), l'outil « rpm-proxy » arrête et relance le service lui-même
    const active = process.getuid?.() === 0 && spawnSync('systemctl', ['is-active', '--quiet', 'rpm-proxy']).status === 0;
    if (active) spawnSync('systemctl', ['stop', 'rpm-proxy'], { stdio: 'inherit' });
    store.load();
    const n = crowdsec.unbanIp(ip, 'ligne de commande');
    await detectNginx();
    await applyNginx();
    if (active) spawnSync('systemctl', ['start', 'rpm-proxy'], { stdio: 'inherit' });
    console.log(`${n} client(s) débloqué(s).${active ? ' Service redémarré.' : ''}`);
    break;
  }
  // Gestion en ligne de commande (scripts, infrastructure as code) : voir src/cli.js
  case 'host':
  case 'stream':
  case 'cert':
  case 'link':
  case 'export': {
    const { main } = await import('./cli.js');
    process.exitCode = await main(process.argv.slice(2));
    break;
  }
  case 'backup':
    store.load();
    store.backup();
    console.log('Sauvegarde créée dans', path.join(config.dataDir, 'backups'));
    break;
  default:
    console.log('Usage : rpm-proxy [serve|reset-admin [email]|apply|backup|renumber|crowdsec-unban <ip|all>|geo-off|lockdown-off|sso-verify-off|reset-2fa <e-mail>]\n       rpm-proxy host|stream|cert|link|export … (rpm-proxy host --help)');
    process.exit(1);
}
