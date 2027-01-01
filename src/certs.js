// Certificats : Let's Encrypt (certbot, HTTP-01 ou DNS-01) et certificats importés
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { spawn } from 'node:child_process';
import { config } from './config.js';
import { store } from './store.js';
import * as notify from './notify.js';
import { helperEnabled, helperCall } from './privileged.js';
import { applyNginx } from './nginx.js';

// Plugins DNS courants (paquets Debian 13)
export const DNS_PROVIDERS = {
  cloudflare: { label: 'Cloudflare', pkg: 'python3-certbot-dns-cloudflare', example: 'dns_cloudflare_api_token = 0123456789abcdef' },
  ovh: { label: 'OVH', pkg: 'python3-certbot-dns-ovh', example: 'dns_ovh_endpoint = ovh-eu\ndns_ovh_application_key = ...\ndns_ovh_application_secret = ...\ndns_ovh_consumer_key = ...' },
  digitalocean: { label: 'DigitalOcean', pkg: 'python3-certbot-dns-digitalocean', example: 'dns_digitalocean_token = ...' },
  rfc2136: { label: 'RFC 2136 (BIND, PowerDNS…)', pkg: 'python3-certbot-dns-rfc2136', example: 'dns_rfc2136_server = 192.0.2.1\ndns_rfc2136_port = 53\ndns_rfc2136_name = certbot.\ndns_rfc2136_secret = ...\ndns_rfc2136_algorithm = HMAC-SHA512' },
  linode: { label: 'Linode', pkg: 'python3-certbot-dns-linode', example: 'dns_linode_key = ...' },
  dnsimple: { label: 'DNSimple', pkg: 'python3-certbot-dns-dnsimple', example: 'dns_dnsimple_token = ...' },
  gandi: { label: 'Gandi', pkg: 'python3-certbot-dns-gandi', example: 'dns_gandi_token = ...' },
};

// Types de clé proposés pour Let's Encrypt (les anciennes valeurs « ecdsa » / « rsa » restent acceptées)
// Recommandations actuelles (Let's Encrypt, décembre 2026) : ECDSA P-384 par défaut, RSA 3072 si RSA est
// nécessaire ; P-256 et RSA 2048 restent émis mais sont déconseillés (weak : signalés dans l'interface)
export const KEY_TYPES = {
  'ecdsa-384': { label: 'ECDSA P-384 (recommandé)', args: ['--key-type', 'ecdsa', '--elliptic-curve', 'secp384r1'] },
  'rsa-3072': { label: 'RSA 3072 (si un client exige RSA)', args: ['--key-type', 'rsa', '--rsa-key-size', '3072'] },
  'rsa-4096': { label: 'RSA 4096', args: ['--key-type', 'rsa', '--rsa-key-size', '4096'] },
  'ecdsa-256': { label: 'ECDSA P-256 (déconseillé)', weak: true, args: ['--key-type', 'ecdsa', '--elliptic-curve', 'secp256r1'] },
  'rsa-2048': { label: 'RSA 2048 (déconseillé)', weak: true, args: ['--key-type', 'rsa', '--rsa-key-size', '2048'] },
};
export const DEFAULT_KEY_TYPE = 'ecdsa-384';
export function normalizeKeyType(k) {
  if (k === 'rsa') return 'rsa-4096';
  // ancienne valeur « ecdsa » (sans courbe) ou absente : type recommandé
  if (k === 'ecdsa' || !KEY_TYPES[k]) return DEFAULT_KEY_TYPE;
  return k;
}
// Clé réellement présente sur le certificat (« ECDSA P-256 », « RSA 2048 »…) jugée trop faible aujourd'hui
export function weakKey(label) {
  return /^ECDSA P-256$|^RSA (1024|2048)$/.test(String(label || ''));
}

// Nom du certificat chez certbot. Les certificats créés par l'ancienne version (Gardien)
// gardent leur nom « gardien-<id> » pour que leur renouvellement continue de fonctionner.
export function certName(cert) {
  return cert.certName || `rpm-${cert.id}`;
}

// Nom libre pour un nouveau certificat : après « rpm-proxy renumber », un certificat garde son ancien nom chez certbot,
// et ce nom peut être celui que donnerait le nouveau numéro. Le réutiliser remplacerait le certificat de l'autre.
export function freeCertName(id) {
  const used = new Set(store.data.certificates.map(certName));
  let n = id;
  while (used.has(`rpm-${n}`) || fs.existsSync(path.join(config.letsencryptDir, 'live', `rpm-${n}`))) n += 1e6;
  return `rpm-${n}`;
}

// Dossier d'un certificat importé : même règle
const customDir = (cert) => path.basename(cert.certDir || `custom-${cert.id}`);
export function freeCertDir(id) {
  const used = new Set(store.data.certificates.filter((c) => c.provider !== 'letsencrypt').map(customDir));
  let n = id;
  while (used.has(`custom-${n}`) || fs.existsSync(path.join(config.customCertDir, `custom-${n}`))) n += 1e6;
  return `custom-${n}`;
}

export function certFiles(cert) {
  if (cert.provider === 'letsencrypt') {
    const dir = path.join(config.letsencryptDir, 'live', certName(cert));
    return { cert: path.join(dir, 'fullchain.pem'), key: path.join(dir, 'privkey.pem') };
  }
  const dir = path.join(config.customCertDir, customDir(cert));
  return { cert: path.join(dir, 'fullchain.pem'), key: path.join(dir, 'privkey.pem') };
}

// Lit la date d'expiration et les noms du certificat présent sur disque
export function inspect(cert) {
  try {
    const pem = fs.readFileSync(certFiles(cert).cert, 'utf8');
    const x = new crypto.X509Certificate(pem);
    const names = (x.subjectAltName || '').split(',').map((s) => s.trim().replace(/^DNS:/, '')).filter(Boolean);
    // Type de clé réellement présent (vaut aussi pour les certificats importés)
    let key = null;
    try {
      const pk = x.publicKey;
      const det = pk.asymmetricKeyDetails || {};
      if (pk.asymmetricKeyType === 'ec') key = `ECDSA ${{ prime256v1: 'P-256', secp384r1: 'P-384', secp521r1: 'P-521' }[det.namedCurve] || det.namedCurve || ''}`.trim();
      else if (pk.asymmetricKeyType === 'rsa') key = `RSA ${det.modulusLength || ''}`.trim();
      else key = (pk.asymmetricKeyType || '').toUpperCase() || null;
    } catch { /* type inconnu */ }
    return { expiresAt: new Date(x.validTo).toISOString(), issuer: x.issuer.split('\n').find((l) => l.startsWith('O=') || l.startsWith('CN='))?.slice(2) || x.issuer, names, key };
  } catch {
    return null;
  }
}

export function publicCert(cert) {
  const { dnsCredentials, ...rest } = cert;
  const onDisk = inspect(cert);
  const weak = onDisk?.key ? weakKey(onDisk.key) : !!KEY_TYPES[normalizeKeyType(cert.keyType)]?.weak && cert.provider === 'letsencrypt';
  return { ...rest, hasDnsCredentials: !!dnsCredentials, onDisk, weakKey: weak, running: !!jobs.get(cert.id)?.running };
}

// Import d'un certificat personnalisé (PEM)
export function saveCustom(cert, certPem, keyPem, chainPem = '') {
  let x509;
  try {
    x509 = new crypto.X509Certificate(certPem);
  } catch {
    throw Object.assign(new Error('Certificat PEM invalide'), { statusCode: 400 });
  }
  let key;
  try {
    key = crypto.createPrivateKey(keyPem);
  } catch {
    throw Object.assign(new Error('Clé privée PEM invalide (une clé chiffrée par mot de passe n\'est pas prise en charge)'), { statusCode: 400 });
  }
  if (!x509.checkPrivateKey(key)) throw Object.assign(new Error('La clé privée ne correspond pas au certificat'), { statusCode: 400 });
  const files = certFiles(cert);
  fs.mkdirSync(path.dirname(files.cert), { recursive: true, mode: 0o700 });
  fs.writeFileSync(files.cert, certPem.trim() + '\n' + (chainPem.trim() ? chainPem.trim() + '\n' : ''), { mode: 0o644 });
  fs.writeFileSync(files.key, keyPem.trim() + '\n', { mode: 0o600 });
}

const jobs = new Map(); // id -> { log }

export function jobLog(id) {
  return jobs.get(id)?.log || null;
}

function run(cmd, args, log) {
  // Installation sans root : certbot est lancé par l'assistant root (arguments vérifiés)
  if (helperEnabled()) {
    log.push(`$ ${cmd} ${args.map((a) => (/\s/.test(a) ? `"${a}"` : a)).join(' ')}`);
    // Identifiants DNS : contenu transmis à l'assistant (il ne lit aucun fichier de RPM)
    const ci = args.findIndex((x) => /^--dns-.+-credentials$/.test(x));
    let credentials;
    try {
      if (ci >= 0) credentials = fs.readFileSync(args[ci + 1], 'utf8');
    } catch (e) {
      log.push(`Erreur : identifiants DNS illisibles (${e.message})`);
      return Promise.resolve(1);
    }
    return helperCall({ action: 'certbot', args, credentials }, 16 * 60e3)
      .then((r) => {
        log.push(...(r.output || []));
        return r.code ?? 1;
      })
      .catch((e) => {
        log.push(`Erreur : ${e.message}`);
        return 1;
      });
  }
  return new Promise((resolve) => {
    log.push(`$ ${cmd} ${args.map((a) => (/\s/.test(a) ? `"${a}"` : a)).join(' ')}`);
    let child;
    try {
      child = spawn(cmd, args, { stdio: ['ignore', 'pipe', 'pipe'] });
    } catch (e) {
      log.push(String(e.message));
      return resolve(1);
    }
    const onData = (b) => log.push(...b.toString().split('\n').filter(Boolean));
    child.stdout.on('data', onData);
    child.stderr.on('data', onData);
    child.on('error', (e) => {
      log.push(`Erreur : ${e.message}`);
      resolve(127);
    });
    child.on('close', (code) => resolve(code));
  });
}

function certbotArgs(cert, email) {
  const args = ['certonly', '--non-interactive', '--agree-tos', '--keep-until-expiring', '--expand',
    '--cert-name', certName(cert), '--email', email,
    '--config-dir', config.letsencryptDir];
  if (cert.staging) args.push('--test-cert');
  args.push(...KEY_TYPES[normalizeKeyType(cert.keyType)].args);
  if (cert.dnsChallenge) {
    fs.mkdirSync(config.dnsCredDir, { recursive: true, mode: 0o700 });
    const credFile = path.join(config.dnsCredDir, `${certName(cert)}.ini`);
    fs.writeFileSync(credFile, (cert.dnsCredentials || '') + '\n', { mode: 0o600 });
    const p = cert.dnsProvider;
    args.push('--authenticator', `dns-${p}`, `--dns-${p}-credentials`, credFile);
    if (cert.propagationSeconds) args.push(`--dns-${p}-propagation-seconds`, String(cert.propagationSeconds));
  } else {
    args.push('--webroot', '-w', config.acmeWebroot);
  }
  for (const d of cert.domains) args.push('-d', d);
  return args;
}

// certbot refuse deux exécutions simultanées (« Another instance of Certbot is already running ») :
// les demandes passent une par une
let queue = Promise.resolve();

// Lance l'obtention / le renouvellement en arrière-plan
export function requestLetsEncrypt(cert, { force = false } = {}) {
  // Demande déjà en cours (ex. type de clé changé juste après la création) : relancée ensuite, pas ignorée
  const cur = jobs.get(cert.id);
  if (cur?.running) {
    cur.again = true;
    return;
  }
  const email = store.settings.letsencryptEmail;
  const log = [];
  const job = { log, running: true };
  jobs.set(cert.id, job);
  cert.status = 'pending';
  cert.lastError = null;
  store.save();
  log.push('En attente des autres demandes de certificat…');
  queue = queue.then(() => work()).catch(() => {});
  async function work() {
    log.length = 0;
    if (!email) {
      log.push('Aucune adresse e-mail Let\'s Encrypt n\'est configurée (Paramètres → Général).');
      return finish(1);
    }
    try {
      fs.mkdirSync(config.acmeWebroot, { recursive: true });
    } catch { /* installation sans root : créé par l'assistant */ }
    const args = certbotArgs(cert, email);
    if (force) args.push('--force-renewal');
    const code = await run(config.certbotBin, args, log);
    if (code === 127 || (code !== 0 && cert.dnsChallenge && log.some((l) => /not.*(installed|found)|unrecognized arguments.*dns-/i.test(l)))) {
      log.push(`Astuce : installez le plugin avec « apt install ${DNS_PROVIDERS[cert.dnsProvider]?.pkg || `python3-certbot-dns-${cert.dnsProvider}`} ».`);
    }
    return finish(code);
  }

  async function finish(code) {
    const c = store.data.certificates.find((x) => x.id === cert.id);
    job.running = false;
    if (!c) return;
    if (job.again) {
      // nouvelle demande arrivée pendant celle-ci : on la traite avec les réglages actuels
      requestLetsEncrypt(c, { force: true });
      return;
    }
    if (code === 0) {
      c.status = 'valid';
      c.lastError = null;
      const info = inspect(c);
      if (info) c.expiresAt = info.expiresAt;
      // certbot a réussi mais RPM ne peut pas lire le certificat : nginx ne l'utiliserait pas, on le signale
      else c.lastError = `Certificat obtenu, mais illisible par RPM (droits sur ${config.letsencryptDir}). Relancez l'installation (deploy/install.sh) pour corriger les droits.`;
      store.audit(null, 'certificat obtenu', c.domains.join(', '));
      store.save();
      try {
        await applyNginx();
      } catch (e) {
        c.lastError = e.message;
        store.save();
      }
    } else {
      c.status = 'error';
      c.lastError = log.slice(-15).join('\n');
      store.save();
      notify.emit('cert.failed', { title: 'Échec du certificat', message: `${c.domains.join(', ')}\n${log.slice(-4).join('\n').slice(0, 800)}` });
    }
  }
}

export async function revokeAndDelete(cert) {
  if (cert.provider === 'letsencrypt') {
    const log = [];
    const p = queue.then(() => run(config.certbotBin, ['delete', '--non-interactive', '--cert-name', certName(cert), '--config-dir', config.letsencryptDir], log));
    queue = p.catch(() => {});
    await p;
    fs.rmSync(path.join(config.dnsCredDir, `${certName(cert)}.ini`), { force: true });
  } else {
    fs.rmSync(path.dirname(certFiles(cert).cert), { recursive: true, force: true });
  }
}

// Met à jour les dates d'expiration (certbot.timer renouvelle tout seul)
export function refreshExpiry() {
  let changed = false;
  for (const c of store.data.certificates) {
    const info = inspect(c);
    // Renouvelé par certbot.timer (nouvelle date d'expiration plus lointaine)
    if (info && c.expiresAt && Date.parse(info.expiresAt) > Date.parse(c.expiresAt) + 86400e3) {
      notify.emit('cert.obtained', { title: 'Certificat renouvelé', message: `${c.domains.join(', ')} — valable jusqu'au ${info.expiresAt.slice(0, 10)}` });
    }
    // Expiration proche : un rappel par jour et par certificat
    const exp = Date.parse(info?.expiresAt || c.expiresAt || '');
    if (exp && exp - Date.now() < 14 * 86400e3) {
      const days = Math.max(0, Math.floor((exp - Date.now()) / 86400e3));
      notify.emit('cert.expiring', { title: exp < Date.now() ? 'Certificat expiré' : 'Certificat bientôt expiré', message: `${c.domains.join(', ')} — ${exp < Date.now() ? 'expiré' : `expire dans ${days} jour${days > 1 ? 's' : ''}`} (${new Date(exp).toISOString().slice(0, 10)})${c.provider === 'letsencrypt' ? '. Le renouvellement automatique semble bloqué.' : '. Certificat importé : à remplacer.'}`, once: `cert-${c.id}` });
    }
    if (info && info.expiresAt !== c.expiresAt) {
      c.expiresAt = info.expiresAt;
      if (c.status !== 'pending') c.status = 'valid';
      changed = true;
    }
  }
  if (changed) store.save();
}
