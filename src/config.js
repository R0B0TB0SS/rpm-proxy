// Configuration issue des variables d'environnement (voir /etc/rpm-proxy/rpm-proxy.env)
import path from 'node:path';

// Les anciennes variables GARDIEN_* (nom précédent du projet) restent acceptées
const env = new Proxy(process.env, {
  get: (e, k) => (typeof k === 'string' && k.startsWith('RPM_') ? e[k] ?? e[`GARDIEN_${k.slice(4)}`] : e[k]),
});

const dataDir = path.resolve(env.RPM_DATA_DIR || '/var/lib/rpm-proxy');

export const config = {
  dataDir,
  // Interface d'administration (comme le port 81 de Nginx Proxy Manager)
  adminHost: env.RPM_ADMIN_HOST || '0.0.0.0',
  adminPort: Number(env.RPM_ADMIN_PORT || 81),

  // Configuration nginx chargée par nginx. Avec l'assistant root (installation normale), elle est dans un
  // dossier root (/etc/nginx/rpm-proxy) : RPM la transmet à l'assistant par le socket, qui la contrôle et l'écrit (nginxStagingDir n'est plus utilisé).
  nginxDir: env.RPM_NGINX_DIR ? path.resolve(env.RPM_NGINX_DIR) : path.join(dataDir, 'nginx'),
  nginxStagingDir: env.RPM_NGINX_STAGING_DIR ? path.resolve(env.RPM_NGINX_STAGING_DIR) : path.join(dataDir, 'nginx-staging'),
  // Assistant root (socket Unix, groupe rpm-proxy). Vide : RPM agit lui-même (développement, ancienne installation root)
  helperSocket: env.RPM_HELPER_SOCKET || '',
  // Journaux nginx par hôte (rotation : /etc/logrotate.d/rpm-proxy)
  logDir: env.RPM_LOG_DIR || '/var/log/nginx/rpm',
  // Cache des ressources statiques (option « Mise en cache des ressources »)
  cacheDir: env.RPM_CACHE_DIR || '/var/cache/nginx/rpm',
  // Dossier du défi HTTP Let's Encrypt (installation normale : dossier root, hors des données de RPM)
  acmeWebroot: env.RPM_ACME_WEBROOT ? path.resolve(env.RPM_ACME_WEBROOT) : path.join(dataDir, 'acme'),
  customCertDir: path.join(dataDir, 'certs'),
  dnsCredDir: path.join(dataDir, 'dns-credentials'),
  letsencryptDir: env.RPM_LETSENCRYPT_DIR || '/etc/letsencrypt',

  // Source de la base IP → pays mensuelle ({ym} = AAAA-MM) ; par défaut, DB-IP Lite
  geoUpdateUrl: env.RPM_GEO_URL || '',
  nginxBin: env.RPM_NGINX_BIN || 'nginx',
  nginxConf: env.RPM_NGINX_CONF || '/etc/nginx/nginx.conf',
  nginxErrorLog: env.RPM_NGINX_ERROR_LOG || '/var/log/nginx/error.log',
  // Petit serveur local (127.0.0.1) qui indique quelle génération de configuration nginx est active
  nginxProbePort: Number(env.RPM_NGINX_PROBE_PORT || 8189),
  // Commande de rechargement (par défaut : signal à nginx)
  nginxReload: env.RPM_NGINX_RELOAD || 'nginx -s reload',
  certbotBin: env.RPM_CERTBOT_BIN || 'certbot',
  // Pare-feu applicatif : réglages ModSecurity installés par deploy/install.sh, et journal d'audit JSON
  wafBase: env.RPM_WAF_BASE || '/etc/modsecurity/rpm-proxy-crs.conf',
  wafAuditLog: env.RPM_WAF_AUDIT_LOG || '/var/log/nginx/rpm/modsec_audit.log',

  // Uniquement pour les tests avec un fournisseur OIDC en HTTP
  allowInsecureOidc: env.RPM_ALLOW_INSECURE_OIDC === '1',
  // Ne pas appliquer la config nginx (développement de l'interface)
  dryRun: env.RPM_DRY_RUN === '1',
  logLevel: env.RPM_LOG_LEVEL || 'info',
  // Faire confiance aux en-têtes X-Forwarded-* envoyés depuis les adresses de cette machine
  // (nginx local, y compris quand l'hôte proxy du panel vise l'IP réseau du conteneur)
  trustLocalIps: env.RPM_TRUST_LOCAL_IPS !== '0',
};
