#!/usr/bin/env bash
# Installation ET mise à jour de RPM dans un conteneur Debian 13 (Trixie).
# À lancer en root depuis le dossier extrait de l'archive : ./deploy/install.sh
#
# Le script peut être relancé autant de fois que nécessaire : il remplace uniquement
# le code de l'application (/opt/rpm-proxy). Les données (/var/lib/rpm-proxy), la
# configuration (/etc/rpm-proxy) et les certificats (/etc/letsencrypt) sont conservés.
# Une installation de l'ancienne version « Gardien » est migrée automatiquement.
#
# Depuis 0.6.0, RPM tourne sous l'utilisateur dédié « rpm-proxy » (sans privilèges). Les opérations root
# (tester et recharger nginx, certbot, vider un cache) passent par un assistant root qui vérifie chaque
# demande (rpm-proxy-helper.socket). La configuration nginx active est dans /etc/nginx/rpm-proxy.
set -euo pipefail

APP_DIR=/opt/rpm-proxy
DATA_DIR=/var/lib/rpm-proxy
ACME_DIR=/var/lib/rpm-proxy-acme
ENV_FILE=/etc/rpm-proxy/rpm-proxy.env
SRC_DIR="$(cd "$(dirname "$0")/.." && pwd)"

[[ $EUID -eq 0 ]] || { echo "Lancez ce script en root."; exit 1; }
. /etc/os-release
if [[ ${ID:-} != debian ]]; then
  echo "Attention : prévu pour Debian 13, système détecté : ${PRETTY_NAME:-inconnu}."
fi

echo "==> Paquets système"
export DEBIAN_FRONTEND=noninteractive
# Mise à jour sans accès aux dépôts (hors ligne) : on continue avec les paquets déjà installés
if ! apt-get update -q; then
  [[ -d $APP_DIR ]] || { echo "Dépôts Debian injoignables : installation impossible."; exit 1; }
  echo "    Dépôts injoignables : paquets système non mis à jour"
fi
apt-get install -y -q nginx libnginx-mod-stream certbot nodejs ca-certificates openssl curl logrotate acl || [[ -d $APP_DIR ]]
# Pare-feu applicatif (facultatif) : ModSecurity et les règles OWASP CRS, si le dépôt les propose
if apt-get install -y -q libnginx-mod-http-modsecurity modsecurity-crs >/dev/null 2>&1; then
  echo "    ModSecurity + OWASP CRS installés (pare-feu applicatif disponible)"
else
  echo "    ModSecurity indisponible dans les dépôts : le pare-feu applicatif ne sera pas proposé"
fi
NODE_MAJOR=$(node -p 'process.versions.node.split(".")[0]')
NODE_MINOR=$(node -p 'process.versions.node.split(".")[1]')
if (( NODE_MAJOR < 20 || (NODE_MAJOR == 20 && NODE_MINOR < 19) )); then
  echo "Node.js >= 20.19 requis (trouvé $(node -v))."; exit 1
fi

UPGRADE=0
[[ -d $APP_DIR ]] && UPGRADE=1

# ---------------------------------------------------------------------------
# Migration depuis « Gardien » (ancien nom du projet), sans perte de données
# ---------------------------------------------------------------------------
if [[ -d /var/lib/gardien && ! -L /var/lib/gardien && ! -e $DATA_DIR ]]; then
  echo "==> Migration de l'installation Gardien vers RPM"
  UPGRADE=1
  systemctl stop gardien 2>/dev/null || true
  systemctl disable gardien 2>/dev/null || true
  BACKUP=/root/gardien-avant-migration-$(date +%Y%m%d-%H%M%S).tar.gz
  tar czf "$BACKUP" /var/lib/gardien /etc/gardien /etc/letsencrypt /etc/nginx 2>/dev/null || true
  echo "    sauvegarde : $BACKUP"
  mv /var/lib/gardien "$DATA_DIR"
  ln -s "$DATA_DIR" /var/lib/gardien
  mkdir -p /etc/rpm-proxy
  if [[ -f /etc/gardien/gardien.env && ! -f $ENV_FILE ]]; then
    sed -e 's/GARDIEN_/RPM_/g' -e 's#/var/lib/gardien#/var/lib/rpm-proxy#g' -e 's/Gardien/RPM/g' -e 's/systemctl restart gardien/systemctl restart rpm-proxy/' \
      /etc/gardien/gardien.env > "$ENV_FILE"
    chmod 600 "$ENV_FILE"
  fi
  if ls /etc/letsencrypt/renewal/*.conf >/dev/null 2>&1; then
    sed -i 's#/var/lib/gardien/#/var/lib/rpm-proxy/#g' /etc/letsencrypt/renewal/*.conf
  fi
  sed -i 's#/var/lib/gardien/nginx/stream.con#/var/lib/rpm-proxy/nginx/stream.con#; s/gérés par Gardien/gérés par RPM/' /etc/nginx/nginx.conf
  rm -f /etc/nginx/conf.d/gardien.conf /etc/systemd/system/gardien.service /usr/local/bin/gardien \
        /etc/letsencrypt/renewal-hooks/deploy/gardien-reload-nginx.sh
  rm -rf /opt/gardien /etc/gardien
  systemctl daemon-reload
fi

echo "==> Application dans $APP_DIR"
systemctl stop rpm-proxy 2>/dev/null || true
mkdir -p "$APP_DIR"
rm -rf "$APP_DIR"/{src,public,geo,node_modules,deploy}
cp -a "$SRC_DIR"/{src,public,geo,node_modules,deploy,package.json} "$APP_DIR"/
for f in README.md CHANGELOG.md MANIFEST SIGNATURE; do
  if [[ -f $SRC_DIR/$f ]]; then cp "$SRC_DIR/$f" "$APP_DIR"/; else rm -f "$APP_DIR/$f"; fi
done
# Mises à jour : sauvegardes, journaux et état (lisibles par le panel, modifiables par root seulement)
install -d -o root -g root -m 755 /var/lib/rpm-proxy-updates
install -d -o root -g root -m 755 /etc/rpm-proxy/update-keys
# Le code appartient à root : l'utilisateur rpm-proxy ne peut pas le modifier
chown -R root:root "$APP_DIR"
chmod -R go-w "$APP_DIR"

echo "==> Utilisateur dédié « rpm-proxy »"
getent group rpm-proxy >/dev/null || groupadd --system rpm-proxy
if ! id rpm-proxy >/dev/null 2>&1; then
  useradd --system --gid rpm-proxy --groups adm --home-dir "$DATA_DIR" --no-create-home --shell /usr/sbin/nologin rpm-proxy
else
  usermod -a -G adm rpm-proxy
fi
mkdir -p "$DATA_DIR"
chown -R rpm-proxy:rpm-proxy "$DATA_DIR"
chmod 750 "$DATA_DIR"
# Dossier du défi HTTP Let's Encrypt : à root (certbot y écrit en root), lisible par nginx
mkdir -p "$ACME_DIR" && chown root:root "$ACME_DIR" && chmod 755 "$ACME_DIR"
if [[ -d $DATA_DIR/acme && ! -L $DATA_DIR/acme ]]; then
  cp -a "$DATA_DIR/acme/." "$ACME_DIR/" 2>/dev/null || true
  chown -R root:root "$ACME_DIR"
  rm -rf "$DATA_DIR/acme"
fi
if ls /etc/letsencrypt/renewal/*.conf >/dev/null 2>&1; then
  sed -i "s#$DATA_DIR/acme#$ACME_DIR#g" /etc/letsencrypt/renewal/*.conf
fi
# Certificats lisibles par RPM (dates d'expiration) ; les clés privées restent à root seulement
fix_le_perms() {
  for d in /etc/letsencrypt/live /etc/letsencrypt/archive; do
    [[ -d $d ]] || continue
    chgrp rpm-proxy "$d" 2>/dev/null || true
    chmod 750 "$d"
    find "$d" -mindepth 1 -maxdepth 1 -type d -exec chgrp rpm-proxy {} + -exec chmod 750 {} +
  done
}
fix_le_perms

echo "==> Configuration"
mkdir -p /etc/rpm-proxy
if [[ ! -f $ENV_FILE ]]; then
  cat > "$ENV_FILE" <<'EOF'
# Configuration de RPM (redémarrer après modification : systemctl restart rpm-proxy)
RPM_DATA_DIR=/var/lib/rpm-proxy
# Adresse et port du panel d'administration
RPM_ADMIN_HOST=0.0.0.0
RPM_ADMIN_PORT=81
RPM_NGINX_RELOAD="systemctl reload nginx"
EOF
fi
chmod 600 "$ENV_FILE"
# Installation sans root (0.6.0) : assistant root et configuration nginx dans /etc/nginx/rpm-proxy
ensure_env() { grep -q "^$1=" "$ENV_FILE" || echo "$1=$2" >> "$ENV_FILE"; }
ensure_env RPM_HELPER_SOCKET /run/rpm-proxy-helper.sock
ensure_env RPM_NGINX_DIR /etc/nginx/rpm-proxy
ensure_env RPM_ACME_WEBROOT "$ACME_DIR"
ensure_env RPM_NGINX_RELOAD '"systemctl reload nginx"'
NGX_DIR=$(grep -oP '^RPM_NGINX_DIR=\K.*' "$ENV_FILE")

cat > /usr/local/bin/rpm-proxy <<'EOF'
#!/usr/bin/env bash
# Outil en ligne de commande (en root) :
#   rpm-proxy reset-admin [email] | reset-2fa <email> | geo-off | lockdown-off | sso-verify-off | crowdsec-unban <ip|all> | apply | backup
#   rpm-proxy update <archive.tar.gz> [--oui] [--non-signee] | rollback [version] | update-status | trust-key <cle.pub>
#   rpm-proxy renumber [--apercu] [--oui] : remet en ordre les numéros des hôtes, streams, certificats…
#   rpm-proxy host|stream|cert|link|export … : gestion par l'API du service en marche (rpm-proxy host --help)
# Les commandes s'exécutent sous l'utilisateur rpm-proxy (les données gardent le bon propriétaire).
set -a; . /etc/rpm-proxy/rpm-proxy.env; set +a
[[ $EUID -eq 0 ]] || { echo "Lancez cette commande en root."; exit 1; }
as_rpm() { runuser -u rpm-proxy -- node /opt/rpm-proxy/src/index.js "$@"; }
case "${1:-}" in
  # Mise à jour : en root, indépendante du service RPM et de l'assistant (fonctionne même s'ils sont arrêtés)
  update|rollback|update-status|trust-key)
    exec node /opt/rpm-proxy/deploy/updater.mjs "$@" ;;
  # Numéros des éléments remis en ordre (1, 2, 3… par type) : en root, car les journaux sont renommés
  renumber)
    shift; exec node /opt/rpm-proxy/deploy/renumber.mjs "$@" ;;
  # Gestion par l'API du service : en root (lecture de la clé de l'instance, fichier d'export dans le dossier courant)
  host|stream|cert|link|export)
    exec node /opt/rpm-proxy/src/cli.js "$@" ;;
  reset-admin|reset-2fa|geo-off|lockdown-off|sso-verify-off|crowdsec-unban)
    systemctl stop rpm-proxy
    rc=0; as_rpm "$@" || rc=$?
    systemctl start rpm-proxy
    exit $rc ;;
  *) as_rpm "$@" ;;
esac
EOF
chmod 755 /usr/local/bin/rpm-proxy
# Lien dans /usr/bin : la commande reste trouvée quand /usr/local/bin manque au PATH (console Proxmox,
# « pct enter », cron…). Un fichier /usr/bin/rpm-proxy qui ne serait pas un lien n'est jamais remplacé.
CLI_LINK=/usr/bin/rpm-proxy
if [[ -L $CLI_LINK || ! -e $CLI_LINK ]]; then ln -sfn /usr/local/bin/rpm-proxy "$CLI_LINK"; else echo "   (!) $CLI_LINK existe déjà et n'est pas un lien : laissé tel quel"; fi

echo "==> Assistant root (socket réservé au groupe rpm-proxy)"
cat > /etc/systemd/system/rpm-proxy-helper.socket <<'EOF'
[Unit]
Description=RPM - assistant root (nginx, certbot)

[Socket]
ListenStream=/run/rpm-proxy-helper.sock
SocketUser=root
SocketGroup=rpm-proxy
SocketMode=0660
Accept=yes
MaxConnections=16

[Install]
WantedBy=sockets.target
EOF
cat > /etc/systemd/system/rpm-proxy-helper@.service <<'EOF'
[Unit]
Description=RPM - assistant root (une demande)

[Service]
Type=simple
EnvironmentFile=/etc/rpm-proxy/rpm-proxy.env
ExecStart=/usr/bin/node /opt/rpm-proxy/deploy/rpm-proxy-helper.mjs
StandardInput=socket
StandardOutput=socket
StandardError=journal
RuntimeMaxSec=1200
EOF
systemctl daemon-reload
systemctl enable rpm-proxy-helper.socket >/dev/null
systemctl restart rpm-proxy-helper.socket

echo "==> nginx"
rm -f /etc/nginx/sites-enabled/default
# Le motif [f] évite une erreur tant que RPM n'a pas encore généré ses fichiers
echo "include $NGX_DIR/http.con[f];" > /etc/nginx/conf.d/rpm-proxy.conf
# Streams : inclusion ajoutée, ou déplacée depuis l'ancien emplacement (/var/lib/rpm-proxy/nginx)
if grep -q 'stream.con\[f\];' /etc/nginx/nginx.conf; then
  sed -i "s#include [^;]*/stream.con\[f\];#include $NGX_DIR/stream.con[f];#" /etc/nginx/nginx.conf
else
  sed -i "/^events/i # Streams TCP/UDP gérés par RPM\ninclude $NGX_DIR/stream.con[f];\n" /etc/nginx/nginx.conf
fi
mkdir -p /var/log/nginx/rpm /var/cache/nginx/rpm /var/cache/nginx/rpm-hosts
# 750, à conserver : nginx crée ses journaux en 644, seul le dossier les protège des autres utilisateurs
chown root:adm /var/log/nginx/rpm && chmod 750 /var/log/nginx/rpm
chown www-data:www-data /var/cache/nginx/rpm /var/cache/nginx/rpm-hosts
# Pare-feu applicatif : réglages ModSecurity de RPM (seulement si ModSecurity et la CRS sont installés)
if [[ -d /usr/share/modsecurity-crs/rules && -n $(ls /etc/nginx/modules-enabled/ 2>/dev/null | grep -i modsecurity) ]]; then
  mkdir -p /etc/modsecurity
  cp "$APP_DIR/deploy/modsecurity/rpm-proxy-crs.conf" /etc/modsecurity/rpm-proxy-crs.conf
  # Lignes « Include » des fichiers absents retirées (variantes de paquets)
  while read -r f; do
    [[ $f == *'*'* ]] && continue
    [[ -e $f ]] || sed -i "\#^Include $f\$#d" /etc/modsecurity/rpm-proxy-crs.conf
  done < <(grep -oP '^Include \K\S+' /etc/modsecurity/rpm-proxy-crs.conf)
  chmod 644 /etc/modsecurity/rpm-proxy-crs.conf
fi
# Journal d'audit du pare-feu applicatif (écrit par nginx, lu par RPM)
touch /var/log/nginx/rpm/modsec_audit.log && chown www-data:adm /var/log/nginx/rpm/modsec_audit.log && chmod 640 /var/log/nginx/rpm/modsec_audit.log
systemctl enable --now nginx
# Régénère la configuration : RPM la prépare, l'assistant root la contrôle, la teste et recharge nginx
if /usr/local/bin/rpm-proxy apply; then
  nginx -t && systemctl reload nginx
  # Ancien emplacement de la configuration (installations antérieures à 0.6.0)
  rm -rf "$DATA_DIR/nginx" "$DATA_DIR/nginx.prev" "$DATA_DIR/nginx.next"
elif [[ -f $DATA_DIR/nginx/http.conf ]]; then
  # Mise à jour : on garde l'ancienne configuration active plutôt que de laisser nginx sans site
  echo "!!! La configuration n'a pas pu être appliquée (voir ci-dessus) : l'ancienne reste active."
  echo "!!! Corrigez la configuration avancée signalée dans le panel, puis enregistrez l'hôte."
  echo "include $DATA_DIR/nginx/http.con[f];" > /etc/nginx/conf.d/rpm-proxy.conf
  sed -i "s#include [^;]*/stream.con\[f\];#include $DATA_DIR/nginx/stream.con[f];#" /etc/nginx/nginx.conf
  nginx -t && systemctl reload nginx
else
  echo "!!! La configuration nginx n'a pas pu être appliquée (voir ci-dessus)."
fi

echo "==> certbot (renouvellement automatique)"
mkdir -p /etc/letsencrypt/renewal-hooks/deploy
cat > /etc/letsencrypt/renewal-hooks/deploy/rpm-proxy-reload-nginx.sh <<'EOF'
#!/bin/sh
# Certificat renouvelé : dossiers lisibles par RPM (pas les clés), puis rechargement de nginx
for d in /etc/letsencrypt/live /etc/letsencrypt/archive; do
  [ -d "$d" ] || continue
  chgrp rpm-proxy "$d" 2>/dev/null; chmod 750 "$d"
  find "$d" -mindepth 1 -maxdepth 1 -type d -exec chgrp rpm-proxy {} + -exec chmod 750 {} +
done
systemctl reload nginx
EOF
chmod 755 /etc/letsencrypt/renewal-hooks/deploy/rpm-proxy-reload-nginx.sh
systemctl enable --now certbot.timer 2>/dev/null || true

echo "==> Journaux nginx par hôte (rotation quotidienne, purge après 30 jours)"
cat > /etc/logrotate.d/rpm-proxy <<'EOF'
# Tous les journaux sauf modsec_audit.log (motifs disjoints : logrotate refuse un fichier cité deux fois)
/var/log/nginx/rpm/[!m]*.log /var/log/nginx/rpm/m[!o]*.log /var/log/nginx/rpm/mo[!d]*.log /var/log/nginx/rpm/mod[!s]*.log {
    daily
    rotate 30
    missingok
    notifempty
    compress
    delaycompress
    create 0640 www-data adm
    sharedscripts
    postrotate
        # Réouverture des journaux (USR1) sans recharger la configuration : un rechargement est refusé dès qu'un
        # nom de serveur ne se résout plus, et nginx écrirait encore dans l'archive, que CrowdSec ne lit pas.
        # Les processus nginx (www-data) doivent traverser le dossier pour rouvrir leurs journaux : ce droit seul, sans
        # lecture, leur est prêté le temps du signal. RPM (groupe adm) garde son accès et les autres utilisateurs n'en
        # ont aucun. Sans ACL sur ce disque, le groupe du dossier change un court instant à la place.
        [ -s /run/nginx.pid ] || exit 0
        dir=/var/log/nginx/rpm
        archived() { ls -l /proc/[0-9]*/fd 2>/dev/null | grep '^l-wx' | grep -v modsec_audit | grep -q -- "-> $dir/.*\.log[.-]"; }
        trap 'setfacl -b "$dir" 2>/dev/null; chgrp adm "$dir"; chmod 750 "$dir"' EXIT
        trap 'exit 1' HUP INT TERM
        setfacl -m u:www-data:--x "$dir" 2>/dev/null || { chmod 710 "$dir" && chgrp www-data "$dir"; }
        kill -USR1 "$(cat /run/nginx.pid)"
        n=0
        while sleep 0.2; archived && [ $n -lt 25 ]; do n=$((n+1)); done
        # Secours : un processus écrit encore dans une archive après 5 secondes
        if archived; then kill -HUP "$(cat /run/nginx.pid)"; fi
    endscript
    lastaction
        # « rotate » compte des archives, pas des jours : un hôte peu visité ou supprimé garderait les siennes
        # pendant des mois. Toutes les archives du dossier de plus de 30 jours sont donc supprimées.
        find /var/log/nginx/rpm -maxdepth 1 -type f \( -name '*.log.[0-9]*' -o -name '*.log-[0-9]*' \) -mtime +29 -delete
    endscript
}
# Alertes du pare-feu applicatif : ModSecurity ouvre ce fichier au démarrage de nginx et ne le rouvre jamais
# (ni sur USR1, ni au rechargement). Renommé, il recevrait encore les alertes et le panel n'en verrait plus :
# il est donc copié puis vidé sur place.
/var/log/nginx/rpm/modsec_audit.log {
    daily
    rotate 30
    missingok
    notifempty
    compress
    delaycompress
    copytruncate
}
EOF
# logrotate ignore un fichier de réglages modifiable par d'autres que root (umask trop ouvert)
chmod 644 /etc/logrotate.d/rpm-proxy
# Installations antérieures à la 0.7.18c : ModSecurity écrit encore dans un journal déjà archivé.
# Seul un redémarrage de nginx lui fait rouvrir le bon fichier (fait une seule fois, si nécessaire).
NGINX_PID=$(cat /run/nginx.pid 2>/dev/null || true)
NGINX_FDS=$(ls -l "/proc/${NGINX_PID:-0}/fd" 2>/dev/null || true)
if [[ $NGINX_FDS =~ modsec_audit\.log([.-][0-9]|\ \(deleted\)) ]]; then
  echo "    Journal du pare-feu applicatif archivé encore utilisé : redémarrage de nginx"
  { nginx -t && systemctl restart nginx; } || echo "!!! nginx n'a pas été redémarré : les alertes du pare-feu resteront absentes du panel."
fi

echo "==> Service systemd"
cat > /etc/systemd/system/rpm-proxy.service <<'EOF'
[Unit]
Description=RPM - Reverse Proxy Manager (nginx + SSO OpenID)
After=network-online.target nginx.service rpm-proxy-helper.socket
Wants=network-online.target nginx.service rpm-proxy-helper.socket

[Service]
Type=simple
User=rpm-proxy
Group=rpm-proxy
SupplementaryGroups=adm
EnvironmentFile=/etc/rpm-proxy/rpm-proxy.env
# Seulement si « rpm-proxy renumber » a été coupé net : terminé en root avant le service (n'empêche jamais le démarrage)
ExecStartPre=-+/bin/sh -c '[ ! -e /var/lib/rpm-proxy-updates/renumber/pending.json ] || exec /usr/bin/node /opt/rpm-proxy/deploy/renumber.mjs --reprise'
ExecStart=/usr/bin/node /opt/rpm-proxy/src/index.js serve
Restart=on-failure
RestartSec=3
UMask=0027
# Seul droit particulier : écouter sur le port 81 (< 1024)
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=yes
RestrictSUIDSGID=yes
LockPersonality=yes
RestrictRealtime=yes

[Install]
WantedBy=multi-user.target
EOF
# Durcissement supplémentaire (espaces de noms) : retiré automatiquement si le conteneur ne le permet pas
mkdir -p /etc/systemd/system/rpm-proxy.service.d
cat > /etc/systemd/system/rpm-proxy.service.d/hardening.conf <<'EOF'
[Service]
ProtectSystem=strict
ReadWritePaths=/var/lib/rpm-proxy
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
RestrictNamespaces=yes
SystemCallArchitectures=native
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK
EOF
systemctl daemon-reload
systemctl enable rpm-proxy >/dev/null
systemctl restart rpm-proxy
sleep 2
if ! systemctl is-active --quiet rpm-proxy; then
  echo "    Le durcissement systemd n'est pas pris en charge par ce conteneur : il est retiré."
  rm -f /etc/systemd/system/rpm-proxy.service.d/hardening.conf
  systemctl daemon-reload
  systemctl restart rpm-proxy
fi

# Attente du démarrage
PORT=$(grep -oP '^RPM_ADMIN_PORT=\K\d+' $ENV_FILE || echo 81)
for _ in $(seq 1 20); do
  curl -fs -o /dev/null "http://127.0.0.1:$PORT/api/auth/status" && break
  sleep 0.5
done

IP=$(hostname -I | awk '{print $1}')
echo
echo "============================================================"
if systemctl is-active --quiet rpm-proxy; then
  echo " RPM est $( ((UPGRADE)) && echo 'mis à jour' || echo 'installé' ) et démarré (utilisateur rpm-proxy)."
  echo " Panel : http://$IP:$PORT"
  if [[ -f $DATA_DIR/initial-admin.txt ]]; then
    echo
    sed 's/^/ /' "$DATA_DIR/initial-admin.txt"
  fi
else
  echo " Le service n'a pas démarré. Consultez : journalctl -u rpm-proxy -n 50"
fi
echo "============================================================"
