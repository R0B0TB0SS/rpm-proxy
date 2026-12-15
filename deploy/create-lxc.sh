#!/usr/bin/env bash
# À lancer sur l'HÔTE Proxmox (en root) : crée un conteneur LXC Debian 13 et y installe RPM.
#
#   ./create-lxc.sh rpm-proxy-0.1.2.tar.gz   (options via variables, voir ci-dessous)
#
# Options (variables d'environnement) :
#   CTID=120            identifiant du conteneur (défaut : prochain libre)
#   CT_HOSTNAME=rpm-proxy
#   STORAGE=local-lvm   stockage du disque racine
#   TPL_STORAGE=local   stockage des modèles
#   BRIDGE=vmbr0
#   IP=dhcp             ou 192.168.1.50/24 (avec GW=192.168.1.1)
#   GW=
#   DISK=4  RAM=512  CORES=1
set -euo pipefail

ARCHIVE=${1:?Usage : $0 rpm-proxy-x.y.z.tar.gz}
[[ -f $ARCHIVE ]] || { echo "Archive introuvable : $ARCHIVE"; exit 1; }
command -v pct >/dev/null || { echo "pct introuvable : ce script doit tourner sur l'hôte Proxmox."; exit 1; }

CTID=${CTID:-$(pvesh get /cluster/nextid)}
CT_HOSTNAME=${CT_HOSTNAME:-rpm-proxy}
STORAGE=${STORAGE:-local-lvm}
TPL_STORAGE=${TPL_STORAGE:-local}
BRIDGE=${BRIDGE:-vmbr0}
IP=${IP:-dhcp}
GW=${GW:-}
DISK=${DISK:-4}
RAM=${RAM:-512}
CORES=${CORES:-1}

echo "==> Modèle Debian 13"
pveam update >/dev/null
TPL=$(pveam available --section system | awk '/debian-13-standard/ {print $2}' | sort -V | tail -1)
[[ -n $TPL ]] || { echo "Modèle debian-13-standard introuvable (pveam available)."; exit 1; }
if ! pveam list "$TPL_STORAGE" | grep -q "$TPL"; then
  pveam download "$TPL_STORAGE" "$TPL"
fi

NET="name=eth0,bridge=$BRIDGE,ip=$IP"
[[ -n $GW ]] && NET="$NET,gw=$GW"

echo "==> Création du conteneur $CTID ($CT_HOSTNAME)"
pct create "$CTID" "$TPL_STORAGE:vztmpl/$TPL" \
  --hostname "$CT_HOSTNAME" --cores "$CORES" --memory "$RAM" --swap 512 \
  --rootfs "$STORAGE:$DISK" --net0 "$NET" \
  --unprivileged 1 --features nesting=1 --onboot 1 --start 1

echo "==> Attente du réseau"
for _ in $(seq 1 60); do
  pct exec "$CTID" -- getent hosts deb.debian.org >/dev/null 2>&1 && break
  sleep 1
done

echo "==> Installation de RPM"
pct push "$CTID" "$ARCHIVE" /root/rpm-proxy.tar.gz
pct exec "$CTID" -- bash -c 'cd /root && rm -rf rpm-proxy && tar xzf rpm-proxy.tar.gz && ./rpm-proxy/deploy/install.sh'

echo
echo "Conteneur $CTID prêt. Redirigez les ports 80 et 443 de votre box/routeur vers son IP."
