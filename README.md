# RPM — Robotboss Proxy Manager

Gestionnaire de proxy inverse **nginx** inspiré de Nginx Proxy Manager 2.17, avec **connexion au panel par SSO OpenID Connect** (Authentik, Keycloak, Authelia, Zitadel, Pocket ID, Kanidm, Entra ID…).

Il est conçu pour un **conteneur LXC Debian 13 sous Proxmox**, sans Docker. Seuls les paquets Debian sont utilisés : `nginx`, `certbot`, `nodejs` 20.19 et `openssl`.

> Les chemins et la commande s'appellent `rpm-proxy` et non `rpm`, car `rpm` est déjà le gestionnaire de paquets Red Hat (`/usr/bin/rpm`, `/var/lib/rpm`).

## Fonctionnalités

| | |
|---|---|
| **Hôtes proxy** | plusieurs domaines par hôte, jokers `*.domaine`, HTTP/HTTPS amont, WebSockets, filtrage d'exploits, emplacements, configuration nginx libre. **Cache par hôte** (désactivé, ressources statiques ou pages entières, durée, chemins exclus, bouton « Vider le cache »). **Redirections avancées** par chemin (exact ou préfixe, 301/302/307/308, conservation du chemin et des paramètres). **SSO intégré** Authentik ou Authelia en quelques clics, avec chemins publics exclus |
| **Redirections, hôtes 404, streams** | redirections 301/302/307/308, domaines qui répondent 404, redirection de ports TCP/UDP, avec SSL facultatif sur les streams TCP (terminaison TLS par RPM, comme NPM). **Routage SNI** sur un stream TCP : un seul port, plusieurs services qui gèrent eux-mêmes leur TLS, choisis selon le nom de domaine (sans déchiffrement) |
| **Site par défaut** | pour les domaines inconnus : page de félicitations, 404, 444 (aucune réponse), redirection, ou **page HTML personnalisée** avec le code de réponse choisi (200, 403, 404, 410, 444, 503…) |
| **Mode urgence** | un clic (ou une automatisation via l'API) coupe tout accès extérieur aux hôtes et au panel ; réseau local, liste blanche et Let's Encrypt épargnés. Activation **automatique** pendant 1 h sur un pic de requêtes ou de bande passante (×10 la moyenne de l'heure précédente). Secours : `rpm-proxy lockdown-off`. **Pics par hôte** : si un seul service reçoit soudain ×20 son trafic habituel, alerte ou limitation temporaire de cet hôte seul, sans couper le reste |
| **Expirations programmées** | désactivation automatique d'un hôte (proxy, redirection, 404) ou d'un stream à une date et une heure précises : service ouvert pour un événement, un test, un prestataire. Liens d'accès jusqu'à une date précise |
| **Surveillance des certificats** | Certificate Transparency (Cert Spotter) : alerte si un certificat est émis pour vos domaines ailleurs que par RPM (reconnaissance par la clé publique) |
| **Trafic par hôte** | page d'erreur personnalisée quand le service est en panne (aussi en réglage global dans Paramètres), anti-hotlinking, limite de bande passante par connexion et par visiteur |
| **Tags et actions groupées** | tags sur les hôtes proxy, filtre, sélection multiple (activer, désactiver, liste d'accès, tags, supprimer) |
| **Notifications** | webhooks (JSON/Home Assistant, Discord, ntfy, Gotify, Slack) avec choix des événements : mode urgence, certificats (échec, expiration, inconnu), sécurité (jetons, connexions, CrowdSec), mises à jour, nginx |
| **Recherche rapide** | `Ctrl+K` (ou `/`) dans le panel : un domaine, une IP amont, un tag, un port ou un certificat, et Entrée ouvre directement l'élément |
| **Ligne de commande** | `rpm-proxy host|stream|cert|link|export` pour les scripts et l'infrastructure as code (Ansible, cron…) : lister, activer, désactiver, programmer une expiration, renouveler un certificat, créer un lien d'accès, exporter toute la configuration en JSON |
| **Langue** | interface en français ou en anglais |
| **Listes d'accès** | utilisateurs et mots de passe (authentification HTTP), règles IP autoriser/refuser (IPv4/IPv6, CIDR), mode « au moins une condition » ou « toutes », réponse en cas de refus (403 ou site par défaut), transmission facultative de l'authentification au service |
| **Certificats** | Let's Encrypt par HTTP-01 ou DNS-01 (Cloudflare, OVH, Gandi, RFC 2136…, jokers compris), choix du type de clé (ECDSA P-384 par défaut, comme le recommande Let's Encrypt ; RSA 3072/4096 ; P-256 et RSA 2048 signalés « déconseillés » avec réémission en un clic), demandes traitées une par une (certbot n'accepte qu'une exécution à la fois), demande directement depuis la fenêtre d'un hôte ou d'un stream, import de certificats PEM, renouvellement par `certbot.timer` |
| **Défi anti-robots** | règle globale dans Paramètres pour tous les hôtes proxy, ou règle propre par hôte (un hôte peut aussi s'exclure de la règle globale ou y ajouter ses chemins exclus) : page « Vérification de votre navigateur » (petit calcul résolu par le navigateur), puis cookie signé vérifié par nginx lui-même. Pour tous les visiteurs ou tous sauf certains pays ; chemins exclus (API, applications mobiles) ; robots d'indexation laissés passer au choix ; réseau local jamais concerné |
| **Liens d'accès temporaires** | partager un hôte protégé pour 1 h à 30 jours (ou jusqu'à une date précise), sur un nombre d'appareils choisi, sans créer de compte. Le lien passe la liste d'accès, le SSO intégré, le blocage par pays et le défi ; révocation immédiate |
| **HTTP/3 (QUIC)** | interrupteur par hôte proxy (onglet SSL), si le nginx installé possède le module HTTP/3 |
| **Application mobile (PWA)** | le panel s'installe sur l'écran d'accueil du téléphone ou de l'ordinateur (menu du compte → « Installer l'application »), s'ouvre instantanément et indique quand il est hors ligne |
| **Blocage par pays** | règle globale dans Paramètres (autoriser seulement ou bloquer une liste de pays, panel inclus en option, avec garde-fou anti-verrouillage), règle par hôte dans l'onglet « Sécurité », exclusion d'un hôte de la règle globale. Le réseau local et la validation Let's Encrypt ne sont jamais bloqués |
| **Localisation des IP** | base hors ligne DB-IP Lite (pays d'utilisation réelle), mise à jour automatique chaque mois, outil « Tester une adresse », corrections manuelles prioritaires partout |
| **Journaux** | accès et erreurs par hôte (format NPM), erreurs et accès nginx globaux, journal du service. Filtre, surlignage, mode direct, rotation quotidienne, purge après 30 jours |
| **Tableau de bord** | statistiques du trafic sur 24 h, 7 ou 30 jours, tirées des journaux d'accès : requêtes par heure ou par jour selon le code de réponse, visiteurs uniques, volume envoyé, taux d'erreur, carte des pays, classements des hôtes, pays, adresses IP, codes, chemins, **navigateurs, systèmes et appareils**, taux de cache par hôte, **requêtes bloquées** avec leur cause (CrowdSec, liste communautaire, fichier sensible, outil d'attaque, pays, défi anti-robots, hôte inconnu, liste d'accès), sélecteur « Tout / Servi / Bloqué » et filtre « Blocage », et **visiteurs en direct** en bas de page (en pause par défaut, bouton Actualiser ou mode direct toutes les 2 s). **Filtres croisés comme sur Cloudflare** : un clic sur n'importe quelle valeur permet de la filtrer ou de l'exclure (ex. un hôte → les IP qui le sollicitent et leurs codes de réponse, ou une IP → les hôtes qu'elle sollicite) |
| **CrowdSec** | protection intégrée qui analyse les journaux en continu et bloque les clients suspects (outils d'attaque, injections SQL/XSS/Log4Shell, fichiers sensibles, recherche de failles, exploration 404, force brute, requêtes en masse). Blocage par nginx pour une durée choisie, carte des pays, liste des clients bloqués avec la raison, déblocage (sans liste blanche : un client qui récidive est bloqué à nouveau), blocage manuel, mode simulation. Les robots d'indexation et le réseau local ne sont jamais bloqués. **Listes de blocage communautaires** (Spamhaus DROP, FireHOL niveau 1, blocklist.de, Emerging Threats, ou vos propres listes) |
| **Utilisateurs et API** | rôles Administrateur, Gestionnaire (hôtes et certificats) et Lecteur (lecture seule), aussi attribués par groupe SSO. **Jetons d'API** (`Authorization: Bearer rpm_…`, voir le [guide de l'API](docs/API.md)), en lecture seule ou avec les droits du compte, avec expiration, limitables à certaines adresses IP ou plages, régénérables (nouveau secret, réglages conservés) |
| **SSO du panel** | OpenID Connect avec PKCE, accès limité à des groupes et/ou des e-mails, comptes créés à la première connexion, connexion par mot de passe désactivable |
| **Pare-feu applicatif (WAF)** | ModSecurity v3 avec les règles OWASP CRS : règle globale dans Paramètres (désactivé, surveillance ou blocage, niveau de paranoïa, seuil d'anomalie) et règle par hôte (s'exclure, mode propre, règles et chemins exclus). Journal des alertes avec bouton « exclure » pour corriger un faux positif en un clic. Les méthodes des API REST (PUT, PATCH, DELETE) sont autorisées ; l'hôte qui sert le panel de RPM n'hérite pas de la règle globale |
| **Limitation de débit** | règle globale et par hôte (requêtes par seconde et rafale), limite plus stricte sur les pages de connexion (par minute). Réponse 429, comptée « Limitation de débit » dans les statistiques ; réseau local, liste blanche et proxys de confiance exemptés |
| **Sécurité** | **RPM ne tourne plus en root** : le service s'exécute sous l'utilisateur `rpm-proxy`, et un petit assistant root (socket systemd) applique la configuration nginx après l'avoir **revérifiée** (directives dangereuses refusées : `load_module`, `lua`, chemins de fichiers hors liste blanche, `SecAuditLog`…) et lance certbot avec des arguments contrôlés. **Double authentification TOTP** (obligatoire pour les administrateurs par défaut, 10 codes de secours). Chaque modification passe par `nginx -t` et est annulée automatiquement si nginx la refuse. CSP stricte, protection CSRF, limitation des tentatives de connexion, journal d'audit |
| **Interface** | structure de NPM 2.17 (Tabler), thème sombre à accent orange-rose ou thème clair, tableaux triables (A → Z par défaut, choix mémorisé), éditeur de configuration nginx coloré, adaptée au téléphone (tableaux en cartes, fenêtres plein écran), en français |

## Installation

Dans les exemples, `120` est l'identifiant du conteneur et `pve` l'adresse de l'hôte Proxmox. Remplacez-les par les vôtres.

### Étape 0 : copier l'archive sur l'hôte Proxmox

```bash
# depuis votre ordinateur
scp rpm-proxy-0.7.0.tar.gz root@pve:/root/
```

### Option 1 : créer le conteneur et installer en une commande (recommandé)

```bash
# sur l'hôte Proxmox, en root
cd /root
tar xzf rpm-proxy-0.7.0.tar.gz

# IP en DHCP, identifiant attribué automatiquement
./rpm-proxy/deploy/create-lxc.sh rpm-proxy-0.7.0.tar.gz

# ou avec une IP fixe et un identifiant choisi
CTID=120 IP=192.168.1.50/24 GW=192.168.1.1 STORAGE=local-lvm BRIDGE=vmbr0 \
  ./rpm-proxy/deploy/create-lxc.sh rpm-proxy-0.7.0.tar.gz
```

Le script télécharge le modèle `debian-13-standard`, crée un conteneur non privilégié (1 vCPU, 512 Mo de RAM, 4 Go de disque, démarrage automatique), puis installe RPM. Les autres options sont `CT_HOSTNAME`, `TPL_STORAGE`, `DISK`, `RAM` et `CORES`.

### Option 2 : installer dans un conteneur Debian 13 existant

```bash
# sur l'hôte Proxmox : envoyer l'archive dans le conteneur 120
pct push 120 /root/rpm-proxy-0.7.0.tar.gz /root/rpm-proxy-0.7.0.tar.gz

# dans le conteneur (pct enter 120), en root
cd /root
tar xzf rpm-proxy-0.7.0.tar.gz
./rpm-proxy/deploy/install.sh
```

À la fin, le script affiche l'adresse du panel (`http://IP:81`) et le mot de passe initial de `admin@example.com`. Pour le retrouver plus tard :

```bash
pct exec 120 -- cat /var/lib/rpm-proxy/initial-admin.txt
```

Ce fichier est supprimé dès que vous changez le mot de passe.

Ensuite, redirigez **uniquement les ports 80 et 443** de votre box ou routeur vers l'IP du conteneur.

## Home Assistant

L'intégration `rpm_proxy` (archive `rpm-proxy-home-assistant.zip`, dossier `custom_components/rpm_proxy`) affiche le trafic, les blocages CrowdSec, les alertes du pare-feu et les certificats, permet d'activer/désactiver chaque hôte et de bloquer ou débloquer une adresse. Elle se connecte avec un jeton d'API (menu du compte → Jetons d'API).

## Mise à jour (sans rien supprimer)

**Le principe :** `install.sh` sert à la fois à installer et à mettre à jour. Il ne remplace que le **code** de l'application (`/opt/rpm-proxy`). Il conserve :

| Conservé | Contenu |
|---|---|
| `/var/lib/rpm-proxy/` | hôtes, listes d'accès, utilisateurs, réglages SSO, certificats importés, sauvegardes |
| `/etc/rpm-proxy/rpm-proxy.env` | port du panel et options |
| `/etc/letsencrypt/` | certificats Let's Encrypt et leur renouvellement |
| `/var/log/nginx/rpm/` | journaux des hôtes |

Il ne faut donc **jamais** supprimer ces dossiers ni recréer le conteneur. Mettre à jour revient à déposer la nouvelle archive et à relancer `install.sh`.

### Mise à jour intégrée (depuis 0.7.0)

Le panel et la commande sont **indépendants** — l'un fonctionne même si l'autre est indisponible :

| Méthode | Comment | Remarques |
|---|---|---|
| **Panel, depuis un dépôt** (0.7.5) | Paramètres → **Mise à jour** : une nouvelle release est signalée, « Télécharger » puis « Installer » | vérification toutes les 6 h de la dernière release de [R0B0TB0SS/rpm-proxy](https://github.com/R0B0TB0SS/rpm-proxy/releases) ; dépôt modifiable (voir [Utiliser un autre dépôt](#utiliser-un-autre-dépôt-depuis-101)), jeton seulement pour un dépôt privé (*Contents* en lecture seule). Si l'API GitHub refuse pour cause de limite de requêtes, la version et l'archive sont lues sur les pages publiques du dépôt |
| **Panel, à la main** | Paramètres → **Mise à jour** : déposez `rpm-proxy-X.Y.Z.tar.gz`, lisez les nouveautés, cliquez « Installer » | administrateurs connectés seulement (pas avec un jeton d'API) ; archives **signées** uniquement |
| **Commande** | dans le conteneur, en root : `rpm-proxy update /root/rpm-proxy-X.Y.Z.tar.gz` | fonctionne même si le service RPM ou l'assistant root est arrêté ; `--oui` pour ne pas confirmer ; `--non-signee` pour installer une archive non signée dont vous êtes sûr |

Le dépôt ne sert qu'au transport : l'archive téléchargée passe par la même vérification que celle déposée à la main. Dans tous les cas, RPM :
1. vérifie la **signature** (Ed25519) et que chaque fichier correspond au manifeste signé — archive modifiée, fichier ajouté, chemin `../` ou lien vers l'extérieur : refusée ;
2. **sauvegarde** le code, les données et `/etc/rpm-proxy` dans `/var/lib/rpm-proxy-updates/backups` (3 dernières gardées) ;
3. lance `install.sh` de la nouvelle version, puis **contrôle** que le service répond, avec la bonne version, et que `nginx -t` passe ;
4. sinon **revient automatiquement** à la sauvegarde (code et données).

Secours : `rpm-proxy lockdown-off` désactive le mode urgence. Autres commandes : `rpm-proxy rollback [version]` (revenir à une sauvegarde, aussi possible depuis le panel), `rpm-proxy update-status` (état, sauvegardes, historique), `rpm-proxy trust-key <cle.pub>` (ajouter une clé de signature de confiance dans `/etc/rpm-proxy/update-keys/`). Journaux : `/var/lib/rpm-proxy-updates/logs/` (lisibles aussi depuis le panel).

#### Utiliser un autre dépôt (depuis 1.0.1)

Paramètres → **Mise à jour** → roue dentée : indiquez l'adresse complète du dépôt, par exemple `https://git.exemple.be/moi/rpm-proxy`. RPM accepte GitHub, Forgejo et Gitea.

- **Jeton** : nécessaire si le dépôt est privé ou si le serveur demande un compte. Sur Forgejo ou Gitea, créez-le avec le seul droit `repository` en lecture, de préférence depuis un compte réservé à cet usage. Il n'est jamais renvoyé au navigateur, et il est effacé si vous changez de serveur.
- **`http://`** est accepté seulement pour une adresse du réseau local. Sinon, il faut `https://` avec un certificat reconnu.
- **Miroir** : un miroir Forgejo ou Gitea recopie les branches, mais pas les releases ajoutées ensuite ni leurs archives. RPM lit donc aussi la branche `release`, qui contient l'archive signée de la dernière version. Une nouvelle version apparaît après la synchronisation du miroir.
- La signature est vérifiée de la même façon, quel que soit le dépôt.

Le passage à 0.7.0 lui-même se fait encore par la méthode ci-dessous (les versions précédentes n'ont pas la mise à jour intégrée).

### Signature des versions (pour forker le projet)

Chaque archive de RPM est signée. Une archive que RPM n'a pas pu vérifier n'est jamais installée par le panel, qu'elle soit déposée à la main ou téléchargée depuis GitHub. GitHub ne sert qu'au transport : la confiance repose uniquement sur la signature.

**Comment ça marche**

- `MANIFEST`, à la racine du dossier `rpm-proxy/`, liste **chaque fichier** de l'archive (y compris `node_modules`) avec son empreinte SHA-256 et son droit d'exécution, ainsi que chaque lien symbolique et sa cible. La première ligne donne la version (`rpm-proxy X.Y.Z`).
- `SIGNATURE` contient l'identifiant de la clé (16 premiers caractères hexadécimaux du SHA-256 de la clé publique) et la signature **Ed25519** du manifeste.
- À l'installation, `deploy/updater.mjs` vérifie, dans cet ordre :
  1. que la clé fait partie des **clés de confiance** ;
  2. que la signature du manifeste est valide ;
  3. que le contenu extrait correspond **exactement** au manifeste : aucun fichier modifié, ajouté ou supprimé ;
  4. qu'aucun lien ne pointe hors de l'archive.
- **Clés de confiance :**
  - `deploy/update-keys/*.pub` : livrées avec RPM. Une nouvelle version peut donc ajouter ou retirer des clés, à condition d'être elle-même signée par une clé déjà reconnue ;
  - `/etc/rpm-proxy/update-keys/*.pub` : ajoutées par l'administrateur avec `rpm-proxy trust-key cle.pub` (root).
- Seul root peut installer une archive non signée, en ligne de commande : `rpm-proxy update archive.tar.gz --non-signee`.
- La clé privée ne doit **jamais** être dans le dépôt : le `.gitignore` exclut `*.pem`. Les fichiers `MANIFEST` et `SIGNATURE` ne sont pas versionnés non plus, car ils sont produits au moment de la construction.

**Publier votre propre version (fork)**

1. **Créez votre paire de clés Ed25519** (gardez `ma-cle.pem` hors du dépôt, en lieu sûr) :
   ```bash
   openssl genpkey -algorithm ed25519 -out ma-cle.pem
   openssl pkey -in ma-cle.pem -pubout -out deploy/update-keys/mon-nom.pub
   ```
   Supprimez `deploy/update-keys/robotboss.pub` si vos installations ne doivent plus accepter les versions officielles.
2. **Pointez la vérification des mises à jour vers votre dépôt** : `DEFAULT_REPO` dans `src/ghupdate.js` et `githubUpdate.repo` dans `src/store.js`. Le dépôt se change aussi dans le panel, sans modifier le code.
3. **Construisez et signez.** La signature doit être la **dernière** étape : tout changement après la signature fait refuser l'archive.
   ```bash
   cd rpm-proxy && npm ci --omit=dev && cd ..          # dépendances incluses dans l'archive
   node rpm-proxy/deploy/updater.mjs sign rpm-proxy ma-cle.pem
   tar czf rpm-proxy-X.Y.Z.tar.gz rpm-proxy            # le dossier racine doit s'appeler « rpm-proxy »
   ```
   La version vient de `package.json`.
4. **Publiez une release GitHub** avec l'étiquette `vX.Y.Z` et l'archive jointe sous le nom exact `rpm-proxy-X.Y.Z.tar.gz`, puis marquez-la comme dernière version (pas de préversion). Le numéro suit la forme `X.Y.Z`, éventuellement suivi d'une lettre minuscule pour une petite mise à jour (`0.7.12b`) ; l'ordre est 0.7.12 < 0.7.12a < 0.7.12b < 0.7.13. Une lettre n'est reconnue qu'à partir de RPM 0.7.12. Les panels configurés sur votre dépôt la proposent alors dans Paramètres → Mise à jour. Le dépôt officiel automatise cette étape avec un workflow sur une branche `release` : l'archive y est envoyée déjà signée, et GitHub crée l'étiquette et la release. La clé ne quitte donc jamais le poste de publication.
5. **Pour les installations existantes** qui viennent de la version officielle, faites reconnaître votre clé une fois, en root : `rpm-proxy trust-key mon-nom.pub`. Sinon, la première archive de votre fork sera refusée (« signée par une clé inconnue »).

**Changer de clé** : publiez une version signée par l'ancienne clé, qui ajoute la nouvelle `.pub` dans `deploy/update-keys/`. La version suivante peut alors être signée par la nouvelle clé et retirer l'ancienne. En cas de perte de la clé privée, il faut passer par `rpm-proxy trust-key` sur chaque installation.

### Depuis l'hôte Proxmox (recommandé)

```bash
# 1. Filet de sécurité : instantané du conteneur
pct snapshot 120 avant-maj-0-3-1

# 2. Envoyer la nouvelle archive dans le conteneur
pct push 120 /root/rpm-proxy-0.7.0.tar.gz /root/rpm-proxy-0.7.0.tar.gz

# 3. Extraire et relancer l'installeur
#    (rm -rf ne supprime que l'ancien dossier extrait dans /root, pas vos données)
pct exec 120 -- bash -c 'cd /root && rm -rf rpm-proxy && tar xzf rpm-proxy-0.7.0.tar.gz && ./rpm-proxy/deploy/install.sh'
```

Le script se termine par « RPM est mis à jour et démarré ». Reconnectez-vous au panel : le nom du cookie de session a changé, donc vous êtes déconnecté une fois. Vos identifiants ne changent pas.

Si quelque chose ne va pas, revenez en arrière avec l'instantané :

```bash
pct rollback 120 avant-maj-0-3-1
```

Une fois la nouvelle version validée, supprimez l'instantané : `pct delsnapshot 120 avant-maj-0-3-1`.

### Depuis l'ancienne version « Gardien »

Utilisez exactement la même procédure. `install.sh` détecte `/var/lib/gardien` et migre tout automatiquement :

1. Une sauvegarde complète est créée dans `/root/gardien-avant-migration-<date>.tar.gz`.
2. Les données passent de `/var/lib/gardien` à `/var/lib/rpm-proxy`. Un lien `/var/lib/gardien` est conservé par compatibilité.
3. `/etc/gardien/gardien.env` devient `/etc/rpm-proxy/rpm-proxy.env`, avec les variables `GARDIEN_*` renommées en `RPM_*`.
4. Les certificats Let's Encrypt gardent leur nom certbot (`gardien-<id>`) et leurs fichiers de renouvellement sont mis à jour : aucun certificat n'est redemandé.
5. L'ancien service `gardien`, la commande `gardien` et l'ancienne configuration nginx sont retirés. Le service s'appelle désormais `rpm-proxy`.

Les hôtes, utilisateurs, mots de passe et réglages SSO restent identiques. Seule la commande change : `gardien reset-admin` devient `rpm-proxy reset-admin`.

## Premiers pas

1. Connectez-vous sur `http://IP:81`, puis changez le mot de passe (menu utilisateur, en haut à droite).
2. Dans **Paramètres → Let's Encrypt et sessions**, renseignez l'e-mail Let's Encrypt.
3. Dans **Certificats → Ajouter certificat**, créez un certificat. Le domaine doit déjà pointer vers votre IP publique (challenge HTTP), sinon utilisez le challenge DNS.
4. Dans **Hôtes → Hôtes proxy**, ajoutez vos services. Une liste d'accès peut leur être associée (onglet Détails).

### Exposer le panel en HTTPS (recommandé avant le SSO)

Créez un hôte proxy `rpm.mondomaine.fr` qui pointe vers `http://127.0.0.1:81` et associez-lui un certificat. RPM détecte automatiquement qu'il est consulté en HTTPS. Pour le réserver au réseau local, associez-lui une liste d'accès avec la règle « Autoriser 192.168.0.0/16 ».

### Le SSO refuse l'adresse alors que la page est en HTTPS

Ouvrez **Paramètres → Réseau et diagnostic**. Cet onglet affiche l'origine que RPM détecte et la compare à celle de votre navigateur.

- **L'hôte proxy du panel vise l'IP réseau du conteneur** (par ex. `192.168.1.50:81`) au lieu de `127.0.0.1:81` : RPM gère ce cas automatiquement depuis la version 0.2.3. Le diagnostic affiche alors « nginx local ».
- **Un équipement placé avant RPM déchiffre le HTTPS** (Cloudflare, box, HAProxy, autre proxy) et transmet en HTTP : déclarez son adresse dans « Proxys de confiance en amont ». RPM utilise alors le protocole et l'IP client transmis (`X-Forwarded-Proto`, `X-Forwarded-For`) pour le SSO, les journaux, les listes d'accès et la redirection HTTPS, sans boucle de redirection.

## Configurer le SSO du panel

Dans **Paramètres → Authentification SSO** :

1. **Adresses du panel** : indiquez les adresses depuis lesquelles vous ouvrez RPM, par exemple `https://rpm.mondomaine.fr`. RPM affiche l'**URL de retour** correspondante (`…/api/auth/oidc/callback`), à déclarer chez votre fournisseur.
2. **Fournisseur** : renseignez l'URL de l'émetteur (bouton *Tester*), le client ID et le client secret.
3. **Qui peut administrer** : indiquez des groupes et/ou des e-mails. Une entrée `@mondomaine.fr` accepte tout le domaine, à condition que l'e-mail soit vérifié.
4. Connectez-vous une fois par SSO. Vous pourrez ensuite désactiver la connexion par mot de passe.

### Vérifier les comptes auprès du fournisseur

Sans cette option, RPM ne consulte le fournisseur qu'à la connexion : un compte supprimé ou retiré des groupes chez lui garde sa session et ses jetons d'API. Avec **Vérifier les comptes auprès du fournisseur** (même page), RPM revérifie chaque compte SSO avec le jeton de rafraîchissement reçu à la connexion (permission `offline_access`) :

- **avant chaque modification** faite par un compte SSO (une vérification réussie reste valable 5 minutes). Si le fournisseur ne répond pas, la modification est refusée. La lecture n'est jamais bloquée ;
- **toutes les 15 minutes** pour tous les comptes SSO actifs.

Selon la réponse du fournisseur :

| Réponse | Effet dans RPM |
|---|---|
| Compte valide | Rôle mis à jour d'après ses groupes |
| Plus aucun groupe donnant accès à RPM | Compte **désactivé** : sessions coupées, jetons d'API refusés. Une reconnexion SSO réussie le réactive |
| Jeton refusé (compte supprimé ou désactivé, jeton expiré) | Sessions SSO coupées, reconnexion SSO demandée. Le compte n'est **pas** désactivé |
| Fournisseur injoignable | Modifications refusées, rien d'autre |

Garde-fous : le dernier administrateur actif n'est jamais désactivé automatiquement (notification à la place), et un fournisseur qui ne transmet pas la liste des groupes ne désactive personne. Un compte désactivé à la main par un administrateur n'est jamais réactivé par le SSO. Chaque désactivation est inscrite au journal d'audit et envoyée par notification (« Compte désactivé ou session coupée par la vérification SSO »).

Chez le fournisseur, autorisez `offline_access` pour le client RPM, puis reconnectez-vous avec le SSO (sinon vos modifications sont refusées) : *Authentik* : ajoutez le scope `offline_access` au fournisseur ; *Keycloak* : rôle `offline_access` (présent par défaut) ; *Authelia* : `offline_access` dans les `scopes` du client et `refresh_token` dans ses `grant_types`. En cas de blocage : `rpm-proxy sso-verify-off` dans le conteneur.

> **Erreur « discovered metadata issuer does not match the expected issuer »** : l'URL saisie diffère de l'émetteur annoncé par le fournisseur. Depuis la version 0.2.4, une simple différence de « / » final (cas typique d'Authentik) est corrigée automatiquement. Pour toute autre différence, le bouton *Tester* indique l'URL exacte à saisir. Si c'est une adresse interne (`http://`, nom de conteneur…), corrigez l'URL publique dans la configuration de votre fournisseur.

### Exemples par fournisseur

**Authentik** : *Applications → Créer avec l'assistant → OAuth2/OpenID Provider*, type *Confidential*, redirect URI = l'URL de retour. Émetteur : `https://auth.mondomaine.fr/application/o/<slug>/`. Les groupes arrivent dans le claim `groups`.

**Keycloak** : *Clients → Create* (OpenID Connect), *Client authentication* activé, *Valid redirect URIs* = l'URL de retour. Émetteur : `https://kc.mondomaine.fr/realms/<realm>`. Pour les groupes, ajoutez un mapper *Group Membership* (claim `groups`, *Full group path* désactivé), ou utilisez les rôles avec le claim `realm_access.roles`.

**Authelia** : déclarez un client dans `identity_providers.oidc.clients` avec `redirect_uris` et les scopes `openid profile email groups`. Émetteur : `https://auth.mondomaine.fr`. Ajoutez `groups` aux scopes dans RPM.

**Pocket ID / Zitadel / Kanidm** : même principe. Créez un client confidentiel, déclarez l'URL de retour, et ajoutez le scope `groups` si le fournisseur l'exige.

## Protéger une application avec Authentik (forward auth)

Les extraits de configuration écrits pour Nginx Proxy Manager se collent tels quels dans l'onglet **Avancé** (⚙) d'un hôte proxy :

- les variables de NPM `$forward_scheme`, `$server` et `$port` existent dans chaque hôte proxy ;
- si l'extrait contient son propre `location / { … }`, RPM ne génère pas le sien (même comportement que NPM).

Dans Authentik, créez un fournisseur *Proxy* en mode **Forward auth (single application)**, rattachez-le à une application et à un avant-poste (outpost). Copiez ensuite le bloc « Nginx Proxy Manager » proposé par Authentik, en remplaçant uniquement l'adresse de l'avant-poste (`proxy_pass http://<outpost>:9000/outpost.goauthentik.io;`). Le conteneur RPM doit pouvoir joindre cette adresse.

À noter : avec un `location /` personnalisé, la liste d'accès et la mise en cache de l'hôte ne s'appliquent pas à ce `location` (comme sur NPM).

## Journaux

Le menu **Journaux** permet de consulter :
- le **journal du service RPM** ;
- les **erreurs et accès nginx globaux** ;
- pour chaque hôte, ses **accès** et ses **erreurs**. Ils sont aussi accessibles depuis le menu « ⋮ » de l'hôte, entrée « Journaux ».

Les lignes sont colorées selon le code HTTP (2xx vert, 3xx bleu, 4xx orange, 5xx rouge). Le filtre surligne les correspondances et le mode « Direct » actualise toutes les 3 secondes. Le **choix du jour** affiche les journaux des jours précédents (30 jours au plus), archives compressées comprises. Les fichiers sont dans `/var/log/nginx/rpm/`, avec une rotation quotidienne et une purge après 30 jours (`/etc/logrotate.d/rpm-proxy`).

## Administration en ligne de commande

Ces commandes s'exécutent dans le conteneur (`pct enter 120`). Depuis l'hôte Proxmox, préfixez-les par `pct exec 120 --`.

```bash
# Service
systemctl status rpm-proxy           # état
systemctl restart rpm-proxy          # redémarrage (après modification de /etc/rpm-proxy/rpm-proxy.env)
journalctl -u rpm-proxy -f           # journaux en direct

# RPM
rpm-proxy reset-admin                # mot de passe perdu ou SSO cassé : réactive la connexion par mot de passe
rpm-proxy reset-admin moi@exemple.fr #   … pour un compte précis (créé s'il n'existe pas ; retire aussi sa double authentification)
rpm-proxy reset-2fa moi@exemple.fr   # téléphone perdu et plus de codes de secours : retire la double authentification
rpm-proxy apply                      # régénère et recharge toute la configuration nginx
rpm-proxy backup                     # copie la base dans /var/lib/rpm-proxy/backups
rpm-proxy renumber --apercu          # montre les numéros à remettre en ordre (1, 2, 3… par type), sans rien changer
rpm-proxy renumber                   # les remet en ordre, après une sauvegarde complète (retour : rpm-proxy rollback)
rpm-proxy crowdsec-unban 1.2.3.4     # débloque une adresse sans passer par le panel (ou « all » pour toutes)
rpm-proxy geo-off                    # désactive le blocage par pays global
rpm-proxy sso-verify-off             # arrête la vérification des comptes auprès du fournisseur SSO

# nginx et certificats
nginx -t                             # vérifie la configuration
tail -f /var/log/nginx/rpm/proxy-host-*_error.log   # erreurs des hôtes
certbot certificates                 # certificats Let's Encrypt et dates d'expiration
certbot renew --dry-run              # teste le renouvellement automatique
```

En cas de blocage, depuis l'hôte : `pct exec 120 -- rpm-proxy reset-admin`.

### Remettre les numéros en ordre

Avant la 1.0.3, les hôtes et les blocages CrowdSec partageaient un seul compteur : un nouvel hôte pouvait porter le n° 929. `rpm-proxy renumber` renumérote les hôtes, redirections, hôtes 404, streams, certificats, listes d'accès et comptes à partir de 1, par type et dans l'ordre de création. Chaque type a ensuite son propre compteur.

- Tout suit : certificat et liste d'accès de chaque hôte, liens d'accès, sessions, jetons, journaux et statistiques. Le cache des hôtes est vidé.
- Les sites restent en ligne ; le panel s'arrête quelques secondes. Si nginx refuse la configuration, tout est remis comme avant ; après une coupure, l'opération se termine au démarrage suivant de RPM.
- Les journaux d'hôtes déjà supprimés prennent un numéro au-delà de 1 000 000, pour ne jamais être attribués à un hôte actuel.
- **À adapter ensuite** : les scripts et intégrations qui utilisent un numéro dans l'API.

### Gestion par scripts (infrastructure as code)

Les sous-commandes suivantes pilotent le service RPM en marche, exactement comme le panel : nginx est régénéré, vérifié par `nginx -t` puis rechargé, et chaque action est inscrite au journal d'audit (« ligne de commande »). En root sur la machine de RPM, aucun réglage n'est nécessaire (clé dérivée de l'instance).

```bash
rpm-proxy host list                          # tous les hôtes (--type proxy|redirection|404, --json)
rpm-proxy host show photos.exemple.fr        # fiche complète (JSON), par domaine ou identifiant
rpm-proxy host disable photos.exemple.fr     # désactiver (idempotent : rien si déjà désactivé)
rpm-proxy host enable 12                     # activer
rpm-proxy host expire salon.exemple.fr "2026-12-24 18:00"   # désactivation programmée (ou +6h, +2d, off)
rpm-proxy stream list                        # streams (enable|disable|toggle|expire <id|port>)
rpm-proxy cert list                          # certificats et dates d'expiration
rpm-proxy cert renew photos.exemple.fr       # renouveler un certificat Let's Encrypt
rpm-proxy link create photos.exemple.fr --label "Prestataire" --until +3d   # lien d'accès temporaire
rpm-proxy link list photos.exemple.fr        # liens (link revoke <hôte> <id>)
rpm-proxy export /root/rpm-config.json       # toute la configuration en JSON, sans aucun secret
```

Codes de retour : 0 succès, 1 erreur, 2 élément introuvable ou ambigu, 3 service injoignable. Depuis une autre machine (Ansible, CI…), donnez l'adresse du panel et un jeton d'API : `RPM_URL=https://rpm.exemple.fr RPM_TOKEN=rpm_… node src/cli.js host list`, ou appelez directement l'API REST (`POST /api/proxy-hosts/<id>/toggle`, `POST /api/proxy-hosts/<id>/schedule {"disableAt":"2026-12-24T18:00:00+01:00"}`, `GET /api/export`…).

## Expirations programmées

Dans la fenêtre d'un hôte (proxy, redirection, 404) ou d'un stream, onglet Détails : « Désactivation programmée ». À la date et l'heure choisies, RPM désactive l'élément, régénère nginx, l'inscrit au journal d'audit et envoie la notification « Hôte ou stream désactivé automatiquement ». La liste indique « Fin : … » avant l'échéance et « Expiré le … » après. Une échéance passée pendant un arrêt du service est appliquée au démarrage. Réactiver l'élément le remet en service normalement.

## Routage SNI (streams TCP)

Un stream TCP peut répartir un seul port entre plusieurs services qui gèrent eux-mêmes leur certificat (Nextcloud AIO, serveur de messagerie, VPN sur 443…) : nginx lit le nom de domaine annoncé dans la poignée de main TLS (`ssl_preread`), **sans déchiffrer**, et transmet la connexion intacte au service de la route correspondante (noms exacts ou jokers `*.exemple.fr`). Les connexions sans nom reconnu, ou sans SNI, vont à la destination par défaut du stream. Avec l'option **« Refuser tous les autres noms »**, elles sont fermées aussitôt (après 30 secondes si le client n'envoie rien) et aucun service ne les reçoit ; la destination par défaut n'est alors plus demandée. Le port d'entrée ne peut pas être 443 (déjà utilisé par les hôtes HTTPS de RPM) ; les blocages CrowdSec s'appliquent.

## Pics de trafic par hôte

Menu ⚠ (mode urgence) → « Pics de trafic par hôte ». Chaque hôte proxy est comparé à sa propre moyenne de l'heure précédente. Si sa dernière minute dépasse le multiplicateur (×20 par défaut) **et** un seuil minimal (600 requêtes ou 1000 Mo), RPM :

- **alerte** (par défaut) : journal d'audit et notification « Pic de trafic sur un hôte », une fois par période ;
- ou **limite temporairement cet hôte seul** : son débit total est plafonné (20 requêtes/s par défaut, au-delà : 429) pendant la durée choisie, puis la limitation est levée automatiquement. Un badge l'indique dans la liste des hôtes, et « Lever » l'arrête tout de suite.

Le réseau local, la liste blanche et les proxys de confiance ne sont jamais comptés ni limités. La surveillance démarre après 30 minutes de mesures.

## CrowdSec : blocage des clients suspects

RPM intègre une protection inspirée de [CrowdSec](https://www.crowdsec.net/), sans logiciel supplémentaire. Ce n'est pas le logiciel CrowdSec lui-même : les détections sont faites localement. Des listes de blocage communautaires publiques peuvent être activées dans l'onglet CrowdSec.

**Bouclier (blocage immédiat).** Réglages de CrowdSec. nginx refuse dès la **première** requête, sans attendre la détection :
- les **fichiers sensibles** : `.env`, `.git/`, `wp-config.php`, clés SSH, `.htpasswd`, sauvegardes SQL, `docker-compose.yml`…, même écrits en majuscules ou encodés ;
- les **outils d'attaque** connus, reconnus à leur User-Agent (sqlmap, nikto, nuclei…).

La détection CrowdSec bannit ensuite l'adresse. Le bouclier est actif en mode « bloquer », pas en simulation, et ne touche jamais la liste blanche. Si l'un de vos sites sert volontairement un tel fichier, ajoutez son chemin dans « Chemins autorisés malgré tout ».

**Historique.** L'historique CrowdSec montre aussi les requêtes refusées par les listes communautaires, regroupées par adresse, par liste et par jour, avec le nombre de requêtes et des exemples. Un sélecteur « Tout / Détections / Listes communautaires » filtre l'affichage. Les journaux d'accès des hôtes sont lus en continu (toutes les 2 secondes). Quand un client déclenche un scénario, son adresse est ajoutée à la configuration nginx :

- hôtes proxy, redirections et hôtes 404 : réponse **403** à toutes ses requêtes ;
- streams TCP/UDP : connexion refusée ;
- panel d'administration : accès refusé.

| Scénario | Déclenchement |
|---|---|
| Outil d'attaque | User-Agent de sqlmap, nikto, nuclei, wpscan, masscan… (1 requête) |
| Tentative d'injection | injection SQL, XSS, traversée de répertoires, exécution de commande, Log4Shell (2 en 10 min) |
| Fichiers sensibles | `.env`, `.git/`, `wp-config.php`, clés SSH, sauvegardes SQL… (2 en 10 min) |
| Recherche de failles | WordPress, phpMyAdmin, cgi-bin, PHPUnit… absents du serveur (5 réponses d'erreur en 10 min) |
| Exploration (404) | 25 chemins introuvables différents en 1 min |
| Force brute | 15 refus d'authentification (401) en 2 min |
| Requêtes en masse | plus de 900 requêtes en 1 min |

Ne sont **jamais bloqués** :

- le réseau local, si l'option est activée (par défaut) ;
- les adresses de la liste blanche ;
- les proxys amont de confiance (onglet Réseau des paramètres) ;
- les robots d'indexation. Googlebot, Bingbot, Applebot, Qwantbot, YandexBot, Baiduspider et PetalBot sont vérifiés par DNS inverse confirmé : un faux Googlebot ne passe pas. DuckDuckBot et les aperçus de liens des réseaux sociaux sont reconnus à leur nom ; ils peuvent explorer librement, mais restent bloqués s'ils attaquent (fichiers sensibles, injections).

**Réglages par hôte.** L'onglet « CrowdSec » d'un hôte (proxy, redirection ou 404) active ou désactive la protection pour cet hôte, et ajoute des exclusions :
- **adresses exclues** : jamais analysées ni bloquées sur cet hôte, même bannies ailleurs ;
- **chemins exclus** : non analysés et sans bouclier, mais un client déjà banni reste bloqué ;
- **détections** : chaque scénario peut être désactivé pour cet hôte seulement.

Un hôte sans protection accepte aussi les clients bannis et ceux des listes communautaires. Le mode urgence, le blocage par pays et les autres protections continuent de s'appliquer.

**Débloquer** un client le retire de la liste sans l'ajouter à la liste blanche : il pourra être détecté et bloqué à nouveau s'il récidive. Pour qu'une adresse ne soit jamais bloquée, ajoutez-la à la liste blanche dans les paramètres de l'onglet CrowdSec.

> **Derrière Cloudflare, une box ou un autre proxy**, déclarez-le dans « Proxys de confiance en amont ». Sinon, nginx voit l'adresse du proxy au lieu de celle des visiteurs, et un blocage s'appliquerait à tous.

Si vous vous bloquez vous-même depuis l'extérieur : `pct exec 120 -- rpm-proxy crowdsec-unban <votre IP>`.

## Défi anti-robots

**Paramètres → Défi anti-robots** applique une règle à tous les hôtes proxy. Dans l'onglet « Sécurité » d'un hôte, trois choix :

- garder la règle globale, en ajoutant éventuellement des chemins sans défi propres à l'hôte (ex. `/remote.php/` pour Nextcloud) ;
- s'en exclure (« Ne pas appliquer le défi global à cet hôte ») ;
- avoir sa propre règle, qui remplace alors la règle globale.

Un visiteur concerné voit une page « Vérification de votre navigateur » pendant que son navigateur résout un petit calcul (SHA-256), en moins d'une seconde à la difficulté normale. Il est ensuite reconnu pendant la durée choisie (1 h à 30 jours), grâce à un cookie lié à son adresse IP et au domaine. nginx vérifie ce cookie seul (module `secure_link`) : RPM n'est pas sollicité à chaque requête.

- **Pas de défi** pour le réseau local, la validation Let's Encrypt, les chemins exclus, les visiteurs d'un lien d'accès et, si l'option est cochée, les robots d'indexation et les aperçus de liens (reconnus à leur nom).
- **Mode « tous sauf certains pays »** : par exemple, la Belgique passe directement et le reste du monde est vérifié.
- Les scripts, scanners et robots sans navigateur reçoivent une erreur 403.
- **Pensez aux chemins exclus** pour les applications qui ne sont pas des navigateurs : applications mobiles (Nextcloud, Home Assistant, Jellyfin…), synchronisations, API, webhooks.

## Liens d'accès temporaires

Menu ⋮ d'un hôte proxy → « Liens d'accès ». Indiquez pour qui, la durée (1 h à 30 jours, ou une date et une heure précises, 90 jours au plus) et le nombre d'appareils. Envoyez le lien `https://hôte/.rpm-access/…`. En l'ouvrant, l'invité reçoit un cookie qui lui donne accès jusqu'à l'expiration :

- sans mot de passe de la liste d'accès (liste en mode « au moins une condition ») ;
- sans connexion au SSO intégré ;
- sans blocage par pays (règle de l'hôte et règle globale) ;
- sans défi anti-robots.

Les blocages CrowdSec restent appliqués. Un appareil déjà activé garde l'accès quand le nombre d'appareils est atteint. « Révoquer » coupe l'accès immédiatement. À l'expiration, nginx est régénéré automatiquement. Les liens ne sont pas proposés si la liste d'accès exige à la fois une IP autorisée **et** un mot de passe. Un compte Lecteur voit la liste des liens, mais jamais leur adresse.

## HTTP/3 (QUIC)

Onglet SSL d'un hôte proxy (certificat requis). Il faut :

- un nginx compilé avec `--with-http_v3_module` (1.25 ou plus récent). RPM le détecte au démarrage (`nginx -V`), et l'interface indique si l'option est disponible ;
- le port **UDP 443** ouvert et redirigé vers RPM sur votre box ou votre pare-feu, en plus du TCP 443.

Le navigateur découvre HTTP/3 par l'en-tête `Alt-Svc` et bascule tout seul. Si l'UDP est bloqué, le site reste servi normalement en HTTP/2.

## Application mobile (PWA)

Le panel s'installe comme une application : Android et Chrome par le menu du compte → « Installer l'application », iPhone par Partager → « Sur l'écran d'accueil ». Il s'ouvre en plein écran, avec des raccourcis (Tableau de bord, Hôtes proxy, CrowdSec, Certificats) et un bandeau quand la connexion est perdue. Seule l'interface est mise en cache, jamais les données. L'installation demande une connexion HTTPS au panel (par exemple via un hôte proxy avec certificat) ou une adresse `localhost`.

## Blocage par pays et localisation des IP

**Paramètres → Blocage par pays** : une règle pour tous les hôtes (proxy, redirections, hôtes 404 et site par défaut).

- « Autoriser seulement ces pays » ou « Bloquer ces pays ». Les visiteurs refusés reçoivent une erreur 403. En mode « autoriser », une adresse de pays inconnu est refusée.
- « Appliquer aussi au panel » : RPM refuse d'enregistrer une règle qui bloquerait votre propre adresse.
- Un hôte peut s'exclure de la règle globale (onglet « Sécurité » de l'hôte) et avoir sa propre règle.
- Ne sont jamais bloqués : le réseau local et la validation Let's Encrypt (`/.well-known/acme-challenge/`). Les streams TCP/UDP ne sont pas filtrés par pays.

**Paramètres → Localisation des IP** :

- La base est livrée avec RPM, et le conteneur télécharge chaque mois la nouvelle base gratuite de DB-IP (`download.db-ip.com`). Ce téléchargement peut être désactivé, ou lancé à la main avec « Mettre à jour ».
- « Tester une adresse » indique le pays retenu.
- « Corrections de localisation » : une IP ou une plage, avec son vrai pays. Les corrections l'emportent dans les statistiques, CrowdSec et le blocage par pays (sauf pour le réseau local).

Si vous vous fermez quand même la porte du panel : connectez-vous depuis le réseau local (jamais bloqué), ou désactivez la règle depuis l'hôte avec `pct exec 120 -- rpm-proxy geo-off`.

### Restreindre le panel au réseau local

```bash
# n'écouter que sur l'IP LAN du conteneur (au lieu de 0.0.0.0)
sed -i 's/^RPM_ADMIN_HOST=.*/RPM_ADMIN_HOST=192.168.1.50/' /etc/rpm-proxy/rpm-proxy.env
systemctl restart rpm-proxy
```

### Sauvegarde et restauration

```bash
# sauvegarde complète (dans le conteneur)
tar czf /root/rpm-backup-$(date +%F).tar.gz /var/lib/rpm-proxy /etc/letsencrypt /etc/rpm-proxy

# restauration
systemctl stop rpm-proxy
tar xzf /root/rpm-backup-AAAA-MM-JJ.tar.gz -C /
systemctl start rpm-proxy            # recharge la base et régénère la configuration nginx
```

Un instantané Proxmox fait aussi l'affaire : `pct snapshot 120 sauvegarde`.

## Fichiers

| Chemin | Contenu |
|---|---|
| `/opt/rpm-proxy` | application (remplacée à chaque mise à jour) |
| `/etc/rpm-proxy/rpm-proxy.env` | port du panel, options |
| `/var/lib/rpm-proxy/db.json` | données (hôtes, listes d'accès, certificats, utilisateurs, réglages) |
| `/etc/nginx/rpm-proxy/` | configuration nginx active, vérifiée et installée par l'assistant root (ne pas modifier à la main) |
| `/opt/rpm-proxy/deploy/rpm-proxy-helper.mjs` | assistant root, joignable par `/run/rpm-proxy-helper.sock` (groupe `rpm-proxy`) |
| `/etc/modsecurity/rpm-proxy-crs.conf` | base du pare-feu applicatif (OWASP CRS) |
| `/var/lib/rpm-proxy-acme/` | dossier de validation Let's Encrypt HTTP-01 |
| `/var/log/nginx/rpm/` | journaux par hôte |
| `/etc/letsencrypt/live/rpm-<id>/` | certificats Let's Encrypt (`gardien-<id>` pour ceux créés avant le renommage) |

## Sécurité : recommandations de déploiement

- **N'ouvrez pas le port 81 sur Internet.** Seuls les ports 80 et 443 doivent être redirigés par votre box. Pour gérer RPM à distance, passez par le proxy host HTTPS du panel, protégé par le SSO.
- La **double authentification** est obligatoire pour les administrateurs (connexion par mot de passe). À la première connexion après la mise à jour, RPM demande de scanner un QR code avec une application TOTP (Aegis, Google Authenticator, 2FAS, Bitwarden…) et donne 10 codes de secours à conserver. Règle modifiable dans Paramètres → Général. Pour les connexions SSO, activez-la chez votre fournisseur d'identité.
- **Pare-feu applicatif** : commencez en mode « Surveillance », consultez les alertes quelques jours, excluez les faux positifs, puis passez en « Blocage ».
- Un administrateur de RPM contrôle largement nginx (configuration avancée libre), même si l'assistant root refuse les directives qui permettraient d'obtenir les droits root ou de lire des fichiers système. Réservez ce rôle aux personnes de confiance, de préférence par groupe.
- Les listes d'accès avec mot de passe n'apportent une vraie protection qu'en **HTTPS**, car l'authentification HTTP « basic » circule sinon en clair.
- Les avatars viennent de Gravatar : une empreinte SHA-256 de l'e-mail des utilisateurs est envoyée à gravatar.com par le navigateur. Désactivable dans Paramètres → Général.
- Les identifiants DNS (challenge DNS-01) sont stockés sur le conteneur, lisibles par le service seulement, et copiés par l'assistant root dans un fichier temporaire au moment de la demande. Utilisez des jetons d'API limités à la zone DNS concernée.

Protections intégrées :
- **Panel** : CSP stricte, anti-clickjacking, anti-CSRF, cookies `HttpOnly`/`SameSite`/`Secure`, limitation des tentatives de connexion (non contournable par `X-Forwarded-For`), temps de réponse constant au login, fermeture des autres sessions au changement de mot de passe.
- **SSO** : PKCE et `state` lié au navigateur, e-mails non vérifiés ignorés.
- **nginx** : validation stricte des champs injectés dans la configuration, mots de passe des listes d'accès hachés en SHA-512 (`$6$`) dans des fichiers lisibles seulement par nginx, `server_tokens off`, TLS 1.2/1.3 uniquement.
- **Journaux** : contenu toujours échappé à l'affichage, aucune lecture de fichier hors de la liste blanche.

## Tests

> ⚠️ Les deux suites créent des hôtes, des utilisateurs et des certificats de test. **Ne les lancez jamais sur votre instance de production** : utilisez un conteneur jetable (par ex. `pct clone 120 999` puis travaillez dans le 999).

**Tests fonctionnels** (`tests/e2e.sh`, 363 vérifications regroupées par fonction ; `HELPER=1 bash tests/e2e.sh` rejoue tout comme en production — RPM sous l'utilisateur `rpm-proxy`, configuration et certbot passés par l'assistant root — et `tests/fake-certbot.mjs` simule certbot (mêmes arguments, fichiers et droits) pour tester tout le parcours Let's Encrypt : double authentification, limitation de débit, pare-feu applicatif, proxy, défi anti-robots, liens d'accès temporaires, cache par hôte, redirections avancées, rechargement nginx refusé, SSO du panel et SSO par hôte, émetteurs OIDC, rôles, jetons d'API, types de clé, proxy amont, listes d'accès, journaux, HTTPS, streams et SSL des streams, statistiques, filtres et navigateurs, visiteurs en direct, blocage par pays (par hôte et global), corrections et mise à jour de la base de pays, listes communautaires, CrowdSec, expirations programmées, routage SNI, ligne de commande, pics de trafic par hôte, persistance). Tests unitaires : `node tests/crowdsec-unit.mjs`, `node tests/useragent-unit.mjs`, `node tests/edge-unit.mjs` (défi et liens) `node tests/http3-unit.mjs` (génération HTTP/3), `node tests/lockdown-unit.mjs` (mode urgence automatique), `node tests/notify-unit.mjs` (notifications) `node tests/guard-unit.mjs` (vérificateur de configuration de l'assistant root, TOTP) `node tests/routeauth-unit.mjs` (contrôles d'accès de l'API, chemins encodés) `node tests/errorpages-unit.mjs` (pages d'erreur de nginx au thème de RPM) `node tests/install-unit.mjs` (script d'installation, lien de la commande `rpm-proxy`), `node tests/schedule-unit.mjs` (expirations programmées, routage SNI, ligne de commande) `node tests/hostsurge-unit.mjs` (pics de trafic par hôte) `node tests/ssoverify-unit.mjs` (vérification des comptes SSO, avec un vrai échange OpenID contre le fournisseur simulé) `node tests/datepicker-unit.mjs` (sélecteur de date et d'heure du panel) `node tests/userexpiry-unit.mjs` (désactivation programmée des comptes) `node tests/stats-unit.mjs` (statistiques du trafic, fenêtre glissante, filtre par hôte, clients bloqués de l'onglet CrowdSec), `node tests/ghupdate-unit.mjs` (mises à jour GitHub, secours par les pages publiques quand l'API est limitée), `node tests/logs-unit.mjs` (journaux des jours précédents), `node tests/waf-unit.mjs` (alertes du pare-feu applicatif, archivage du journal) `node tests/suggest-unit.mjs` (suggestions des champs texte) et `node tests/sslbypass-unit.mjs` (exception au « Forcer SSL » pour les proxys en amont). `bash tests/update.sh` teste la mise à jour dans un bac à sable (signatures refusées ou acceptées, installation, retour arrière automatique et manuel, panel, releases GitHub simulées). `bash tests/privsep.sh` lance l'assistant root sur un socket de test et vérifie qu'il refuse les configurations dangereuses, les liens symboliques et les arguments certbot non autorisés. Une instance de test tourne dans `/tmp/gd2` sur le port 8081, avec un fournisseur OpenID simulé et un service amont.

```bash
systemctl stop rpm-proxy
echo 'include /tmp/gd2/nginx/http.con[f];' > /etc/nginx/conf.d/rpm-proxy.conf
sed -i 's|/var/lib/rpm-proxy/nginx/stream.con|/tmp/gd2/nginx/stream.con|' /etc/nginx/nginx.conf
systemctl reload nginx
cd /root/rpm-proxy && bash tests/e2e.sh
```

**Tests d'intrusion** (`tests/security.sh`, 164 tests contre l'instance installée). Ils couvrent le contrôle d'accès, la traversée de répertoires, les redirections ouvertes, CSRF/CORS, l'injection nginx, la pollution de prototype, les XSS, la force brute, l'énumération de comptes, les sessions, le flux OpenID, le smuggling HTTP, les fuites de fichiers et les permissions.

Préparation, sur un conteneur de test uniquement :

```bash
apt install -y curl netcat-openbsd openssl
cd /root/rpm-proxy
echo 'RPM_ALLOW_INSECURE_OIDC=1' >> /etc/rpm-proxy/rpm-proxy.env   # autorise le fournisseur simulé en HTTP
systemctl restart rpm-proxy
node tests/mock-idp.mjs &        # fournisseur OpenID simulé sur 127.0.0.1:9100
node tests/echo-upstream.mjs &   # service amont sur 127.0.0.1:9000
```

Ensuite, dans le panel :
- importez un certificat (même auto-signé) couvrant `panel.test.lan` et `app.test.lan` ;
- créez les hôtes proxy `panel.test.lan` → `127.0.0.1:81` et `app.test.lan` → `127.0.0.1:9000`, tous deux en HTTPS forcé ;
- configurez le SSO : émetteur `http://127.0.0.1:9100`, client `rpm-proxy`, groupe admin `admins`, e-mail admin `boss@corp.test`, adresses `https://panel.test.lan` et `http://127.0.0.1:81`.

Dans un environnement de test où l'IP « externe » simulée est celle du conteneur lui-même, ajoutez `RPM_TRUST_LOCAL_IPS=0` dans `/etc/rpm-proxy/rpm-proxy.env` pendant la campagne. Sinon, cette IP est considérée comme le nginx local. Retirez la ligne ensuite.

Puis lancez `PW='mot de passe de admin@example.com' bash tests/security.sh`.

## Crédits

L'interface reprend la structure de [Nginx Proxy Manager](https://github.com/NginxProxyManager/nginx-proxy-manager) (MIT) et utilise [Tabler](https://tabler.io) (MIT), [Tabler Icons](https://tabler.io/icons) (MIT), [Alpine.js](https://alpinejs.dev) (MIT) et la police [Inter](https://rsms.me/inter/) (OFL).

## Données géographiques

La carte et les pays des statistiques fonctionnent **hors ligne** : aucune adresse IP n'est envoyée à un service extérieur.

- Correspondance IP → pays : `geo/geo-country.bin.gz`. Source principale : [IP Geolocation by DB-IP](https://db-ip.com) (« IP to Country Lite », licence [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/)), qui donne le pays où l'adresse est réellement utilisée. Elle est complétée par [geo-whois-asn-country](https://github.com/sapics/ip-location-db) (pays du registre, licence CC0) pour les adresses que DB-IP ne couvre pas. La version téléchargée chaque mois est enregistrée dans `/var/lib/rpm-proxy/geo/`. Les adresses privées (192.168.x.x, 10.x.x.x, fd00::/8…) sont classées « Réseau local ».
- Contours des pays : `public/world.json`, tirés de [Natural Earth](https://www.naturalearthdata.com/) via world-atlas (domaine public).

Pour régénérer la base embarquée : `cd tools && npm i @ip-location-db/dbip-country @ip-location-db/geo-whois-asn-country world-atlas topojson-client d3-geo i18n-iso-countries && node build-geo.mjs`.
