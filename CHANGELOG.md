# Nouveautés de RPM

## 1.0.3a

- `rpm-proxy renumber` fonctionne avec le Node.js de Debian. La commande s'arrêtait aussitôt, sans rien modifier, avec l'erreur « setegid() disabled: io_uring may be enabled ».
- Si seul le redémarrage de RPM échoue à la fin, le message le dit clairement, avec la commande à lancer.
- Après une coupure pendant la renumérotation ou pendant `rpm-proxy rollback`, relancer `rpm-proxy renumber` termine l'opération et redémarre RPM.

## 1.0.3

- **Streams avec routage SNI : option « Refuser tous les autres noms ».** Seuls les noms de domaine de vos routes passent. Toute autre connexion, ou une connexion sans nom, est fermée aussitôt au lieu d'aller à la destination par défaut, qui n'est alors plus demandée. L'option est désactivée par défaut : vos streams actuels ne changent pas.
- **Numérotation des hôtes corrigée.** Chaque blocage CrowdSec prenait un numéro dans le même compteur que les hôtes : un nouvel hôte pouvait s'appeler « #929 ». Les blocages ont maintenant leur propre compteur.
- **Nouvelle commande `rpm-proxy renumber`** : remet en ordre les numéros existants (1, 2, 3… pour chaque type : hôtes, streams, certificats, listes d'accès, comptes). Les liens entre éléments, les journaux et les statistiques suivent. Une sauvegarde complète est faite avant, et `rpm-proxy renumber --apercu` montre les changements sans rien modifier. Rien n'est renuméroté tant que vous ne lancez pas la commande.
- Routage SNI : les noms de domaine longs (48 caractères et plus) sont acceptés. Panel en anglais : « Aucun » est traduit dans la colonne SSL des streams.

## 1.0.2

- **Journaux des jours précédents.** La page Journaux et la fenêtre « Journaux » d'un hôte ont un choix du jour : aujourd'hui, hier, ou un jour plus ancien (jusqu'à 30 jours). Le filtre fonctionne aussi sur ces jours.
- Journaux sur téléphone : un long nom de domaine ne fait plus déborder la liste. En anglais, les noms des journaux et le nombre de lignes sont traduits.
- Le journal du service RPM est maintenant gardé 30 jours et survit aux redémarrages. Ses jours précédents se rempliront à partir de cette version.
- **Purge des journaux après 30 jours**, chaque nuit, pour tous les hôtes. Avant, un hôte peu visité ou supprimé pouvait garder ses archives pendant des mois.

## 1.0.1a

- **Sécurité : un jeton d'API ne peut plus toucher à la double authentification de son compte.** Avant, un jeton volé (hors lecture seule, d'un gestionnaire ou d'un administrateur) permettait de la remplacer sans mot de passe.
- Un compte « Lecture seule » peut activer sa double authentification. Il restait bloqué quand elle était obligatoire pour tous.
- Nouveau guide de l'API : `docs/API.md`, avec des exemples prêts à copier.

## 1.0.1

- **Mises à jour depuis le dépôt de votre choix.** Paramètres → Mise à jour accepte maintenant l'adresse complète d'un dépôt GitHub, Forgejo ou Gitea, avec un jeton en lecture seule si le dépôt demande un compte. Par défaut, rien ne change : RPM utilise le dépôt officiel sur GitHub.
- Dépôt en miroir : RPM trouve aussi les nouvelles versions quand le miroir ne recopie pas les releases.
- Changer de serveur efface le jeton enregistré, pour ne jamais l'envoyer ailleurs.
- Panel en anglais : les derniers textes et messages d'erreur de la page Mise à jour sont traduits.

## 1.0.0

- Nouvelle icône de RPM : onglet du navigateur, en-tête, connexion, écran de démarrage, application installée et pages d'erreur.

## 0.7.19c

- Champ « Désactivation programmée » (hôtes, streams, comptes) et lien d'accès : les coins droits sont de nouveau arrondis quand le dernier bouton est masqué.
- Mobile : l'heure de « Désactivation programmée » n'est plus coupée quand le bouton « Retirer » est affiché.
- Fenêtres : le fond est de nouveau semi-transparent, au lieu de noir opaque.

## 0.7.19b

- **CrowdSec : analyse protégée contre les adresses piégées.** Des requêtes très longues, faites exprès, pouvaient ralentir ou figer le panel plusieurs secondes.
- Archivage quotidien des journaux : RPM garde l'accès aux journaux en permanence. Avant, il le perdait un court instant chaque nuit.
- CrowdSec, trafic en direct et détection des pics : les requêtes écrites juste avant et pendant l'archivage sont toutes analysées.
- Statistiques : plus de requêtes comptées deux fois ou oubliées si la page est actualisée pendant l'archivage, et un message prévient quand des journaux sont illisibles, au lieu d'afficher 0 sans explication.
- CrowdSec, chemins exclus d'un hôte : les dernières adresses trafiquées connues (doubles encodages, caractères invisibles…) n'échappent plus à la détection.
- Une adresse invalide ou trop longue renvoie de nouveau le bon code d'erreur (400 ou 414) au lieu de 500. Ces deux erreurs utilisent la page simple de nginx.
- Mobile : tous les onglets des fenêtres (hôte, liste d'accès, stream) sont visibles, sans avoir à les faire défiler, et le bouton « Enregistrer » n'est plus caché sous le contenu.
- Tablette : le menu passe en version repliée sous 992 px, la page ne déborde plus.
- Anglais : le titre de la fenêtre des journaux d'un hôte est traduit.

## 0.7.19a

- Tableau de bord et onglet CrowdSec : les statistiques ne tombent plus à 0 pendant une minute si la page est actualisée au moment de l'archivage quotidien des journaux.
- CrowdSec, chemins exclus d'un hôte : des adresses trafiquées plus rares (deux points suivis d'une espace, caractères pleine chasse…) n'échappent plus à la détection, et un chemin exclu qui contient un « % » est bien exclu.

## 0.7.19

- **Onglet CrowdSec dans chaque hôte** (proxy, redirection et 404) : activez ou désactivez la protection pour cet hôte, et ajoutez des exclusions. Une adresse exclue n'est jamais analysée ni bloquée sur cet hôte, un chemin exclu n'est plus analysé, et chaque type de détection peut être désactivé séparément. Les hôtes existants restent protégés comme avant.
- CrowdSec, trafic en direct et détection des pics : les nouvelles requêtes restent vues après l'archivage quotidien des journaux, même quand le nom d'un serveur derrière RPM ne se résout plus à ce moment-là. L'archivage ne recharge plus la configuration de nginx.
- CrowdSec : si nginx refuse la configuration au moment d'un bannissement, RPM réessaie toutes les 30 secondes. Avant, le client restait servi jusqu'au prochain changement.
- Pare-feu applicatif : une alerte écrite dans les secondes qui précèdent l'archivage apparaît maintenant dans le panel.
- Installation : l'archivage des journaux fonctionne aussi sur un système aux droits par défaut trop ouverts, où il était ignoré.

## 0.7.18c

- CrowdSec, trafic en direct et détection des pics : les nouvelles requêtes sont de nouveau vues après l'archivage quotidien des journaux. nginx n'avait pas le droit de rouvrir ses journaux et continuait d'écrire dans l'archive jusqu'à son prochain rechargement : pendant ce temps, CrowdSec ne bannissait plus personne.
- Pare-feu applicatif : les alertes ne disparaissent plus du panel après l'archivage quotidien des journaux. Le pare-feu continuait d'écrire dans le journal archivé, et la page affichait « Aucune alerte » alors que des requêtes étaient bloquées. Si votre serveur est concerné, cette mise à jour redémarre nginx une fois : les sites sont coupés un court instant.

## 0.7.18b

- Graphique des clients bloqués de l'onglet CrowdSec : un client banni par CrowdSec compte maintenant dans la tranche de son bannissement, même s'il n'est jamais revenu. Avant, seuls les clients dont une requête avait été refusée ensuite apparaissaient, et la plupart des outils de scan, qui s'arrêtent dès le bannissement, manquaient.
- Mise à jour depuis GitHub : quand l'API GitHub refuse pour cause de limite de requêtes (60 par heure et par adresse sans jeton, partagées par toutes les machines derrière la même adresse publique), RPM lit la dernière version, ses nouveautés et l'archive sur les pages publiques du dépôt. Le message « Limite de requêtes GitHub atteinte : ajoutez un jeton » n'apparaît plus pour un dépôt public. L'archive reste refusée si sa signature n'est pas valide.

## 0.7.18a

- Onglet CrowdSec : les boutons de période (24 h, 7 jours, 30 jours) du graphique des clients bloqués ont maintenant les mêmes coins arrondis et la même couleur de bouton actif que ceux du tableau de bord.

## 0.7.18

- **Graphique des clients bloqués dans l'onglet CrowdSec** : nombre de clients bloqués par heure (24 h) ou par jour (7 ou 30 jours), en rouge pour CrowdSec et en mauve pour les listes communautaires, avec le total de chacun sur la période.
- **Listes communautaires dans les statistiques CrowdSec** : les indicateurs « Clients bloqués » et « Requêtes refusées » donnent aussi les chiffres des listes sur 24 h, et la carte et la liste des pays comptent leurs clients. Sur la carte, un pays bloqué par CrowdSec est rouge, par les listes mauve, et par les deux d'un mélange des deux couleurs. Le détail s'affiche au survol.
- **Bouton du compte dans l'en-tête** : la surbrillance au survol entoure maintenant l'avatar et le nom avec une marge, au lieu de les coller.
- Les graduations des graphiques sont toujours des nombres entiers.

## 0.7.17

- **Nouvelle numérotation des versions** : la 0.7.17 regroupe toutes les nouveautés des 0.7.16a à 0.7.16g, sans changement de fonctionnement. Désormais, le dernier chiffre augmente pour une nouvelle option, et une lettre (0.7.17a) ne sert plus qu'aux petits correctifs.
- **En-tête du tableau « En direct » corrigé** : en faisant défiler les requêtes, les lignes apparaissaient au travers de l'en-tête (Heure, Requête, Code…). Il est maintenant opaque, en thème sombre comme en thème clair.

## 0.7.16g

- **Filtre « Hôte » des statistiques corrigé** : un domaine tapé à la main dans le filtre (par exemple un hôte qui ne fait pas partie des 10 plus actifs) affichait « Aucune requête » alors que le direct montrait du trafic. Le domaine est maintenant reconnu, et les suggestions proposent tous vos hôtes, pas seulement les plus actifs.

## 0.7.16f

- **Exception au « Forcer SSL » pour les proxys en amont** : dans Paramètres → Réseau et diagnostic, choisissez les plages d'adresses dont les connexions ne sont jamais renvoyées vers HTTPS. Préréglages Cloudflare, Fastly et réseau local (tunnel Cloudflare, Tailscale, proxy local), plus vos propres plages. Cela évite la boucle de redirection quand un proxy joint RPM en HTTP, par exemple Cloudflare en mode « Flexible ». RPM se fie à l'adresse de la connexion, jamais à l'en-tête X-Forwarded-For, qui se falsifie.

## 0.7.16e

- **Menus qui ne sont plus coupés** : le menu « Ajouter certificat » (et tout menu ouvert dans une carte courte) s'affiche en entier au lieu d'être tronqué par le bord de la carte.
- **Suggestions de tags au thème de RPM** : dans la fiche d'un hôte et dans les actions groupées (« Ajouter / Retirer un tag »), la liste du navigateur est remplacée par un menu assorti au panel. Recherche sans accents ni majuscules, choix à la souris ou au clavier (flèches, Entrée, Échap), et les tags déjà saisis ne sont plus proposés.

## 0.7.16d

- **Statistiques du trafic, totaux lissés** : le nombre de requêtes, de visiteurs et d'octets des dernières 24 heures (et des 7 ou 30 derniers jours) porte maintenant exactement sur cette durée, jusqu'à la minute. Avant, la période commençait à l'heure pleine : à chaque changement d'heure, une heure entière de trafic disparaissait d'un coup, d'où une courbe en dents de scie dans Home Assistant. Le graphique du tableau de bord garde ses tranches d'une heure.

## 0.7.16c

- **Date de désactivation des comptes** (Utilisateurs → modifier un compte, ou à la création) : à cette date et cette heure, le compte est désactivé, ses sessions sont coupées et ses jetons d'API refusés. Pratique pour un prestataire, un stagiaire ou un accès temporaire.
- Le refus est immédiat à l'heure dite, sans attendre le contrôle périodique. Une connexion SSO ne réactive pas le compte : seul un administrateur le peut. Le dernier administrateur actif n'est jamais désactivé ; la date est alors retirée et une notification l'indique.
- La liste des utilisateurs affiche la date prévue, ou « Date de désactivation atteinte » pour un compte désactivé ainsi. Impossible de programmer la désactivation de son propre compte.
- Nouvelle notification : « Compte désactivé à sa date de désactivation ».

## 0.7.16b

- **Nouveau sélecteur de date et d'heure** aux couleurs de RPM, à la place du calendrier du navigateur : désactivation programmée des hôtes et fin des liens d'accès. Mois en toutes lettres, jour et heure choisis en un clic (heures et minutes par pas de 5), bouton « Dans 1 heure », dates passées grisées. Sur téléphone, le calendrier occupe la largeur de l'écran et les heures défilent dessous.

## 0.7.16a

- **Vérification des comptes SSO, renforcée** : un compte désactivé par la vérification SSO n'est réactivé que par une reconnexion du même compte chez le fournisseur. Un autre compte du fournisseur qui aurait le même e-mail ne peut plus le réactiver, ni rendre ses jetons d'API de nouveau utilisables.
- **Jetons d'API sur téléphone** : le libellé « Dernière utilisation » ne chevauche plus sa valeur, et le nom d'un jeton ne passe plus sous les boutons Modifier, Régénérer et Révoquer.

## 0.7.16
- **Vérification des comptes SSO** (Paramètres → SSO, à activer) : RPM revérifie chaque compte SSO auprès du fournisseur avant toute modification et toutes les 15 minutes. Un compte qui n'a plus de groupe donnant accès à RPM est désactivé, sessions et jetons d'API compris, et réactivé à sa prochaine connexion SSO réussie. Si le fournisseur refuse le jeton (compte supprimé, jeton expiré), les sessions SSO sont coupées sans désactiver le compte. Si le fournisseur ne répond pas, les modifications des comptes SSO sont refusées. Nécessite la permission `offline_access` chez le fournisseur ; secours : `rpm-proxy sso-verify-off`
- Le rôle d'un compte SSO suit aussi ses groupes entre deux connexions
- Jetons d'API : la liste indique « Compte désactivé : jeton inactif » quand le compte du propriétaire est désactivé (à la main ou automatiquement) ; ces jetons sont refusés
- Nouvelle notification « Compte désactivé ou session coupée par la vérification SSO »

## 0.7.15 — Routage SNI, expirations programmées, pics par hôte, ligne de commande, recherche rapide
- **Routage SNI (streams TCP)** : un seul port pour plusieurs services qui gèrent eux-mêmes leur TLS. nginx lit le nom de domaine annoncé par le client (`ssl_preread`), sans déchiffrer, et transmet la connexion au service de la route (noms exacts ou jokers `*.exemple.fr`) ; les autres connexions vont à la destination par défaut. Fenêtre d'un stream → Détails → « Routage SNI »
- **Expirations programmées** : désactivation automatique d'un hôte (proxy, redirection, 404) ou d'un stream à une date et une heure précises (événement, test, prestataire). Journal d'audit, notification « Hôte ou stream désactivé automatiquement », « Fin : … » puis « Expiré le … » dans les listes. Les liens d'accès temporaires acceptent aussi une date précise (« Date précise… », 90 jours au plus)
- **Pics de trafic par hôte** (fenêtre Mode urgence) : si un seul hôte reçoit soudain ×20 ses requêtes ou son volume habituels, alerte (par défaut) ou limitation temporaire de cet hôte seul (débit total plafonné, 429 au-delà), sans toucher au reste du proxy ni au réseau local. Levée automatique ou bouton « Lever » ; nouvelle notification « Pic de trafic sur un hôte »
- **Ligne de commande pour les scripts et l'infrastructure as code** : `rpm-proxy host list|show|enable|disable|toggle|expire`, `rpm-proxy stream …`, `rpm-proxy cert list|renew`, `rpm-proxy link list|create|revoke`, `rpm-proxy export` (configuration complète en JSON, sans secret). Sortie `--json`, codes de retour exploitables, et sur une autre machine adresse du panel et jeton d'API (`RPM_URL`, `RPM_TOKEN`). Les actions passent par le service (nginx vérifié et rechargé) et sont inscrites au journal d'audit
- **Recherche rapide** : `Ctrl+K` (ou `/`, ou la loupe en haut) puis un domaine, une IP amont, un tag, un port ou un certificat ; Entrée ouvre directement l'élément
- API : `POST /api/<hôtes|streams>/<id>/schedule`, `GET /api/export`, `GET|PUT /api/lockdown/hosts`, `POST|DELETE /api/lockdown/hosts/<id>`

## 0.7.14c
- Commande `rpm-proxy` : elle est maintenant trouvée partout, y compris dans la console Proxmox ou après `pct enter`, où elle répondait « command not found ». L'installation et chaque mise à jour ajoutent un lien `/usr/bin/rpm-proxy`

## 0.7.14b
- Panel en anglais : le message « Adresse invalide » (adresse refusée par la protection ajoutée en 0.7.13) est maintenant traduit

## 0.7.14a
- Pare-feu applicatif : en 0.7.14, les alertes d'un hôte protégé par le pare-feu n'indiquaient plus les règles déclenchées (journal vide), car la page d'erreur de RPM relançait l'analyse de ModSecurity. Les hôtes dont le pare-feu est actif (blocage ou surveillance) gardent donc les pages d'erreur de nginx ; les attaques restaient bloquées dans tous les cas

## 0.7.14 — Pages d'erreur au thème de RPM
- Les pages d'erreur blanches de nginx (« 403 Forbidden — nginx »…) sont remplacées par des pages au thème de RPM : 400, 401, 403, 404, 405, 408, 413, 414, 429, 500, 501, 502, 503, 504, en mode clair ou sombre selon l'appareil, texte en français avec rappel en anglais
- Concerne les erreurs produites par nginx lui-même : refus (liste d'accès, pays, CrowdSec), hôtes 404, serveur par défaut, limitation de débit, service injoignable… Le code d'erreur d'origine est conservé
- Les erreurs renvoyées par vos services ne sont pas modifiées, et vos pages gardent la priorité : page d'erreur de l'hôte ou page globale, « error_page » de la configuration avancée, refus redirigé vers le site par défaut

## 0.7.13 — Correctif de sécurité (important)
- Panel : une adresse encodée (« /%61pi/… » au lieu de « /api/… ») échappait au contrôle de connexion. Quiconque atteignait le port du panel pouvait ainsi créer un compte administrateur sans se connecter. Un gestionnaire ou un jeton d'API pouvait de même dépasser ses droits (« /api/%75sers »). Toutes les versions précédentes sont concernées : mettez à jour sans attendre
- Les droits sont désormais vérifiés sur la route réellement atteinte, et toute adresse de l'API contenant « % » est refusée (erreur 400)
- Après la mise à jour, vérifiez dans Administrateurs et dans le journal d'audit qu'aucun compte ni jeton inconnu n'a été créé

## 0.7.12
- Notifications : bouton « Tester » aussi dans le formulaire d'un webhook, pour essayer l'adresse avant de l'enregistrer
- Mises à jour : les petites versions avec une lettre (0.7.12b) sont acceptées et proposées, dans l'ordre 0.7.12 < 0.7.12a < 0.7.12b < 0.7.13
- Défi anti-robots : en cas de refus par nginx, le message indique le code HTTP (« Erreur 403 ») pour faciliter le diagnostic

## 0.7.11 — Corrections de l'affichage mobile
- Tableaux en cartes : libellé à gauche, contenu empilé à droite ; les badges (raison des blocages CrowdSec…) et les valeurs (hôte ciblé…) ne sont plus coupés
- Paramètres : la première rubrique n'est plus rognée à gauche
- Hôtes proxy : filtre par tag sur sa propre ligne, la recherche garde sa largeur
- Pastilles d'état (« En ligne », « Actif ») à la taille de leur texte, comme les badges

## 0.7.10 — Notifications par webhook, page d'erreur globale
- Paramètres → **Notifications** : jusqu'à 10 webhooks (JSON pour Home Assistant / n8n, Discord, ntfy, Gotify, Slack / Mattermost)
- Pour chaque webhook, choix des événements : mode urgence, certificat inconnu (CT), jeton refusé, échecs de connexion, connexion d'un admin, blocages CrowdSec, échec ou expiration d'un certificat, renouvellement, nouvelle version, résultat d'une mise à jour, configuration nginx refusée, ou tout le journal d'audit
- Bouton « Tester », dernier envoi affiché (succès ou erreur), une nouvelle tentative après 30 s ; blocages et échecs de connexion regroupés par minute
- JSON : signature HMAC-SHA256 facultative (en-tête X-RPM-Signature) ; adresses et secrets masqués dans le panel
- Paramètres → **Page d'erreur** : une page commune à tous les hôtes proxy quand le service est en panne (code d'erreur conservé) ; la page propre d'un hôte prime, et un hôte peut s'en exclure (onglet Trafic)
- « En direct » : les requêtes de rafraîchissement du panel lui-même (/api/live) ne sont plus affichées
- Interrupteurs : le libellé ne se coupe plus (« Acti / f »)
- README : fonctionnement de la signature des versions et marche à suivre pour un fork

## 0.7.9 — Mode urgence, pages personnalisées, interface en anglais
- **Mode urgence** (icône en haut du panel) : tout ce qui vient de l'extérieur est coupé (hôtes et panel), réseau local et liste blanche servis ; 1 h, 4 h, 24 h ou jusqu'à désactivation ; secours `rpm-proxy lockdown-off`
- **Mode urgence automatique** : sur un pic de requêtes ou de bande passante venant de l'extérieur (×10 la moyenne de l'heure précédente, seuils réglables), activé seul pendant 1 h puis désactivé seul
- **Surveillance Certificate Transparency** (page Certificats) : alerte si un certificat est émis pour vos domaines ailleurs que par RPM (Cert Spotter, toutes les 6 h)
- **Tags et actions groupées** sur les hôtes proxy : filtre par tag, sélection multiple, activer, désactiver, liste d'accès, tags, supprimer
- Onglet **Trafic** des hôtes proxy : **page d'erreur** personnalisée (502/503/504, code conservé), **anti-hotlinking**, **bande passante** (débit, plein débit initial, connexions par visiteur ; réseau local jamais bridé)
- Site par défaut → **page personnalisée** : votre code HTML avec le code de réponse choisi (200, 404, 444, 503…)
- **Interface en anglais** (menu du compte ou page de connexion), dates et durées comprises
- Correction : une vérification GitHub ou CT terminée sans attente figeait les vérifications suivantes

## 0.7.8 — Jetons d'API : adresses autorisées et régénération
- Adresses autorisées par jeton (IP ou plages, ex. 192.168.128.0/22) : depuis une autre adresse, refus 403, signalé dans la liste et le journal d'audit
- Régénérer un jeton : nouveau secret affiché une fois, l'ancien cesse aussitôt de fonctionner ; nom, droits, adresses et échéance conservés
- Modifier le nom et les adresses d'un jeton existant ; actions en icônes

## 0.7.7
- Nom de la liste d'accès dans les hôtes proxy : plus souligné au survol

## 0.7.6
- Hôtes proxy : un clic sur le nom de la liste d'accès ouvre sa fenêtre d'édition

## 0.7.5 — Mises à jour depuis GitHub
- Paramètres → Mise à jour : RPM vérifie toutes les 6 h la dernière release publiée sur GitHub (R0B0TB0SS/rpm-proxy) et la signale (pastille sur « Paramètres »)
- « Télécharger » récupère l'archive de la release : signature vérifiée comme pour un dépôt manuel, nouveautés affichées, puis « Installer »
- Dépôt et jeton facultatif (dépôt privé) modifiables, vérification automatique désactivable ; le jeton n'est jamais renvoyé au navigateur

## 0.7.4 — Sondes bloquées plus tôt
- Nouvelle règle CrowdSec « Sonde sur le site par défaut » : /shell, /boaform, /GponForm, /includes/, phpMyAdmin, .env… sur une adresse qui n'est aucun de vos domaines, blocage dès la première requête
- Sondes de routeurs et dossiers internes (/includes/, /inc/, composer.json, app/etc/local.xml…) comptés dans « Recherche de failles » sur vos sites quand ils n'existent pas

## 0.7.3
- Étiquettes des hôtes (SSO, pare-feu, débit, défi, pays, HTTP/3, liens) : icône seule, détail au survol

## 0.7.2
- Bandeau « clé déconseillée » affiché seulement s'il y a au moins un certificat concerné
- Bouton « Vider le cache » masqué à la création d'un hôte

## 0.7.1 — Textes plus courts
- Textes d'aide du panel raccourcis (une soixantaine)
- Listes d'accès : nombre d'hôtes actifs qui les utilisent (et désactivés), triable

## 0.7.0 — Mise à jour intégrée
- Mise à jour depuis le panel : Paramètres → Mise à jour, envoi de l'archive, nouveautés affichées avant l'installation
- Commande `rpm-proxy update <archive>` en root, indépendante du panel et du service
- Archives signées (Ed25519) : le panel refuse toute archive non signée ou modifiée
- Sauvegarde automatique (code, données, configuration) avant chaque mise à jour, 3 dernières conservées
- Retour arrière automatique si RPM ne redémarre pas correctement, et bouton « Revenir à cette version »
- Historique des mises à jour avec leur journal

## 0.6.5 — Vérifications « comme en production »
- Types de clé : ECDSA P-384 par défaut (recommandation Let's Encrypt) ; P-256 et RSA 2048 signalés « déconseillés », réémission en un clic
- Demandes de certificats traitées une par une (certbot refuse deux exécutions simultanées)
- Changement de type de clé pendant une demande en cours : appliqué ensuite au lieu d'être ignoré
- Droits sur /etc/letsencrypt corrigés : un certificat illisible ne fait plus servir l'hôte sans HTTPS
- E-mail Let's Encrypt avec apostrophe accepté ; nom sans point et délai DNS invalide refusés clairement
- Page « Félicitations » servie par nginx ; dossier de données de nouveau privé (750)

## 0.6.4
- Renouvellement des certificats Let's Encrypt de nouveau fonctionnel (noms rpm-N acceptés par l'assistant root)

## 0.6.3
- Version de RPM exposée pour l'intégration Home Assistant

## 0.6.2
- Blocage manuel CrowdSec de durée indéfinie
- Nouveau formulaire « Ajouter un filtre » (suggestions intégrées, navigation au clavier)
- Tests regroupés par fonction

## 0.6.1
- Pare-feu applicatif : méthodes PUT, PATCH et DELETE des API acceptées
- L'hôte qui sert le panel n'hérite plus de la règle globale du pare-feu

## 0.6.0 — Sécurité renforcée
- RPM ne tourne plus en root : utilisateur rpm-proxy et assistant root qui vérifie chaque configuration
- Double authentification TOTP, obligatoire pour les administrateurs
- Pare-feu applicatif ModSecurity + OWASP CRS (global et par hôte)
- Limitation de débit globale et par hôte, plus stricte sur les pages de connexion

## 0.5.3
- Bouclier contre les fichiers sensibles et les outils d'attaque, historique des listes de blocage

## 0.5.0
- Défi anti-robots, liens d'accès temporaires, HTTP/3, application installable (PWA)
