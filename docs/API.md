# Guide de l'API de RPM

Ce guide correspond à RPM 1.0.3a. L'API est celle qu'utilise le panel : tout ce qu'il affiche ou modifie passe par elle.

- [Démarrer en 3 étapes](#démarrer-en-3-étapes)
- [Droits d'un jeton](#droits-dun-jeton)
- [Règles générales](#règles-générales)
- [Recettes](#recettes)
- [Référence des routes](#référence-des-routes)
- [Champs des hôtes](#champs-des-hôtes)
- [Recevoir des notifications](#recevoir-des-notifications)
- [Dépannage](#dépannage)

## Démarrer en 3 étapes

**1. Créez un jeton** dans le panel : menu du compte → **Jetons d'API** → « Créer un jeton ». Il commence par `rpm_` et n'est affiché qu'une fois.

- Cochez **lecture seule** si le script ne fait que consulter.
- Limitez-le aux **adresses IP** qui l'utilisent, et donnez-lui une durée de validité.

**2. Enregistrez l'adresse et le jeton** dans des variables. L'adresse est celle du panel, port 81 par défaut.

```bash
export RPM_URL="http://192.168.1.10:81"
export RPM_TOKEN="rpm_votre_jeton"
```

```powershell
$RPM = "http://192.168.1.10:81"
$H = @{ Authorization = "Bearer rpm_votre_jeton" }
```

**3. Testez** :

```bash
curl -s -H "Authorization: Bearer $RPM_TOKEN" "$RPM_URL/api/caps"
```

```powershell
Invoke-RestMethod "$RPM/api/caps" -Headers $H
```

La réponse donne la version de RPM (`rpm`), celle de nginx (`version`) et les fonctions disponibles (`http3`, `waf`).

> Un jeton vaut un mot de passe. Ne le mettez ni dans un dépôt git, ni dans une adresse. Hors du réseau local, appelez le panel en `https://`.

## Droits d'un jeton

Un jeton a les droits **du compte qui l'a créé**, ou la lecture seule si vous l'avez choisi. Si le rôle du compte change, ses jetons suivent.

| Niveau | Peut faire |
|---|---|
| **Lecture** | les `GET` qui ne sont pas réservés aux administrateurs |
| **Gestionnaire** | en plus : hôtes, streams, listes d'accès, certificats, liens d'accès, blocages CrowdSec, alertes de certificats |
| **Administrateur** | en plus : comptes, paramètres, notifications, mode urgence, diagnostic, nginx |

Dans la référence, la colonne **Rôle** indique `L` (lecture), `G` (gestionnaire) ou `A` (administrateur).

**Impossible avec un jeton**, même administrateur : gérer les jetons (`/api/tokens`), modifier son profil ou sa double authentification (`/api/me…`) et mettre à jour RPM (`/api/update…`). Ces actions demandent une session dans le panel.

Un jeton cesse de fonctionner s'il est révoqué, régénéré ou expiré, et si son compte est supprimé, désactivé ou arrivé à sa date de désactivation.

## Règles générales

**Format.** Les requêtes et les réponses sont en JSON. Avec un corps, envoyez `Content-Type: application/json` (1 Mo au maximum). Les dates sont en ISO 8601, par exemple `2026-12-31T18:00:00+01:00`.

**Erreurs.** Le code HTTP indique le problème, et `error` l'explique en français :

```json
{ "error": "Port de destination invalide : 99999" }
```

| Code | Signification |
|---|---|
| `400` | valeur invalide ou manquante, ou adresse contenant `%` |
| `401` | jeton absent, invalide, expiré ou révoqué |
| `403` | rôle insuffisant, adresse IP non autorisée, client bloqué par CrowdSec, ou mode urgence actif |
| `404` | élément ou route introuvable |
| `409` | élément encore utilisé (certificat, liste d'accès) |
| `413` | corps de plus de 1 Mo |
| `422` | configuration refusée par nginx |
| `500` | erreur interne : `journalctl -u rpm-proxy` |
| `502` | fournisseur OpenID injoignable (test du SSO) |

Avec un compte SSO, une modification peut aussi être refusée si le fournisseur d'identité ne confirme pas le compte.

**Modifications des hôtes.** Elles sont traitées l'une après l'autre. RPM écrit la configuration, la vérifie avec `nginx -t`, puis recharge nginx. En cas de refus, l'ancienne configuration est conservée et rien n'est enregistré.

**⚠️ Un `PUT` sur un hôte remplace presque tous ses réglages.** Un champ absent revient à sa valeur par défaut : SSL, liste d'accès, emplacements, défi, pare-feu… Lisez toujours l'hôte, modifiez l'objet reçu, puis renvoyez-le **en entier** ([exemple](#modifier-un-hôte)). Seuls ces champs sont conservés s'ils sont absents :

- hôte proxy : `tags`, `errorPage`, `hotlink`, `bandwidth`, `crowdsec`, `disableAt` ;
- redirection et hôte 404 : `crowdsec`, `disableAt` ;
- stream : `sni`, `disableAt`.

**Numéros.** Ils sont propres à chaque type : un hôte proxy et un stream peuvent tous deux porter le n° 3. La commande `rpm-proxy renumber` les change : relisez alors les listes, ou cherchez un hôte par son domaine.

**Navigateur.** L'API refuse les requêtes venant d'un autre site. Appelez-la depuis un script ou un serveur, pas depuis le JavaScript d'une page web.

## Recettes

Les exemples utilisent les variables définies plus haut. Certains demandent [`jq`](https://jqlang.org).

### Lister les hôtes proxy

```bash
curl -s -H "Authorization: Bearer $RPM_TOKEN" "$RPM_URL/api/proxy-hosts" \
  | jq -r '.[] | "\(.id)\t\(.enabled)\t\(.domains | join(", "))"'
```

```powershell
Invoke-RestMethod "$RPM/api/proxy-hosts" -Headers $H | Select-Object id, enabled, domains, forwardHost, forwardPort
```

### Créer un hôte proxy

```bash
curl -s -X POST "$RPM_URL/api/proxy-hosts" \
  -H "Authorization: Bearer $RPM_TOKEN" -H "Content-Type: application/json" \
  -d '{
    "domains": ["app.exemple.be"],
    "forwardScheme": "http",
    "forwardHost": "192.168.1.20",
    "forwardPort": 8080,
    "websockets": true,
    "blockExploits": true
  }'
```

```powershell
$corps = @{ domains = @("app.exemple.be"); forwardHost = "192.168.1.20"; forwardPort = 8080; websockets = $true } | ConvertTo-Json
Invoke-RestMethod "$RPM/api/proxy-hosts" -Method Post -Headers $H -ContentType "application/json" -Body $corps
```

La réponse contient l'hôte créé, avec son `id`. Pour activer le SSL dès la création, ajoutez `"certificateId": 7, "sslForced": true`.

### Modifier un hôte

Lire, modifier, renvoyer en entier :

```bash
ID=12
curl -s -H "Authorization: Bearer $RPM_TOKEN" "$RPM_URL/api/proxy-hosts/$ID" \
  | jq '.forwardPort = 9090' \
  | curl -s -X PUT "$RPM_URL/api/proxy-hosts/$ID" \
      -H "Authorization: Bearer $RPM_TOKEN" -H "Content-Type: application/json" -d @-
```

```powershell
$hote = Invoke-RestMethod "$RPM/api/proxy-hosts/12" -Headers $H
$hote.forwardPort = 9090
$corps = [Text.Encoding]::UTF8.GetBytes(($hote | ConvertTo-Json -Depth 10))
Invoke-RestMethod "$RPM/api/proxy-hosts/12" -Method Put -Headers $H -ContentType "application/json" -Body $corps
```

`-Depth 10` est indispensable : sans lui, PowerShell tronque les réglages imbriqués.

### Activer ou désactiver un hôte

`toggle` **inverse** l'état. Dans une automatisation, préférez l'action groupée, qui fixe l'état voulu même si elle est lancée deux fois :

```bash
curl -s -X POST "$RPM_URL/api/proxy-hosts/bulk" \
  -H "Authorization: Bearer $RPM_TOKEN" -H "Content-Type: application/json" \
  -d '{"ids": [12, 15], "action": "disable"}'
```

### Désactiver un hôte à une date précise

```bash
curl -s -X POST "$RPM_URL/api/proxy-hosts/12/schedule" \
  -H "Authorization: Bearer $RPM_TOKEN" -H "Content-Type: application/json" \
  -d '{"disableAt": "2027-12-31T18:00:00+01:00"}'
```

Remplacez la date par la vôtre. Elle doit être entre 1 minute et 5 ans dans le futur. `{"disableAt": null}` annule.

### Bloquer puis débloquer une adresse

```bash
# Bloquer pendant 1 heure (minutes : -1 = sans fin ; absent = durée réglée dans CrowdSec)
curl -s -X POST "$RPM_URL/api/crowdsec/decisions" \
  -H "Authorization: Bearer $RPM_TOKEN" -H "Content-Type: application/json" \
  -d '{"ip": "203.0.113.7", "minutes": 60, "reason": "Essais suspects"}'

# Débloquer : retrouver le numéro du blocage, puis le supprimer
ID=$(curl -s -H "Authorization: Bearer $RPM_TOKEN" "$RPM_URL/api/crowdsec" \
  | jq '.decisions[] | select(.ip == "203.0.113.7") | .id')
curl -s -X DELETE -H "Authorization: Bearer $RPM_TOKEN" "$RPM_URL/api/crowdsec/decisions/$ID"
```

`ip` accepte aussi une plage (`203.0.113.0/24`). Vous ne pouvez bloquer ni votre propre adresse, ni un proxy de confiance.

### Demander un certificat Let's Encrypt

```bash
curl -s -X POST "$RPM_URL/api/certificates" \
  -H "Authorization: Bearer $RPM_TOKEN" -H "Content-Type: application/json" \
  -d '{"domains": ["app.exemple.be"]}'
```

La réponse arrive tout de suite avec `"status": "pending"` : l'émission continue en arrière-plan. Relisez `GET /api/certificates` jusqu'à ce que `running` soit `false`, puis regardez `status` (`error` en cas d'échec). Le détail est dans `GET /api/certificates/<id>/log`.

Un certificat joker exige le challenge DNS :

```json
{
  "domains": ["exemple.be", "*.exemple.be"],
  "dnsChallenge": true,
  "dnsProvider": "cloudflare",
  "dnsCredentials": "dns_cloudflare_api_token = VOTRE_JETON_CLOUDFLARE"
}
```

L'e-mail Let's Encrypt doit être renseigné dans Paramètres → Général. Pour vos essais, ajoutez `"staging": true` afin de ne pas consommer les quotas de Let's Encrypt.

### Créer un lien d'accès temporaire

```bash
curl -s -X POST "$RPM_URL/api/proxy-hosts/12/links" \
  -H "Authorization: Bearer $RPM_TOKEN" -H "Content-Type: application/json" \
  -d '{"label": "Plombier", "hours": 24, "maxUses": 1}' | jq -r .url
```

`hours` accepte 1, 24, 72, 168 ou 720. Pour une date précise, utilisez `expiresAt` à la place (90 jours au maximum). `maxUses` limite le nombre d'appareils (0 = illimité).

### Activer le mode urgence

Il faut un jeton administrateur. Le mode urgence coupe tout accès extérieur aux hôtes **et au panel** : lancez cette commande depuis le réseau local, sinon vous ne pourrez plus l'annuler.

```bash
curl -s -X POST "$RPM_URL/api/lockdown" \
  -H "Authorization: Bearer $RPM_TOKEN" -H "Content-Type: application/json" \
  -d '{"active": true, "minutes": 60, "reason": "Attaque en cours"}'
```

`minutes` accepte 0 (jusqu'à désactivation), 60, 240 ou 1440. `{"active": false}` rétablit l'accès.

### Lire les statistiques

```bash
curl -s -H "Authorization: Bearer $RPM_TOKEN" "$RPM_URL/api/dashboard/stats?range=7d" | jq .totals
```

`range` accepte `24h`, `7d` ou `30d`. `filters` est une liste JSON encodée dans l'adresse :

```bash
curl -s -G "$RPM_URL/api/dashboard/stats" -H "Authorization: Bearer $RPM_TOKEN" \
  --data-urlencode 'range=24h' \
  --data-urlencode 'filters=[{"field":"country","op":"ne","value":"BE"},{"field":"status","op":"eq","value":"4xx"}]'
```

- `field` : `host`, `ip`, `country`, `status`, `path`, `browser`, `os`, `device` ou `block`.
- `op` : `eq` (égal) ou `ne` (différent). Un champ inconnu ou une valeur invalide est ignoré ; un `op` inconnu est traité comme `eq`.

Les résultats sont gardés 60 secondes ; `fresh=1` force une nouvelle lecture.

### Exporter la configuration

```bash
curl -s -H "Authorization: Bearer $RPM_TOKEN" "$RPM_URL/api/export" > rpm-export.json
```

L'export contient les hôtes, streams, listes d'accès, certificats et liens, sans les mots de passe des listes, les clés des certificats ni les jetons. Le texte que vous avez mis dans une configuration avancée y figure tel quel. Il n'existe pas de route pour le réimporter.

### Home Assistant

L'intégration `rpm_proxy` couvre les besoins courants. Pour une commande de plus, par exemple le mode urgence :

```yaml
# configuration.yaml (jeton dans secrets.yaml : rpm_auth: "Bearer rpm_…")
rest_command:
  rpm_urgence:
    url: "http://192.168.1.10:81/api/lockdown"
    method: post
    headers:
      Authorization: !secret rpm_auth
    content_type: "application/json"
    payload: '{"active": {{ actif | lower }}, "minutes": 60, "reason": "Home Assistant"}'
```

Appelez ensuite `rest_command.rpm_urgence` avec `actif: true` ou `actif: false`.

## Référence des routes

### Hôtes et streams

Ces routes sont identiques pour quatre types : `proxy-hosts`, `redirection-hosts`, `dead-hosts` (hôtes 404) et `streams`. Remplacez `<type>`.

| Méthode et route | Rôle | Effet |
|---|---|---|
| `GET /api/<type>` | L | liste |
| `GET /api/<type>/:id` | L | un élément |
| `GET /api/<type>/:id/nginx` | L | configuration nginx générée (texte brut) |
| `POST /api/<type>` | G | créer |
| `PUT /api/<type>/:id` | G | remplacer les réglages |
| `DELETE /api/<type>/:id` | G | supprimer |
| `POST /api/<type>/:id/toggle` | G | inverser activé / désactivé |
| `POST /api/<type>/:id/schedule` | G | programmer la désactivation : `disableAt` |

Pour les hôtes proxy seulement :

| Méthode et route | Rôle | Effet |
|---|---|---|
| `POST /api/proxy-hosts/bulk` | G | action groupée : `ids` (500 max), `action`, `value` |
| `POST /api/proxy-hosts/:id/cache/purge` | G | vider le cache |
| `POST /api/proxy-hosts/:id/waf/exclude` | G | exclure une règle du pare-feu : `ruleId` |
| `GET /api/proxy-hosts/:id/links` | L | liens d'accès (`url` masquée en lecture seule) |
| `POST /api/proxy-hosts/:id/links` | G | créer un lien : `label`, `hours` ou `expiresAt`, `maxUses` |
| `DELETE /api/proxy-hosts/:id/links/:linkId` | G | révoquer un lien |

Actions groupées : `enable`, `disable`, `delete`, `access-list` (`value` : id de la liste, ou `null`), `add-tag` et `remove-tag` (`value` : le tag).

### Listes d'accès

| Méthode et route | Rôle | Effet |
|---|---|---|
| `GET /api/access-lists` | L | listes, sans les mots de passe |
| `POST /api/access-lists` | G | créer |
| `PUT /api/access-lists/:id` | G | remplacer |
| `DELETE /api/access-lists/:id` | G | supprimer (`409` si utilisée) |

```json
{
  "name": "Famille",
  "satisfyAny": true,
  "items": [{ "username": "marie", "password": "8-caracteres-minimum" }],
  "clients": [{ "directive": "allow", "address": "192.168.1.0/24" }, { "directive": "deny", "address": "all" }]
}
```

- `satisfyAny` : `true` = l'adresse IP **ou** le mot de passe suffit ; `false` = les deux sont exigés.
- `passAuth` : transmet l'identification au service.
- `deniedAction` : `403` ou `default`.
- À la modification, un utilisateur sans `password` garde le sien. Un utilisateur absent est retiré.

### Certificats

| Méthode et route | Rôle | Effet |
|---|---|---|
| `GET /api/certificates` | L | liste, avec état et expiration |
| `GET /api/certificates/:id/log` | L | journal de la dernière demande |
| `GET /api/dns-providers` | L | fournisseurs DNS et format des identifiants |
| `POST /api/certificates` | G | demander un certificat, ou en importer un |
| `POST /api/certificates/:id/renew` | G | renouveler maintenant |
| `POST /api/certificates/:id/key-type` | G | changer de clé et réémettre : `keyType` |
| `POST /api/certificates/upgrade-keys` | G | réémettre tous ceux à clé déconseillée |
| `DELETE /api/certificates/:id` | G | supprimer (`409` si utilisé) |

- Champs d'une demande : `domains`, `keyType`, `staging`, `dnsChallenge`, `dnsProvider`, `dnsCredentials`, `propagationSeconds` (0 à 3600).
- `keyType` : `ecdsa-384` (par défaut), `rsa-3072`, `rsa-4096`, ou les déconseillés `ecdsa-256` et `rsa-2048`.
- Pour importer : `provider: "custom"`, `niceName`, `certificate`, `certificateKey` et `intermediate`, au format PEM.

### CrowdSec et pare-feu

| Méthode et route | Rôle | Effet |
|---|---|---|
| `GET /api/crowdsec` | L | blocages en cours (`decisions`), alertes, statistiques, réglages |
| `GET /api/crowdsec/blocked` | L | clients bloqués dans le temps : `range`, `fresh` |
| `GET /api/crowdsec/global` | L | mode et détections actives |
| `POST /api/crowdsec/decisions` | G | bloquer : `ip`, `minutes` (1 à 525600, ou -1), `reason` |
| `DELETE /api/crowdsec/decisions/:id` | G | débloquer |
| `PUT /api/crowdsec/settings` | A | réglages |
| `POST /api/crowdsec/blocklists/refresh` | A | actualiser les listes : `key` facultatif |
| `GET /api/waf` | L | alertes du pare-feu et règles fréquentes : `host` (id) facultatif |
| `GET /api/waf/global` | L | règle globale |

`PUT /api/crowdsec/settings` ne modifie que les champs envoyés : `enabled`, `mode` (`ban` ou `simulation`), `banMinutes`, `ignoreLan`, `whitelist`, `shield`, `scenarios`, `blocklists`, `customBlocklists`, `blocklistRefreshHours` (1, 3, 6, 12 ou 24). `whitelist` et `customBlocklists` remplacent toute la liste.

### Mode urgence et pics de trafic

| Méthode et route | Rôle | Effet |
|---|---|---|
| `GET /api/lockdown` | A | état et mesures |
| `POST /api/lockdown` | A | activer ou désactiver : `active`, `minutes`, `reason` |
| `PUT /api/lockdown/settings` | A | déclenchement automatique : `enabled`, `factor`, `minReqPerMin`, `minMbPerMin`, `minutes` |
| `GET /api/lockdown/hosts` | A | pics par hôte et limitations en cours |
| `PUT /api/lockdown/hosts` | A | réglages : les mêmes champs, plus `action` (`alert` ou `limit`) et `limitRps` |
| `POST /api/lockdown/hosts/:id` | A | limiter un hôte : `minutes` (5 à 1440) |
| `DELETE /api/lockdown/hosts/:id` | A | lever la limitation |

### Trafic, journaux et suivi

| Méthode et route | Rôle | Effet |
|---|---|---|
| `GET /api/caps` | L | version de RPM et fonctions disponibles |
| `GET /api/dashboard` | L | nombre d'éléments, certificats à surveiller |
| `GET /api/dashboard/stats` | L | statistiques : `range`, `filters`, `fresh` |
| `GET /api/live` | L | trafic en direct (requêtes récentes, visiteurs) |
| `GET /api/logs/sources` | L | journaux disponibles |
| `GET /api/logs` | L | lire un journal : `source`, `lines` (10 à 5000), `q`, `day` (`2026-12-30` ; absent = lignes récentes). `days` liste les jours disponibles |
| `GET /api/audit` | L | 300 dernières actions |
| `GET /api/export` | L | export de la configuration |
| `GET /api/challenge/stats` | L | statistiques du défi anti-robots |
| `GET /api/diagnostic` | A | ce que RPM voit de votre connexion |
| `POST /api/nginx/apply` | A | régénérer et recharger la configuration nginx |

### Pays

| Méthode et route | Rôle | Effet |
|---|---|---|
| `GET /api/geo/lookup` | L | pays d'une adresse : `ip` |
| `GET /api/geo/countries` | L | codes pays acceptés |
| `GET /api/geo/global` | L | blocage par pays global |
| `GET /api/geo/status` | L | état de la base |
| `POST /api/geo/update` | A | mettre la base à jour |
| `POST /api/geo/reset` | A | revenir à la base livrée avec RPM |

### Surveillance des certificats (Certificate Transparency)

| Méthode et route | Rôle | Effet |
|---|---|---|
| `GET /api/ct` | L | alertes et réglages |
| `POST /api/ct/check` | G | vérifier maintenant |
| `POST /api/ct/alerts/:id/ack` | G | acquitter (`all` pour toutes) ; `trust: true` = « c'est le mien » |
| `PUT /api/ct/settings` | A | `enabled`, `domains`, `ignore` |

### Comptes

| Méthode et route | Rôle | Effet |
|---|---|---|
| `GET /api/users` | A | liste |
| `POST /api/users` | A | créer : `email`, `name`, `role`, `password`, `disableAt` |
| `PUT /api/users/:id` | A | modifier les champs envoyés |
| `DELETE /api/users/:id` | A | supprimer, avec ses sessions et ses jetons |
| `POST /api/users/:id/2fa/reset` | A | réinitialiser la double authentification |

`role` : `admin`, `manager` ou `viewer`. **Indiquez-le toujours : un compte créé sans rôle valide devient administrateur.** Le mot de passe fait 10 caractères au minimum. `PUT` accepte aussi `disabled`, `removePassword` et `unlinkSso`.

### Paramètres

| Méthode et route | Rôle | Effet |
|---|---|---|
| `GET /api/settings` | A | tous les réglages, sans les secrets |
| `PUT /api/settings/general` | A | `letsencryptEmail`, `defaultSite`, `trustedProxies`, `errorPage`, `adminSessionHours`… |
| `PUT /api/settings/challenge` | A | défi anti-robots global |
| `PUT /api/settings/ratelimit` | A | `mode` (`on` ou `off`), `rps`, `burst` |
| `PUT /api/settings/waf` | A | `mode` (`off`, `detect`, `block`), `paranoia` (1 à 4), `threshold` |
| `PUT /api/settings/geo` | A | `mode` (`off`, `allow`, `deny`), `countries`, `panel` |
| `PUT /api/settings/geo-data` | A | `overrides`, `autoUpdate` |
| `PUT /api/settings/security` | A | `mfaRequired` : `off`, `admins` ou `all` |
| `PUT /api/settings/sso` | A | fournisseur OpenID : `{"oidc": {"issuer": …, "clientId": …}}`, et `localLoginEnabled` à côté de `oidc` |
| `POST /api/settings/sso/test` | A | tester un fournisseur : `issuer`, `clientId` |
| `GET /api/challenge/global` | L | lire la règle globale du défi |
| `GET /api/ratelimit/global` | L | lire la limitation globale |

`challenge`, `ratelimit`, `waf` et `geo` remplacent la règle entière : envoyez tous les champs. Les autres ne modifient que les champs envoyés.

### Webhooks

| Méthode et route | Rôle | Effet |
|---|---|---|
| `GET /api/notify` | A | webhooks, formats et événements disponibles |
| `POST /api/notify/webhooks` | A | ajouter (10 max) |
| `PUT /api/notify/webhooks/:id` | A | modifier les champs envoyés |
| `DELETE /api/notify/webhooks/:id` | A | supprimer |
| `POST /api/notify/webhooks/:id/test` | A | envoyer un essai |
| `POST /api/notify/test` | A | essayer sans enregistrer |

Champs : `name`, `format` (`json`, `discord`, `slack`, `ntfy`, `gotify`), `url`, `events`, `secret`, `enabled`. Pour effacer le secret : `clearSecret: true`.

## Champs des hôtes

### Hôte proxy

| Champ | Type | Défaut |
|---|---|---|
| `domains` | liste, **requis** | |
| `forwardHost`, `forwardPort` | texte et nombre, **requis** | |
| `forwardScheme` | `http` ou `https` | `http` |
| `enabled` | booléen | `true` |
| `certificateId` | id d'un certificat, ou `null` | `null` |
| `sslForced`, `hsts`, `hstsSubdomains`, `http3` | booléens | `false` |
| `http2` | booléen | `true` |
| `accessListId` | id d'une liste, ou `null` | `null` |
| `websockets`, `blockExploits` | booléens | `false` |
| `tags` | liste (10 max) | vide |
| `disableAt` | date, ou `null` | `null` |
| `locations` | liste : `path`, `forwardScheme`, `forwardHost`, `forwardPort`, `forwardPath`, `advancedConfig` | vide |
| `redirects` | liste : `match` (`prefix` ou `exact`), `path`, `target`, `code`, `keepPath`, `keepQuery` | vide |
| `advancedConfig` | configuration nginx (20 000 caractères max) | vide |

Réglages regroupés dans un objet :

| Champ | Contenu |
|---|---|
| `geo` | `mode` (`off`, `allow`, `deny`), `countries`, `ignoreGlobal` |
| `challenge` | `mode` (`off`, `all`, `countries`), `countries`, `difficulty` (`low`, `normal`, `high`), `hours` (1, 6, 24, 72, 168, 720), `excludePaths`, `allowBots`, `ignoreGlobal` |
| `rateLimit` | `mode` (`global`, `off`, `custom`), `rps`, `burst`, `loginPaths`, `loginPerMin` |
| `waf` | `mode` (`global`, `off`, `detect`, `block`), `excludeRules`, `excludePaths` |
| `crowdsec` | `enabled`, `excludeIps`, `excludePaths`, `excludeScenarios` |
| `forwardAuth` | `enabled`, `provider` (`authentik`, `authelia`), `url`, `excludePaths` |
| `cache` | `mode` (`off`, `static`, `all`), `minutes`, `exclude`, `force` |
| `errorPage` | `enabled`, `html`, `codes` (500, 502, 503, 504), `noGlobal` |
| `hotlink` | `enabled`, `extensions`, `allowed`, `allowEmpty` |
| `bandwidth` | `enabled`, `mbps`, `burstMb`, `maxConn` |

Le plus simple pour connaître la forme exacte d'un réglage : faites-le une fois dans le panel, puis lisez l'hôte avec `GET /api/proxy-hosts/<id>`.

### Hôte de redirection

`domains` et `forwardDomain` sont **requis**. Autres champs : `forwardScheme` (`auto`, `http`, `https`), `forwardCode` (301 par défaut, 302, 307, 308), `preservePath` (`true` par défaut), `certificateId`, `sslForced`, `hsts`, `hstsSubdomains`, `blockExploits`, `geo`, `redirects`, `crowdsec`, `advancedConfig`, `enabled`, `disableAt`.

### Hôte 404

`domains` est **requis**. Autres champs : `certificateId`, `sslForced`, `http2`, `hsts`, `hstsSubdomains`, `geo`, `crowdsec`, `advancedConfig`, `enabled`, `disableAt`.

### Stream

`incomingPort`, `forwardHost` et `forwardPort` sont **requis**. Autres champs : `tcp` (`true` par défaut), `udp`, `certificateId` (TCP seulement), `sni`, `enabled`, `disableAt`. Les ports 80, 443, celui du panel et le port de sonde interne de nginx sont réservés.

`sni` a la forme `{ "enabled": true, "routes": [{ "domains": ["a.exemple.be"], "forwardHost": "192.168.1.30", "forwardPort": 443 }] }`. Il exige TCP seul, sans certificat.

Avec `"rejectOthers": true` dans `sni`, une connexion dont le nom n'est dans aucune route (ou sans nom) est fermée, au lieu d'aller à `forwardHost` et `forwardPort`. Ces deux champs deviennent facultatifs ; s'ils manquent, RPM enregistre ceux de la première route. À la modification, `rejectOthers` absent garde le réglage actuel.

## Recevoir des notifications

Au lieu d'interroger l'API en boucle, laissez RPM prévenir votre service : Paramètres → Notifications, format `json`.

```json
{
  "event": "cert.failed",
  "title": "…",
  "message": "…",
  "severity": "critical",
  "time": "2026-12-30T10:00:00.000Z",
  "rpm": { "version": "1.0.3a" },
  "data": null
}
```

`severity` vaut `info`, `warning` ou `critical`. `GET /api/notify` donne la liste des événements.

Si vous avez défini un secret, RPM ajoute l'en-tête `x-rpm-signature: sha256=…`, un HMAC-SHA256 du **corps brut**. Vérifiez-le avant de faire confiance au message :

```js
import crypto from 'node:crypto';

export function signatureValide(corpsBrut, entete, secret) {
  const attendu = Buffer.from('sha256=' + crypto.createHmac('sha256', secret).update(corpsBrut).digest('hex'));
  const recu = Buffer.from(String(entete || ''));
  return recu.length === attendu.length && crypto.timingSafeEqual(recu, attendu);
}
```

## Dépannage

| Message | Que faire |
|---|---|
| « Session expirée, reconnectez-vous. » | l'en-tête manque ou est mal écrit : `Authorization: Bearer rpm_…` |
| « Jeton d'API invalide, expiré ou révoqué. » | vérifiez le jeton et l'état de son compte |
| « Jeton d'API non autorisé depuis l'adresse … » | ajoutez cette adresse au jeton dans le panel |
| « Action non autorisée pour le rôle … » | le jeton est en lecture seule, le compte n'a pas le bon rôle, ou la route est interdite à tout jeton (`/api/update…`) |
| « Action impossible avec un jeton d'API. » | faites cette action dans le panel |
| « Mode urgence actif … » | appelez l'API depuis le réseau local |
| « Requête inter-sites refusée » ou « Origine de la requête refusée » | l'appel vient d'une page web : passez par un script ou un serveur |
| une page HTML au lieu de JSON | l'appel traverse un hôte protégé par le défi anti-robots ou un SSO : utilisez l'adresse locale du panel, ou excluez `/api/` du défi |

Le journal d'audit indique le nom du jeton pour la plupart des modifications (pour un blocage CrowdSec, seulement le compte). Donnez donc un jeton différent à chaque script.

Pour les tâches courantes sur le serveur, la commande `rpm-proxy` évite d'écrire des requêtes : `rpm-proxy host list`. Elle fonctionne aussi à distance avec `RPM_URL` et `RPM_TOKEN` (voir le [README](../README.md)).
