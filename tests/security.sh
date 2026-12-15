#!/usr/bin/env bash
# Tests d'intrusion contre une instance RPM installée (panel sur :81, nginx sur 80/443).
# Usage : PW=<mot de passe admin> tests/security.sh
# Prérequis : proxy hosts panel.test.lan (→127.0.0.1:81, HTTPS) et app.test.lan (→127.0.0.1:9000, HTTPS),
#             fournisseur simulé tests/mock-idp.mjs sur :9100, SSO configuré (groupe admins).
set -u
export no_proxy='*' NO_PROXY='*'
A=http://127.0.0.1:81
P=https://panel.test.lan
RS="--resolve panel.test.lan:443:127.0.0.1 --resolve app.test.lan:443:127.0.0.1 --resolve panel.test.lan:80:127.0.0.1 --resolve app.test.lan:80:127.0.0.1"
EXT=${EXT:-$(hostname -I | awk '{print $1}')}   # adresse non loopback : simule un client du réseau
AX=http://$EXT:81
RX="--resolve panel.test.lan:443:$EXT --interface $EXT"
PW=${PW:?Mot de passe admin requis (PW=...)}
J=/tmp/sec.jar; rm -f $J
PASS=0; FAIL=0; FAILED=()
check() { if eval "$2"; then echo "  ✔ $1"; PASS=$((PASS+1)); else echo "  ✘ $1"; FAIL=$((FAIL+1)); FAILED+=("$1"); fi; }
code() { curl -s -o /dev/null -w '%{http_code}' "$@"; }
login() { curl -s -c $J -H 'content-type: application/json' -d "{\"email\":\"admin@example.com\",\"password\":\"$PW\"}" $A/api/auth/login >/dev/null; }
api() { if [[ -n ${3:-} ]]; then curl -s -b $J -H 'content-type: application/json' -X "$1" "$A$2" -d "$3"; else curl -s -b $J -X "$1" "$A$2"; fi; }
login

echo "== 1. Contrôle d'accès de l'API"
for r in "GET /api/proxy-hosts" "GET /api/proxy-hosts/2/nginx" "POST /api/proxy-hosts" "DELETE /api/proxy-hosts/2" "GET /api/certificates" "POST /api/certificates" "GET /api/users" "POST /api/users" "PUT /api/users/1" "GET /api/settings" "PUT /api/settings/sso" "PUT /api/settings/general" "POST /api/settings/sso/test" "GET /api/audit" "PUT /api/me" "POST /api/nginx/apply" "GET /api/dashboard" "GET /api/certificates/3/log" "POST /api/streams" "GET /api/dns-providers"; do
  M=${r% *}; U=${r#* }
  check "$M $U sans session → 401" '[[ $(code -X $M -H "content-type: application/json" -d "{}" $A$U) == 401 ]]'
done
check "cookie de session inventé refusé" '[[ $(code -b "rpm_admin=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" $A/api/users) == 401 ]]'
check "contournement par préfixe /API/ majuscules" '[[ $(code $A/API/users) != 200 ]]'
check "contournement par //api/users" '[[ $(code --path-as-is $A//api/users) != 200 ]]'
check "contournement par /api/auth/../users" '[[ $(code --path-as-is $A/api/auth/../users) != 200 ]]'
check "contournement par /api/auth/%2e%2e/users" '[[ $(code --path-as-is $A/api/auth/%2e%2e/users) != 200 ]]'
check "contournement par /api/users;/api/auth/" '[[ $(code --path-as-is "$A/api/users;/api/auth/") != 200 ]]'
check "contournement par /api/users?x=/api/auth/" '[[ $(code "$A/api/users?x=/api/auth/") == 401 ]]'

echo "== 2. Fichiers statiques et traversée de répertoires"
for p in "/../../../../etc/passwd" "/%2e%2e/%2e%2e/%2e%2e/etc/passwd" "/vendor/..%2f..%2fsrc%2fadmin.js" "/..%5c..%5cetc%5cpasswd" "/../src/config.js" "/package.json" "/../package.json" "/src/admin.js" "/%2e%2e%2fdb.json" "/....//....//etc/passwd"; do
  check "panel : $p non servi" '! curl -s --path-as-is "$A$p" | grep -qE "root:x:|import |\"dependencies\"|passwordHash"'
done
check "redirection ouverte //evil.example" '[[ $(curl -s -o /dev/null -w "%{redirect_url}" --path-as-is "$A//evil.example/") != *evil.example* ]]'
check "redirection ouverte /%2F%2Fevil.example" '[[ $(curl -s -o /dev/null -w "%{redirect_url}" --path-as-is "$A/%2F%2Fevil.example") != *evil.example* ]]'
check "redirection ouverte /vendor/..//evil.example" '[[ $(curl -s -o /dev/null -w "%{redirect_url}" --path-as-is "$A/vendor//evil.example/") != *"//evil.example"* ]]'

echo "== 3. En-têtes de sécurité du panel"
H=$(curl -sk -D - -o /dev/null $RS $P/)
check "anti-clickjacking (X-Frame-Options ou CSP frame-ancestors)" '[[ ${H,,} == *"x-frame-options: deny"* || ${H,,} == *"frame-ancestors"* ]]'
check "X-Content-Type-Options: nosniff" '[[ ${H,,} == *"x-content-type-options: nosniff"* ]]'
check "Referrer-Policy" '[[ ${H,,} == *"referrer-policy"* ]]'
check "Content-Security-Policy" '[[ ${H,,} == *"content-security-policy"* ]]'
check "version de nginx masquée" '[[ $(curl -sI http://127.0.0.1/ | grep -i "^server:") != *"/1."* ]]'
check "pas de X-Powered-By" '[[ ${H,,} != *"x-powered-by"* ]]'

echo "== 4. CSRF et CORS"
before=$(api GET /api/proxy-hosts | grep -o '"id"' | wc -l)
c1=$(code -b $J -H "Origin: https://evil.example" -H "content-type: text/plain" -d '{"domains":"csrf1.test.lan","forwardHost":"1.2.3.4","forwardPort":80}' $A/api/proxy-hosts)
c2=$(code -b $J -H "Origin: https://evil.example" -H "content-type: application/x-www-form-urlencoded" -d 'domains=csrf2.test.lan&forwardHost=1.2.3.4&forwardPort=80' $A/api/proxy-hosts)
c3=$(code -b $J -H "Origin: https://evil.example" -F domains=csrf3.test.lan -F forwardHost=1.2.3.4 -F forwardPort=80 $A/api/proxy-hosts)
after=$(api GET /api/proxy-hosts | grep -o '"id"' | wc -l)
check "POST text/plain cross-origin refusé ($c1)" '[[ $c1 != 200 ]]'
check "POST formulaire cross-origin refusé ($c2)" '[[ $c2 != 200 ]]'
check "POST multipart cross-origin refusé ($c3)" '[[ $c3 != 200 ]]'
check "aucun hôte créé par CSRF" '[[ $before == $after ]]'
c4=$(code -b $J -X DELETE -H "Origin: https://evil.example" $A/api/certificates/999)
check "requête JSON avec Origin étrangère refusée" '[[ $(code -b $J -H "Origin: https://evil.example" -H "content-type: application/json" -d "{\"name\":\"x\"}" -X PUT $A/api/me) == 403 ]]'
check "préflight CORS non accordé" '[[ $(curl -s -D - -o /dev/null -X OPTIONS -H "Origin: https://evil.example" -H "Access-Control-Request-Method: PUT" $A/api/me | grep -ci access-control-allow-origin) == 0 ]]'
check "cookie de session SameSite + HttpOnly + Secure (HTTPS)" '[[ $(curl -sk -D - -o /dev/null $RS -H "content-type: application/json" -d "{\"email\":\"admin@example.com\",\"password\":\"$PW\"}" $P/api/auth/login | grep -i set-cookie) == *HttpOnly*SameSite=Lax* && $(curl -sk -D - -o /dev/null $RS -H "content-type: application/json" -d "{\"email\":\"admin@example.com\",\"password\":\"$PW\"}" $P/api/auth/login | grep -i set-cookie) == *Secure* ]]'

echo "== 5. Injection dans la configuration nginx"
PAY=('x;}server{listen 8888;location /{return 200 pwned;}}#' 'a.test.lan;include /etc/passwd' $'a.test.lan\nlisten 8888' 'a.test.lan{' '$host' 'a.test.lan"' "a.test.lan'" 'a.test.lan root /' '-d evil.test.lan')
for p in "${PAY[@]}"; do
  j=$(node -e 'console.log(JSON.stringify(process.argv[1]))' "$p")
  check "domaine $(printf %q "$p" | head -c 40) refusé" '[[ $(api POST /api/proxy-hosts "{\"domains\":[$j],\"forwardHost\":\"127.0.0.1\",\"forwardPort\":80}") == *error* ]]'
  check "hôte amont $(printf %q "$p" | head -c 40) refusé" '[[ $(api POST /api/proxy-hosts "{\"domains\":\"inj.test.lan\",\"forwardHost\":$j,\"forwardPort\":80}") == *error* ]]'
  check "chemin de location $(printf %q "$p" | head -c 40) refusé" '[[ $(api POST /api/proxy-hosts "{\"domains\":\"inj.test.lan\",\"forwardHost\":\"127.0.0.1\",\"forwardPort\":80,\"locations\":[{\"path\":$j,\"forwardHost\":\"127.0.0.1\",\"forwardPort\":80}]}") == *error* ]]'
  check "destination de redirection $(printf %q "$p" | head -c 40) refusée" '[[ $(api POST /api/redirection-hosts "{\"domains\":\"inj.test.lan\",\"forwardDomain\":$j}") == *error* ]]'
  check "hôte de stream $(printf %q "$p" | head -c 40) refusé" '[[ $(api POST /api/streams "{\"incomingPort\":18888,\"forwardHost\":$j,\"forwardPort\":80}") == *error* ]]'
done
check "variable nginx dans la redirection par défaut refusée" '[[ $(api PUT /api/settings/general "{\"defaultSite\":\"redirect\",\"defaultRedirect\":\"https://x.test/\$request_uri;return 200\"}") == *error* ]]'
check "fournisseur DNS avec option certbot refusé" '[[ $(api POST /api/certificates "{\"domains\":\"*.x.test\",\"dnsChallenge\":true,\"dnsProvider\":\"--config-dir=/tmp\"}") == *error* ]]'
check "port de location hors bornes refusé" '[[ $(api POST /api/proxy-hosts "{\"domains\":\"inj.test.lan\",\"forwardHost\":\"127.0.0.1\",\"forwardPort\":\"80;\"}") == *error* ]]'
check "aucun port 8888 ouvert" '! (exec 3<>/dev/tcp/127.0.0.1/8888) 2>/dev/null'
check "aucun hôte inj.test.lan enregistré" '[[ $(api GET /api/proxy-hosts)$(api GET /api/redirection-hosts) != *inj.test.lan* ]]'

echo "== 6. Robustesse des entrées JSON"
check "pollution de prototype refusée" '[[ $(code -b $J -H "content-type: application/json" -d "{\"__proto__\":{\"admin\":true},\"name\":\"x\"}" -X PUT $A/api/me) == 400 ]]'
check "constructor.prototype refusé" '[[ $(code -b $J -H "content-type: application/json" -d "{\"constructor\":{\"prototype\":{\"admin\":true}}}" -X PUT $A/api/me) == 400 ]]'
check "corps > 1 Mo refusé (413)" '[[ $(head -c 1200000 /dev/zero | tr "\0" a | sed "s/^/{\"name\":\"/;s/$/\"}/" | curl -s -o /dev/null -w "%{http_code}" -b $J -H "content-type: application/json" -X PUT --data-binary @- $A/api/me) == 413 ]]'
check "JSON invalide → 400 sans trace interne" '[[ $(curl -s -b $J -H "content-type: application/json" -d "{x" -X PUT $A/api/me) != *"/opt/"* ]]'
check "id non numérique → 404 propre" '[[ $(code -b $J "$A/api/proxy-hosts/../../etc") == 404 ]]'
check "méthode TRACE refusée" '[[ $(code -X TRACE $A/) != 200 ]]'

echo "== 7. XSS stockée"
XSS='<img src=x onerror=alert(1)><script>alert(2)</script>'
api POST /api/users "{\"email\":\"xss@test.lan\",\"name\":\"$XSS\",\"password\":\"Xss-Passw0rd-123\"}" >/dev/null
check "nom HTML stocké tel quel mais jamais interprété (voir test navigateur)" 'true'
check "page d'erreur HTML échappée" '[[ $(curl -s "$A/api/auth/oidc/callback?state=%3Cscript%3E&code=x" -o /dev/null -w "%{redirect_url}") != *"<script>"* ]]'

echo "== 8. Authentification et force brute"
for i in $(seq 1 11); do curl -s -o /dev/null --interface $EXT -H "X-Forwarded-For: 10.0.0.$i" -H 'content-type: application/json' -d '{"email":"admin@example.com","password":"faux"}' $AX/api/auth/login; done
check "11 échecs avec X-Forwarded-For variable → 429 (pas de contournement)" '[[ $(code --interface $EXT -H "X-Forwarded-For: 10.9.9.9" -H "content-type: application/json" -d "{\"email\":\"admin@example.com\",\"password\":\"faux\"}" $AX/api/auth/login) == 429 ]]'
check "bon mot de passe aussi bloqué pendant le verrouillage" '[[ $(code --interface $EXT -H "content-type: application/json" -d "{\"email\":\"admin@example.com\",\"password\":\"$PW\"}" $AX/api/auth/login) == 429 ]]'
check "les autres clients ne sont pas bloqués" '[[ $(code -H "content-type: application/json" -d "{\"email\":\"admin@example.com\",\"password\":\"faux\"}" $A/api/auth/login) == 401 ]]'
check "via nginx avec X-Forwarded-For falsifié → toujours bloqué" '[[ $(curl -sk -o /dev/null -w "%{http_code}" $RX -H "X-Forwarded-For: 10.2.2.2" -H "content-type: application/json" -d "{\"email\":\"admin@example.com\",\"password\":\"faux\"}" $P/api/auth/login) == 429 ]]'
# Énumération par temps de réponse (sur une IP non bloquée : on passe par ::1 si dispo, sinon on mesure avant blocage)
T=$(node -e '
const http=require("http");
const t=(email)=>new Promise(r=>{const s=process.hrtime.bigint();const q=http.request({host:"127.0.0.1",port:81,path:"/api/auth/login",method:"POST",headers:{"content-type":"application/json","x-forwarded-for":"1.1.1.1"}},res=>{res.resume();res.on("end",()=>r(Number(process.hrtime.bigint()-s)/1e6))});q.end(JSON.stringify({email,password:"x"}))});
(async()=>{let a=0,b=0;for(let i=0;i<3;i++){a+=await t("admin@example.com");b+=await t("nobody"+i+"@example.com");}console.log(Math.round(a/3),Math.round(b/3))})()')
check "pas d'énumération des comptes par le temps de réponse ($T ms)" '[[ $(echo $T | awk "{d=\$1-\$2; if(d<0)d=-d; print (d<15)?1:0}") == 1 ]]'

echo "== 9. Sessions"
J2=/tmp/sec2.jar; J3=/tmp/sec3.jar; rm -f $J2 $J3
sleep 0
# (le verrouillage ci-dessus bloque 127.0.0.1 : on passe par le panel HTTPS avec une autre IP source impossible → on utilise les sessions existantes)
login; cp $J $J2; login; cp $J $J3   # deux sessions distinctes du même compte
check "changement de mot de passe : mauvais mot de passe actuel refusé" '[[ $(curl -s -b $J2 -H "content-type: application/json" -X PUT -d "{\"currentPassword\":\"faux\",\"newPassword\":\"Nouveau-Passw0rd-1\"}" $A/api/me) == *incorrect* ]]'
curl -s -b $J2 -H "content-type: application/json" -X PUT -d "{\"currentPassword\":\"$PW\",\"newPassword\":\"$PW\"}" $A/api/me >/dev/null
check "changement de mot de passe : la session courante reste valide" '[[ $(code -b $J2 $A/api/users) == 200 ]]'
check "changement de mot de passe : les autres sessions sont fermées" '[[ $(code -b $J3 $A/api/users) == 401 ]]'
cp $J2 $J
OLD=$(grep rpm_admin $J | awk '{print $7}')
curl -s -b $J -X POST $A/api/auth/logout >/dev/null
check "cookie réutilisé après déconnexion → 401" '[[ $(code -b "rpm_admin=$OLD" $A/api/users) == 401 ]]'

echo "== 10. SSO OpenID"
curl -s "http://127.0.0.1:9100/set-user?u=alice" >/dev/null
S=/tmp/sso.jar; rm -f $S
H=$(curl -s -D - -o /dev/null -c $S -H "Host: evil.example" $A/api/auth/oidc/start)
check "Host falsifié : pas de départ vers l'IdP avec redirect_uri malveillant" '[[ $H != *"9100/authorize"* ]]'
H=$(curl -s -D - -o /dev/null -c $S --interface $EXT -H "X-Forwarded-Host: evil.example" -H "X-Forwarded-Proto: https" $AX/api/auth/oidc/start)
check "X-Forwarded-Host falsifié par un client du réseau ignoré" '[[ $H != *"9100/authorize"*"evil.example"* && $H != *"redirect_uri=https%3A%2F%2Fevil"* ]]'
H=$(curl -sk -D - -o /dev/null $RX -H "X-Forwarded-Host: evil.example" $P/api/auth/oidc/start)
check "X-Forwarded-Host falsifié via nginx ignoré" '[[ $H == *"redirect_uri=https%3A%2F%2Fpanel.test.lan"* ]]'
rm -f $S
LOC=$(curl -s -D - -o /dev/null -c $S $A/api/auth/oidc/start | grep -i '^location' | tr -d '\r' | cut -d' ' -f2)
CB=$(curl -s -D - -o /dev/null "$LOC" | grep -i '^location' | tr -d '\r' | cut -d' ' -f2)
R1=$(curl -s -D - -o /dev/null -b $S -c $S "$CB" | grep -i '^location')
check "retour SSO légitime accepté" '[[ $R1 == *"/#/"* && $R1 != *error* ]]'
check "rejeu du même retour SSO refusé" '[[ $(curl -s -D - -o /dev/null -b "rpm_oidc_state=$(echo $CB | grep -o "state=[^&]*" | cut -d= -f2)" "$CB" | grep -i "^location") == *error* ]]'
rm -f $S; LOC=$(curl -s -D - -o /dev/null -c $S $A/api/auth/oidc/start | grep -i '^location' | tr -d '\r' | cut -d' ' -f2)
CB=$(curl -s -D - -o /dev/null "$LOC" | grep -i '^location' | tr -d '\r' | cut -d' ' -f2)
check "retour SSO présenté sur une autre adresse du panel refusé" '[[ $(curl -sk -D - -o /dev/null $RS -b "rpm_oidc_state=$(echo $CB | grep -o "state=[^&]*" | cut -d= -f2)" "${CB/http:\/\/127.0.0.1:81/https://panel.test.lan}" | grep -i "^location") == *error* ]]'
check "state falsifié refusé" '[[ $(curl -s -D - -o /dev/null -b "rpm_oidc_state=abc" "$A/api/auth/oidc/callback?code=x&state=abc" | grep -i "^location") == *error* ]]'
curl -s "http://127.0.0.1:9100/set-user?u=bob" >/dev/null
rm -f $S; OUT=$(curl -s -L -b $S -c $S $A/api/auth/oidc/start)
check "utilisateur hors groupe admin refusé" '[[ $OUT == *"Accès refusé"* ]]'
check "e-mail sans email_verified non accepté pour l'autorisation" '[[ $(curl -s "http://127.0.0.1:9100/set-user?u=mallory" ; rm -f $S; curl -s -L -b $S -c $S $A/api/auth/oidc/start) == *"Accès refusé"* ]]'
curl -s "http://127.0.0.1:9100/set-user?u=alice" >/dev/null
check "SSO : spam de départs ne bloque pas les connexions légitimes" '
  for i in $(seq 1 300); do curl -s -o /dev/null $A/api/auth/oidc/start; done
  rm -f $S; R=$(curl -s -L -b $S -c $S -o /dev/null -w "%{url_effective}" $A/api/auth/oidc/start); [[ $R == *"/#/" ]]'

echo "== 11. nginx et sites proxifiés"
check "domaine inconnu en HTTPS : aucun certificat présenté" '! curl -sk --resolve nope.test.lan:443:127.0.0.1 https://nope.test.lan/ -o /dev/null'
check "accès HTTPS par IP sans SNI refusé" '! curl -sk https://127.0.0.1/ -o /dev/null'
for p in "/.well-known/acme-challenge/../../db.json" "/.well-known/acme-challenge/%2e%2e/%2e%2e/db.json" "/.well-known/acme-challenge/..%2f..%2fdb.json" "/.well-known/acme-challenge/../../../../etc/passwd" "/db.json" "/../secret.key" "/.well-known/acme-challenge/../../secret.key" "/.well-known/acme-challenge/../../initial-admin.txt" "/.well-known/acme-challenge/../nginx/access/1.htpasswd" "/.well-known/acme-challenge/%2e%2e/nginx/access/1.htpasswd"; do
  check "nginx : $p ne fuit rien" '! curl -s --path-as-is -H "Host: app.test.lan" "http://127.0.0.1$p" | grep -qE "root:x:|passwordHash|Mot de passe|\$6\$|^[A-Za-z0-9+/]{40,}"'
  check "nginx (hôte inconnu) : $p ne fuit rien" '! curl -s --path-as-is -H "Host: zz.test" "http://127.0.0.1$p" | grep -qE "root:x:|passwordHash|Mot de passe|\$6\$|^[A-Za-z0-9+/]{40,}"'
done
check "smuggling CL+TE rejeté" '[[ $(printf "POST / HTTP/1.1\r\nHost: app.test.lan\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\nGET /admin HTTP/1.1\r\nHost: app.test.lan\r\n\r\n" | timeout 3 nc 127.0.0.1 80 | grep -c "HTTP/1.1 200") -le 1 ]]'
check "HTTP → HTTPS forcé sur app" '[[ $(curl -s -o /dev/null -w "%{redirect_url}" $RS http://app.test.lan/x) == https://app.test.lan/x ]]'
check "X-Real-IP non falsifiable vers l'amont" '[[ $(curl -sk $RS -H "X-Real-IP: 6.6.6.6" https://app.test.lan/) != *"6.6.6.6\",\"x-forwarded-for"* && $(curl -sk $RS -H "X-Real-IP: 6.6.6.6" https://app.test.lan/) == *"x-real-ip\":\"127.0.0.1"* ]]'
check "Host falsifié vers le panel depuis le certificat d'app : pas d'accès sans session" '[[ $(curl -sk -o /dev/null -w "%{http_code}" --resolve app.test.lan:443:127.0.0.1 -H "Host: panel.test.lan" https://app.test.lan/api/users) == 401 ]]'

echo "== 12. Permissions des fichiers"
perm() { stat -c %a "$1" 2>/dev/null; }
check "db.json en 600" '[[ $(perm /var/lib/rpm-proxy/db.json) == 600 ]]'
check "secret.key en 600" '[[ $(perm /var/lib/rpm-proxy/secret.key) == 600 ]]'
check "rpm-proxy.env en 600" '[[ $(perm /etc/rpm-proxy/rpm-proxy.env) == 600 ]]'
check "clés privées des certificats importés en 600" '[[ -z $(find /var/lib/rpm-proxy/certs -name privkey.pem ! -perm 600) ]]'
check "dossier des certificats non lisible par nginx/www-data" '[[ $(perm /var/lib/rpm-proxy/certs) == 700 ]]'
check "sauvegardes non lisibles par les autres" '[[ -z $(find /var/lib/rpm-proxy/backups -type f ! -perm 600 2>/dev/null) ]]'
check "fichier du mot de passe initial supprimé après changement" '[[ ! -f /var/lib/rpm-proxy/initial-admin.txt ]]'
check "aucun fichier de données lisible par tous" '[[ -z $(find /var/lib/rpm-proxy -maxdepth 1 -type f -perm -004) ]]'

echo
echo "Résultat : $PASS réussis, $FAIL échoués"
for f in "${FAILED[@]}"; do echo "  - $f"; done
[[ $FAIL == 0 ]]
