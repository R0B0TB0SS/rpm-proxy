#!/usr/bin/env bash
# Test de l'installation sans root : RPM tourne sous « rpm-proxy », l'assistant root (socket) fait le reste.
# Lancer en root sur une machine de test (modifie temporairement les inclusions de /etc/nginx).
cd "$(dirname "$0")/.."
OK=0; KO=0
check() { if eval "$2" >/dev/null 2>&1; then OK=$((OK+1)); echo "  ✔ $1"; else KO=$((KO+1)); echo "  ✘ $1"; fi; }
export no_proxy='*'
DATA=/tmp/ps-data; LIVE=/etc/nginx/rpm-live; LOGS=/tmp/ps-logs; ACME=/tmp/ps-acme; SOCK=/run/rpm-helper-test.sock; PORT=8082
A=http://127.0.0.1:$PORT; J=/tmp/ps.jar

echo "== Préparation"
pkill -f 'node src/index.js'; pkill -f rpm-proxy-helper.mjs; pkill -f echo-upstream.mjs; sleep 0.5
getent group rpm-proxy >/dev/null || groupadd --system rpm-proxy
id rpm-proxy >/dev/null 2>&1 || useradd --system --gid rpm-proxy --groups adm --home-dir $DATA --shell /usr/sbin/nologin rpm-proxy
id nobody >/dev/null 2>&1 || useradd --system nobody
rm -rf /tmp/ps-updates /tmp/ps-keys /tmp/ps-rel; mkdir -p /tmp/ps-keys /tmp/ps-rel; openssl genpkey -algorithm ed25519 -out /tmp/ps-rel/k.pem 2>/dev/null; openssl pkey -in /tmp/ps-rel/k.pem -pubout -out /tmp/ps-keys/test.pub 2>/dev/null
rm -rf $DATA $LIVE $LIVE.prev $LIVE.next $LOGS $ACME /tmp/ps.jar
install -d -o rpm-proxy -g rpm-proxy -m 750 $DATA
install -d -o root -g root -m 755 $LOGS $ACME
install -d -o www-data -g www-data -m 770 /var/cache/nginx/rpm /var/cache/nginx/rpm-hosts
grep -q "$LIVE" /etc/nginx/conf.d/rpm-proxy.conf || { cp /etc/nginx/conf.d/rpm-proxy.conf /tmp/ps-conf.bak; cp /etc/nginx/nginx.conf /tmp/ps-nginx.bak; }
echo "include $LIVE/http.con[f];" > /etc/nginx/conf.d/rpm-proxy.conf
sed -i "s#include [^;]*/stream.con\[f\];#include $LIVE/stream.con[f];#" /etc/nginx/nginx.conf
restore() { cp /tmp/ps-conf.bak /etc/nginx/conf.d/rpm-proxy.conf; cp /tmp/ps-nginx.bak /etc/nginx/nginx.conf; nginx -s reload 2>/dev/null; pkill -f rpm-proxy-helper.mjs; pkill -f "RPM_DATA_DIR=$DATA"; }
trap restore EXIT
ENVV="RPM_UPDATES_DIR=/tmp/ps-updates RPM_UPDATE_KEYS_DIR=/tmp/ps-keys RPM_APP_DIR=$PWD RPM_DATA_DIR=$DATA RPM_LOG_DIR=$LOGS RPM_ADMIN_PORT=$PORT RPM_NGINX_PROBE_PORT=8190 RPM_NGINX_DIR=$LIVE RPM_ACME_WEBROOT=$ACME RPM_HELPER_SOCKET=$SOCK"
env $ENVV node deploy/rpm-proxy-helper.mjs --listen $SOCK > /tmp/ps-helper.log 2>&1 &
(node tests/echo-upstream.mjs >/dev/null 2>&1 &)
sleep 1
runuser -u rpm-proxy -- env $ENVV node src/index.js serve > /tmp/ps-rpm.log 2>&1 &
for i in $(seq 1 20); do curl -s -o /dev/null $A/api/auth/status && break; sleep 0.5; done
PW=$(grep 'Mot de passe' $DATA/initial-admin.txt | cut -d' ' -f5)
api() { curl -s -b $J -c $J -H 'content-type: application/json' -X "$1" "$A$2" ${3:+-d "$3"}; }
hcall() { runuser -u rpm-proxy -- node -e "const c=require('net').connect('$SOCK');let b='';c.on('data',d=>b+=d).on('close',()=>console.log(b)).write(process.argv[1]+'\n')" "$1"; }
api POST /api/auth/login "{\"email\":\"admin@example.com\",\"password\":\"$PW\"}" >/dev/null
MS=$(api POST /api/me/2fa/setup | node -pe "JSON.parse(require('fs').readFileSync(0)).secret.replace(/ /g,'')")
api POST /api/me/2fa/enable "{\"code\":\"$(node tests/totp-code.mjs $MS)\"}" >/dev/null

echo "== Processus et droits"
check "RPM tourne sous l utilisateur rpm-proxy" '[[ $(ps -o user= -p $(pgrep -f "^node src/index.js serve" | head -1)) == rpm-proxy ]]'
check "configuration nginx active : dossier root" '[[ $(stat -c %U $LIVE) == root && $(stat -c %U $LIVE/http.conf) == root ]]'
check "RPM ne peut pas écrire dans la configuration active" '! runuser -u rpm-proxy -- touch $LIVE/pirate.conf'
check "socket de l assistant : root, groupe rpm-proxy, 660" '[[ $(stat -c "%U:%G:%a" $SOCK) == root:rpm-proxy:660 ]]'
check "un autre utilisateur ne peut pas parler à l assistant" '! runuser -u nobody -- node -e "require(\"net\").connect(\"$SOCK\").on(\"error\",()=>process.exit(1)).on(\"connect\",()=>process.exit(0))"'

echo "== Fonctionnement normal"
api POST /api/proxy-hosts '{"domains":"ps.test.lan","forwardHost":"127.0.0.1","forwardPort":9000,"cache":{"mode":"all","minutes":5}}' >/dev/null
PSID=$(api GET /api/proxy-hosts | node -pe "JSON.parse(require('fs').readFileSync(0)).find(h=>h.domains[0]==='ps.test.lan').id")
check "hôte créé et servi par nginx" '[[ $(curl -s -o /dev/null -w "%{http_code}" --resolve ps.test.lan:80:127.0.0.1 http://ps.test.lan/a) == 200 ]]'
check "journaux lisibles par RPM (statistiques)" 'sleep 0.5; [[ $(api GET "/api/dashboard/stats?range=24h&fresh=1") == *"\"requests\":"* ]] && [[ $(api GET "/api/dashboard/stats?range=24h&fresh=1") != *"\"requests\":0,"* ]]'
curl -s -o /dev/null --resolve ps.test.lan:80:127.0.0.1 http://ps.test.lan/c; curl -s -o /dev/null --resolve ps.test.lan:80:127.0.0.1 http://ps.test.lan/c
check "vidage du cache par l assistant (dossier root supprimé)" '[[ $(api POST /api/proxy-hosts/$PSID/cache/purge) == *"\"cacheVersion\":2"* ]] && sleep 1 && [[ ! -d /var/cache/nginx/rpm-hosts/h$PSID-v1 ]]'
check "certbot via l assistant : arguments acceptés par le contrôle (absent ici : erreur claire)" 'api PUT /api/settings/general "{\"letsencryptEmail\":\"a@exemple.fr\"}" >/dev/null; CID=$(api POST /api/certificates "{\"provider\":\"letsencrypt\",\"domains\":\"ps.test.lan\"}" | node -pe "JSON.parse(require(\"fs\").readFileSync(0)).id"); sleep 3; L=$(api GET /api/certificates/$CID/log); [[ $L == *"$ certbot certonly"* && $L != *"refusée"* ]]'

check "pare-feu applicatif accepté par le contrôle (ModSecurity)" '[[ $(api PUT /api/proxy-hosts/$PSID "{\"domains\":\"ps.test.lan\",\"forwardHost\":\"127.0.0.1\",\"forwardPort\":9000,\"waf\":{\"mode\":\"block\",\"excludeRules\":\"942100\",\"excludePaths\":\"/api/\"}}") == *"ps.test.lan"* ]] && [[ $(curl -s -o /dev/null -w "%{http_code}" --resolve ps.test.lan:80:127.0.0.1 "http://ps.test.lan/?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E") == 403 ]]'
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout /tmp/ps-key.pem -out /tmp/ps-cert.pem -days 30 -subj /CN=ps.test.lan -addext subjectAltName=DNS:ps.test.lan 2>/dev/null
CUS=$(node -e "const fs=require('fs');console.log(JSON.stringify({provider:'custom',name:'ps',certificate:fs.readFileSync('/tmp/ps-cert.pem','utf8'),certificateKey:fs.readFileSync('/tmp/ps-key.pem','utf8')}))")
CCID=$(api POST /api/certificates "$CUS" | node -pe "JSON.parse(require('fs').readFileSync(0)).id")
api PUT /api/proxy-hosts/$PSID "{\"domains\":\"ps.test.lan\",\"forwardHost\":\"127.0.0.1\",\"forwardPort\":9000,\"certificateId\":$CCID}" >/dev/null
check "certificat importé : recopié dans la configuration root, clé privée 600 root" '[[ $(stat -c "%U:%a" $LIVE/certs/custom-$CCID-privkey.pem) == root:600 ]] && grep -q "ssl_certificate_key $LIVE/certs/custom-$CCID-privkey.pem" $LIVE/proxy_host/$PSID.conf && [[ $(curl -sk -o /dev/null -w "%{http_code}" --resolve ps.test.lan:443:127.0.0.1 https://ps.test.lan/a) == 200 ]]'
api PUT /api/settings/waf '{"mode":"block","paranoia":1,"threshold":5}' >/dev/null
check "pare-feu en blocage : PUT et DELETE des API acceptés (règle 911100)" '[[ $(curl -s -o /dev/null -w "%{http_code}" -X PUT -H "content-type: application/json" -d "{\"url\":\"http://192.168.1.10:9000\",\"paths\":\"/api/\"}" --resolve ps.test.lan:80:127.0.0.1 http://ps.test.lan/api/x) == 200 && $(curl -s -o /dev/null -w "%{http_code}" -X DELETE --resolve ps.test.lan:80:127.0.0.1 http://ps.test.lan/api/x) == 200 ]]'
api POST /api/proxy-hosts "{\"domains\":\"panel.test.lan\",\"forwardHost\":\"127.0.0.1\",\"forwardPort\":$PORT}" >/dev/null
check "hôte qui sert le panel : exclu de la règle globale du pare-feu" '[[ $(api GET /api/proxy-hosts) == *"panel.test.lan"* ]] && ! grep -q "modsecurity on" $LIVE/proxy_host/$(api GET /api/proxy-hosts | node -pe "JSON.parse(require(\"fs\").readFileSync(0)).find(h=>h.domains[0]===\"panel.test.lan\").id").conf'
echo "== Mise à jour depuis le panel (par l assistant root)"
mkdir -p /tmp/ps-rel/rpm-proxy && cp -a src public geo deploy package.json CHANGELOG.md /tmp/ps-rel/rpm-proxy/ && mkdir -p /tmp/ps-rel/rpm-proxy/node_modules
node -e "const f='/tmp/ps-rel/rpm-proxy/package.json',p=require(f);p.version='9.9.9';require('fs').writeFileSync(f,JSON.stringify(p))"
(cd /tmp/ps-rel && tar czf ns.tar.gz rpm-proxy) && node deploy/updater.mjs sign /tmp/ps-rel/rpm-proxy /tmp/ps-rel/k.pem >/dev/null && (cd /tmp/ps-rel && tar czf ok.tar.gz rpm-proxy)
check "archive non signée refusée par l assistant" '[[ $(curl -s -b $J -H "content-type: application/octet-stream" --data-binary @/tmp/ps-rel/ns.tar.gz $A/api/update/upload) == *"non signée"* ]]'
UPI=$(curl -s -b $J -H "content-type: application/octet-stream" --data-binary @/tmp/ps-rel/ok.tar.gz $A/api/update/upload)
check "archive signée : vérifiée par l assistant, préparée dans un dossier root" '[[ $UPI == *"\"version\":\"9.9.9\""*"\"signed\":true"* ]] && [[ $(stat -c %U /tmp/ps-updates/staged) == root ]] && ! runuser -u rpm-proxy -- touch /tmp/ps-updates/staged/x 2>/dev/null'
check "RPM ne peut pas modifier l état des mises à jour" '! runuser -u rpm-proxy -- sh -c "echo x > /tmp/ps-updates/status.json"'
check "l assistant n installe qu une mise à jour qu il a lui-même vérifiée" '[[ $(hcall "{\"action\":\"update-apply\",\"id\":\"inexistant00\"}") == *introuvable* ]]'
UID9=$(echo "$UPI" | node -pe "JSON.parse(require('fs').readFileSync(0)).id")
api DELETE /api/update/staged/$UID9 >/dev/null
check "mise à jour préparée annulée" '[[ -z $(ls /tmp/ps-updates/staged) ]]'
echo "== Contrôle de sécurité de la configuration"
bad() { api PUT /api/proxy-hosts/$PSID "{\"domains\":\"ps.test.lan\",\"forwardHost\":\"127.0.0.1\",\"forwardPort\":9000,\"advancedConfig\":$(node -e 'console.log(JSON.stringify(process.argv[1]))' "$1")}"; }
check "access_log vers /etc refusé" '[[ $(bad "access_log /etc/cron.d/pirate;") == *"contrôle de sécurité"*"/etc/cron.d/pirate"* ]] && [[ ! -e /etc/cron.d/pirate ]]'
check "error_log vers /root refusé" '[[ $(bad "error_log /root/x.log;") == *"contrôle de sécurité"* ]]'
check "include hors des dossiers autorisés refusé" '[[ $(bad "include /tmp/*.conf;") == *"inclusion hors"* ]]'
check "fichier secret comme certificat refusé" '[[ $(bad "location /x { auth_basic on; auth_basic_user_file /etc/shadow; }") == *"fichier hors"* ]]'
check "ModSecurity : journal d audit vers /etc refusé" '[[ $(bad "modsecurity_rules \"SecAuditLog /etc/cron.d/x\";") == *"ModSecurity interdite"* ]]'
check "ModSecurity : SecAuditLog caché derrière \\n refusé" '[[ $(bad "modsecurity_rules \"SecRuleEngine On\\nSecAuditLog /tmp/ps-pwn-modsec\";") == *"ModSecurity interdite"* ]] && [[ ! -e /tmp/ps-pwn-modsec ]]'
check "ModSecurity : lecture de fichier (@pmFromFile) refusée" '[[ $(bad "modsecurity_rules \"SecRule ARGS \\\"@pmFromFile /etc/shadow\\\" \\\"id:5,deny\\\"\";") == *"ModSecurity interdite"* ]]'
check "astuce de syntaxe « a}# » : journal caché refusé, aucun fichier créé" '[[ $(bad "set \$x a}# ; access_log /tmp/ps-pwn-access.log;") == *"journal hors"* ]] && [[ ! -e /tmp/ps-pwn-access.log ]]'
check "astuce de syntaxe « a}\x27 » : include caché refusé" '[[ $(bad "$(printf "set \$y a}\x27 ;\ninclude /etc/shadow;\n#\x27\n;")") == *"contrôle de sécurité"* ]]'
check "ssl_conf_command refusé" '[[ $(bad "ssl_conf_command PrivateKey /etc/shadow;") == *"directive interdite"* ]]'
check "après un refus : l ancienne configuration reste active" '[[ $(curl -s -o /dev/null -w "%{http_code}" --resolve ps.test.lan:80:127.0.0.1 http://ps.test.lan/a) == 200 ]] && ! grep -rq "cron.d" $LIVE'
check "configuration avancée légitime acceptée" '[[ $(bad "add_header X-Test ok;") == *"ps.test.lan"* ]] && [[ $(curl -s -D - -o /dev/null --resolve ps.test.lan:80:127.0.0.1 http://ps.test.lan/a | grep -ci x-test) == 1 ]]'

echo "== L assistant refuse les demandes détournées (RPM compromis)"
hfiles() { node -e "const f={'http.conf':'# ok\n','stream.conf':'stream {}\n'};Object.assign(f,JSON.parse(process.argv[1]));console.log(JSON.stringify({action:'apply',files:f}))" "$1"; }
check "configuration envoyée à la main : load_module refusé" '[[ $(hcall "$(hfiles "{\"stream.conf\":\"load_module /tmp/x.so;\"}")") == *"directive interdite"*"load_module"* ]]'
check "fichier d un autre type (.txt) refusé" '[[ $(hcall "$(hfiles "{\"evil.txt\":\"load_module /tmp/x.so;\"}")") == *"type de fichier refusé"* ]]'
check "inclusion d un fichier non .conf refusée" '[[ $(hcall "$(hfiles "{\"http.conf\":\"include '$LIVE'/access/1.htpasswd;\"}")") == *"inclusion hors"* ]]'
check "chemin avec ../ refusé" '[[ $(hcall "$(hfiles "{\"../../cron.d/x.conf\":\"# x\"}")") == *"nom de fichier refusé"* ]] && [[ ! -e /etc/cron.d/x.conf ]]'
check "faux fichier de mots de passe refusé" '[[ $(hcall "$(hfiles "{\"access/1.htpasswd\":\"load_module /x;\"}")") == *"mots de passe invalide"* ]]'
check "requête sans configuration refusée" '[[ $(hcall "{\"action\":\"apply\"}") == *"configuration absente"* ]]'
check "certbot : crochet --deploy-hook refusé" '[[ $(hcall "{\"action\":\"certbot\",\"args\":[\"certonly\",\"--deploy-hook\",\"touch /tmp/pwn\"]}") == *"argument refusé"* ]] && [[ ! -e /tmp/pwn ]]'
check "certbot : dossier de configuration détourné refusé" '[[ $(hcall "{\"action\":\"certbot\",\"args\":[\"certonly\",\"--config-dir\",\"/tmp/x\"]}") == *"valeur refusée"* ]]'
check "certbot : identifiants DNS sans contenu refusés" '[[ $(hcall "{\"action\":\"certbot\",\"args\":[\"certonly\",\"--authenticator\",\"dns-ovh\",\"--dns-ovh-credentials\",\"/var/lib/rpm-proxy/dns-credentials/npm-1.ini\"]}") == *"Identifiants DNS manquants"* || $(hcall "{\"action\":\"certbot\",\"args\":[\"certonly\",\"--authenticator\",\"dns-ovh\",\"--dns-ovh-credentials\",\"/var/lib/rpm-proxy/dns-credentials/npm-1.ini\"]}") == *"valeur refusée"* ]]'
check "certbot : identifiants DNS hors du dossier prévu refusés" '[[ $(hcall "{\"action\":\"certbot\",\"args\":[\"certonly\",\"--authenticator\",\"dns-ovh\",\"--dns-ovh-credentials\",\"/etc/shadow\"]}") == *"valeur refusée"* ]]'
check "cache : chemin détourné refusé" '[[ $(hcall "{\"action\":\"cache-rm\",\"name\":\"../../../etc\"}") == *"invalide"* ]] && [[ -d /etc/nginx ]]'
check "action inconnue refusée" '[[ $(hcall "{\"action\":\"shell\",\"cmd\":\"id\"}") == *"action inconnue"* ]]'
check "nginx sert toujours l ancienne configuration" '[[ $(curl -s -o /dev/null -w "%{http_code}" --resolve ps.test.lan:80:127.0.0.1 http://ps.test.lan/a) == 200 ]]'

echo
echo "Résultat : $OK réussis, $KO échoués"
[[ $KO == 0 ]]
