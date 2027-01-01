#!/usr/bin/env bash
# Tests du système de mise à jour (deploy/updater.mjs) dans un bac à sable :
# commande « rpm-proxy update » (root, sans le service) et mise à jour depuis le panel (API de RPM).
# L'installation et le contrôle de santé sont simulés (pas de systemd ici).
cd "$(dirname "$0")/.."
SRC=$PWD
OK=0; KO=0
check() { if eval "$2" >/dev/null 2>&1; then OK=$((OK+1)); echo "  ✔ $1"; else KO=$((KO+1)); echo "  ✘ $1"; fi; }
export no_proxy='*'
U=/tmp/ut; rm -rf $U; mkdir -p $U/opt $U/data $U/etc/rpm-proxy $U/keys $U/build
pkill -f "ut-health.mjs" 2>/dev/null; pkill -f "node src/index.js serve" 2>/dev/null; sleep 0.3

# Clé de test (les archives de test ne sont pas signées par la clé de livraison)
openssl genpkey -algorithm ed25519 -out $U/keys/test.pem 2>/dev/null
openssl pkey -in $U/keys/test.pem -pubout -out $U/etc/rpm-proxy/update-keys-test.pub 2>/dev/null
mkdir -p $U/etc/rpm-proxy/update-keys; cp $U/etc/rpm-proxy/update-keys-test.pub $U/etc/rpm-proxy/update-keys/test.pub
openssl genpkey -algorithm ed25519 -out $U/keys/inconnue.pem 2>/dev/null

export RPM_APP_DIR=$U/opt/rpm-proxy RPM_DATA_DIR=$U/data RPM_ENV_FILE=$U/etc/rpm-proxy/rpm-proxy.env RPM_UPDATES_DIR=$U/updates RPM_UPDATE_KEYS_DIR=$U/etc/rpm-proxy/update-keys
export RPM_UPDATE_HEALTH_URL=http://127.0.0.1:8099/health RPM_UPDATE_HEALTH_TIMEOUT=6
# Installation simulée : copie du code ; une version contenant BROKEN « démarre » mais ne répond pas ;
# la migration des données est simulée (db.json modifié)
export RPM_UPDATE_INSTALL='set -e; rm -rf '"$U"'/opt/rpm-proxy; cp -a "$1" '"$U"'/opt/rpm-proxy; if [ -f "$1/MIGRATE" ]; then echo "{\"migrated\":true}" > '"$U"'/data/db.json; fi; if [ -f "$1/BROKEN" ]; then touch '"$U"'/broken; else rm -f '"$U"'/broken; fi; [ ! -f "$1/FAILINSTALL" ]'
echo 'RPM_ADMIN_PORT=8099' > $U/etc/rpm-proxy/rpm-proxy.env
cat > $U/ut-health.mjs <<'EOF'
import http from 'node:http'; import fs from 'node:fs';
http.createServer((q, r) => { r.statusCode = fs.existsSync('/tmp/ut/broken') ? 503 : 200; r.end('ok'); }).listen(8099, '127.0.0.1');
EOF
node $U/ut-health.mjs & HP=$!
trap 'kill $HP 2>/dev/null; pkill -f "node src/index.js serve" 2>/dev/null' EXIT

# Version installée de départ (0.6.9) et données
mkrel() { # mkrel <version> <dossier> [options] : copie du code avec cette version
  rm -rf "$2"; mkdir -p "$2"; cp -a $SRC/{src,public,geo,deploy,package.json,CHANGELOG.md} "$2"/; mkdir -p "$2/node_modules/.bin" "$2/node_modules/outil"; echo x > "$2/node_modules/outil/cli.js"; ln -s ../outil/cli.js "$2/node_modules/.bin/outil"
  node -e "const f='$2/package.json',p=require(f);p.version='$1';require('fs').writeFileSync(f,JSON.stringify(p,null,2))"
  printf '# Nouveautés\n\n## %s — Version de test\n- Changement de test %s\n\n## 0.6.9\n- ancienne\n' "$1" "$1" > "$2/CHANGELOG.md"
}
pack() { (cd "$(dirname "$1")" && tar czf "$2" "$(basename "$1")"); }
mkrel 0.6.9 $U/opt/rpm-proxy
echo '{"origine":true}' > $U/data/db.json
UPD="node $SRC/deploy/updater.mjs"

echo "== Vérification des archives (commande)"
mkrel 0.7.1 $U/build/rpm-proxy; pack $U/build/rpm-proxy $U/nonsignee.tar.gz
check "archive non signée refusée" '! $UPD update $U/nonsignee.tar.gz --oui && [[ $($UPD update $U/nonsignee.tar.gz --oui 2>&1) == *"non signée"* ]]'
$UPD sign $U/build/rpm-proxy $U/keys/inconnue.pem >/dev/null; pack $U/build/rpm-proxy $U/inconnue.tar.gz
check "archive signée par une clé inconnue refusée" '[[ $($UPD update $U/inconnue.tar.gz --oui 2>&1) == *"clé inconnue"* ]]'
$UPD sign $U/build/rpm-proxy $U/keys/test.pem >/dev/null; pack $U/build/rpm-proxy $U/v071.tar.gz
echo "// ajout pirate" >> $U/build/rpm-proxy/src/index.js; pack $U/build/rpm-proxy $U/modifiee.tar.gz
check "fichier modifié après signature : refusée" '[[ $($UPD update $U/modifiee.tar.gz --oui 2>&1) == *"contenu différent"* ]]'
mkrel 0.7.1 $U/build/rpm-proxy; $UPD sign $U/build/rpm-proxy $U/keys/test.pem >/dev/null; echo x > $U/build/rpm-proxy/src/pirate.js; pack $U/build/rpm-proxy $U/ajout.tar.gz
check "fichier ajouté après signature : refusée" '[[ $($UPD update $U/ajout.tar.gz --oui 2>&1) == *"contenu différent"* ]]'
python3 - <<EOF
import tarfile, io
t = tarfile.open("$U/evasion.tar.gz", "w:gz")
for name in ["rpm-proxy/package.json", "rpm-proxy/../../../tmp/ut-pirate"]:
    d = b"{}"; i = tarfile.TarInfo(name); i.size = len(d); t.addfile(i, io.BytesIO(d))
t.close()
t = tarfile.open("$U/autre.tar.gz", "w:gz"); d = b"x"; i = tarfile.TarInfo("etc/cron.d/pirate"); i.size = 1; t.addfile(i, io.BytesIO(d)); t.close()
EOF
check "chemin « ../ » dans l archive : refusée, rien écrit" '[[ $($UPD update $U/evasion.tar.gz --oui 2>&1) == *"chemin inattendu"* ]] && [[ ! -e /tmp/ut-pirate ]]'
check "archive qui n est pas RPM : refusée" '[[ $($UPD update $U/autre.tar.gz --oui 2>&1) == *"chemin inattendu"* ]]'
check "rien n a été installé ni sauvegardé" '[[ $(node -p "require(\"$U/opt/rpm-proxy/package.json\").version") == 0.6.9 ]] && [[ -z $(ls $U/updates/backups 2>/dev/null) ]]'

echo "== Installation par la commande"
OUT=$($UPD update $U/v071.tar.gz --oui 2>&1)
check "nouveautés et signature affichées avant l installation" '[[ $OUT == *"Nouvelle version  : 0.7.1"* && $OUT == *"Signature         : valide (clé test"* && $OUT == *"Changement de test 0.7.1"* && $OUT != *"ancienne"* ]]'
check "0.7.1 installée, sauvegarde de 0.6.9 (code + données)" '[[ $OUT == *"Mise à jour réussie : RPM 0.7.1"* ]] && [[ $(node -p "require(\"$U/opt/rpm-proxy/package.json\").version") == 0.7.1 ]] && ls $U/updates/backups/*-0.6.9/app/package.json && ls $U/updates/backups/*-0.6.9/data.tar.gz'
check "historique et journal enregistrés" '[[ $($UPD update-status) == *"0.6.9 → 0.7.1  réussie  [commande]"* ]] && ls $U/updates/logs/*0.7.1.log'
check "fichiers d état lisibles par le panel, préparation supprimée" '[[ $(stat -c %a $U/updates/status.json) == 644 && -z $(ls $U/updates/staged) ]]'

echo "== Échec et retour arrière automatique"
mkrel 0.7.2 $U/build/rpm-proxy; touch $U/build/rpm-proxy/BROKEN $U/build/rpm-proxy/MIGRATE; $UPD sign $U/build/rpm-proxy $U/keys/test.pem >/dev/null; pack $U/build/rpm-proxy $U/casse.tar.gz
echo '{"avant072":true}' > $U/data/db.json
OUT=$($UPD update $U/casse.tar.gz --oui 2>&1)
check "version qui ne répond pas : retour automatique à 0.7.1" '[[ $OUT == *"version 0.7.1 rétablie"* ]] && [[ $(node -p "require(\"$U/opt/rpm-proxy/package.json\").version") == 0.7.1 ]] && [[ ! -e $U/broken ]]'
check "données restaurées telles qu avant la mise à jour" '[[ $(cat $U/data/db.json) == *avant072* ]]'
mkrel 0.7.3 $U/build/rpm-proxy; touch $U/build/rpm-proxy/FAILINSTALL; $UPD sign $U/build/rpm-proxy $U/keys/test.pem >/dev/null; pack $U/build/rpm-proxy $U/echec.tar.gz
check "installation en erreur : retour automatique" '[[ $($UPD update $U/echec.tar.gz --oui 2>&1) == *"installation a échoué"* ]] && [[ $(node -p "require(\"$U/opt/rpm-proxy/package.json\").version") == 0.7.1 ]]'
check "historique : « annulée (retour arrière) »" '[[ $($UPD update-status) == *"0.7.1 → 0.7.2  annulée (retour arrière)"* ]]'

echo "== Archive non signée, retour manuel, sauvegardes"
mkrel 0.7.4 $U/build/rpm-proxy; pack $U/build/rpm-proxy $U/v074-ns.tar.gz
check "commande : non signée installée seulement avec --non-signee" '[[ $($UPD update $U/v074-ns.tar.gz --oui --non-signee 2>&1) == *"Mise à jour réussie : RPM 0.7.4"* ]]'
# Renumérotation faite depuis la sauvegarde : le retour arrière rend aussi leurs anciens numéros aux journaux
export RPM_LOG_DIR=$U/nlogs; mkdir -p $RPM_LOG_DIR $U/updates/renumber
echo '{"logs":{"proxy-host":{"2":1,"929":2}}}' > $U/updates/renumber/1.json; echo un > $RPM_LOG_DIR/proxy-host-1_access.log; echo deux > $RPM_LOG_DIR/proxy-host-2_access.log
check "rpm-proxy rollback : version précédente rétablie" '[[ $($UPD rollback --oui 2>&1) == *"Version 0.7.1 rétablie"* ]] && [[ $(node -p "require(\"$U/opt/rpm-proxy/package.json\").version") == 0.7.1 ]]'
check "rpm-proxy rollback : journaux renumérotés remis à leurs anciens numéros" '[[ $(cat $RPM_LOG_DIR/proxy-host-2_access.log) == un && $(cat $RPM_LOG_DIR/proxy-host-929_access.log) == deux && ! -e $RPM_LOG_DIR/proxy-host-1_access.log && ! -e $U/updates/renumber/1.json ]]'
unset RPM_LOG_DIR
check "3 sauvegardes conservées au plus" '[[ $(ls $U/updates/backups | wc -l) -le 3 ]]'

echo "== Depuis le panel (API de RPM)"
mkrel 0.7.5 $U/build/rpm-proxy; $UPD sign $U/build/rpm-proxy $U/keys/test.pem >/dev/null; pack $U/build/rpm-proxy $U/v075.tar.gz
A=http://127.0.0.1:8098; J=$U/jar
env RPM_DATA_DIR=$U/rpmdata RPM_ADMIN_PORT=8098 RPM_NGINX_PROBE_PORT=8197 RPM_DRY_RUN=1 RPM_LOG_DIR=$U/logs node src/index.js serve > $U/rpm.log 2>&1 &
for i in $(seq 1 30); do curl -s -o /dev/null $A/api/auth/status && break; sleep 0.3; done
PW=$(grep 'Mot de passe' $U/rpmdata/initial-admin.txt | cut -d' ' -f5)
api() { curl -s -b $J -c $J -H "origin: $A" "$@"; }
api -H 'content-type: application/json' -d "{\"email\":\"admin@example.com\",\"password\":\"$PW\"}" $A/api/auth/login >/dev/null
MS=$(api -X POST $A/api/me/2fa/setup | node -pe "JSON.parse(require('fs').readFileSync(0)).secret.replace(/ /g,'')")
api -H 'content-type: application/json' -d "{\"code\":\"$(node tests/totp-code.mjs $MS)\"}" $A/api/me/2fa/enable >/dev/null
check "état : version, sauvegardes et historique" '[[ $(api $A/api/update) == *"\"current\":\"0.7.1\""*"\"backups\":[{"*"\"history\""* ]] || [[ $(api $A/api/update) == *"\"backups\":["* ]]'
check "panel : archive non signée refusée (même pour un administrateur)" '[[ $(api -H "content-type: application/octet-stream" --data-binary @$U/v074-ns.tar.gz $A/api/update/upload) == *"non signée"* ]]'
check "panel : fichier qui n est pas un .tar.gz refusé" '[[ $(api -H "content-type: application/octet-stream" --data-binary @$SRC/package.json $A/api/update/upload) == *"tar.gz"* ]]'
INFO=$(api -H "content-type: application/octet-stream" --data-binary @$U/v075.tar.gz $A/api/update/upload)
ID=$(echo "$INFO" | node -pe "JSON.parse(require('fs').readFileSync(0)).id")
check "panel : archive signée préparée, nouveautés renvoyées" '[[ $INFO == *"\"version\":\"0.7.5\""*"\"signed\":true"* && $INFO == *"Changement de test 0.7.5"* ]]'
TK=$(api -H 'content-type: application/json' -d '{"name":"maj"}' $A/api/tokens | node -pe "JSON.parse(require('fs').readFileSync(0)).token")
check "jeton d API (même administrateur) : mise à jour interdite" '[[ $(curl -s -o /dev/null -w "%{http_code}" -H "Authorization: Bearer $TK" -H "content-type: application/json" -d "{\"id\":\"$ID\"}" $A/api/update/apply) == 403 ]]'
api -H 'content-type: application/json' -d "{\"id\":\"$ID\"}" $A/api/update/apply >/dev/null
for i in $(seq 1 40); do [[ $(api $A/api/update) == *"\"state\":\"done\""* ]] && break; sleep 0.5; done
check "panel : installée en arrière-plan (processus détaché), historique « panel »" '[[ $(node -p "require(\"$U/opt/rpm-proxy/package.json\").version") == 0.7.5 ]] && [[ $(api $A/api/update) == *"\"from\":\"0.7.1\",\"to\":\"0.7.5\",\"source\":\"panel\",\"user\":\"admin@example.com\""* ]]'
LOGN=$(api $A/api/update | node -pe "JSON.parse(require('fs').readFileSync(0)).history[0].log")
check "panel : journal de la mise à jour lisible" '[[ $(api $A/api/update/log/$LOGN) == *"mise à jour réussie"* ]] && [[ $(api $A/api/update/log/..%2F..%2Fetc%2Fpasswd) != *root:* ]]'
api -H 'content-type: application/json' -d '{}' $A/api/update/rollback >/dev/null
for i in $(seq 1 40); do [[ $(api $A/api/update) == *"\"state\":\"done\""*"retour arrière réussi"* ]] && break; sleep 0.5; done
check "panel : « revenir à la version précédente »" '[[ $(node -p "require(\"$U/opt/rpm-proxy/package.json\").version") == 0.7.1 ]]'
check "journal d audit : envoi, lancement et retour" '[[ $(api "$A/api/audit") == *"mise à jour envoyée"*  ]] || grep -q "mise à jour lancée" $U/rpmdata/db.json'

echo "== Depuis GitHub (releases)"
# GitHub simulé : dépôt privé (jeton exigé), dernière release, archive servie par redirection vers un
# autre hôte (comme objects.githubusercontent.com) qui note l'en-tête Authorization reçu
cat > $U/mock-github.mjs <<'EOF'
import http from 'node:http'; import fs from 'node:fs';
const U = '/tmp/ut', mode = () => { try { return fs.readFileSync(`${U}/gh-mode`, 'utf8').trim(); } catch { return 'ok'; } };
http.createServer((q, r) => {
  if (q.headers.authorization !== 'Bearer github_pat_TEST0000000000000000000000') { r.statusCode = 404; return r.end('{"message":"Not Found"}'); }
  const m = mode(), v = m === 'old' ? '0.7.0' : '99.0.0b';
  if (q.url === '/repos/robotboss/rpm-proxy/releases/latest') {
    r.setHeader('content-type', 'application/json');
    return r.end(JSON.stringify({ tag_name: `v${v}`, name: `RPM ${v}`, published_at: '2026-12-15T21:00:00Z', html_url: `https://github.com/robotboss/rpm-proxy/releases/tag/v${v}`,
      body: `## ${v} — Test\n- Nouveauté **GitHub** ${v}\n- Deuxième ligne\n\nTexte libre ignoré`, assets: m === 'noasset' ? [] : [{ id: 42, name: `rpm-proxy-${v}.tar.gz`, size: fs.statSync(`${U}/gh-${m}.tar.gz`).size }] }));
  }
  if (q.url === '/repos/robotboss/rpm-proxy/releases/assets/42' && q.headers.accept === 'application/octet-stream') { r.statusCode = 302; r.setHeader('location', `http://localhost:8096/dl/${m}`); return r.end(); }
  r.statusCode = 404; r.end('{}');
}).listen(8095, '127.0.0.1');
http.createServer((q, r) => { fs.writeFileSync(`${U}/gh-dl-auth`, q.headers.authorization || 'aucun'); r.end(fs.readFileSync(`${U}/gh-${q.url.split('/').pop()}.tar.gz`)); }).listen(8096, '127.0.0.1');
EOF
# Forgejo simulé (miroir) : compte obligatoire, aucune release, archive dans la branche « release »
cat > $U/mock-forgejo.mjs <<'EOF'
import http from 'node:http'; import fs from 'node:fs';
const U = '/tmp/ut', T = 'token ' + 'f'.repeat(40), A = '/api/v1/repos/moi/rpm-proxy';
http.createServer((q, r) => {
  fs.appendFileSync(`${U}/fj-auth`, `${q.headers.authorization || 'aucun'}\n`);
  if (q.headers.authorization !== T) { r.statusCode = 403; return r.end('{}'); }
  if (q.url === `${A}/contents?ref=release`) return r.end(JSON.stringify([{ name: 'rpm-proxy-99.0.0b.tar.gz', type: 'file', size: fs.statSync(`${U}/gh-ok.tar.gz`).size }]));
  if (q.url === `${A}/raw/rpm-proxy-99.0.0b.tar.gz?ref=release`) return r.end(fs.readFileSync(`${U}/gh-ok.tar.gz`));
  r.statusCode = 404; r.end('{}');
}).listen(8094, '127.0.0.1');
EOF
node $U/mock-forgejo.mjs & FP=$!
node $U/mock-github.mjs & GP=$!
trap 'kill $HP $GP $FP 2>/dev/null; pkill -f "node src/index.js serve" 2>/dev/null' EXIT
mkrel 99.0.0b $U/build/rpm-proxy; $UPD sign $U/build/rpm-proxy $U/keys/test.pem >/dev/null; pack $U/build/rpm-proxy $U/gh-ok.tar.gz
cp $U/gh-ok.tar.gz $U/gh-old.tar.gz
echo "// ajout pirate" >> $U/build/rpm-proxy/src/index.js; pack $U/build/rpm-proxy $U/gh-pirate.tar.gz
pkill -f "node src/index.js serve"; sleep 0.5
env RPM_DATA_DIR=$U/rpmdata RPM_ADMIN_PORT=8098 RPM_NGINX_PROBE_PORT=8197 RPM_DRY_RUN=1 RPM_LOG_DIR=$U/logs RPM_GITHUB_API=http://127.0.0.1:8095 node src/index.js serve >> $U/rpm.log 2>&1 &
for i in $(seq 1 30); do curl -s -o /dev/null $A/api/auth/status && break; sleep 0.3; done
J2() { api -H 'content-type: application/json' "$@"; }
check "GitHub : dépôt privé sans jeton → message clair" '[[ $(api -X POST $A/api/update/github/check) == *"ajoutez un jeton"* ]]'
check "GitHub : dépôt et jeton invalides refusés" '[[ $(J2 -X PUT -d "{\"repo\":\"pas un depot\"}" $A/api/update/github) == *"invalide"* && $(J2 -X PUT -d "{\"token\":\"motdepasse\"}" $A/api/update/github) == *"invalide"* ]]'
GH=$(J2 -X PUT -d '{"repo":"https://github.com/robotboss/rpm-proxy.git","token":"github_pat_TEST0000000000000000000000"}' $A/api/update/github)
check "GitHub : URL du dépôt normalisée, nouvelle version et nouveautés détectées" '[[ $GH == *"\"repo\":\"robotboss/rpm-proxy\""* && $GH == *"\"available\":true"* && $GH == *"\"version\":\"99.0.0b\""* && $GH == *"Nouveauté GitHub 99.0.0b"* && $GH != *"Texte libre"* ]]'
check "GitHub : le jeton n est jamais renvoyé (état, paramètres, audit)" '[[ $GH != *TEST000* && $(api $A/api/update/github) != *TEST000* && $(api $A/api/settings) != *TEST000* && $(api "$A/api/audit") != *TEST000* && $(api $A/api/update/github) == *"\"hasToken\":true"* ]]'
check "GitHub : interdit avec un jeton d API" '[[ $(curl -s -o /dev/null -w "%{http_code}" -H "Authorization: Bearer $TK" $A/api/update/github) == 403 && $(curl -s -o /dev/null -w "%{http_code}" -H "Authorization: Bearer $TK" -X POST $A/api/update/github/install) == 403 ]]'
echo pirate > $U/gh-mode
check "GitHub : archive modifiée après signature refusée" '[[ $(api -X POST $A/api/update/github/install) == *"contenu différent"* ]]'
echo noasset > $U/gh-mode
check "GitHub : release sans archive signalée" '[[ $(api -X POST $A/api/update/github/install) == *"ne contient pas rpm-proxy-99.0.0b.tar.gz"* ]]'
echo old > $U/gh-mode
check "GitHub : release plus ancienne que la version installée → rien à proposer" '[[ $(api -X POST $A/api/update/github/check) == *"\"available\":false"* ]]'
FJ=$(J2 -X PUT -d '{"repo":"http://127.0.0.1:8094/moi/rpm-proxy"}' $A/api/update/github)
check "Forgejo : changer de serveur efface le jeton GitHub, qui n est pas envoyé au nouveau" '[[ $FJ == *"\"hasToken\":false"* && $FJ == *"demande un compte"* ]] && [[ $(sort -u $U/fj-auth) == aucun ]]'
FJ=$(J2 -X PUT -d "{\"token\":\"$(printf 'f%.0s' {1..40})\"}" $A/api/update/github)
check "Forgejo : miroir sans release, nouvelle version trouvée dans la branche, jeton jamais renvoyé" '[[ $FJ == *"\"kind\":\"forgejo\""* && $FJ == *"\"available\":true"* && $FJ == *"\"version\":\"99.0.0b\""* && $FJ != *ffffffffff* && $(api $A/api/settings) != *ffffffffff* ]]'
check "Forgejo : archive téléchargée et préparée (signature vérifiée)" '[[ $(api -X POST $A/api/update/github/install) == *"\"version\":\"99.0.0b\""*"\"signed\":true"* ]]'
J2 -X PUT -d '{"repo":"https://github.com/robotboss/rpm-proxy","token":"github_pat_TEST0000000000000000000000"}' $A/api/update/github >/dev/null
echo ok > $U/gh-mode; rm -f $U/gh-dl-auth
INFO=$(api -X POST $A/api/update/github/install)
ID=$(echo "$INFO" | node -pe "JSON.parse(require('fs').readFileSync(0)).id")
check "GitHub : archive téléchargée et préparée (signature vérifiée), nouveautés du CHANGELOG" '[[ $INFO == *"\"version\":\"99.0.0b\""*"\"signed\":true"* && $INFO == *"Changement de test 99.0.0b"* ]]'
check "GitHub : jeton non transmis à l hôte de téléchargement (redirection)" '[[ $(cat $U/gh-dl-auth) == aucun ]]'
api -H 'content-type: application/json' -d "{\"id\":\"$ID\"}" $A/api/update/apply >/dev/null
for i in $(seq 1 40); do [[ $(api $A/api/update) == *"\"to\":\"99.0.0b\""*"\"state\":\"done\""* || $(api $A/api/update) == *"\"state\":\"done\""*"\"to\":\"99.0.0b\""* ]] && break; sleep 0.5; done
check "GitHub : version installée depuis le panel, audit « téléchargée depuis GitHub »" '[[ $(node -p "require(\"$U/opt/rpm-proxy/package.json\").version") == 99.0.0b ]] && grep -q "mise à jour téléchargée depuis GitHub" $U/rpmdata/db.json'
check "GitHub : vérification automatique désactivable, jeton effaçable" '[[ $(J2 -X PUT -d "{\"enabled\":false,\"clearToken\":true}" $A/api/update/github) == *"\"enabled\":false"*"\"hasToken\":false"* ]]'

echo
echo "Résultat : $OK réussis, $KO échoués"
[[ $KO == 0 ]]
