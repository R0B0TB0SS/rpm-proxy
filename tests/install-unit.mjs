// deploy/install.sh : syntaxe, et lien /usr/bin/rpm-proxy vers le lanceur (commande trouvée même quand
// /usr/local/bin manque au PATH, par exemple dans la console Proxmox ou avec « pct enter »).
// Le bloc du lien est extrait du script et exécuté dans un dossier jetable : rien n'est installé sur le système.
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const script = fs.readFileSync(new URL('../deploy/install.sh', import.meta.url), 'utf8').replace(/\r\n/g, '\n');
const bash = (code, env = {}) => execFileSync('bash', ['-c', code], { encoding: 'utf8', env: { ...process.env, MSYS: 'winsymlinks:nativestrict', ...env } });
let n = 0;
const ok = (name, fn) => {
  fn();
  n++;
  console.log(`✔ ${name}`);
};

ok('syntaxe de install.sh', () => bash('bash -n "$F"', { F: fileURLToPath(new URL('../deploy/install.sh', import.meta.url)).replace(/\\/g, '/') }));
ok('lanceur écrit et rendu exécutable avant le lien', () => {
  const launcher = script.indexOf('chmod 755 /usr/local/bin/rpm-proxy');
  const link = script.indexOf('CLI_LINK=/usr/bin/rpm-proxy');
  assert.ok(launcher > 0 && link > launcher);
});

ok('lanceur : gestion par scripts (host, stream, cert, link, export) vers src/cli.js, en root', () => {
  const launcher = script.slice(script.indexOf("cat > /usr/local/bin/rpm-proxy <<'EOF'"), script.indexOf('chmod 755 /usr/local/bin/rpm-proxy'));
  assert.match(launcher, /\n  host\|stream\|cert\|link\|export\)\n    exec node \/opt\/rpm-proxy\/src\/cli\.js "\$@" ;;/);
  // avant le cas général (« as_rpm »), sinon la commande partirait sous l'utilisateur rpm-proxy
  assert.ok(launcher.indexOf('host|stream|cert|link|export)') < launcher.indexOf('*) as_rpm'));
});

// Archivage des journaux : ModSecurity garde son fichier ouvert, il ne doit jamais être renommé (avant la
// 0.7.18c, les alertes du pare-feu disparaissaient du panel après le premier archivage quotidien).
const rotate = script.slice(script.indexOf("cat > /etc/logrotate.d/rpm-proxy <<'EOF'\n"), script.indexOf('# Installations antérieures à la 0.7.18c'));
const stanzas = [...rotate.matchAll(/^(\/var\/log[^{]*)\{\n([\s\S]*?)\n\}/gm)].map((m) => ({ globs: m[1].trim().split(/\s+/), body: m[2] }));
ok('archivage : chaque journal couvert par une seule règle', () => {
  const D = '/var/log/nginx/rpm/';
  const files = ['proxy-host-1_access.log', 'proxy-host-1_error.log', 'redirection-host-2_access.log', 'dead-host-3_error.log', 'default-host_access.log', 'mon-site.log', 'mail.log', 'module.log', 'modsec_audit.log'];
  const all = stanzas.flatMap((s) => s.globs);
  for (const f of files) {
    const hits = bash('n=0; for g in $GLOBS; do [[ $F == $g ]] && n=$((n+1)); done; echo $n', { F: D + f, GLOBS: all.join(' '), MSYS_NO_PATHCONV: '1', MSYS2_ENV_CONV_EXCL: '*' }).trim();
    assert.equal(hits, '1', f);
  }
});
ok('archivage : journal du pare-feu copié puis vidé, jamais renommé ; les autres rouverts par nginx', () => {
  assert.equal(stanzas.length, 2);
  const waf = stanzas.find((s) => s.globs.includes('/var/log/nginx/rpm/modsec_audit.log'));
  const other = stanzas.find((s) => s !== waf);
  assert.match(waf.body, /^\s*copytruncate$/m);
  assert.doesNotMatch(waf.body, /^\s*create/m);
  assert.match(other.body, /kill -USR1/); // pas de rechargement : refusé si un nom de serveur ne se résout plus
  assert.doesNotMatch(other.body, /copytruncate/);
});
if (process.platform === 'linux') {
  // Faux nginx : un processus qui garde son journal ouvert et le rouvre (ou non) sur USR1
  const reopen = (onUsr1, acl = true) => {
    const d = fs.mkdtempSync(path.join(os.tmpdir(), 'rpm-rotate-'));
    try {
      const body = stanzas[0].body.split(/^ *postrotate\n/m)[1].split(/^ *endscript/m)[0]
        .replaceAll('/run/nginx.pid', `${d}/pid`).replaceAll('/var/log/nginx/rpm', `${d}/rpm`);
      // chgrp et setfacl simulés : le test tourne aussi sans être root
      fs.writeFileSync(`${d}/post.sh`, `chgrp() { echo "$1" >${d}/groupe; }\nsetfacl() { ${acl ? `echo "$1 $2" | sed 's#${d}/rpm##' >${d}/acl` : 'return 1'}; }\n${body}`);
      return bash(`cd "$D"; mkdir rpm; chmod 750 rpm; umask 022; echo adm >groupe; echo sans >acl
        bash -c 'exec 9>>rpm/a.log; trap "echo \\$(stat -c %a rpm) \\$(cat groupe acl) >vu; ${onUsr1}" USR1; trap "echo hup >hup; exec 9>>rpm/a.log" HUP; echo pret >pret; while :; do sleep 0.05; done' >/dev/null 2>&1 &
        P=$!; trap 'kill $P' EXIT; echo $P >pid; until [[ -s pret ]]; do sleep 0.05; done
        mv rpm/a.log rpm/a.log.1; touch rpm/a.log
        sh post.sh; sleep 0.3
        echo "$(cat vu)|$(echo $(stat -c %a rpm) $(cat groupe acl))|$(readlink /proc/$P/fd/9 | sed 's#.*/##')|$(cat hup 2>/dev/null || true)"`, { D: d }).trim();
    } finally {
      fs.rmSync(d, { recursive: true, force: true });
    }
  };
  ok('archivage : journaux rouverts sans rechargement, traversée prêtée à www-data puis retirée, RPM garde son accès', () => {
    assert.equal(reopen('exec 9>>rpm/a.log'), '750 adm -m u:www-data:--x|750 adm -b|a.log|');
  });
  ok('archivage sans ACL : groupe du dossier prêté à www-data (sans lecture) puis rendu', () => {
    assert.equal(reopen('exec 9>>rpm/a.log', false), '710 www-data sans|750 adm sans|a.log|');
  });
  ok('archivage : rechargement de secours si un processus garde l\'archive ouverte', () => {
    assert.equal(reopen(':'), '750 adm -m u:www-data:--x|750 adm -b|a.log|hup');
  });
}
if (process.platform === 'linux') {
  ok('purge : archives de plus de 30 jours supprimées, même d\'un hôte sans trafic ; journaux en cours gardés', () => {
    const d = fs.mkdtempSync(path.join(os.tmpdir(), 'rpm-purge-'));
    try {
      const body = stanzas[0].body.split(/^ *lastaction\n/m)[1].split(/^ *endscript/m)[0].replaceAll('/var/log/nginx/rpm', d);
      const put = (name, days) => {
        fs.writeFileSync(path.join(d, name), 'x');
        const t = Date.now() / 1000 - days * 86400 - 60;
        fs.utimesSync(path.join(d, name), t, t);
      };
      for (const f of ['a_access.log.2.gz', 'a_access.log.1', 'modsec_audit.log.3.gz', 'b_error.log-20261101']) put(f, 30);
      const keep = ['a_access.log', 'a_access.log.4.gz', 'autre.txt', 'c_access.log.1'];
      put('a_access.log', 90); // journal en cours d'un hôte sans trafic
      put('autre.txt', 90);
      put('a_access.log.4.gz', 29);
      put('c_access.log.1', 1);
      bash(body);
      assert.deepEqual(fs.readdirSync(d).sort(), keep.sort());
    } finally {
      fs.rmSync(d, { recursive: true, force: true });
    }
  });
}
ok('réglages d\'archivage en 644 (sinon ignorés par logrotate)', () => {
  assert.match(script, /\nEOF\n[^\n]*\nchmod 644 \/etc\/logrotate\.d\/rpm-proxy\n/);
});
ok('dossier des journaux fermé aux autres utilisateurs (nginx crée ses journaux en 644)', () => {
  assert.match(script, /chown root:adm \/var\/log\/nginx\/rpm && chmod 750 \/var\/log\/nginx\/rpm\n/);
});
ok('mise à jour : nginx redémarré seulement si le journal du pare-feu est déjà archivé', () => {
  const from = script.indexOf('if [[ $NGINX_FDS =~');
  const part = script.slice(from, script.indexOf('\nfi\n', from) + 4);
  assert.ok(from > 0);
  const restarted = (fds) => bash(`set -euo pipefail; nginx() { :; }; systemctl() { echo "ACTION $*"; }\n${part}`, { NGINX_FDS: fds, MSYS2_ENV_CONV_EXCL: '*' }).includes('ACTION restart nginx');
  const L = 'l-wx------ 1 root root 64 Dec 21 22:50 9 -> /var/log/nginx/rpm/modsec_audit.log';
  assert.equal(restarted(L), false);
  assert.equal(restarted(''), false);
  assert.equal(restarted(L.replace('modsec_audit.log', 'proxy-host-1_access.log.1')), false);
  assert.equal(restarted(`${L}.1`), true);
  assert.equal(restarted(`${L}.2 (deleted)`), true);
  assert.equal(restarted(`${L} (deleted)`), true);
  assert.equal(restarted(`${L}-20261221`), true); // option dateext de logrotate
});

// Bloc du lien, avec des chemins jetables à la place de /usr/bin et /usr/local/bin
const block = script.split('\n').filter((l) => /^if \[\[ -L \$CLI_LINK/.test(l));
assert.equal(block.length, 1, 'bloc du lien introuvable dans install.sh');
const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'rpm-install-'));
const target = path.join(dir, 'local-bin-rpm-proxy').replace(/\\/g, '/');
const link = path.join(dir, 'usr-bin-rpm-proxy').replace(/\\/g, '/');
fs.writeFileSync(target, '#!/usr/bin/env bash\necho lanceur-rpm "$@"\n', { mode: 0o755 });
const run = () => bash(`CLI_LINK="${link}"\n${block[0].replace('/usr/local/bin/rpm-proxy', target)}`);
const canSymlink = (() => {
  try {
    fs.symlinkSync(target, path.join(dir, 'essai'));
    return fs.lstatSync(path.join(dir, 'essai')).isSymbolicLink();
  } catch {
    return false;
  }
})();

try {
  if (!canSymlink) {
    console.log('(liens symboliques indisponibles sur ce système : contrôles du lien sautés, à lancer sous Linux)');
  } else {
    ok('lien créé quand il est absent, et la commande fonctionne', () => {
      run();
      assert.ok(fs.lstatSync(link).isSymbolicLink());
      assert.equal(path.resolve(fs.readlinkSync(link)), path.resolve(target));
      assert.equal(bash(`"${link}" apply`).trim(), 'lanceur-rpm apply');
    });
    ok('relance (mise à jour) : lien conservé, sans erreur', () => {
      run();
      assert.equal(path.resolve(fs.readlinkSync(link)), path.resolve(target));
    });
    ok('ancien lien vers une autre cible : remplacé', () => {
      fs.rmSync(link);
      fs.symlinkSync(path.join(dir, 'ailleurs'), link);
      run();
      assert.equal(path.resolve(fs.readlinkSync(link)), path.resolve(target));
    });
    ok('fichier existant qui n\'est pas un lien : jamais remplacé', () => {
      fs.rmSync(link);
      fs.writeFileSync(link, 'autre programme');
      const out = run();
      assert.equal(fs.readFileSync(link, 'utf8'), 'autre programme');
      assert.match(out, /laissé tel quel/);
    });
  }
} finally {
  fs.rmSync(dir, { recursive: true, force: true });
}
console.log(`install-unit : ${n} réussis`);

