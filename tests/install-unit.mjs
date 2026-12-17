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

