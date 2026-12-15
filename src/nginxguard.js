// Contrôle de la configuration nginx avant qu'elle soit chargée par nginx (processus maître root).
// Utilisé par l'assistant root (deploy/rpm-proxy-helper.mjs) : RPM tourne sans privilèges, et une configuration
// nginx malveillante permettrait sinon d'écrire n'importe où en root (access_log /etc/cron.d/…), de charger un
// module, de changer d'utilisateur… Le contrôle porte sur toute l'arborescence (y compris la configuration
// avancée saisie dans le panel) : directives interdites et chemins limités à des dossiers connus.
import fs from 'node:fs';
import path from 'node:path';

// Directives jamais acceptées dans la configuration générée
const FORBIDDEN = new Set([
  'load_module', 'user', 'pid', 'env', 'daemon', 'master_process', 'working_directory', 'worker_rlimit_core',
  'lock_file', 'ssl_engine', 'thread_pool', 'debug_points', 'google_perftools_profiles', 'perl', 'perl_modules',
  'perl_require', 'perl_set', 'client_body_temp_path', 'proxy_temp_path', 'fastcgi_temp_path', 'uwsgi_temp_path',
  'scgi_temp_path', 'secure_link_secret_file', 'ssl_ocsp_cache', 'modsecurity_rules_remote', 'xslt_stylesheet',
  'proxy_store', 'fastcgi_store', 'uwsgi_store', 'scgi_store', 'dav_methods', 'create_full_put_path',
]);
// lua, perl, njs ; ssl_conf_command (OpenSSL lit des fichiers en root) ; ssl_key_log (écrit les clés TLS)
const FORBIDDEN_PREFIX = /^(lua_|.*_by_lua|js_|perl_|njs_)|(^|_)ssl_conf_command$|(^|_)ssl_key_log$/;
// Directives qui lisent un fichier (au chargement, en root) : chemins limités aux dossiers autorisés
const FILE_DIRECTIVES = new Set([
  'auth_basic_user_file', 'modsecurity_rules_file', 'geoip_country', 'geoip_city', 'geoip_org', 'geoip2', 'auth_jwt_key_file',
]);
const FILE_DIRECTIVE_RE = /(^|_)ssl_(certificate|certificate_key|trusted_certificate|client_certificate|crl|dhparam|password_file|session_ticket_key|stapling_file|ech_file)$/;
// ModSecurity : seules ces directives sont acceptées dans « modsecurity_rules » (les autres lisent ou écrivent
// des fichiers en root : SecAuditLog, Include, SecRuleScript…) ; opérateurs et actions qui lisent un fichier
// ou exécutent du code refusés partout
const MODSEC_ALLOWED = new Set(['secruleengine', 'secrule', 'secaction', 'secruleremovebyid', 'secruleremovebytag', 'secruleremovebymsg', 'secruleupdatetargetbyid', 'secruleupdatetargetbytag', 'secruleupdatetargetbymsg', 'secruleupdateactionbyid', 'secmarker', 'secdefaultaction']);
const MODSEC_BAD = /\bexec\s*:|fromfile|@pmf\b|@ipmatchf\b|inspectfile|@gsblookup|securityscript|\blua\b/i;

// Découpe un fichier nginx en directives { name, args, line, block }, exactement comme nginx
// (ngx_conf_read_token) : un « } », un « # » ou un guillemet n'ont de sens qu'en début de mot,
// « \ » protège le caractère suivant, « ${ » ne commence pas de bloc, puis \n, \t, \r, \", \', \\ sont décodés.
// Les erreurs de syntaxe sont dans le tableau renvoyé (propriété errors) : ce que nginx refuserait est refusé.
export function parse(text) {
  const out = [];
  out.errors = [];
  const src = String(text);
  let line = 1;
  let args = [];
  let startLine = 1;
  let depth = 0;
  let lastSpace = true;
  let sharp = false;
  let quoted = false;
  let sQuoted = false;
  let dQuoted = false;
  let variable = false;
  let needSpace = false;
  let start = 0;
  const unescape = (a, b) => {
    let w = '';
    for (let i = a; i < b; ) {
      if (src[i] === '\\') {
        const n = src[i + 1];
        if (n === '"' || n === "'" || n === '\\') i++;
        else if (n === 't' || n === 'r' || n === 'n') {
          w += n === 't' ? '\t' : n === 'r' ? '\r' : '\n';
          i += 2;
          continue;
        }
      }
      w += src[i++];
    }
    return w;
  };
  const end = (block) => {
    if (!args.length) {
      out.errors.push(`ligne ${line} : « ${block ? '{' : ';'} » inattendu`);
      return;
    }
    out.push({ name: args[0], args: args.slice(1), line: startLine, block });
    if (block) depth++;
    args = [];
  };
  for (let pos = 0; pos < src.length; pos++) {
    const ch = src[pos];
    const sp = ch === ' ' || ch === '\t' || ch === '\r' || ch === '\n';
    if (ch === '\n') {
      line++;
      sharp = false;
    }
    if (sharp) continue;
    if (quoted) {
      quoted = false;
      continue;
    }
    if (needSpace) {
      if (sp) {
        lastSpace = true;
        needSpace = false;
        continue;
      }
      if (ch === ';') {
        needSpace = false;
        lastSpace = true;
        end(false);
        continue;
      }
      if (ch === '{') {
        needSpace = false;
        lastSpace = true;
        end(true);
        continue;
      }
      if (ch === ')') {
        lastSpace = true;
        needSpace = false;
        continue;
      }
      out.errors.push(`ligne ${line} : « ${ch} » inattendu`);
      return out;
    }
    if (lastSpace) {
      start = pos;
      if (sp) continue;
      if (!args.length) startLine = line;
      switch (ch) {
        case ';':
        case '{':
          end(ch === '{');
          continue;
        case '}':
          if (args.length) {
            out.errors.push(`ligne ${line} : « } » inattendu`);
            return out;
          }
          if (--depth < 0) {
            out.errors.push(`ligne ${line} : « } » sans bloc ouvert`);
            return out;
          }
          continue;
        case '#':
          sharp = true;
          continue;
        case '\\':
          quoted = true;
          lastSpace = false;
          continue;
        case '"':
          start = pos + 1;
          dQuoted = true;
          lastSpace = false;
          continue;
        case "'":
          start = pos + 1;
          sQuoted = true;
          lastSpace = false;
          continue;
        case '$':
          variable = true;
          lastSpace = false;
          continue;
        default:
          lastSpace = false;
      }
      continue;
    }
    if (ch === '{' && variable) continue;
    variable = false;
    if (ch === '\\') {
      quoted = true;
      continue;
    }
    if (ch === '$') {
      variable = true;
      continue;
    }
    let found = false;
    if (dQuoted) {
      if (ch === '"') {
        dQuoted = false;
        needSpace = true;
        found = true;
      }
    } else if (sQuoted) {
      if (ch === "'") {
        sQuoted = false;
        needSpace = true;
        found = true;
      }
    } else if (sp || ch === ';' || ch === '{') {
      lastSpace = true;
      found = true;
    }
    if (found) {
      args.push(unescape(start, pos));
      if (ch === ';') end(false);
      else if (ch === '{') end(true);
    }
  }
  if (args.length || dQuoted || sQuoted || quoted || !lastSpace) out.errors.push('fin de fichier inattendue');
  if (depth !== 0) out.errors.push('bloc non fermé');
  return out;
}

const clean = (p) => !/[\0\n\r]/.test(p) && !/(^|\/)\.\.(\/|$)/.test(p);
const under = (p, roots) => clean(p) && path.isAbsolute(p) && roots.some((r) => p === r || p.startsWith(r.endsWith('/') ? r : `${r}/`));
// Chemin de fichier sans variable ni motif (lu tel quel par le processus maître)
const plainPath = (p) => !/[$*?[\]{}]/.test(p);

// Dossiers que la configuration nginx a le droit de référencer (tous appartiennent à root)
export function defaultRoots(config) {
  return {
    include: [config.nginxDir, '/etc/nginx'],
    log: [config.logDir, '/var/log/nginx'],
    file: [config.nginxDir, config.letsencryptDir, '/etc/ssl', '/etc/nginx', '/etc/modsecurity', '/usr/share/modsecurity-crs'],
    modsec: ['/etc/modsecurity', '/usr/share/modsecurity-crs'],
    cache: [path.dirname(config.cacheDir)],
    live: config.nginxDir,
  };
}

export function checkModsec(text, where) {
  const errs = [];
  const body = String(text);
  if (/[\0]/.test(body)) return [`${where} : règle ModSecurity invalide`];
  // Lignes logiques : un « \ » en fin de ligne continue la directive sur la ligne suivante
  const lines = body.replace(/\\\r?\n/g, ' ').split(/\r?\n|\r/);
  for (const l of lines) {
    const t = l.trim();
    if (!t || t.startsWith('#')) continue;
    const name = t.split(/\s/)[0].replace(/^["']/, '').toLowerCase();
    if (!MODSEC_ALLOWED.has(name)) errs.push(`${where} : directive ModSecurity interdite (« ${t.split(/\s/)[0].slice(0, 40)} »)`);
  }
  const m = MODSEC_BAD.exec(body);
  if (m) errs.push(`${where} : règle ModSecurity interdite (« ${m[0]} »)`);
  return errs;
}

// roots : { include, log, file, modsec, cache, live } (listes de dossiers autorisés)
export function checkDirectives(directives, file, roots) {
  const errs = (directives.errors || []).map((e) => `${file} : syntaxe refusée (${e})`);
  const live = roots.live || roots.include[0];
  for (const d of directives) {
    const n = d.name.toLowerCase();
    const at = `${file}:${d.line}`;
    if (/[\0\n\r]/.test(d.name)) {
      errs.push(`${at} : nom de directive invalide`);
      continue;
    }
    if (FORBIDDEN.has(n) || FORBIDDEN_PREFIX.test(n)) {
      errs.push(`${at} : directive interdite « ${d.name} »`);
      continue;
    }
    const a0 = d.args[0] || '';
    if (n === 'access_log' || n === 'error_log') {
      if (!(a0 === 'off' || a0 === 'stderr' || a0.startsWith('syslog:') || a0.startsWith('memory:') || (under(a0, roots.log) && plainPath(a0)))) errs.push(`${at} : journal hors des dossiers autorisés (« ${a0} »)`);
    } else if (n === 'include') {
      // Dans le dossier de RPM : seulement des fichiers .conf (contrôlés) ; « * » seulement dans le nom
      const okGlob = !/[?[\]{}$]/.test(a0) && !path.dirname(a0).includes('*');
      const inLive = under(a0, [live]);
      if (!under(a0, roots.include) || !okGlob || (inLive && !/\.con(f|\[f\])$/.test(a0))) errs.push(`${at} : inclusion hors des dossiers autorisés (« ${a0} »)`);
    } else if (n === 'proxy_cache_path' || n === 'fastcgi_cache_path' || n === 'uwsgi_cache_path' || n === 'scgi_cache_path') {
      if (!under(a0, roots.cache) || !plainPath(a0)) errs.push(`${at} : cache hors des dossiers autorisés (« ${a0} »)`);
    } else if (n === 'modsecurity_rules_file') {
      if (!under(a0, roots.modsec || []) || !plainPath(a0)) errs.push(`${at} : fichier ModSecurity hors des dossiers autorisés (« ${a0} »)`);
    } else if (FILE_DIRECTIVES.has(n) || FILE_DIRECTIVE_RE.test(n)) {
      // « data: » : contenu en ligne (certificat), pas un fichier
      if (!a0.startsWith('data:') && !(under(a0, roots.file) && plainPath(a0))) errs.push(`${at} : fichier hors des dossiers autorisés (« ${a0} »)`);
    } else if (n === 'modsecurity_rules') {
      errs.push(...checkModsec(d.args.join('\n'), at));
    }
  }
  return errs;
}

// Fichiers acceptés dans la configuration de RPM, par type (tout autre fichier est refusé)
const HTPASSWD_LINE = /^[A-Za-z0-9._@+-]{1,64}:\$[0-9a-z]{1,4}\$[A-Za-z0-9./$=+-]{1,200}$/;
const PEM_RE = /^(?:-----BEGIN [A-Z0-9 ]{1,40}-----\r?\n(?:[A-Za-z0-9+/=:, -]{0,100}\r?\n){1,2000}-----END [A-Z0-9 ]{1,40}-----\r?\n?\s*)+$/;
export const REL_PATH = /^(?:[a-z0-9_-]{1,40}\/){0,2}[A-Za-z0-9_-][A-Za-z0-9_.-]{0,80}$/;
export function checkFile(rel, content, roots) {
  const where = rel;
  if (!REL_PATH.test(rel) || rel.split('/').includes('..')) return [`${where} : nom de fichier refusé`];
  if (rel.endsWith('.conf')) return checkDirectives(parse(content), where, roots);
  if (rel.endsWith('.htpasswd')) {
    const bad = String(content).split('\n').filter((l) => l && !HTPASSWD_LINE.test(l));
    return bad.length ? [`${where} : fichier de mots de passe invalide`] : [];
  }
  if (/^certs\/[A-Za-z0-9_-]+\.pem$/.test(rel)) return PEM_RE.test(String(content)) ? [] : [`${where} : certificat PEM invalide`];
  return [`${where} : type de fichier refusé`];
}
// Toute une configuration en mémoire { chemin relatif : contenu }
export function checkFiles(files, roots) {
  const errs = [];
  for (const [rel, content] of Object.entries(files)) {
    if (typeof content !== 'string') errs.push(`${rel} : contenu invalide`);
    else errs.push(...checkFile(rel, content, roots));
  }
  return errs;
}

// Contrôle d'une arborescence sur disque (tests) : liens symboliques et fichiers spéciaux refusés
export function checkTree(dir, roots) {
  const errs = [];
  const files = {};
  const walk = (d, rel) => {
    for (const ent of fs.readdirSync(d, { withFileTypes: true })) {
      const p = path.join(d, ent.name);
      const r = rel ? `${rel}/${ent.name}` : ent.name;
      const st = fs.lstatSync(p);
      if (st.isSymbolicLink()) errs.push(`${p} : lien symbolique refusé`);
      else if (st.isDirectory()) walk(p, r);
      else if (!st.isFile()) errs.push(`${p} : fichier spécial refusé`);
      else files[r] = fs.readFileSync(p, 'utf8');
    }
  };
  walk(dir, '');
  return [...errs, ...checkFiles(files, roots)];
}

// Arguments certbot acceptés (aucun crochet --deploy-hook, --manual-auth-hook… ni chemin arbitraire)
export function checkCertbotArgs(args, { letsencryptDir, acmeWebroot, dnsCredDir }) {
  const a = [...args];
  const errs = [];
  const cmd = a.shift();
  const FLAGS = new Set(['--non-interactive', '--agree-tos', '--keep-until-expiring', '--expand', '--force-renewal', '--test-cert', '--webroot']);
  const VALUED = {
    // noms de certificats de RPM (rpm-N), d'anciennes versions (gardien-N) et migrés de NPM (npm-N)
    '--cert-name': /^(?:rpm|npm|gardien)-\d+$/,
    // certbot est lancé sans shell : seuls l'espace et un « - » initial (option) sont dangereux
    '--email': /^[^\s@-][^\s@]*@[^\s@]+\.[^\s@]+$/,
    '--config-dir': (v) => v === letsencryptDir,
    '--key-type': /^(ecdsa|rsa)$/,
    '--elliptic-curve': /^(secp256r1|secp384r1)$/,
    '--rsa-key-size': /^(2048|3072|4096)$/,
    '--authenticator': /^dns-[a-z0-9]+(-[a-z0-9]+)*$/,
    '-w': (v) => v === acmeWebroot,
    '-d': /^(\*\.)?([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}$/i,
  };
  if (cmd === 'delete') {
    for (let i = 0; i < a.length; i++) {
      if (a[i] === '--non-interactive') continue;
      if ((a[i] === '--cert-name' || a[i] === '--config-dir') && typeof VALUED[a[i]] !== 'undefined') {
        const ok = typeof VALUED[a[i]] === 'function' ? VALUED[a[i]](a[i + 1]) : VALUED[a[i]].test(a[i + 1] || '');
        if (!ok) errs.push(`valeur refusée pour ${a[i]}`);
        i++;
        continue;
      }
      errs.push(`argument refusé : ${a[i]}`);
    }
    return errs;
  }
  if (cmd !== 'certonly') return [`commande certbot refusée : ${cmd}`];
  for (let i = 0; i < a.length; i++) {
    const x = a[i];
    if (FLAGS.has(x)) continue;
    const dns = /^--dns-([a-z0-9]+(?:-[a-z0-9]+)*)-(credentials|propagation-seconds)$/.exec(x);
    if (dns) {
      const v = a[++i] || '';
      if (dns[2] === 'propagation-seconds' ? !/^\d{1,4}$/.test(v) : !(path.dirname(v) === dnsCredDir && /^(?:rpm|npm|gardien)-\d+\.ini$/.test(path.basename(v)))) errs.push(`valeur refusée pour ${x}`);
      continue;
    }
    if (VALUED[x]) {
      const v = a[++i];
      const ok = typeof VALUED[x] === 'function' ? VALUED[x](v) : VALUED[x].test(v || '');
      if (!ok) errs.push(`valeur refusée pour ${x}`);
      continue;
    }
    errs.push(`argument refusé : ${x}`);
  }
  return errs;
}
