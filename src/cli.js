// Ligne de commande de gestion (scripts, infrastructure as code) : rpm-proxy host|stream|cert|link|export …
// Les commandes passent par l'API du service RPM en marche : nginx est régénéré, contrôlé et rechargé comme
// depuis le panel, et chaque action est inscrite au journal d'audit (« ligne de commande »).
//
// Authentification : sur la machine de RPM, clé dérivée de secret.key (aucun réglage) ; à distance ou avec un
// compte précis, jeton d'API (--token ou RPM_TOKEN) et adresse du panel (--url ou RPM_URL).
import fs from 'node:fs';
import path from 'node:path';
import { config } from './config.js';
import { cliKeyOf } from './util.js';

const KINDS = {
  proxy: { route: 'proxy-hosts', label: 'hôte proxy' },
  redirection: { route: 'redirection-hosts', label: 'hôte de redirection' },
  404: { route: 'dead-hosts', label: 'hôte 404' },
};
const KIND_ALIASES = { proxy: 'proxy', redirection: 'redirection', redirect: 'redirection', 404: '404', dead: '404' };

export const USAGE = `Gestion de RPM en ligne de commande (le service RPM doit être en marche) :

  rpm-proxy host list [--type proxy|redirection|404] [--json]
  rpm-proxy host show <id|domaine>
  rpm-proxy host enable|disable|toggle <id|domaine>
  rpm-proxy host expire <id|domaine> <date|+durée|off>
  rpm-proxy stream list [--json]
  rpm-proxy stream show|enable|disable|toggle <id|port>
  rpm-proxy stream expire <id|port> <date|+durée|off>
  rpm-proxy cert list [--json]
  rpm-proxy cert renew <id|domaine>
  rpm-proxy link list <hôte>
  rpm-proxy link create <hôte> --label <nom> [--hours 1|24|72|168|720 | --until <date|+durée>] [--max-uses <n>]
  rpm-proxy link revoke <hôte> <id du lien>
  rpm-proxy export [fichier.json]

Dates : « 2026-12-24 18:00 » (heure de ce serveur), ISO 8601, ou durée relative : +30m, +6h, +2d.
Options : --json (sortie JSON), --type (hôtes d'un seul type),
          --url <adresse du panel> et --token <jeton d'API> (ou RPM_URL et RPM_TOKEN) pour une autre instance.
Codes de retour : 0 succès, 1 erreur, 2 élément introuvable ou ambigu, 3 service RPM injoignable.`;

class CliError extends Error {
  constructor(message, code = 1) {
    super(message);
    this.code = code;
  }
}

// Options --nom valeur / --nom=valeur / --drapeau
export function parseArgs(argv) {
  const pos = [];
  const opt = {};
  const FLAGS = new Set(['json', 'help']);
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '-h') opt.help = true;
    else if (a.startsWith('--')) {
      const eq = a.indexOf('=');
      const name = a.slice(2, eq > 0 ? eq : undefined);
      if (eq > 0) opt[name] = a.slice(eq + 1);
      else if (FLAGS.has(name)) opt[name] = true;
      else {
        if (i + 1 >= argv.length) throw new CliError(`Valeur manquante pour --${name}`);
        opt[name] = argv[++i];
      }
    } else pos.push(a);
  }
  return { pos, opt };
}

// Date absolue (heure locale du serveur ou ISO 8601) ou relative (+30m, +6h, +2d, +1w)
export function parseWhen(s, now = Date.now()) {
  const v = String(s || '').trim();
  const rel = /^\+(\d{1,5})\s*(m|min|h|d|j|w)$/i.exec(v);
  if (rel) {
    const unit = { m: 60e3, min: 60e3, h: 3600e3, d: 86400e3, j: 86400e3, w: 7 * 86400e3 }[rel[2].toLowerCase()];
    return new Date(now + Number(rel[1]) * unit).toISOString();
  }
  // « 2026-12-24 18:00 » et « 2026-12-24T18:00 » : heure locale ; un fuseau (Z, +01:00) est respecté
  const m = /^(\d{4})-(\d{2})-(\d{2})(?:[ T](\d{2}):(\d{2})(?::(\d{2}))?)?$/.exec(v);
  if (m) {
    const d = new Date(Number(m[1]), Number(m[2]) - 1, Number(m[3]), Number(m[4] || 0), Number(m[5] || 0), Number(m[6] || 0));
    if (d.getMonth() !== Number(m[2]) - 1 || d.getDate() !== Number(m[3])) throw new CliError(`Date invalide : ${v}`);
    return d.toISOString();
  }
  const t = Date.parse(v);
  if (!/^\d{4}-\d{2}-\d{2}T/.test(v) || !Number.isFinite(t)) throw new CliError(`Date invalide : ${v} (ex. « 2026-12-24 18:00 », +6h, +2d)`);
  return new Date(t).toISOString();
}

const fmtDate = (iso) => (iso ? new Date(iso).toLocaleString('fr-FR', { dateStyle: 'short', timeStyle: 'short' }) : '');

// Tableau en colonnes alignées
export function table(rows, head) {
  const all = [head, ...rows].map((r) => r.map((c) => String(c ?? '')));
  const w = head.map((_, i) => Math.max(...all.map((r) => r[i].length)));
  return all.map((r) => r.map((c, i) => (i === r.length - 1 ? c : c.padEnd(w[i]))).join('  ').trimEnd()).join('\n');
}

// Adresse du panel vue depuis cette machine
function localUrl() {
  const h = config.adminHost;
  const host = !h || h === '0.0.0.0' || h === '::' ? '127.0.0.1' : h.includes(':') ? `[${h}]` : h;
  return `http://${host}:${config.adminPort}`;
}

export function client(opt, env = process.env) {
  const base = String(opt.url || env.RPM_URL || localUrl()).replace(/\/+$/, '');
  const token = opt.token || env.RPM_TOKEN || '';
  const headers = { accept: 'application/json' };
  if (token) headers.authorization = `Bearer ${token}`;
  else {
    let secret;
    try {
      secret = fs.readFileSync(path.join(config.dataDir, 'secret.key'), 'utf8').trim();
    } catch (e) {
      throw new CliError(`Clé de l'instance illisible (${path.join(config.dataDir, 'secret.key')}) : lancez la commande en root sur la machine de RPM, ou donnez un jeton d'API (--token ou RPM_TOKEN).\n${e.code || e.message}`);
    }
    headers['x-rpm-cli'] = cliKeyOf(secret);
  }
  return async (method, url, body) => {
    let res;
    try {
      res = await fetch(base + url, { method, headers: body === undefined ? headers : { ...headers, 'content-type': 'application/json' }, body: body === undefined ? undefined : JSON.stringify(body) });
    } catch (e) {
      throw new CliError(`Service RPM injoignable sur ${base} (${e.cause?.code || e.message}). Est-il démarré ? (systemctl status rpm-proxy)`, 3);
    }
    const text = await res.text();
    let data = null;
    try {
      data = text ? JSON.parse(text) : null;
    } catch { /* réponse non JSON */ }
    if (!res.ok) throw new CliError(data?.error || `Erreur HTTP ${res.status}`, res.status === 404 ? 2 : 1);
    return data;
  };
}

// Recherche d'un hôte par identifiant ou nom de domaine, dans un type ou tous
async function findHost(api, ref, type) {
  if (!ref) throw new CliError('Indiquez l\'hôte : identifiant ou nom de domaine');
  const kinds = type ? [type] : Object.keys(KINDS);
  const found = [];
  for (const k of kinds) {
    const list = await api('GET', `/api/${KINDS[k].route}`);
    for (const h of list) {
      if (String(h.id) === String(ref) || (h.domains || []).includes(String(ref).toLowerCase())) found.push({ kind: k, host: h });
    }
  }
  if (!found.length) throw new CliError(`Hôte introuvable : ${ref}`, 2);
  if (found.length > 1) throw new CliError(`Plusieurs hôtes correspondent à « ${ref} » : ${found.map((f) => `${KINDS[f.kind].label} #${f.host.id}`).join(', ')}. Précisez --type ou l'identifiant.`, 2);
  return found[0];
}
async function findStream(api, ref) {
  if (!ref) throw new CliError('Indiquez le stream : identifiant ou port entrant');
  const list = await api('GET', '/api/streams');
  const byId = list.find((s) => String(s.id) === String(ref));
  const byPort = list.filter((s) => String(s.incomingPort) === String(ref));
  // Un nombre peut être un identifiant ou un port : l'identifiant l'emporte s'il n'y a pas d'ambiguïté
  if (byId && byPort.length && byPort[0] !== byId) throw new CliError(`« ${ref} » est à la fois l'identifiant d'un stream et le port d'un autre : précisez #${ref} (identifiant) ou :${ref} (port)`, 2);
  const s = byId || byPort[0] || (String(ref).startsWith('#') && list.find((x) => `#${x.id}` === ref)) || (String(ref).startsWith(':') && list.find((x) => `:${x.incomingPort}` === ref));
  if (!s) throw new CliError(`Stream introuvable : ${ref}`, 2);
  return s;
}
async function findCert(api, ref) {
  const list = await api('GET', '/api/certificates');
  const found = list.filter((c) => String(c.id) === String(ref) || (c.domains || []).includes(String(ref || '').toLowerCase()));
  if (!found.length) throw new CliError(`Certificat introuvable : ${ref}`, 2);
  if (found.length > 1) throw new CliError(`Plusieurs certificats couvrent « ${ref} » : ${found.map((c) => `#${c.id}`).join(', ')}. Donnez l'identifiant.`, 2);
  return found[0];
}

const LINK_STATES = { active: 'actif', used: 'appareils atteints', expired: 'expiré', revoked: 'révoqué' };
const state = (x) => (x.enabled ? 'actif' : x.autoDisabledAt ? 'désactivé (expiration)' : 'désactivé');
const destination = (k, h) => (k === 'proxy' ? `${h.forwardScheme}://${h.forwardHost}:${h.forwardPort}` : k === 'redirection' ? `${h.forwardCode} → ${h.forwardDomain}` : '404');
const streamDest = (s) => (s.sni?.enabled ? `SNI : ${s.sni.routes.length} route${s.sni.routes.length > 1 ? 's' : ''}, ${s.sni.rejectOthers ? 'autres refusés' : `défaut ${s.forwardHost}:${s.forwardPort}`}` : `${s.forwardHost}:${s.forwardPort}`);

// Activation idempotente : rien n'est fait si l'élément est déjà dans l'état voulu
async function setEnabled(api, route, item, want, name, out) {
  if (want !== null && !!item.enabled === want) {
    out(`${name} : déjà ${want ? 'actif' : 'désactivé'}`);
    return;
  }
  const r = await api('POST', `/api/${route}/${item.id}/toggle`);
  out(`${name} : ${r.enabled ? 'activé' : 'désactivé'}`);
}
async function schedule(api, route, item, when, name, out) {
  if (!when) throw new CliError('Indiquez la date de désactivation (ex. « 2026-12-24 18:00 », +6h) ou « off »');
  const off = ['off', 'aucune', 'none'].includes(String(when).toLowerCase());
  const r = await api('POST', `/api/${route}/${item.id}/schedule`, { disableAt: off ? null : parseWhen(when) });
  out(r.disableAt ? `${name} : désactivation programmée le ${fmtDate(r.disableAt)}` : `${name} : aucune désactivation programmée`);
}

export async function run(argv, { out = console.log, env = process.env } = {}) {
  const { pos, opt } = parseArgs(argv);
  const [group, action, ...rest] = pos;
  if (opt.help || !group) {
    out(USAGE);
    return 0;
  }
  const api = client(opt, env);
  const json = (x) => out(JSON.stringify(x, null, 2));
  const type = opt.type ? KIND_ALIASES[String(opt.type).toLowerCase()] : null;
  if (opt.type && !type) throw new CliError('Type d\'hôte inconnu (proxy, redirection ou 404)');

  if (group === 'host') {
    if (!action || action === 'list') {
      const rows = [];
      for (const k of type ? [type] : Object.keys(KINDS)) for (const h of await api('GET', `/api/${KINDS[k].route}`)) rows.push({ kind: k, host: h });
      if (opt.json) return json(rows.map((r) => ({ type: r.kind, ...r.host }))), 0;
      out(rows.length ? table(rows.map(({ kind, host: h }) => [h.id, kind, state(h), (h.domains || []).join(', '), destination(kind, h), fmtDate(h.disableAt), (h.tags || []).join(', ')]), ['ID', 'TYPE', 'ÉTAT', 'DOMAINES', 'DESTINATION', 'EXPIRE', 'TAGS']) : 'Aucun hôte.');
      return 0;
    }
    const { kind, host } = await findHost(api, rest[0], type);
    const route = KINDS[kind].route;
    const name = `${KINDS[kind].label} #${host.id} (${host.domains.join(', ')})`;
    if (action === 'show') return json(await api('GET', `/api/${route}/${host.id}`)), 0;
    if (action === 'enable' || action === 'disable' || action === 'toggle') return await setEnabled(api, route, host, action === 'toggle' ? null : action === 'enable', name, out), 0;
    if (action === 'expire') return await schedule(api, route, host, rest[1], name, out), 0;
    throw new CliError(`Action inconnue : host ${action}\n\n${USAGE}`);
  }

  if (group === 'stream') {
    if (!action || action === 'list') {
      const list = await api('GET', '/api/streams');
      if (opt.json) return json(list), 0;
      out(list.length ? table(list.map((s) => [s.id, s.incomingPort, [s.tcp && 'TCP', s.udp && 'UDP'].filter(Boolean).join('+'), state(s), streamDest(s), fmtDate(s.disableAt)]), ['ID', 'PORT', 'PROTOCOLE', 'ÉTAT', 'DESTINATION', 'EXPIRE']) : 'Aucun stream.');
      return 0;
    }
    const s = await findStream(api, rest[0]);
    const name = `stream #${s.id} (port ${s.incomingPort})`;
    if (action === 'show') return json(await api('GET', `/api/streams/${s.id}`)), 0;
    if (action === 'enable' || action === 'disable' || action === 'toggle') return await setEnabled(api, 'streams', s, action === 'toggle' ? null : action === 'enable', name, out), 0;
    if (action === 'expire') return await schedule(api, 'streams', s, rest[1], name, out), 0;
    throw new CliError(`Action inconnue : stream ${action}\n\n${USAGE}`);
  }

  if (group === 'cert') {
    if (!action || action === 'list') {
      const list = await api('GET', '/api/certificates');
      if (opt.json) return json(list), 0;
      out(list.length ? table(list.map((c) => [c.id, c.provider === 'letsencrypt' ? "Let's Encrypt" : 'importé', c.status || '', fmtDate(c.expiresAt), (c.domains || []).join(', ')]), ['ID', 'FOURNISSEUR', 'ÉTAT', 'EXPIRE', 'DOMAINES']) : 'Aucun certificat.');
      return 0;
    }
    if (action === 'renew') {
      const c = await findCert(api, rest[0]);
      await api('POST', `/api/certificates/${c.id}/renew`);
      out(`Renouvellement demandé pour le certificat #${c.id} (${c.domains.join(', ')}). Suivi : rpm-proxy cert list`);
      return 0;
    }
    throw new CliError(`Action inconnue : cert ${action}\n\n${USAGE}`);
  }

  if (group === 'link') {
    const { host } = await findHost(api, rest[0], 'proxy');
    if (!action || action === 'list') {
      const r = await api('GET', `/api/proxy-hosts/${host.id}/links`);
      if (opt.json) return json(r.links), 0;
      out(r.links.length ? table(r.links.map((l) => [l.id, l.label, LINK_STATES[l.state] || l.state, fmtDate(l.expiresAt), l.maxUses ? `${l.uses}/${l.maxUses}` : `${l.uses}`, l.url || '']), ['ID', 'POUR', 'ÉTAT', 'EXPIRE', 'APPAREILS', 'LIEN']) : 'Aucun lien d\'accès.');
      return 0;
    }
    if (action === 'create') {
      if (!opt.label) throw new CliError('Indiquez pour qui est ce lien : --label « Prestataire »');
      const body = { label: opt.label, maxUses: Number(opt['max-uses'] || 0) };
      if (opt.until) body.expiresAt = parseWhen(opt.until);
      else body.hours = Number(opt.hours || 24);
      const l = await api('POST', `/api/proxy-hosts/${host.id}/links`, body);
      if (opt.json) return json(l), 0;
      out(`Lien créé pour « ${l.label} », valable jusqu'au ${fmtDate(l.expiresAt)} :\n${l.url}`);
      return 0;
    }
    if (action === 'revoke') {
      if (!rest[1]) throw new CliError('Indiquez l\'identifiant du lien (rpm-proxy link list <hôte>)');
      await api('DELETE', `/api/proxy-hosts/${host.id}/links/${Number(rest[1])}`);
      out(`Lien #${Number(rest[1])} révoqué.`);
      return 0;
    }
    throw new CliError(`Action inconnue : link ${action}\n\n${USAGE}`);
  }

  if (group === 'export') {
    const data = await api('GET', '/api/export');
    const text = JSON.stringify(data, null, 2) + '\n';
    if (pos[1]) {
      fs.writeFileSync(pos[1], text, { mode: 0o600 });
      out(`Configuration exportée dans ${pos[1]} (hôtes proxy : ${data.proxyHosts.length}, redirections : ${data.redirectionHosts.length}, hôtes 404 : ${data.deadHosts.length}, streams : ${data.streams.length}).`);
    } else process.stdout.write(text);
    return 0;
  }
  throw new CliError(`Commande inconnue : ${group}\n\n${USAGE}`);
}

// Point d'entrée (src/index.js)
export async function main(argv) {
  try {
    return await run(argv);
  } catch (e) {
    console.error(`rpm-proxy : ${e.message}`);
    return e instanceof CliError ? e.code : 1;
  }
}

// Lancé directement : node src/cli.js host list…
if (process.argv[1] && path.resolve(process.argv[1]) === path.resolve(new URL(import.meta.url).pathname)) {
  process.exitCode = await main(process.argv.slice(2));
}
