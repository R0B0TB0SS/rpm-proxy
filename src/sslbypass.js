// Exception au « Forcer SSL » pour les proxys en amont qui joignent RPM en HTTP (Cloudflare en mode
// « Flexible », CDN, tunnel local…). Leur requête HTTP serait renvoyée vers HTTPS, puis le proxy
// rappellerait RPM en HTTP : boucle de redirection. Les connexions venant de ces plages ne sont plus
// redirigées. On regarde l'adresse de la connexion TCP ($realip_remote_addr), jamais X-Forwarded-For :
// un en-tête se falsifie, pas l'adresse qui ouvre la connexion.
import net from 'node:net';

// Listes officielles relevées le 21/12/2026 :
//   https://www.cloudflare.com/ips-v4 et /ips-v6, https://api.fastly.com/public-ip-list
export const PRESETS = {
  cloudflare: {
    label: 'Cloudflare',
    ranges: [
      '173.245.48.0/20', '103.21.244.0/22', '103.22.200.0/22', '103.31.4.0/22', '141.101.64.0/18',
      '108.162.192.0/18', '190.93.240.0/20', '188.114.96.0/20', '197.234.240.0/22', '198.41.128.0/17',
      '162.158.0.0/15', '104.16.0.0/13', '104.24.0.0/14', '172.64.0.0/13', '131.0.72.0/22',
      '2400:cb00::/32', '2606:4700::/32', '2803:f800::/32', '2405:b500::/32', '2405:8100::/32',
      '2a06:98c0::/29', '2c0f:f248::/32',
    ],
  },
  fastly: {
    label: 'Fastly',
    ranges: [
      '23.235.32.0/20', '43.249.72.0/22', '90.98.0.0/17', '90.98.128.0/18', '103.244.50.0/24',
      '103.245.222.0/23', '103.245.224.0/24', '104.156.80.0/20', '140.248.64.0/18', '140.248.128.0/17',
      '146.75.0.0/17', '151.101.0.0/16', '157.52.64.0/18', '167.82.0.0/17', '167.82.128.0/20',
      '167.82.160.0/20', '167.82.224.0/20', '172.111.64.0/18', '185.31.16.0/22', '199.27.72.0/21',
      '199.232.0.0/16', '2a04:4e40::/32', '2a04:4e42::/31', '2a04:4e44::/32',
    ],
  },
  // Tunnel Cloudflare (cloudflared), Tailscale, proxy ou box sur le réseau local
  lan: {
    label: 'Réseau local',
    ranges: ['10.0.0.0/8', '127.0.0.0/8', '169.254.0.0/16', '172.16.0.0/12', '192.168.0.0/16', '100.64.0.0/10', '::1/128', 'fc00::/7', 'fe80::/10'],
  },
};

export const MAX_RANGES = 500;

export const defaults = () => ({ presets: [], ranges: [] });

// Adresse IP ou plage CIDR valide (pas de « all », pas d'espace : la valeur va telle quelle dans nginx)
export function validRange(r) {
  const [ip, prefix, extra] = String(r).split('/');
  const fam = net.isIP(ip);
  if (!fam || extra !== undefined) return false;
  if (prefix === undefined) return true;
  return /^\d{1,3}$/.test(prefix) && Number(prefix) <= (fam === 6 ? 128 : 32);
}

// Plage qui couvre tout Internet : autant désactiver « Forcer SSL »
const everything = (r) => /\/0$/.test(r);

// Valide l'entrée du panel ; lève une erreur lisible (le message est renvoyé tel quel à l'utilisateur)
export function parse(input, ValidationError = Error) {
  const b = input && typeof input === 'object' ? input : {};
  const presets = [...new Set((Array.isArray(b.presets) ? b.presets : []).map(String))];
  for (const p of presets) if (!Object.hasOwn(PRESETS, p)) throw new ValidationError(`Préréglage inconnu : ${p}`);
  const raw = Array.isArray(b.ranges) ? b.ranges : String(b.ranges ?? '').split(/[\s,;]+/);
  const ranges = [...new Set(raw.map((r) => String(r).trim()).filter(Boolean))];
  if (ranges.length > MAX_RANGES) throw new ValidationError(`Trop de plages (${MAX_RANGES} au maximum)`);
  for (const r of ranges) {
    if (!validRange(r)) throw new ValidationError(`Plage invalide : ${r} (adresse IP ou plage CIDR, ex. 203.0.113.0/24)`);
    if (everything(r)) throw new ValidationError(`La plage ${r} couvre tout Internet : désactivez plutôt « Forcer SSL » sur l'hôte`);
  }
  return { presets: Object.keys(PRESETS).filter((p) => presets.includes(p)), ranges };
}

// Toutes les plages exemptées (préréglages cochés + plages personnalisées), sans doublon
export function rangesOf(cfg) {
  const c = cfg || {};
  const out = [];
  for (const p of c.presets || []) if (PRESETS[p]) out.push(...PRESETS[p].ranges);
  for (const r of c.ranges || []) if (validRange(r) && !everything(r)) out.push(r);
  return [...new Set(out)];
}

// Préréglages pour l'interface (nom et plages, pour les afficher)
export const presetsInfo = () => Object.entries(PRESETS).map(([id, p]) => ({ id, label: p.label, ranges: p.ranges }));
