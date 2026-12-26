// Pages d'erreur de nginx au thème de RPM (fond sombre, dégradé orange → rose, icône de RPM).
// Elles remplacent les pages blanches « 403 Forbidden — nginx » pour les erreurs produites par nginx lui-même :
// refus (liste d'accès, pays, CrowdSec), hôte 404, limitation de débit, service injoignable…
// Les réponses d'erreur des services eux-mêmes ne sont pas touchées (proxy_intercept_errors reste désactivé),
// et les pages personnalisées (hôte, page globale, configuration avancée) gardent la priorité.
// Mécanisme : « error_page <code> @rpm_e<code> » ; une location nommée ne repasse pas par les blocages du serveur
// (contrairement à une redirection interne), et nginx conserve le code d'erreur d'origine.

const ICON = '<svg viewBox="0 0 512 512" aria-hidden="true"><defs><linearGradient id="g" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#ff4a2b"/><stop offset="1" stop-color="#ff416c"/></linearGradient></defs><rect width="512" height="512" rx="116" fill="url(#g)"/><path d="M108 256h84c60 0 50-88 116-88h84M192 256c60 0 50 88 116 88h84M344 116l52 52-52 52M344 292l52 52-52 52" fill="none" stroke="#fff" stroke-width="34" stroke-linecap="round" stroke-linejoin="round"/><circle cx="124" cy="256" r="36" fill="#fff"/></svg>';

// 400 et 414 n'y sont pas : nginx les renvoie souvent avant d'avoir lu l'adresse (« %00 », adresse trop longue), et une
// location nommée répond alors 500 au lieu du vrai code. Ces deux erreurs gardent la page de nginx.
// action : « home » (lien vers l'accueil du site) ou « retry » (recharger la page)
export const ERROR_PAGES = {
  401: { title: 'Authentification requise', text: 'Cette page est protégée. Identifiez-vous pour y accéder.', en: 'Authentication required', action: 'retry' },
  403: { title: 'Accès refusé', text: 'Vous n\'avez pas l\'autorisation d\'accéder à cette page.', en: 'Access denied', action: 'home' },
  404: { title: 'Page introuvable', text: 'La page demandée n\'existe pas ou a été déplacée.', en: 'Page not found', action: 'home' },
  405: { title: 'Méthode non autorisée', text: 'Cette action n\'est pas acceptée par cette adresse.', en: 'Method not allowed', action: 'home' },
  408: { title: 'Délai dépassé', text: 'Votre navigateur a mis trop de temps à envoyer la requête.', en: 'Request timeout', action: 'retry' },
  413: { title: 'Contenu trop volumineux', text: 'Le fichier ou les données envoyés dépassent la taille autorisée.', en: 'Payload too large', action: 'home' },
  429: { title: 'Trop de requêtes', text: 'Vous avez envoyé trop de requêtes en peu de temps. Patientez un instant, puis réessayez.', en: 'Too many requests', action: 'retry' },
  500: { title: 'Erreur interne', text: 'Le serveur a rencontré une erreur. Réessayez dans quelques instants.', en: 'Internal server error', action: 'retry' },
  501: { title: 'Non pris en charge', text: 'Cette fonction n\'est pas prise en charge par le serveur.', en: 'Not implemented', action: 'home' },
  502: { title: 'Service indisponible', text: 'Le service derrière ce site ne répond pas correctement. Réessayez dans quelques instants.', en: 'Bad gateway', action: 'retry' },
  503: { title: 'Service temporairement indisponible', text: 'Le site est momentanément indisponible. Réessayez dans quelques instants.', en: 'Service unavailable', action: 'retry' },
  504: { title: 'Délai de réponse dépassé', text: 'Le service derrière ce site met trop de temps à répondre. Réessayez dans quelques instants.', en: 'Gateway timeout', action: 'retry' },
};
export const RPM_ERROR_CODES = Object.keys(ERROR_PAGES).map(Number);

const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

// Page complète, sans ressource externe ni script (aucune variable nginx : rien de ce qu'envoie le visiteur n'y figure)
export function errorPageHtml(code) {
  const p = ERROR_PAGES[code];
  const action = p.action === 'retry' ? '<a class="btn" href="">Réessayer</a>' : '<a class="btn" href="/">Page d\'accueil</a>';
  return `<!doctype html><html lang="fr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex"><title>${code} · ${esc(p.title)}</title><style>
:root{color-scheme:dark;--bg:#0a0a0b;--card:#18181b;--bd:#2b2b2e;--fg:#f2f2f3;--mut:#9a9aa0;--a:#ff4b2b;--b:#ff416c;--blob:.15}
@media(prefers-color-scheme:light){:root{color-scheme:light;--bg:#f6f6f7;--card:#fff;--bd:#e6e6e9;--fg:#18181b;--mut:#6b6b73;--blob:.07}}
*{box-sizing:border-box}html,body{height:100%}body{margin:0;display:grid;place-items:center;padding:1.25rem;background:var(--bg);color:var(--fg);font:16px/1.55 Inter,system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;overflow:hidden}
.fx{position:fixed;border-radius:50%;filter:blur(120px);opacity:var(--blob);pointer-events:none}.fx.a{width:420px;height:420px;background:var(--a);top:-110px;left:-110px}.fx.b{width:360px;height:360px;background:var(--b);bottom:-100px;right:-80px}
.card{position:relative;max-width:460px;width:100%;background:var(--card);border:1px solid var(--bd);border-radius:20px;padding:2.25rem 2rem 1.75rem;text-align:center;box-shadow:0 18px 50px rgba(0,0,0,.25)}
.logo{width:48px;height:48px;margin:0 auto 1.25rem;filter:drop-shadow(0 6px 18px rgba(255,75,43,.3))}.logo svg{width:100%;height:100%}
.code{font-size:3.4rem;font-weight:700;line-height:1;letter-spacing:-.02em;margin:0;background:linear-gradient(to right,var(--a),var(--b));-webkit-background-clip:text;background-clip:text;color:transparent}
h1{font-size:1.3rem;font-weight:600;margin:.75rem 0 .5rem}p{margin:0;color:var(--mut)}.en{font-size:.85rem;margin-top:.35rem;opacity:.8}
.btn{display:inline-block;margin-top:1.5rem;padding:.6rem 1.25rem;border-radius:10px;background:linear-gradient(to right,var(--a),var(--b));color:#fff;text-decoration:none;font-weight:600;box-shadow:0 6px 18px rgba(255,75,43,.3)}.btn:hover{filter:brightness(1.08)}
.foot{margin-top:1.5rem;font-size:.75rem;color:var(--mut);opacity:.75}
</style></head><body><div class="fx a"></div><div class="fx b"></div><main class="card"><div class="logo">${ICON}</div><p class="code">${code}</p><h1>${esc(p.title)}</h1><p>${esc(p.text)}</p><p class="en">${esc(p.en)}</p>${action}<div class="foot">Protégé par RPM</div></main></body></html>`;
}

// Codes déjà pris en charge par un texte de configuration (error_page …) : ceux-là restent à l'utilisateur.
// Lecture volontairement large (blocs imbriqués compris) : au pire, la page de nginx reste affichée.
export function errorPageCodesIn(text) {
  const codes = new Set();
  const re = /(?:^|[\s;{}])error_page\s+([^;{}]*);/g;
  let m;
  while ((m = re.exec(String(text || '')))) {
    for (const t of m[1].trim().split(/\s+/)) if (/^\d{3}$/.test(t)) codes.add(Number(t));
  }
  return codes;
}
export const interceptsErrors = (text) => /(?:^|[\s;{}])(?:proxy|fastcgi|uwsgi|scgi|grpc)_intercept_errors\s+on\s*;/.test(String(text || ''));

// Directives error_page vers les pages de RPM, sauf pour les codes exclus
export function rpmErrorLines(exclude = new Set()) {
  return RPM_ERROR_CODES.filter((c) => !exclude.has(c)).map((c) => `error_page ${c} @rpm_e${c};`);
}

// Une location qui définit ses propres error_page n'hérite plus de celles du serveur : on y ajoute les pages
// de RPM pour les autres codes. Jamais si elle intercepte les erreurs du service (proxy_intercept_errors on) :
// les erreurs renvoyées par le service lui-même seraient sinon remplacées.
export function locationErrorLines(text) {
  const own = errorPageCodesIn(text);
  if (!own.size || interceptsErrors(text)) return [];
  return rpmErrorLines(own);
}
