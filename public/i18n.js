// Langue du panel : français (langue d'origine) ou anglais.
// Le panel est écrit en français ; en anglais, chaque texte affiché (y compris ceux qu'Alpine met à jour)
// est remplacé par sa traduction (public/i18n-en.js) : textes exacts, puis modèles avec parties variables
// (« {0} enregistré » → « {0} saved »), les parties variables étant elles-mêmes traduites si possible.
(() => {
  const KEY = 'rpm-lang';
  let lang = null;
  try {
    lang = localStorage.getItem(KEY);
  } catch { /* stockage indisponible */ }
  if (lang !== 'fr' && lang !== 'en') lang = /^fr\b/i.test(navigator.language || 'fr') ? 'fr' : 'en';
  window.RPM_LANG = lang;
  window.RPM_LOCALE = lang === 'en' ? 'en-GB' : 'fr-FR';
  document.documentElement.lang = lang;
  window.rpmSetLang = (l) => {
    try {
      localStorage.setItem(KEY, l);
    } catch { /* stockage indisponible */ }
    location.reload();
  };
  window.rpmT = (s) => s;
  if (lang === 'fr' || !window.RPM_EN) return;

  const dict = new Map(Object.entries(window.RPM_EN.dict));
  const esc = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const patterns = window.RPM_EN.patterns.map(([fr, en]) => {
    const order = [...fr.matchAll(/\{(\d+)\}/g)].map((m) => Number(m[1]));
    return { re: new RegExp(`^${fr.split(/\{\d+\}/).map(esc).join('(.+?)')}$`, 's'), order, en };
  });
  const norm = (s) => s.replace(/\s+/g, ' ').trim();
  function core(text, depth = 0) {
    const t = norm(text);
    if (!t) return null;
    const hit = dict.get(t);
    if (hit !== undefined) return hit;
    if (depth > 2 || !/[A-Za-zÀ-ÿ]/.test(t)) return null;
    for (const p of patterns) {
      const m = p.re.exec(t);
      if (!m) continue;
      const parts = {};
      p.order.forEach((n, i) => {
        parts[n] = m[i + 1];
      });
      return p.en.replace(/\{(\d+)\}/g, (_, n) => {
        const v = parts[n] ?? '';
        return core(v, depth + 1) ?? v;
      });
    }
    return null;
  }
  // Garde les espaces de début et de fin (texte coupé par une balise <b>, <code>…)
  function tr(text) {
    if (!text || !/[A-Za-zÀ-ÿ]/.test(text)) return null;
    const out = core(text);
    if (out === null) return null;
    const lead = /^\s*/.exec(text)[0];
    const trail = /\s*$/.exec(text)[0];
    return lead + out + trail;
  }
  window.rpmT = (s) => tr(String(s)) ?? s;

  const SKIP = new Set(['SCRIPT', 'STYLE', 'TEXTAREA', 'CODE', 'svg']);
  const ATTRS = ['placeholder', 'title', 'aria-label', 'alt'];
  const skipped = (el) => !el || SKIP.has(el.nodeName) || el.closest?.('.no-i18n, code, textarea, [contenteditable]');
  function doText(node) {
    if (skipped(node.parentElement)) return;
    const t = tr(node.nodeValue);
    if (t !== null && t !== node.nodeValue) node.nodeValue = t;
  }
  function doAttrs(el) {
    if (el.nodeType !== 1 || skipped(el)) return;
    for (const a of ATTRS) {
      const v = el.getAttribute(a);
      if (!v) continue;
      const t = tr(v);
      if (t !== null && t !== v) el.setAttribute(a, t);
    }
  }
  function walk(root) {
    if (root.nodeType === 3) return doText(root);
    if (root.nodeType !== 1) return;
    doAttrs(root);
    const w = document.createTreeWalker(root, NodeFilter.SHOW_TEXT | NodeFilter.SHOW_ELEMENT);
    for (let n = w.nextNode(); n; n = w.nextNode()) (n.nodeType === 3 ? doText(n) : doAttrs(n));
  }
  const obs = new MutationObserver((list) => {
    for (const m of list) {
      if (m.type === 'characterData') doText(m.target);
      else if (m.type === 'attributes') doAttrs(m.target);
      else m.addedNodes.forEach(walk);
    }
  });
  const start = () => {
    walk(document.documentElement);
    obs.observe(document.documentElement, { subtree: true, childList: true, characterData: true, attributes: true, attributeFilter: ATTRS });
  };
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', start);
  else start();
})();
