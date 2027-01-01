// Traduction anglaise (public/i18n.js + public/i18n-en.js) : fichier généré à jour, et textes de la page
// « Mise à jour » entièrement traduits, y compris ceux qui contiennent une version ou une durée.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';

const read = (f) => fs.readFileSync(new URL(`../${f}`, import.meta.url), 'utf8');
const window = {};
const ctx = vm.createContext({
  window,
  localStorage: { getItem: () => 'en', setItem() {} },
  navigator: { language: 'en' },
  location: { reload() {} },
  document: { documentElement: {}, addEventListener() {}, title: '', readyState: 'loading' },
  MutationObserver: class { observe() {} },
  NodeFilter: { SHOW_TEXT: 4, SHOW_ELEMENT: 1 },
  console,
});
vm.runInContext(read('public/i18n-en.js'), ctx);
try {
  vm.runInContext(read('public/i18n.js'), ctx);
} catch (e) {
  // Le reste du script a besoin d'une vraie page : seule la fonction de traduction compte ici
  if (typeof window.rpmT !== 'function') throw e;
}

let ok = 0;
let ko = 0;
const check = (name, fn) => {
  try {
    fn();
    ok++;
    console.log(`✔ ${name}`);
  } catch (e) {
    ko++;
    console.log(`✘ ${name}\n   ${e.message}`);
  }
};
check('public/i18n-en.js correspond à tools/i18n/en.json', () => {
  assert.equal(JSON.stringify(window.RPM_EN), JSON.stringify(JSON.parse(read('tools/i18n/en.json'))));
});
const cases = {
  '30 / 30 lignes': '30 / 30 lines',
  '3 / 41 lignes correspondantes': '3 / 41 matching lines',
  'Hôte proxy #3 — demo.lan · accès': 'Proxy host #3 — demo.lan · access',
  'Hôte 404 #7 (supprimé) · erreurs': '404 host #7 (deleted) · errors',
  'Site par défaut · accès': 'Default site · access',
  "Aujourd'hui": 'Today',
  jeton: 'token',
  'publiée le 28/12/2026': 'published on 28/12/2026',
  'Télécharger 1.0.1': 'Download 1.0.1',
  'Installer 1.0.1a': 'Install 1.0.1a',
  '8.0 Mo · signature vérifiée avant l\'installation': '8.0 MB · signature verified before installation',
  ' · signature vérifiée avant l\'installation': ' · signature verified before installation',
  'Nouvelle version publiée · vérifié à l\'instant': 'New version published · checked just now',
  'Nouvelle version publiée · vérifié il y a 5 min': 'New version published · checked 5 min ago',
  'À jour · dernière publiée 1.0.1 · vérifié il y a 2 h 05': 'Up to date · latest published 1.0.1 · checked 2 h 05 ago',
  'Étiquette de release inattendue : v1.2': 'Unexpected release tag: v1.2',
  'GitHub a répondu 500': 'GitHub responded 500',
  'GitHub a répondu 500 au téléchargement': 'GitHub responded 500 to the download',
  'Le dépôt a répondu 502': 'The repository responded 502',
  'La release 1.0.1 ne contient pas rpm-proxy-1.0.1.tar.gz': 'Release 1.0.1 does not contain rpm-proxy-1.0.1.tar.gz',
  'Enregistré, mais : Archive trop volumineuse': 'Saved, but: Archive too large',
};
for (const [fr, en] of Object.entries(cases)) check(fr, () => assert.equal(window.rpmT(fr), en));
check('messages d\'erreur fixes de src/ghupdate.js tous traduits', () => {
  const src = read('src/ghupdate.js').replace(/^\s*\/\/.*$/gm, ''); // sans les commentaires
  const texts = [...src.matchAll(/'((?:[^'\\\n]|\\.)*)'/g)].map((m) => m[1].replace(/\\'/g, "'")).filter((x) => /^[A-ZÀ-Ý][a-zà-ÿA-Z]+ .*[a-zà-ÿ]/.test(x));
  assert.ok(texts.length > 15, `${texts.length} textes trouvés`);
  const missing = texts.filter((x) => window.rpmT(x) === x);
  assert.deepEqual(missing, []);
});
console.log(`Résultat : ${ok} réussis, ${ko} échoués`);
process.exitCode = ko ? 1 : 0;
