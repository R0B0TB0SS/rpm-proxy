// Suggestions des champs texte (public/suggest.js) : choix des valeurs proposées, sans navigateur.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';

const noop = () => {};
const win = { addEventListener: noop };
vm.runInContext(fs.readFileSync(new URL('../public/suggest.js', import.meta.url), 'utf8'), vm.createContext({
  window: win,
  document: { readyState: 'loading', addEventListener: noop },
  setInterval: noop,
}));
// Tableaux d'un autre contexte (vm) : recopiés pour la comparaison
const candidates = (...a) => [...win.rpmSuggest.candidates(...a)];

let ok = 0;
let ko = 0;
const check = (name, fn) => {
  try {
    fn();
    ok++;
    console.log(`✔ ${name}`);
  } catch (e) {
    ko++;
    console.log(`✘ ${name}\n  ${e.message}`);
  }
};
const TAGS = ['maison', 'média', 'test', 'Domotique', 'maison'];

check('champ vide : toutes les valeurs, sans doublon', () => {
  assert.deepEqual(candidates(TAGS, ''), ['maison', 'média', 'test', 'Domotique']);
});
check('filtre sans accents ni majuscules, valeurs qui commencent par le texte en premier', () => {
  assert.deepEqual(candidates(TAGS, 'MED'), ['média']);
  assert.deepEqual(candidates(TAGS, 'o'), ['maison', 'Domotique']);
  assert.deepEqual(candidates(['autodomo', 'domotique'], 'dom'), ['domotique', 'autodomo']);
});
check('valeur exacte déjà saisie non reproposée', () => {
  assert.deepEqual(candidates(TAGS, 'test'), []);
});
check('mode multiple : valeurs déjà saisies exclues', () => {
  assert.deepEqual(candidates(TAGS, '', ['maison', 'media']), ['test', 'Domotique']);
});
check('50 suggestions au plus', () => {
  assert.equal(candidates(Array.from({ length: 80 }, (_, i) => `tag${i}`), '').length, 50);
});

console.log(`Résultat : ${ok} réussis, ${ko} échoués`);
process.exit(ko ? 1 : 0);
