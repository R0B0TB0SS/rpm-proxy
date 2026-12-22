// Tests du sélecteur de date et d'heure (public/datepicker.js) : lecture et écriture de la valeur
// au format du champ datetime-local, bornes min / max, grille du mois. Sans navigateur.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';

const noop = () => {};
const win = { addEventListener: noop };
const ctx = vm.createContext({
  window: win,
  document: { readyState: 'loading', addEventListener: noop },
  setInterval: noop,
  Date,
  Event: class {},
});
vm.runInContext(fs.readFileSync(new URL('../public/datepicker.js', import.meta.url), 'utf8'), ctx);
const { parse, format, clamp, monthInfo } = win.rpmDatePicker;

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

check('lecture de la valeur du champ', () => {
  assert.deepEqual({ ...parse('2026-12-18T21:05') }, { y: 2026, m: 11, d: 18, h: 21, mi: 5 });
  assert.equal(parse(''), null);
  assert.equal(parse('18/12/2026'), null);
});
check('écriture au format du champ (zéros devant)', () => {
  assert.equal(format({ y: 2027, m: 0, d: 3, h: 7, mi: 0 }), '2027-01-03T07:00');
  assert.equal(format(parse('2026-02-28T23:55')), '2026-02-28T23:55');
});
check('date avant le minimum : ramenée au minimum', () => {
  const min = parse('2026-12-18T21:37');
  assert.equal(format(clamp(parse('2026-12-18T10:00'), min, null)), '2026-12-18T21:37');
  assert.equal(format(clamp(parse('2026-12-19T10:00'), min, null)), '2026-12-19T10:00');
});
check('date après le maximum : ramenée au maximum', () => {
  const max = parse('2027-03-18T12:00');
  assert.equal(format(clamp(parse('2027-04-01T09:00'), null, max)), '2027-03-18T12:00');
});
check('grille : décembre 2026 commence un mardi (1 case vide, lundi en premier), 31 jours', () => {
  const i = monthInfo(2026, 11, null, null);
  assert.equal(i.lead, 1);
  assert.equal(i.days, 31);
  assert.equal(monthInfo(2028, 1, null, null).days, 29, 'février bissextile');
  assert.equal(monthInfo(2027, 1, null, null).lead, 0, 'février 2027 commence un lundi');
});
check('navigation bloquée avant le mois du minimum et après celui du maximum', () => {
  const min = parse('2026-12-18T21:37');
  const max = parse('2027-03-18T12:00');
  assert.equal(monthInfo(2026, 11, min, max).prev, false);
  assert.equal(monthInfo(2027, 0, min, max).prev, true, 'janvier → décembre (changement d\'année)');
  assert.equal(monthInfo(2026, 11, min, max).next, true, 'décembre → janvier (changement d\'année)');
  assert.equal(monthInfo(2027, 2, min, max).next, false);
  assert.equal(monthInfo(2027, 2, min, null).next, true);
});

check('bouton « Retirer » masqué : le champ termine le groupe, coins droits arrondis', () => {
  const css = fs.readFileSync(new URL('../public/custom.css', import.meta.url), 'utf8');
  const carre = css.indexOf('.input-group > .rpm-date:not(:last-child) > .rpm-date-btn {');
  const rond = css.indexOf('.input-group > .rpm-date:has(+ :last-child[style*="display: none"]) > .rpm-date-btn { border-top-right-radius: 10px; border-bottom-right-radius: 10px; }');
  assert.ok(carre > 0 && rond > carre, 'règle présente, après celle des coins droits carrés');
  const html = fs.readFileSync(new URL('../public/index.html', import.meta.url), 'utf8');
  assert.equal((html.match(/x-model="modal\.data\._disableAt"[^>]*>\s*<button type="button" class="btn" x-show="modal\.data\._disableAt"[^>]*>Retirer<\/button>\s*<\/div>/g) || []).length, 3, 'bouton juste après le champ, en dernier');
});

check('libellé : jour de la semaine séparé (masqué sur téléphone), date et heure complètes', () => {
  const s = { y: 2027, m: 2, d: 1, h: 18, mi: 5 };
  for (const [loc, wd, reste] of [['fr-FR', /^lun\.? $/, '1 mars 2027 ·\u00a018:05'], ['en-GB', /^Mon,? $/, '1 March 2027 ·\u00a018:05']]) {
    const p = win.rpmDatePicker.labelParts(s, loc);
    assert.match(p.wd, wd, loc);
    assert.equal(p.text, reste, loc);
  }
});

check('fond des fenêtres : l animation ne force pas une opacité de 1', () => {
  const css = fs.readFileSync(new URL('../public/custom.css', import.meta.url), 'utf8');
  assert.match(css, /@keyframes rpm-fade-in \{ from \{ opacity: 0; \} \}/);
  assert.match(css, /\.modal-backdrop\.show \{ animation: rpm-fade-in [^;]* backwards; \}/);
});

console.log(`Résultat : ${ok} réussis, ${ko} échoués`);
process.exit(ko ? 1 : 0);
