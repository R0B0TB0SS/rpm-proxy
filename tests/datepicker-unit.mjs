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

console.log(`Résultat : ${ok} réussis, ${ko} échoués`);
process.exit(ko ? 1 : 0);
