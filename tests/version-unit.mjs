// Numéros de version : format accepté et ordre (petites mises à jour avec lettre, ex. 0.7.11b)
import assert from 'node:assert/strict';
import { cmpVersion, VERSION_RE } from '../deploy/updater.mjs';

const order = ['0.7.9', '0.7.10', '0.7.11', '0.7.11a', '0.7.11b', '0.7.11z', '0.7.12', '0.8.0', '1.0.0'];
for (let i = 0; i < order.length; i++) for (let j = 0; j < order.length; j++) {
  assert.equal(Math.sign(cmpVersion(order[i], order[j])), Math.sign(i - j), `${order[i]} / ${order[j]}`);
}
for (const v of ['0.7.11', '0.7.11b', '10.20.30z']) assert.ok(VERSION_RE.test(v), v);
for (const v of ['v0.7.11', '0.7.11bb', '0.7.11B', '0.7', '0.7.11-b', '0.7.11 b']) assert.ok(!VERSION_RE.test(v), v);
console.log('version-unit : OK');
