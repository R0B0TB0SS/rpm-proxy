// Code TOTP pour les tests : node tests/totp-code.mjs <secret> [décalage en pas de 30 s]
import { codeAt, counterNow } from '../src/totp.js';
process.stdout.write(codeAt(process.argv[2].replace(/\s/g, ''), counterNow() + Number(process.argv[3] || 0)));
