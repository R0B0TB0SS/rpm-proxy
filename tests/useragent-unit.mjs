// Tests unitaires de la reconnaissance navigateur / système / appareil : node tests/useragent-unit.mjs
import { classify } from '../src/useragent.js';
const cases = [
 ['Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36', 'Chrome', 'Windows 10/11', 'Ordinateur'],
 ['Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0', 'Edge', 'Windows 10/11', 'Ordinateur'],
 ['Mozilla/5.0 (Macintosh; Intel Mac OS X 14_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15', 'Safari', 'macOS', 'Ordinateur'],
 ['Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1', 'Safari', 'iOS', 'Téléphone'],
 ['Mozilla/5.0 (Linux; Android 14; SM-S921B) AppleWebKit/537.36 (KHTML, like Gecko) SamsungBrowser/26.0 Chrome/122.0.0.0 Mobile Safari/537.36', 'Samsung Internet', 'Android', 'Téléphone'],
 ['Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0', 'Firefox', 'Linux', 'Ordinateur'],
 ['Mozilla/5.0 (iPad; CPU OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/131.0 Mobile/15E148 Safari/604.1', 'Chrome', 'iPadOS', 'Tablette'],
 ['Mozilla/5.0 (Linux; Android 13; SM-X710) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36', 'Chrome', 'Android', 'Tablette'],
 ['Home Assistant/2024.12.0 (io.robbie.HomeAssistant; build:2024.1067; iOS 18.1.0) Alamofire/5.8.0', 'Home Assistant', 'iOS', 'Script ou application'],
 ['Mozilla/5.0 (Android) Nextcloud-android/3.30.4', 'Nextcloud', 'Android', 'Script ou application'],
 ['Jellyfin-Media-Player/1.11.1', 'Jellyfin', 'Inconnu', 'Script ou application'],
 ['curl/8.11.0', 'curl', 'Inconnu', 'Script ou application'],
 ['okhttp/4.12.0', 'Application Android (okhttp)', 'Inconnu', 'Script ou application'],
 ['Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)', 'Googlebot', '—', 'Robot'],
 ['Mozilla/5.0 (compatible; Nuclei - Open-source project (github.com/projectdiscovery/nuclei))', 'Autre robot', '—', 'Robot'],
 ['-', 'Sans User-Agent', 'Inconnu', 'Script ou application'],
 ['Mozilla/5.0 (Linux; Android 12; BRAVIA 4K VH2) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/108.0 Safari/537.36', 'Chrome', 'Android', 'Télévision'],
 ['Mozilla/5.0 (X11; CrOS x86_64 14541.0.0) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36', 'Chrome', 'ChromeOS', 'Ordinateur'],
];
let bad = 0;
for (const [ua, b, o, d] of cases) { const r = classify(ua); const ok = r.browser === b && r.os === o && r.device === d; if (!ok) { bad++; console.log('✘', ua.slice(0, 70), '→', r, 'attendu', b, o, d); } }
console.log(`${cases.length - bad}/${cases.length} User-Agents correctement reconnus`);
process.exit(bad ? 1 : 0);
