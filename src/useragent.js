// Reconnaissance du navigateur, du système et du type d'appareil à partir du User-Agent.
// Volontairement simple et sans dépendance : couvre les navigateurs, applications et robots
// courants d'un serveur personnel. Résultats mis en cache par chaîne User-Agent.

const BOT = /bot\b|crawl|spider|slurp|bingpreview|facebookexternalhit|meta-externalagent|embedly|quora link preview|whatsapp|telegrambot|discordbot|slackbot|twitterbot|linkedinbot|pinterest|python-requests|scrapy|semrush|ahrefs|mj12|dotbot|petalbot|yandex(?!browser)|baiduspider|duckduck|qwant|applebot|censys|zgrab|masscan|nuclei|nikto|sqlmap|uptime|monitor|pingdom|statuscake|headlesschrome/i;

const BOT_NAMES = [
  [/googlebot|google-inspectiontool|googleother/i, 'Googlebot'], [/bingbot|bingpreview/i, 'Bingbot'], [/applebot/i, 'Applebot'],
  [/qwant/i, 'Qwantbot'], [/duckduck/i, 'DuckDuckBot'], [/yandex/i, 'YandexBot'], [/baiduspider/i, 'Baiduspider'], [/petalbot/i, 'PetalBot'],
  [/facebookexternalhit|meta-externalagent/i, 'Meta'], [/twitterbot/i, 'Twitter/X'], [/linkedinbot/i, 'LinkedIn'], [/discordbot/i, 'Discord'],
  [/telegrambot/i, 'Telegram'], [/whatsapp/i, 'WhatsApp'], [/slackbot/i, 'Slack'], [/semrush/i, 'Semrush'], [/ahrefs/i, 'Ahrefs'],
  [/uptime[- ]?kuma/i, 'Uptime Kuma'], [/censys/i, 'Censys'], [/headlesschrome/i, 'Chrome sans interface'],
];

// Applications et outils (avant les navigateurs : beaucoup imitent « Mozilla »)
const APPS = [
  [/homeassistant|home assistant/i, 'Home Assistant'], [/nextcloud|mirall/i, 'Nextcloud'], [/jellyfin|emby/i, 'Jellyfin'], [/plex/i, 'Plex'],
  [/immich/i, 'Immich'], [/bitwarden/i, 'Bitwarden'], [/vlc\//i, 'VLC'], [/kodi\//i, 'Kodi'], [/infuse/i, 'Infuse'], [/okhttp/i, 'Application Android (okhttp)'],
  [/cfnetwork|darwin\//i, 'Application Apple'], [/dalvik/i, 'Application Android'], [/curl\//i, 'curl'], [/wget\//i, 'Wget'], [/python/i, 'Python'],
  [/go-http-client/i, 'Go'], [/node-fetch|undici|axios|node\.js/i, 'Node.js'], [/java\//i, 'Java'], [/postmanruntime/i, 'Postman'], [/insomnia/i, 'Insomnia'],
  [/powershell/i, 'PowerShell'], [/grafana/i, 'Grafana'], [/prometheus/i, 'Prometheus'], [/docker/i, 'Docker'], [/git\//i, 'Git'],
];

const BROWSERS = [
  [/edg(e|a|ios)?\//i, 'Edge'], [/opr\/|opera/i, 'Opera'], [/samsungbrowser/i, 'Samsung Internet'], [/vivaldi/i, 'Vivaldi'], [/yabrowser/i, 'Yandex Browser'],
  [/brave/i, 'Brave'], [/duckduckgo\//i, 'DuckDuckGo'], [/firefox|fxios/i, 'Firefox'], [/chrome|crios|chromium/i, 'Chrome'],
  [/version\/[\d.]+.*safari|mobile\/\w+ safari|^mozilla\/5\.0 \((iphone|ipad|macintosh)[^)]*\) applewebkit\/[\d.]+ \(khtml, like gecko\)$/i, 'Safari'],
  [/msie|trident/i, 'Internet Explorer'],
];

const OSES = [
  [/windows nt 10/i, 'Windows 10/11'], [/windows nt 6\.[23]/i, 'Windows 8'], [/windows nt 6\.1/i, 'Windows 7'], [/windows/i, 'Windows'],
  [/ipad/i, 'iPadOS'], [/iphone|ipod|ios|cfnetwork/i, 'iOS'], [/mac os x|macintosh|darwin/i, 'macOS'], [/android/i, 'Android'],
  [/cros/i, 'ChromeOS'], [/freebsd/i, 'FreeBSD'], [/linux|x11|ubuntu|debian|fedora/i, 'Linux'],
];

const cache = new Map();

export function classify(ua) {
  ua = String(ua || '').slice(0, 400);
  const hit = cache.get(ua);
  if (hit) return hit;
  let browser = 'Inconnu';
  let os = 'Inconnu';
  let device = 'Inconnu';
  if (!ua || ua === '-') {
    browser = 'Sans User-Agent';
    device = 'Script ou application';
  } else if (BOT.test(ua)) {
    browser = BOT_NAMES.find(([re]) => re.test(ua))?.[1] || 'Autre robot';
    device = 'Robot';
  } else {
    const app = APPS.find(([re]) => re.test(ua));
    const br = BROWSERS.find(([re]) => re.test(ua));
    browser = app ? app[1] : br ? br[1] : /mozilla/i.test(ua) ? 'Autre navigateur' : 'Autre application';
    if (app && !br) device = /smart-?tv|appletv|android tv|tizen|roku/i.test(ua) ? 'Télévision' : 'Script ou application';
    else if (/smart-?tv|appletv|android tv|googletv|bravia|webos|tizen|roku|aftb|aftm|shield/i.test(ua)) device = 'Télévision';
    else if (/ipad|tablet|kindle|silk\/|(android(?!.*mobile))/i.test(ua)) device = 'Tablette';
    else if (/mobile|iphone|ipod|android.*mobile|windows phone/i.test(ua)) device = 'Téléphone';
    else if (/windows|macintosh|x11|cros|linux/i.test(ua)) device = 'Ordinateur';
    else if (app) device = 'Script ou application';
  }
  os = OSES.find(([re]) => re.test(ua))?.[1] || (device === 'Robot' ? '—' : 'Inconnu');
  const r = { browser, os, device };
  cache.set(ua, r);
  if (cache.size > 20000) cache.delete(cache.keys().next().value);
  return r;
}
