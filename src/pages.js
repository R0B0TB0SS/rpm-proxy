import { escapeHtml } from './util.js';

export function page(title, message, { actions = '', status = '' } = {}) {
  return `<!doctype html>
<html lang="fr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>${escapeHtml(title)}</title>
<style>
:root{color-scheme:light dark}
body{margin:0;min-height:100vh;display:grid;place-items:center;font-family:system-ui,-apple-system,"Segoe UI",sans-serif;background:#0f172a;color:#e2e8f0}
.card{max-width:460px;margin:24px;padding:32px;border-radius:14px;background:#1e293b;box-shadow:0 10px 40px #0006}
.logo{display:flex;align-items:center;gap:10px;font-weight:600;color:#94a3b8;margin-bottom:18px}
.logo svg{width:26px;height:26px}
h1{font-size:1.35rem;margin:0 0 10px}
p{line-height:1.5;color:#cbd5e1;white-space:pre-line}
.status{font-size:2.4rem;font-weight:700;color:#f59e0b;margin:0}
a.btn{display:inline-block;margin-top:14px;margin-right:8px;padding:9px 16px;border-radius:8px;background:#3b82f6;color:#fff;text-decoration:none}
a.btn.alt{background:#334155}
</style></head>
<body><div class="card">
<div class="logo"><svg viewBox="0 0 24 24" fill="none" stroke="#60a5fa" stroke-width="2"><path d="M12 2 4 5v6c0 5 3.4 9.4 8 11 4.6-1.6 8-6 8-11V5z"/><path d="m9 12 2 2 4-4"/></svg>RPM</div>
${status ? `<p class="status">${escapeHtml(status)}</p>` : ''}
<h1>${escapeHtml(title)}</h1>
<p>${escapeHtml(message)}</p>
${actions}
</div></body></html>`;
}

export const btn = (href, label, alt = false) => `<a class="btn${alt ? ' alt' : ''}" href="${escapeHtml(href)}">${escapeHtml(label)}</a>`;
