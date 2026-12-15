// Éditeur avec coloration syntaxique (nginx, ini) pour les <textarea data-lang="…">.
// Technique du calque : le texte coloré est dessiné sous un textarea au texte transparent,
// ce qui garde le comportement natif (sélection, copier-coller, x-model d'Alpine).
(() => {
  const esc = (s) => s.replace(/[&<>]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;' }[c]));
  const span = (cls, text) => `<span class="tok-${cls}">${esc(text)}</span>`;

  // Directives nginx courantes : colorées comme mots-clés de bloc
  const BLOCKS = new Set(['location', 'if', 'map', 'geo', 'upstream', 'server', 'limit_except', 'types', 'split_clients']);

  function highlightNginx(src) {
    let out = '';
    let i = 0;
    let expectDirective = true;
    const n = src.length;
    while (i < n) {
      const c = src[i];
      if (c === '#') {
        const end = src.indexOf('\n', i);
        const stop = end === -1 ? n : end;
        out += span('comment', src.slice(i, stop));
        i = stop;
        continue;
      }
      if (c === '"' || c === "'") {
        let j = i + 1;
        while (j < n && src[j] !== c) j += src[j] === '\\' ? 2 : 1;
        j = Math.min(j + 1, n);
        out += `<span class="tok-string">${highlightVars(src.slice(i, j))}</span>`;
        i = j;
        expectDirective = false;
        continue;
      }
      if (c === ';') { out += span('punct', c); i++; expectDirective = true; continue; }
      if (c === '{' || c === '}') { out += span('brace', c); i++; expectDirective = true; continue; }
      if (/\s/.test(c)) {
        let j = i;
        while (j < n && /\s/.test(src[j])) j++;
        out += esc(src.slice(i, j));
        i = j;
        continue;
      }
      // mot
      let j = i;
      while (j < n && !/[\s;{}#"']/.test(src[j])) j++;
      const word = src.slice(i, j);
      if (expectDirective) {
        out += span(BLOCKS.has(word) ? 'block' : 'directive', word);
        expectDirective = false;
      } else if (/^\$/.test(word)) {
        out += span('variable', word);
      } else if (/^(on|off|always|any|all|default|default_server|ssl|http2|udp|break|last|permanent|redirect)$/.test(word)) {
        out += span('keyword', word);
      } else if (/^[~^*=]+$/.test(word)) {
        out += span('operator', word);
      } else if (/^-?\d+(\.\d+)?([kKmMgGsShHdDwWyY]|ms)?$/.test(word)) {
        out += span('number', word);
      } else if (/^(https?|wss?):\/\//.test(word) || /^\//.test(word)) {
        out += `<span class="tok-path">${highlightVars(word)}</span>`;
      } else if (/^\d{1,3}(\.\d{1,3}){3}(\/\d+)?(:\d+)?$/.test(word) || /^\[?[0-9a-f:]+\]?(\/\d+)?$/i.test(word) && word.includes(':')) {
        out += span('number', word);
      } else {
        out += highlightVars(word);
      }
      i = j;
    }
    return out;
  }

  function highlightVars(text) {
    return text.split(/(\$\w+|\$\{\w+\})/).map((p, k) => (k % 2 ? span('variable', p) : esc(p))).join('');
  }

  function highlightIni(src) {
    return src.split('\n').map((line) => {
      if (/^\s*[#;]/.test(line)) return span('comment', line);
      if (/^\s*\[.*\]\s*$/.test(line)) return span('block', line);
      const m = /^(\s*)([^=\s][^=]*?)(\s*=\s*)(.*)$/.exec(line);
      if (m) return esc(m[1]) + span('directive', m[2]) + span('punct', m[3]) + span('string', m[4]);
      return esc(line);
    }).join('\n');
  }

  const LANGS = { nginx: highlightNginx, ini: highlightIni };
  const editors = new Set();

  function sync(ta) {
    const st = ta._rpmEditor;
    if (!st) return;
    const value = ta.value;
    if (value !== st.last) {
      st.last = value;
      // espace final : garde la hauteur correcte si le texte finit par un retour à la ligne
      st.code.innerHTML = (LANGS[ta.dataset.lang] || esc)(value) + '\n ';
    }
    st.pre.scrollTop = ta.scrollTop;
    st.pre.scrollLeft = ta.scrollLeft;
  }

  function enhance(ta) {
    if (ta._rpmEditor || !LANGS[ta.dataset.lang]) return;
    const wrap = document.createElement('div');
    wrap.className = 'code-editor';
    const pre = document.createElement('pre');
    pre.className = 'code-editor-layer';
    pre.setAttribute('aria-hidden', 'true');
    const code = document.createElement('code');
    pre.appendChild(code);
    ta.parentNode.insertBefore(wrap, ta);
    wrap.appendChild(pre);
    wrap.appendChild(ta);
    ta.classList.add('code-editor-input');
    ta._rpmEditor = { wrap, pre, code, last: null };
    editors.add(ta);
    ta.addEventListener('input', () => sync(ta));
    ta.addEventListener('scroll', () => sync(ta));
    // Tabulation : insère 4 espaces au lieu de quitter le champ
    ta.addEventListener('keydown', (e) => {
      if (e.key !== 'Tab' || e.shiftKey || e.ctrlKey || e.altKey) return;
      e.preventDefault();
      const { selectionStart: a, selectionEnd: b } = ta;
      ta.setRangeText('    ', a, b, 'end');
      ta.dispatchEvent(new Event('input', { bubbles: true }));
    });
    new ResizeObserver(() => sync(ta)).observe(ta);
    sync(ta);
  }

  // Alpine remplit les champs sans évènement « input » (x-model) : resynchronisation légère
  setInterval(() => {
    for (const ta of editors) {
      if (!ta.isConnected) { editors.delete(ta); continue; }
      sync(ta);
    }
  }, 250);

  const scan = (root) => {
    if (root.nodeType !== 1) return;
    if (root.matches?.('textarea[data-lang]')) enhance(root);
    root.querySelectorAll?.('textarea[data-lang]').forEach(enhance);
  };
  const start = () => {
    scan(document.body);
    new MutationObserver((muts) => { for (const m of muts) for (const n of m.addedNodes) scan(n); }).observe(document.body, { childList: true, subtree: true });
  };
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', start);
  else start();
})();
