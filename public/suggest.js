// Suggestions des champs texte (tags…) : remplace la liste native des <input list="…"> (fenêtre du
// système, impossible à styliser) par un menu au thème, comme les listes déroulantes (select.js).
// Les valeurs viennent toujours du <datalist> d'origine, qu'Alpine met à jour.
// data-suggest="multi" : valeurs séparées par des virgules (« média, maison ») ; la suggestion complète
// la dernière et les valeurs déjà saisies ne sont plus proposées.
(() => {
  const MAX = 50;
  let st = null; // { input, menu, items, index }
  const fold = (s) => String(s).normalize('NFD').replace(/[\u0300-\u036f]/g, '').toLowerCase().trim();

  // Partie du texte à compléter et valeurs déjà présentes (mode multiple)
  function parts(input) {
    const v = input.value;
    if (input.dataset.suggest !== 'multi') return { token: v.trim(), taken: [] };
    const segs = v.split(',');
    return { token: segs.at(-1).trim(), taken: segs.slice(0, -1).map((s) => fold(s)).filter(Boolean) };
  }

  // Valeurs proposées : celles qui contiennent le texte saisi (sans accents ni majuscules), celles qui
  // commencent par lui en premier ; la valeur exacte déjà saisie n'est pas reproposée.
  function candidates(values, token, taken = []) {
    const t = fold(token);
    const seen = new Set();
    const out = [];
    for (const v of values) {
      const f = fold(v);
      if (!f || seen.has(f) || taken.includes(f) || f === t) continue;
      seen.add(f);
      if (!t || f.includes(t)) out.push({ v, starts: f.startsWith(t) });
    }
    return out.sort((a, b) => Number(b.starts) - Number(a.starts)).slice(0, MAX).map((x) => x.v);
  }
  window.rpmSuggest = { candidates };

  const listValues = (input) => {
    const dl = document.getElementById(input.dataset.suggestList);
    return dl ? [...dl.querySelectorAll('option')].map((o) => o.value) : [];
  };

  function position() {
    if (!st) return;
    const r = st.input.getBoundingClientRect();
    const { menu } = st;
    menu.style.minWidth = `${Math.max(r.width, 160)}px`;
    const below = window.innerHeight - r.bottom - 12;
    const above = below < 140 && r.top > below;
    menu.style.maxHeight = `${Math.max(100, Math.min(260, above ? r.top - 12 : below))}px`;
    menu.style.left = `${Math.max(8, Math.min(r.left, window.innerWidth - menu.offsetWidth - 8))}px`;
    if (above) {
      menu.style.top = '';
      menu.style.bottom = `${window.innerHeight - r.top + 6}px`;
    } else {
      menu.style.bottom = '';
      menu.style.top = `${r.bottom + 6}px`;
    }
  }

  function highlight(i) {
    if (!st) return;
    st.index = i;
    st.menu.querySelectorAll('.rpm-select-option').forEach((el, k) => el.classList.toggle('is-active', k === i));
    st.menu.querySelector('.is-active')?.scrollIntoView({ block: 'nearest' });
  }

  function close() {
    if (!st) return;
    st.menu.remove();
    st.input.setAttribute('aria-expanded', 'false');
    st = null;
  }

  function show(input) {
    const { token, taken } = parts(input);
    const items = candidates(listValues(input), token, taken);
    if (!items.length) return close();
    if (!st || st.input !== input) {
      close();
      const menu = document.createElement('div');
      menu.className = 'rpm-select-menu rpm-suggest-menu';
      menu.setAttribute('role', 'listbox');
      menu.addEventListener('mousedown', (e) => {
        e.preventDefault(); // le champ garde le focus
        const el = e.target.closest('.rpm-select-option');
        if (el) choose(Number(el.dataset.i));
      });
      menu.addEventListener('mousemove', (e) => {
        const el = e.target.closest('.rpm-select-option');
        if (el && Number(el.dataset.i) !== st?.index) highlight(Number(el.dataset.i));
      });
      document.body.appendChild(menu);
      st = { input, menu, items: [], index: -1 };
      input.setAttribute('aria-expanded', 'true');
    }
    st.items = items;
    st.index = -1;
    st.menu.replaceChildren(...items.map((v, i) => {
      const el = document.createElement('div');
      el.className = 'rpm-select-option';
      el.setAttribute('role', 'option');
      el.dataset.i = String(i);
      const icon = document.createElement('i');
      icon.className = 'ti ti-tag rpm-suggest-icon';
      const text = document.createElement('span');
      text.className = 'rpm-select-text';
      text.textContent = v;
      el.append(icon, text);
      return el;
    }));
    position();
  }

  function choose(i) {
    if (!st) return;
    const { input, items } = st;
    const v = items[i];
    if (v === undefined) return;
    if (input.dataset.suggest === 'multi') {
      const segs = input.value.split(',').slice(0, -1).map((s) => s.trim()).filter(Boolean);
      input.value = `${[...segs, v].join(', ')}, `;
    } else {
      input.value = v;
    }
    input.dispatchEvent(new Event('input', { bubbles: true }));
    input.dispatchEvent(new Event('change', { bubbles: true }));
    if (input.dataset.suggest === 'multi') show(input);
    else close();
  }

  function enhance(input) {
    if (input.dataset.suggestList) return;
    input.dataset.suggestList = input.getAttribute('list');
    input.removeAttribute('list'); // plus de liste native
    input.setAttribute('autocomplete', 'off');
    input.setAttribute('aria-autocomplete', 'list');
    input.setAttribute('aria-expanded', 'false');
    input.addEventListener('focus', () => show(input));
    input.addEventListener('click', () => show(input));
    input.addEventListener('input', () => show(input));
    input.addEventListener('blur', () => setTimeout(() => {
      if (st?.input === input && document.activeElement !== input) close();
    }, 0));
    input.addEventListener('keydown', (e) => {
      if (!st || st.input !== input) {
        if (e.key === 'ArrowDown') show(input);
        return;
      }
      const n = st.items.length;
      if (e.key === 'ArrowDown') {
        e.preventDefault();
        highlight((st.index + 1) % n);
      } else if (e.key === 'ArrowUp') {
        e.preventDefault();
        highlight((st.index - 1 + n) % n);
      } else if (e.key === 'Enter' && st.index >= 0) {
        e.preventDefault();
        choose(st.index);
      } else if (e.key === 'Escape') {
        e.preventDefault();
        e.stopPropagation(); // ne ferme pas la fenêtre en même temps
        close();
      } else if (e.key === 'Tab') {
        close();
      }
    });
  }

  window.addEventListener('resize', close);
  document.addEventListener('scroll', (e) => {
    if (st && !st.menu.contains(e.target)) position();
  }, true);
  // Champ retiré de la page (fenêtre fermée…) : menu fermé
  setInterval(() => {
    if (st && !st.input.isConnected) close();
  }, 500);

  const SEL = 'input[list]:not([type="range"]):not([type="color"])';
  const scan = (root) => {
    if (root.nodeType !== 1) return;
    if (root.matches?.(SEL)) enhance(root);
    root.querySelectorAll?.(SEL).forEach(enhance);
  };
  const start = () => {
    scan(document.body);
    new MutationObserver((muts) => {
      for (const m of muts) for (const n of m.addedNodes) scan(n);
    }).observe(document.body, { childList: true, subtree: true });
  };
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', start);
  else start();
})();
