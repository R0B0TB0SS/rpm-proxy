// Listes déroulantes personnalisées : remplace l'affichage natif des <select class="form-select">
// (menu système impossible à styliser) par un menu assorti au thème. Le <select> d'origine reste
// dans la page, caché : Alpine (x-model) et les formulaires continuent de fonctionner normalement.
(() => {
  const enhanced = new Set();
  let openState = null; // { sel, btn, menu, items, index }

  const escapeHtml = (s) => String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

  function labelOf(sel) {
    const o = sel.options[sel.selectedIndex];
    return o ? o.textContent.trim() : '';
  }

  function render(sel) {
    const st = sel._rpmSelect;
    if (!st) return;
    st.label.textContent = labelOf(sel) || ' ';
    st.btn.disabled = sel.disabled;
    st.btn.classList.toggle('is-placeholder', sel.value === '');
    st.lastIndex = sel.selectedIndex;
    st.lastCount = sel.options.length;
  }

  function enhance(sel) {
    if (sel._rpmSelect || sel.multiple || sel.closest('.rpm-select')) return;
    const wrap = document.createElement('div');
    wrap.className = 'rpm-select';
    if (sel.classList.contains('w-auto')) wrap.classList.add('w-auto', 'd-inline-block');
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'form-select rpm-select-btn';
    for (const c of ['form-select-sm', 'form-select-lg', 'font-monospace']) if (sel.classList.contains(c)) btn.classList.add(c);
    btn.setAttribute('aria-haspopup', 'listbox');
    btn.setAttribute('aria-expanded', 'false');
    const label = document.createElement('span');
    label.className = 'rpm-select-label';
    btn.appendChild(label);
    sel.parentNode.insertBefore(wrap, sel);
    wrap.appendChild(sel);
    wrap.appendChild(btn);
    sel.classList.add('rpm-select-native');
    sel.tabIndex = -1;
    sel.setAttribute('aria-hidden', 'true');
    sel._rpmSelect = { wrap, btn, label, lastIndex: -2, lastCount: -1 };
    enhanced.add(sel);

    btn.addEventListener('click', (e) => {
      e.preventDefault();
      if (openState?.sel === sel) close();
      else open(sel);
    });
    btn.addEventListener('keydown', (e) => {
      if (['ArrowDown', 'ArrowUp', 'Enter', ' '].includes(e.key) && openState?.sel !== sel) {
        e.preventDefault();
        open(sel);
      } else if (openState?.sel === sel) {
        onMenuKey(e);
      }
    });
    sel.addEventListener('change', () => render(sel));
    new MutationObserver(() => render(sel)).observe(sel, { childList: true, subtree: true, attributes: true, characterData: true });
    render(sel);
  }

  function buildItems(sel) {
    const items = [];
    let html = '';
    let groupLabel = null;
    for (const opt of sel.options) {
      const g = opt.parentElement.tagName === 'OPTGROUP' ? opt.parentElement.label : null;
      if (g !== groupLabel) {
        groupLabel = g;
        if (g) html += `<div class="rpm-select-group">${escapeHtml(g)}</div>`;
      }
      const i = items.length;
      items.push(opt);
      const selected = opt.index === sel.selectedIndex;
      html += `<div class="rpm-select-option${selected ? ' is-selected' : ''}${opt.disabled ? ' is-disabled' : ''}" role="option" data-i="${i}" aria-selected="${selected}">`
        + `<span class="rpm-select-text">${escapeHtml(opt.textContent.trim())}</span><i class="ti ti-check rpm-select-check"></i></div>`;
    }
    return { items, html };
  }

  function position() {
    if (!openState) return;
    const { btn, menu } = openState;
    const r = btn.getBoundingClientRect();
    const spaceBelow = window.innerHeight - r.bottom - 12;
    const spaceAbove = r.top - 12;
    const wanted = Math.min(menu.scrollHeight, 320);
    const above = spaceBelow < Math.min(wanted, 180) && spaceAbove > spaceBelow;
    menu.style.minWidth = `${r.width}px`;
    menu.style.left = `${Math.max(8, Math.min(r.left, window.innerWidth - menu.offsetWidth - 8))}px`;
    menu.style.maxHeight = `${Math.max(120, Math.min(320, above ? spaceAbove : spaceBelow))}px`;
    if (above) {
      menu.style.top = '';
      menu.style.bottom = `${window.innerHeight - r.top + 6}px`;
      menu.classList.add('is-above');
    } else {
      menu.style.bottom = '';
      menu.style.top = `${r.bottom + 6}px`;
      menu.classList.remove('is-above');
    }
  }

  function highlight(i) {
    if (!openState) return;
    const { menu, items } = openState;
    i = Math.max(0, Math.min(items.length - 1, i));
    let guard = 0;
    while (items[i]?.disabled && guard++ < items.length) i = (i + 1) % items.length;
    openState.index = i;
    menu.querySelectorAll('.rpm-select-option').forEach((el) => el.classList.toggle('is-active', Number(el.dataset.i) === i));
    menu.querySelector(`[data-i="${i}"]`)?.scrollIntoView({ block: 'nearest' });
  }

  function choose(i) {
    if (!openState) return;
    const { sel, items } = openState;
    const opt = items[i];
    if (!opt || opt.disabled) return;
    if (sel.selectedIndex !== opt.index) {
      sel.selectedIndex = opt.index;
      sel.dispatchEvent(new Event('input', { bubbles: true }));
      sel.dispatchEvent(new Event('change', { bubbles: true }));
    }
    const btn = openState.btn;
    close();
    render(sel);
    btn.focus();
  }

  function open(sel) {
    close();
    if (sel.disabled) return;
    const st = sel._rpmSelect;
    const menu = document.createElement('div');
    menu.className = 'rpm-select-menu';
    menu.setAttribute('role', 'listbox');
    const { items, html } = buildItems(sel);
    menu.innerHTML = html || '<div class="rpm-select-empty">Aucune option</div>';
    document.body.appendChild(menu);
    openState = { sel, btn: st.btn, menu, items, index: sel.selectedIndex };
    st.btn.setAttribute('aria-expanded', 'true');
    st.wrap.classList.add('is-open');
    menu.addEventListener('mousedown', (e) => e.preventDefault());
    menu.addEventListener('click', (e) => {
      const el = e.target.closest('.rpm-select-option');
      if (el) choose(Number(el.dataset.i));
    });
    menu.addEventListener('mousemove', (e) => {
      const el = e.target.closest('.rpm-select-option');
      if (el && Number(el.dataset.i) !== openState?.index) highlight(Number(el.dataset.i));
    });
    position();
    highlight(Math.max(0, sel.selectedIndex));
  }

  function close() {
    if (!openState) return;
    const { menu, sel } = openState;
    menu.remove();
    sel._rpmSelect?.btn.setAttribute('aria-expanded', 'false');
    sel._rpmSelect?.wrap.classList.remove('is-open');
    openState = null;
  }

  let typed = '';
  let typedTimer = null;
  function onMenuKey(e) {
    if (!openState) return;
    const { index, items } = openState;
    if (e.key === 'ArrowDown') { e.preventDefault(); highlight(index + 1); }
    else if (e.key === 'ArrowUp') { e.preventDefault(); highlight(index - 1); }
    else if (e.key === 'Home') { e.preventDefault(); highlight(0); }
    else if (e.key === 'End') { e.preventDefault(); highlight(items.length - 1); }
    else if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); choose(index); }
    else if (e.key === 'Escape') { e.preventDefault(); e.stopPropagation(); const b = openState.btn; close(); b.focus(); }
    else if (e.key === 'Tab') close();
    else if (e.key.length === 1) {
      typed += e.key.toLowerCase();
      clearTimeout(typedTimer);
      typedTimer = setTimeout(() => (typed = ''), 600);
      const found = items.findIndex((o) => o.textContent.trim().toLowerCase().startsWith(typed));
      if (found >= 0) highlight(found);
    }
  }

  document.addEventListener('mousedown', (e) => {
    if (openState && !openState.menu.contains(e.target) && !openState.btn.contains(e.target)) close();
  }, true);
  window.addEventListener('resize', close);
  document.addEventListener('scroll', (e) => {
    if (openState && !openState.menu.contains(e.target)) position();
  }, true);

  // Alpine modifie parfois la sélection sans évènement (x-model) : resynchronisation légère
  setInterval(() => {
    for (const sel of enhanced) {
      if (!sel.isConnected) {
        if (openState?.sel === sel) close();
        enhanced.delete(sel);
        continue;
      }
      const st = sel._rpmSelect;
      if (st.lastIndex !== sel.selectedIndex || st.lastCount !== sel.options.length || st.btn.disabled !== sel.disabled) render(sel);
    }
  }, 250);

  const scan = (root) => {
    if (root.nodeType !== 1) return;
    if (root.matches?.('select.form-select')) enhance(root);
    root.querySelectorAll?.('select.form-select').forEach(enhance);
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
