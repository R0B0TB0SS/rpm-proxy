// Sélecteur de date et d'heure : remplace le calendrier natif des <input type="datetime-local">
// (fenêtre du système, impossible à styliser) par un calendrier assorti au thème. Comme pour les listes
// déroulantes (select.js), le champ d'origine reste dans la page, caché : Alpine (x-model), « min »,
// « max » et « required » continuent de fonctionner. Valeur au format du champ : AAAA-MM-JJTHH:MM.
(() => {
  const enhanced = new Set();
  let openState = null; // { input, btn, pop, view: Date (1er du mois affiché), sel: { y, m, d, h, mi } | null }
  const T = (s) => (window.rpmT ? window.rpmT(s) : s);
  const locale = () => window.RPM_LOCALE || 'fr-FR';
  const p2 = (n) => String(n).padStart(2, '0');
  const MINUTES = Array.from({ length: 12 }, (_, i) => i * 5);

  const parse = (v) => {
    const m = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2})/.exec(v || '');
    return m ? { y: +m[1], m: +m[2] - 1, d: +m[3], h: +m[4], mi: +m[5] } : null;
  };
  const format = (s) => `${s.y}-${p2(s.m + 1)}-${p2(s.d)}T${p2(s.h)}:${p2(s.mi)}`;
  const toDate = (s) => new Date(s.y, s.m, s.d, s.h, s.mi);
  const fromDate = (t) => ({ y: t.getFullYear(), m: t.getMonth(), d: t.getDate(), h: t.getHours(), mi: t.getMinutes() });
  const dayKey = (y, m, d) => y * 10000 + m * 100 + d;
  const bounds = (input) => ({ min: parse(input.min), max: parse(input.max) });
  // Date ramenée entre « min » et « max » (bornes au format du champ, ou null)
  const clamp = (sel, min, max) => {
    let t = toDate(sel);
    if (min && t < toDate(min)) t = toDate(min);
    if (max && t > toDate(max)) t = toDate(max);
    return fromDate(t);
  };
  // Grille du mois : colonnes vides avant le 1er (lundi en premier, fr-FR et en-GB), nombre de jours,
  // et si l'on peut aller au mois précédent / suivant sans sortir des bornes
  const monthInfo = (y, m, min, max) => {
    const minKey = min ? dayKey(min.y, min.m, min.d) : -Infinity;
    const maxKey = max ? dayKey(max.y, max.m, max.d) : Infinity;
    return {
      lead: (new Date(y, m, 1).getDay() + 6) % 7,
      days: new Date(y, m + 1, 0).getDate(),
      minKey,
      maxKey,
      prev: dayKey(y, m, 0) >= minKey, // clés croissantes : (m, 0) < tout jour de m, > tout jour de m - 1
      next: dayKey(y, m + 1, 1) <= maxKey,
    };
  };
  window.rpmDatePicker = { parse, format, clamp, monthInfo, labelParts };

  // Libellé en deux parties : jour de la semaine (masqué sur téléphone), puis date et heure
  function labelParts(s, loc) {
    const t = toDate(s);
    const opts = { day: 'numeric', month: 'long', year: 'numeric' };
    const day = t.toLocaleDateString(loc, opts);
    const full = t.toLocaleDateString(loc, { weekday: 'short', ...opts });
    const wd = full.endsWith(day) ? full.slice(0, full.length - day.length) : '';
    return { wd, text: `${wd ? day : full} ·\u00a0${p2(s.h)}:${p2(s.mi)}` };
  }

  function render(input) {
    const st = input._rpmDate;
    if (!st) return;
    const sel = parse(input.value);
    if (sel) {
      const { wd, text } = labelParts(sel, locale());
      const day = document.createElement('span');
      day.className = 'rpm-date-wd';
      day.textContent = wd;
      st.label.replaceChildren(day, text);
    } else st.label.textContent = T('Choisir une date et une heure');
    st.btn.classList.toggle('is-placeholder', !sel);
    st.btn.disabled = input.disabled;
    st.btn.setAttribute('aria-label', input.getAttribute('aria-label') || T('Date et heure'));
    st.last = input.value;
  }

  function enhance(input) {
    if (input._rpmDate || input.closest('.rpm-date')) return;
    const wrap = document.createElement('div');
    wrap.className = 'rpm-date';
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'form-control rpm-date-btn';
    btn.setAttribute('aria-haspopup', 'dialog');
    btn.setAttribute('aria-expanded', 'false');
    btn.innerHTML = '<i class="ti ti-calendar-event rpm-date-icon"></i><span class="rpm-date-label"></span>';
    input.parentNode.insertBefore(wrap, input);
    wrap.appendChild(input);
    wrap.appendChild(btn);
    input.classList.add('rpm-date-native');
    input.tabIndex = -1;
    input.setAttribute('aria-hidden', 'true');
    input._rpmDate = { wrap, btn, label: btn.querySelector('.rpm-date-label'), last: null };
    enhanced.add(input);
    btn.addEventListener('click', (e) => {
      e.preventDefault();
      if (openState?.input === input) close();
      else open(input);
    });
    btn.addEventListener('keydown', (e) => {
      if (e.key === 'ArrowDown' && openState?.input !== input) {
        e.preventDefault();
        open(input);
      }
    });
    // Le navigateur montre ici l'erreur « champ obligatoire » : on ouvre le calendrier à la place
    input.addEventListener('invalid', () => setTimeout(() => open(input), 0));
    input.addEventListener('input', () => render(input));
    render(input);
  }

  // Valeur choisie, ramenée entre « min » et « max »
  function commit(next) {
    const { input } = openState;
    const { min, max } = bounds(input);
    openState.sel = clamp(next, min, max);
    const v = format(openState.sel);
    if (input.value !== v) {
      input.value = v;
      input.dispatchEvent(new Event('input', { bubbles: true }));
      input.dispatchEvent(new Event('change', { bubbles: true }));
    }
    render(input);
    draw();
  }

  function defaultSel(input) {
    const { min } = bounds(input);
    // Par défaut : dans une heure, à l'heure pile (ou au minimum autorisé)
    const t = new Date(Date.now() + 3600e3);
    t.setMinutes(0, 0, 0);
    if (min && t < toDate(min)) return min;
    return fromDate(t);
  }

  function draw() {
    if (!openState) return;
    const { input, pop, view, sel } = openState;
    const { min, max } = bounds(input);
    const y = view.getFullYear();
    const m = view.getMonth();
    const info = monthInfo(y, m, min, max);
    const { minKey, maxKey } = info;
    const now = new Date();
    const todayKey = dayKey(now.getFullYear(), now.getMonth(), now.getDate());
    const selKey = sel ? dayKey(sel.y, sel.m, sel.d) : null;

    const title = view.toLocaleDateString(locale(), { month: 'long', year: 'numeric' });
    pop.querySelector('.rpm-date-title').textContent = title.charAt(0).toUpperCase() + title.slice(1);
    pop.querySelector('[data-nav="-1"]').disabled = !info.prev;
    pop.querySelector('[data-nav="1"]').disabled = !info.next;

    let html = '';
    for (let i = 0; i < info.lead; i++) html += '<span class="rpm-date-day is-empty"></span>';
    for (let d = 1; d <= info.days; d++) {
      const k = dayKey(y, m, d);
      const off = k < minKey || k > maxKey;
      const cls = ['rpm-date-day', k === todayKey ? 'is-today' : '', k === selKey ? 'is-selected' : '', off ? 'is-off' : ''].filter(Boolean).join(' ');
      html += `<button type="button" class="${cls}" data-day="${d}"${off ? ' disabled' : ''} aria-pressed="${k === selKey}">${d}</button>`;
    }
    pop.querySelector('.rpm-date-grid').innerHTML = html;

    // Heures et minutes : une valeur hors des pas de 5 min reste proposée
    const mins = sel && !MINUTES.includes(sel.mi) ? [...MINUTES, sel.mi].sort((a, b) => a - b) : MINUTES;
    const dayOf = sel || defaultSel(input);
    const allowed = (h, mi) => {
      const t = new Date(dayOf.y, dayOf.m, dayOf.d, h, mi);
      return !(min && t < toDate(min)) && !(max && t > toDate(max));
    };
    pop.querySelector('.rpm-date-hours').innerHTML = Array.from({ length: 24 }, (_, h) => {
      const ok = allowed(h, 0) || allowed(h, 59);
      return `<button type="button" class="rpm-date-cell${sel?.h === h ? ' is-selected' : ''}" data-h="${h}"${ok ? '' : ' disabled'}>${p2(h)}</button>`;
    }).join('');
    pop.querySelector('.rpm-date-minutes').innerHTML = mins.map((mi) => {
      const ok = allowed(sel ? sel.h : dayOf.h, mi);
      return `<button type="button" class="rpm-date-cell${sel?.mi === mi ? ' is-selected' : ''}" data-mi="${mi}"${ok ? '' : ' disabled'}>${p2(mi)}</button>`;
    }).join('');
    // Valeur choisie au centre de sa colonne (sans faire défiler la page ni la fenêtre)
    for (const col of pop.querySelectorAll('.rpm-date-col')) {
      const cell = col.querySelector('.is-selected') || col.querySelector('.rpm-date-cell:not(:disabled)');
      if (!cell) continue;
      if (col.scrollHeight > col.clientHeight) col.scrollTop = cell.offsetTop - col.offsetTop - (col.clientHeight - cell.offsetHeight) / 2;
      if (col.scrollWidth > col.clientWidth) col.scrollLeft = cell.offsetLeft - col.offsetLeft - (col.clientWidth - cell.offsetWidth) / 2;
    }
    const clear = pop.querySelector('[data-act="clear"]');
    clear.hidden = input.required;
  }

  function position() {
    if (!openState) return;
    const { btn, pop } = openState;
    const r = btn.getBoundingClientRect();
    const w = pop.offsetWidth;
    const h = pop.offsetHeight;
    const below = window.innerHeight - r.bottom - 12;
    const above = h > below && r.top - 12 > below;
    pop.style.left = `${Math.max(8, Math.min(r.left, window.innerWidth - w - 8))}px`;
    pop.style.top = above ? `${Math.max(8, r.top - h - 6)}px` : `${Math.max(8, Math.min(r.bottom + 6, window.innerHeight - h - 8))}px`;
    pop.classList.toggle('is-above', above);
  }

  function open(input) {
    close();
    if (input.disabled) return;
    const st = input._rpmDate;
    const sel = parse(input.value);
    const base = sel || defaultSel(input);
    const pop = document.createElement('div');
    pop.className = 'rpm-date-pop';
    pop.setAttribute('role', 'dialog');
    pop.setAttribute('aria-label', input.getAttribute('aria-label') || T('Date et heure'));
    const wd = Array.from({ length: 7 }, (_, i) => new Date(2024, 0, 1 + i).toLocaleDateString(locale(), { weekday: 'short' }).replace('.', ''));
    pop.innerHTML = `
      <div class="rpm-date-cal">
        <div class="rpm-date-head">
          <button type="button" class="rpm-date-nav" data-nav="-1" aria-label="${T('Mois précédent')}"><i class="ti ti-chevron-left"></i></button>
          <div class="rpm-date-title"></div>
          <button type="button" class="rpm-date-nav" data-nav="1" aria-label="${T('Mois suivant')}"><i class="ti ti-chevron-right"></i></button>
        </div>
        <div class="rpm-date-week">${wd.map((d) => `<span>${d}</span>`).join('')}</div>
        <div class="rpm-date-grid"></div>
      </div>
      <div class="rpm-date-time">
        <div class="rpm-date-time-head"><i class="ti ti-clock"></i><span>${T('Heure')}</span></div>
        <div class="rpm-date-cols">
          <div class="rpm-date-col rpm-date-hours" aria-label="${T('Heures')}"></div>
          <div class="rpm-date-col rpm-date-minutes" aria-label="${T('Minutes')}"></div>
        </div>
      </div>
      <div class="rpm-date-foot">
        <button type="button" class="btn btn-sm btn-ghost-secondary" data-act="clear">${T('Effacer')}</button>
        <button type="button" class="btn btn-sm btn-ghost-secondary" data-act="soon">${T('Dans 1 heure')}</button>
        <button type="button" class="btn btn-sm btn-accent ms-auto" data-act="ok">${T('Valider')}</button>
      </div>`;
    document.body.appendChild(pop);
    openState = { input, btn: st.btn, pop, view: new Date(base.y, base.m, 1), sel };
    st.btn.setAttribute('aria-expanded', 'true');
    st.wrap.classList.add('is-open');
    pop.addEventListener('mousedown', (e) => e.preventDefault());
    pop.addEventListener('click', onClick);
    pop.addEventListener('keydown', onKey);
    draw();
    position();
    (pop.querySelector('.rpm-date-day.is-selected') || pop.querySelector('.rpm-date-day.is-today:not(:disabled)') || pop.querySelector('.rpm-date-day:not(:disabled)'))?.focus({ preventScroll: true });
  }

  function onClick(e) {
    const b = e.target.closest('button');
    if (!b || b.disabled || !openState) return;
    const st = openState;
    const cur = st.sel || defaultSel(st.input);
    if (b.dataset.nav) {
      st.view = new Date(st.view.getFullYear(), st.view.getMonth() + Number(b.dataset.nav), 1);
      draw();
    } else if (b.dataset.day) {
      commit({ ...cur, y: st.view.getFullYear(), m: st.view.getMonth(), d: Number(b.dataset.day) });
    } else if (b.dataset.h !== undefined) {
      commit({ ...cur, h: Number(b.dataset.h) });
    } else if (b.dataset.mi !== undefined) {
      commit({ ...cur, mi: Number(b.dataset.mi) });
    } else if (b.dataset.act === 'soon') {
      const t = new Date(Date.now() + 3600e3);
      t.setSeconds(0, 0);
      st.view = new Date(t.getFullYear(), t.getMonth(), 1);
      commit(fromDate(t));
    } else if (b.dataset.act === 'clear') {
      st.input.value = '';
      st.input.dispatchEvent(new Event('input', { bubbles: true }));
      st.input.dispatchEvent(new Event('change', { bubbles: true }));
      const btn = st.btn;
      close();
      render(st.input);
      btn.focus();
    } else if (b.dataset.act === 'ok') {
      if (!st.sel) commit(cur);
      const btn = st.btn;
      close();
      btn.focus();
    }
  }

  // Flèches : jour par jour dans le calendrier ; Entrée choisit ; Échap ferme
  function onKey(e) {
    if (!openState) return;
    if (e.key === 'Escape') {
      e.preventDefault();
      e.stopPropagation();
      const b = openState.btn;
      close();
      b.focus();
      return;
    }
    const day = e.target.closest?.('.rpm-date-day');
    const step = { ArrowLeft: -1, ArrowRight: 1, ArrowUp: -7, ArrowDown: 7 }[e.key];
    if (!day || !step) return;
    e.preventDefault();
    const st = openState;
    const t = new Date(st.view.getFullYear(), st.view.getMonth(), Number(day.dataset.day) + step);
    if (t.getMonth() !== st.view.getMonth() || t.getFullYear() !== st.view.getFullYear()) {
      st.view = new Date(t.getFullYear(), t.getMonth(), 1);
      draw();
    }
    st.pop.querySelector(`.rpm-date-day[data-day="${t.getDate()}"]:not(:disabled)`)?.focus();
  }

  function close() {
    if (!openState) return;
    const { pop, input } = openState;
    pop.remove();
    input._rpmDate?.btn.setAttribute('aria-expanded', 'false');
    input._rpmDate?.wrap.classList.remove('is-open');
    openState = null;
  }

  document.addEventListener('mousedown', (e) => {
    if (openState && !openState.pop.contains(e.target) && !openState.btn.contains(e.target)) close();
  }, true);
  window.addEventListener('resize', () => position());
  document.addEventListener('scroll', (e) => {
    if (openState && !openState.pop.contains(e.target)) position();
  }, true);

  // Alpine change la valeur sans évènement (x-model, bouton « Retirer ») : resynchronisation légère
  setInterval(() => {
    for (const input of enhanced) {
      if (!input.isConnected) {
        if (openState?.input === input) close();
        enhanced.delete(input);
        continue;
      }
      const st = input._rpmDate;
      if (st.last !== input.value || st.btn.disabled !== input.disabled) render(input);
    }
  }, 250);

  const SEL = 'input[type="datetime-local"].form-control';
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
