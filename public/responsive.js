// Affichage mobile : chaque cellule de tableau reçoit le libellé de sa colonne (data-label),
// ce qui permet au CSS d'afficher les lignes sous forme de cartes sur petit écran.
// Ferme aussi le menu de navigation après un choix.
(() => {
  function labelTable(table) {
    const heads = [...table.querySelectorAll('thead th')].map((th) => th.textContent.trim());
    if (!heads.length) return;
    const firstLabeled = heads.findIndex((h) => h);
    for (const tr of table.querySelectorAll('tbody tr')) {
      const cells = [...tr.children].filter((c) => c.tagName === 'TD');
      if (cells.length === 1 && cells[0].hasAttribute('colspan')) continue;
      cells.forEach((td, i) => {
        const label = heads[i] || '';
        if (td.dataset.label !== label) td.dataset.label = label;
        td.classList.toggle('td-primary', i === firstLabeled);
        td.classList.toggle('td-avatar', !label && i < firstLabeled);
        td.classList.toggle('td-actions', !label && i === cells.length - 1 && i > firstLabeled);
      });
    }
  }

  let pending = false;
  function schedule() {
    if (pending) return;
    pending = true;
    requestAnimationFrame(() => {
      pending = false;
      document.querySelectorAll('.card-table table.table').forEach(labelTable);
    });
  }

  const start = () => {
    schedule();
    new MutationObserver(schedule).observe(document.body, { childList: true, subtree: true });
    // Menu replié (burger) : se ferme quand on change de page
    window.addEventListener('hashchange', () => {
      const menu = document.getElementById('navbar-menu');
      if (menu?.classList.contains('show')) {
        menu.classList.remove('show');
        document.querySelector('.navbar-toggler')?.setAttribute('aria-expanded', 'false');
        document.querySelector('.navbar-toggler')?.classList.add('collapsed');
      }
    });
  };
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', start);
  else start();
})();
