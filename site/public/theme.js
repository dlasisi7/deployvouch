// Light by day, dark by night, by the visitor's own clock. The header button overrides it for this tab.
(() => {
  const byClock = () => { const h = new Date().getHours(); return h >= 7 && h < 19 ? 'light' : 'dark'; };
  const root = document.documentElement;
  let chosen = null;
  try { chosen = sessionStorage.getItem('theme'); } catch (e) {}
  root.dataset.theme = chosen === 'light' || chosen === 'dark' ? chosen : byClock();
  addEventListener('DOMContentLoaded', () => {
    const button = document.getElementById('theme');
    if (!button) return;
    button.addEventListener('click', () => {
      root.dataset.theme = root.dataset.theme === 'light' ? 'dark' : 'light';
      try { sessionStorage.setItem('theme', root.dataset.theme); } catch (e) {}
    });
  });
})();
