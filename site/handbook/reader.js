(() => {
  const $ = id => document.getElementById(id);
  const guides = [...document.querySelectorAll('article')];
  const pages = guides.flatMap(article => {
    const groups = [];
    for (const item of article.children) {
      if (/^H[123]$/.test(item.tagName)) {
        groups.push({id:item.id, title:item.textContent, page:article.dataset.title, text:''});
      } else if (groups.length && item.tagName !== 'FOOTER') {
        groups.at(-1).text += ' ' + item.textContent.toLowerCase();
      }
    }
    return groups;
  });
  const query = $('query'), results = $('results'), nav = $('nav');
  let openPage;
  function menu(show) {
    nav.classList.toggle('open', show);
    $('menu').setAttribute('aria-expanded', String(show));
  }
  function mark(element, current) {
    if (current) element.setAttribute('aria-current','location');
    else element.removeAttribute('aria-current');
  }
  function go() {
    const target = $(location.hash.slice(1));
    const page = target?.closest('article') || $('home');
    const title = page.dataset.title;
    openPage = page;
    for (const guide of guides) guide.hidden = guide !== page;
    for (const a of nav.querySelectorAll('a')) mark(a, a.hash === '#' + page.id);
    document.title = title + ' · DeployVouch';
    $('outline').replaceChildren();
    for (const h of page.querySelectorAll('h2,h3')) {
      const a = document.createElement('a');
      a.href = '#' + h.id;
      a.textContent = h.textContent;
      mark(a, target === h);
      $('outline').append(a);
    }
    results.hidden = true;
    query.value = '';
    menu(false);
    if (target && target !== page && page.contains(target)) target.scrollIntoView();
    else scrollTo(0,0);
  }
  function search() {
    const words = query.value.trim().toLowerCase().split(/\s+/).filter(Boolean);
    results.replaceChildren();
    results.hidden = !words.length;
    if (!words.length) return;
    menu(false);
    const matches = [];
    for (const page of pages) {
      const title = page.title.toLowerCase();
      const all = title + ' ' + page.text;
      if (words.every(word => all.includes(word))) {
        const score = words.reduce((n,w) => n + (title.includes(w) ? 8 : 1), 0);
        matches.push({ page, score });
      }
    }
    if (!matches.length) results.textContent = 'No matches. Try a flag, command or check name.';
    for (const {page} of matches.sort((a,b) => b.score - a.score).slice(0,12)) {
      const a = document.createElement('a'), detail = document.createElement('small');
      a.href = '#' + page.id;
      a.textContent = page.title;
      detail.textContent = page.page;
      a.append(detail);
      results.append(a);
    }
  }
  query.addEventListener('input', search);
  query.addEventListener('focus', search);
  document.addEventListener('keydown', event => {
    if (event.key === 'Escape') {
      results.hidden = true;
      query.blur();
      menu(false);
    }
    if (event.key === '/' && event.target !== query && !event.metaKey && !event.ctrlKey) {
      event.preventDefault();
      query.focus();
    }
    if (event.target === query && !results.hidden) {
      if (event.key === 'Enter') results.querySelector('a')?.click();
      if (event.key === 'ArrowDown') {
        event.preventDefault();
        results.querySelector('a')?.focus();
      }
    }
  });
  $('menu').onclick = () => menu(!nav.classList.contains('open'));
  $('theme').onclick = () => {
    $('theme').textContent = document.documentElement.classList.toggle('dark') ? 'Light' : 'Dark';
  };
  if (matchMedia('(prefers-color-scheme:dark)').matches) $('theme').click();
  document.addEventListener('click', async event => {
    if (!event.target.closest('.search')) results.hidden = true;
    const a = event.target.closest('a');
    if (a?.getAttribute('href')?.startsWith('#') && a.hash === location.hash) {
      event.preventDefault();
      go();
    }
    const button = event.target.closest('.copy');
    if (!button || !openPage.contains(button)) return;
    const code = button.closest('.sample').querySelector('code');
    try {
      await navigator.clipboard.writeText(code.textContent);
      button.textContent = 'Copied';
    } catch {
      const range = document.createRange();
      range.selectNodeContents(code);
      const selection = getSelection();
      selection.removeAllRanges();
      selection.addRange(range);
      button.textContent = 'Selected · copy text';
    }
    setTimeout(() => { button.textContent = 'Copy'; }, 1800);
  });
  addEventListener('hashchange', go);
  go();
})();
