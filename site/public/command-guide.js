// Read the same reference as "dv help" from the local WebAssembly build.
// Examples are text only. No selected command is executed by the page.
(() => {
  const task = document.getElementById('guide-task');
  const box = document.getElementById('guide-code');
  const label = document.getElementById('guide-label');
  const body = document.getElementById('guide-body');
  const version = document.getElementById('guide-version');
  function node(tag, text) {
    const item = document.createElement(tag);
    item.textContent = text;
    return item;
  }
  async function render() {
    const name = task.value;
    label.textContent = box.textContent = 'dv help ' + name;
    version.hidden = !['demo', 'diff', 'capture'].includes(name);
    body.replaceChildren();
    try {
      await loadGate();
      if (task.value !== name) return;
      const manual = window.deployvouchHelp(name);
      if (!manual) throw Error('Missing help topic');
      const [, ...parts] = manual.trim().split('\n\n');
      const examples = parts.filter(part => part.startsWith('  '));
      if (examples.length) {
        box.textContent = examples.map(part => part.replace(/^  /gm, '')).join('\n\n');
      }
      const details = document.createElement('details');
      details.append(node('summary', 'Options and usage notes'));
      for (const part of parts) {
        if (examples.includes(part) || part.startsWith('dv ' + name + ' [')) continue;
        const [first, ...rows] = part.split('\n');
        if (first.includes('    ') && rows.length) {
          const list = document.createElement('dl');
          for (const row of rows) {
            const [key, ...value] = row.split('    ');
            list.append(node('dt', key), node('dd', value.join(' · ')));
          }
          const reference = name === 'exits' || name === 'env';
          (reference ? body : details).append(list);
        } else if (!body.childElementCount) {
          body.append(node('p', part));
        } else {
          details.append(node('p', part));
        }
      }
      if (details.childElementCount > 1) body.append(details);
    } catch {
      body.append(node('p', 'Could not load these examples. Use the help command above or open the repository guide below.'));
    }
  }
  task.addEventListener('change', render);
  if ('IntersectionObserver' in window) {
    const observer = new IntersectionObserver(entries => {
      if (entries.some(entry => entry.isIntersecting)) {
        observer.disconnect();
        render();
      }
    });
    observer.observe(task);
  } else render();
})();
