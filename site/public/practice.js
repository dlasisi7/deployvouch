// The site build runs the CLI checks on synthetic files. This page only displays
// their recorded results and offers the same files for independent inspection.
(() => {
  const el = id => document.getElementById('practice-' + id);
  const root = document.getElementById('practice');
  const picker = el('role');
  const panel = el('report');
  const run = el('run');
  let rows, current, download, phase;

  const labels = {
    plan: ['Terraform plan', 'Check the plan'],
    manifests: ['Kubernetes YAML', 'Compare manifests'],
    file: ['JSON snapshot', 'Check the snapshot'],
    receipt: ['Signed receipt', 'Check the signature'],
    contract: ['API responses', 'Compare responses']
  };

  function result(state, badge, title, text) {
    panel.dataset.state = state;
    el('badge').textContent = badge;
    el('verdict').textContent = title;
    el('detail').textContent = text;
  }

  function showResult() {
    el('verdict').focus({preventScroll:true});
    const end = phase === 'check' ? el('choices') : el('lesson');
    if (end.getBoundingClientRect().bottom > innerHeight || panel.getBoundingClientRect().top < 70) {
      panel.scrollIntoView({block:'start'});
    }
  }

  function choose(correct) {
    if (phase !== 'check') return;
    if (!correct) {
      result('review', 'Try again', 'The original problem remains', current.why);
    } else {
      phase = 'done';
      const audit = current.kind === 'receipt';
      el('source').textContent = audit ? 'Original receipt' : 'Revised evidence';
      el('evidence').textContent = current.revised;
      result(audit ? 'review' : 'passed', 'Exit ' + current.second.code, current.second.outcome, current.success);
      el('choices').hidden = true;
      el('lesson').textContent = current.next;
      el('lesson').hidden = false;
    }
    showResult();
  }

  function reset() {
    phase = 'start';
    el('source').textContent = 'Initial evidence';
    el('evidence').textContent = current.evidence;
    const [kind, action] = labels[current.kind];
    el('type').textContent = kind;
    run.textContent = action + ' →';
    el('choices').hidden = el('lesson').hidden = true;
    el('lesson').textContent = '';
    el('buttons').replaceChildren();
    result('ready', 'Ready', 'Review the evidence', 'Run the example, then choose a response. You can retry each decision.');
  }

  run.onclick = () => {
    if (phase !== 'start') {
      reset();
      return;
    }
    phase = 'check';
    const first = current.first;
    result(first.code === 3 ? 'review' : 'alert', 'Exit ' + first.code, first.outcome, first.detail);
    run.textContent = 'Reset example';
    const options = [current.fix, current.other];
    if (picker.selectedIndex % 2 === 0) options.reverse();
    for (const text of options) {
      const b = document.createElement('button');
      b.type = 'button';
      b.className = 'btn';
      b.textContent = text;
      b.onclick = () => choose(text === current.fix);
      el('buttons').append(b);
    }
    el('choices').hidden = false;
    showResult();
  };

  function select(row) {
    current = row;
    picker.value = row.id;
    el('count').textContent = 'Example ' + (picker.selectedIndex + 1) + ' of ' + rows.length;
    el('question').textContent = row.title;
    el('story').textContent = row.situation;
    el('cli').textContent = 'dv demo ' + row.id;
    el('first-label').textContent = 'First check · exit ' + row.first.code;
    el('first').textContent = row.first.command;
    el('second').textContent = row.second.command;
    el('next-step').textContent = row.next;
    el('project').textContent = row.project;
    el('own').open = false;
    el('how').open = false;
    el('permalink').href = '#practice-' + row.id;
    el('permalink').textContent = 'Copy example link';
    const bytes = Uint8Array.from(atob(row.zip), ch => ch.charCodeAt(0));
    if (download) URL.revokeObjectURL(download);
    download = URL.createObjectURL(new Blob([bytes], {type:'application/zip'}));
    el('download').download = 'deployvouch-' + row.id + '.zip';
    el('download').href = download;
    reset();
  }

  function navigate() {
    const linked = rows.find(row => location.hash === '#practice-' + row.id);
    if (!linked) return;
    if (current !== linked) select(linked);
    root.scrollIntoView({block:'start'});
  }

  function change(row) {
    select(row);
    // Keep the selected role in the fragment, never in a request or analytics.
    try { history.replaceState(null, '', '#practice-' + row.id); } catch {}
  }

  picker.onchange = () => change(rows[picker.selectedIndex]);
  el('next').onclick = () => change(rows[(picker.selectedIndex + 1) % rows.length]);
  el('permalink').onclick = event => {
    if (event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
    event.preventDefault();
    const link = el('permalink');
    const href = link.href;
    copyText(href).then(ok => {
      if (href !== link.href) return;
      link.textContent = ok ? 'Link copied ✓' : 'Copy from address bar';
      if (!ok) location.hash = link.hash;
      setTimeout(() => { if (href === link.href) link.textContent = 'Copy example link'; }, 1800);
    });
  };

  async function load() {
    el('problem').hidden = true;
    try {
      const embedded = document.getElementById('offline-examples');
      if (embedded) {
        rows = JSON.parse(embedded.textContent);
        el('permalink').hidden = true;
        el('guides').hidden = true;
      } else {
        const response = await fetch('role-examples.json');
        if (!response.ok) throw Error('Could not fetch practice data');
        rows = await response.json();
      }
      picker.replaceChildren(...rows.map(row => new Option(row.role, row.id)));
      select(rows[0]);
      picker.disabled = el('next').disabled = false;
      el('case').hidden = false;
      addEventListener('hashchange', navigate);
      navigate();
    } catch {
      picker.replaceChildren(new Option('Examples unavailable'));
      el('problem').hidden = false;
    }
  }
  el('retry').onclick = load;
  load();
})();
