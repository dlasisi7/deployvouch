// Only the three strings below enter the local Go verifier. No response,
// field name or pin is sent to analytics, storage or a comparison service.
(() => {
  const el = name => document.getElementById('api-' + name);
  const before = el('before'), after = el('after'), selector = el('select');
  const examples = {
    checkout: {
      before: '{\n  "order": "A121",\n  "total": 90,\n  "items": [{"price": 100}]\n}',
      after: '{\n  "order": "B844",\n  "total": 100,\n  "items": [{"price": "100"}]\n}',
      fixed: '{\n  "order": "B844",\n  "total": 90,\n  "items": [{"price": 100}],\n  "discount": 10\n}',
      pins: ['/total']
    },
    search: {
      before: '{\n  "count": 1,\n  "results": [\n    {"title": "Engineer"}\n  ]\n}',
      after: '{\n  "count": 2,\n  "results": [\n    {"title": "Engineer"},\n    {"name": "Designer"}\n  ]\n}',
      fixed: '{\n  "count": 2,\n  "results": [\n    {"title": "Engineer"},\n    {"title": "Designer"}\n  ]\n}',
      pins: []
    }
  };
  let mode = 'checkout', fixed = false, pins = new Set(), pending, revision = 0;
  let draft = {before: '', after: '', pins: []}, download, fileSide, active = false;
  const buttons = document.querySelectorAll('[data-api-example]');
  function selectMode(value) {
    mode = value;
    buttons.forEach(b => b.setAttribute('aria-pressed', String(b.dataset.apiExample === mode)));
  }
  function remember() {
    if (mode === 'custom') draft = {before: before.value, after: after.value, pins: [...pins]};
  }
  function choose(name) {
    remember();
    const sample = name === 'custom' ? draft : examples[name];
    selectMode(name);
    fixed = false;
    before.value = sample.before;
    after.value = sample.after;
    pins = new Set(sample.pins);
    renderPins();
    queue();
    if (name === 'custom') before.focus({preventScroll: true});
  }
  function renderPins() {
    el('pins').replaceChildren();
    for (const path of pins) {
      const b = document.createElement('button');
      b.type = 'button';
      b.textContent = path + ' ×';
      b.setAttribute('aria-label', 'Unpin ' + path);
      b.onclick = () => {
        pins.delete(path);
        renderPins();
        queue();
        selector.focus({preventScroll: true});
      };
      el('pins').append(b);
    }
  }
  function updatePaths(paths) {
    selector.replaceChildren(new Option('Choose a field…', ''));
    const list = document.createDocumentFragment();
    for (const path of paths || []) {
      if (!pins.has(path)) list.append(new Option(path, path));
    }
    selector.append(list);
    selector.disabled = selector.options.length < 2;
  }
  function status(state, badge, title, hint = '') {
    el('report').dataset.state = state;
    el('badge').textContent = badge;
    el('verdict').textContent = title;
    el('tip').textContent = hint;
    el('changes').replaceChildren();
    el('fix').hidden = true;
    el('pin-demo').hidden = true;
    el('own').hidden = true;
  }
  function showReport() {
    el('verdict').focus({preventScroll:true});
    el('verdict').scrollIntoView({block:'nearest'});
  }
  function locate(button, label, loc) {
    el('place').textContent = label;
    el('position').hidden = false;
    el('return').onclick = () => {
      button.focus({preventScroll:true});
      button.scrollIntoView({block:'center'});
    };
    after.focus({preventScroll:true});
    after.setSelectionRange(loc.start, loc.end);
    // Measure the wrapped lines with the same editor styles. Counting newlines
    // alone leaves the selection off-screen in minified and phone-sized JSON.
    const mirror = after.cloneNode(false);
    mirror.removeAttribute('id');
    mirror.setAttribute('aria-hidden', 'true');
    mirror.tabIndex = -1;
    mirror.style.cssText = 'position:absolute;visibility:hidden;overflow:hidden;height:0;min-height:0;box-sizing:border-box';
    mirror.style.width = after.clientWidth + 'px';
    mirror.value = after.value.slice(0, loc.start + 1);
    after.after(mirror);
    after.scrollTop = Math.max(0, mirror.scrollHeight - after.clientHeight / 2 - parseFloat(getComputedStyle(after).lineHeight));
    mirror.remove();
    after.scrollIntoView({block:'center'});
  }
  function invalidate() {
    revision++;
    el('position').hidden = true;
    el('place').textContent = '';
    el('return').onclick = null;
    el('jump').hidden = true;
    el('copy-pr').hidden = true;
    el('copy-pr').textContent = 'Copy for PR';
    el('pr-text').value = '';
    el('pr-text').hidden = true;
    clearTimeout(pending);
    el('yaml').textContent = '';
    el('save').hidden = true;
    el('download').removeAttribute('href');
    if (download) URL.revokeObjectURL(download);
    download = null;
    updatePaths([]);
  }
  function changeText(c) {
    switch (c.reason) {
      case 'pin': return 'The value changed. This field is pinned.';
      case 'missing': return 'Missing field. Expected ' + c.expected + '.';
      case 'empty': return 'Empty array. Expected at least one item.';
      default: return 'Expected ' + c.expected + ', received ' + c.observed + '.';
    }
  }
  function render(result) {
    updatePaths(result.paths);
    if (result.error) {
      status('warning', 'Check input', result.error, 'Correct the JSON or remove a pin that no longer applies.');
      return;
    }
    if (result.config) {
      el('yaml').textContent = result.config;
      download = URL.createObjectURL(new Blob([result.config], {type: 'application/octet-stream'}));
      el('download').href = download;
      el('save').hidden = false;
    }
    const r = result.report;
    if (!r) {
      status('ready', 'Baseline ready', 'Add the new response to compare.', 'You can already download the check for the original response.');
      return;
    }
    const n = r.changes.length, sample = examples[mode];
    el('jump').textContent = r.passed ? 'See pass ↓' : n + (r.truncated ? '+' : '') + (n === 1 ? ' issue ↓' : ' issues ↓');
    el('jump').hidden = false;
    el('copy-pr').hidden = false;
    el('pr-text').value = result.markdown;
    let hint = r.passed ? 'The required fields, types and pins match. Unpinned values may differ.' :
      'Review these fields with the client that reads them before merging.';
    if (mode === 'checkout' && pins.size === 1 && pins.has('/total')) {
      hint = fixed ? 'The discount is back. The new order ID and extra discount field are safe for this check.' :
        'Both versions return HTTP 200. The price became text and the 10% discount disappeared. The order ID can change.';
    } else if (mode === 'checkout' && !fixed && pins.size === 0) {
      hint = 'The total changed from 90 to 100. Both are numbers, so a type check accepts both. Pin /total to catch the missing discount.';
    } else if (mode === 'search' && pins.size === 0) {
      hint = fixed ? 'Both results now have titles. The number of results can change.' :
        'The second result uses “name”. A client reading “title” would display a blank row.';
    }
    status(r.passed ? 'pass' : 'fail', r.passed ? 'Passed' : 'Failed',
      r.passed ? 'Response matches the contract' : n + (r.truncated ? '+' : '') + (n === 1 ? ' issue to review' : ' issues to review'), hint);
    for (const [i, c] of r.changes.entries()) {
      const li = document.createElement('li'), key = document.createElement('code');
      key.textContent = c.path || '(root)';
      const info = document.createElement('span');
      info.textContent = changeText(c);
      li.append(key, info);
      const loc = result.locations?.[i];
      if (loc?.line && loc.start >= 0 && loc.end > loc.start && loc.end <= after.value.length) {
        const jump = document.createElement('button');
        jump.type = 'button';
        const where = (c.reason === 'missing' ? 'Parent on line ' : 'Line ') + loc.line;
        jump.textContent = where + ' ↑';
        jump.setAttribute('aria-label', where + ' in After for ' + key.textContent);
        jump.setAttribute('aria-controls', 'api-after');
        jump.onclick = () => locate(jump, where + ' · ' + key.textContent, loc);
        li.append(jump);
      }
      el('changes').append(li);
    }
    if (sample) {
      el('fix').hidden = false;
      el('fix').textContent = fixed ? 'Replay the change' : 'Try the fixed response →';
      if (mode === 'checkout' && !fixed && (!pins.size || (pins.size === 1 && pins.has('/total')))) {
        el('pin-demo').hidden = false;
        el('pin-demo').textContent = pins.has('/total') ? 'Compare without the pin' : 'Pin /total and compare';
      }
      el('own').hidden = !r.passed;
    }
  }
  const maxBytes = 1024 * 1024;
  const tooLarge = value => value.length > maxBytes ||
    (value.length > maxBytes / 3 && new TextEncoder().encode(value).length > maxBytes);
  async function compare(id, focus) {
    const a = before.value, b = after.value;
    const large = tooLarge(a) ? 'Before' : tooLarge(b) ? 'After' : '';
    if (large || !a.trim()) {
      if (large) status('warning', 'Too large', large + ' exceeds 1 MiB.', 'Use a smaller JSON response.');
      else status('ready', 'Ready', 'Paste a known-good response to start.', 'Use up to 1 MiB of JSON in each box.');
      if (focus) showReport();
      return;
    }
    try {
      await loadGate();
      if (id !== revision) return;
      render(JSON.parse(window.deployvouchAPI(a, b.trim() ? b : '', JSON.stringify([...pins]))));
    } catch {
      if (id !== revision) return;
      status('warning', 'Unavailable', 'Could not load the local checker.', 'Retry with Compare responses. Your input is still here.');
    }
    if (focus) showReport();
  }
  function queue(delay = 0, focus = false) {
    invalidate();
    status('ready', 'Checking', 'Comparing responses…');
    const id = revision;
    pending = setTimeout(() => compare(id, focus), delay);
  }
  function edit(side) {
    if (side === before && mode !== 'custom') {
      pins.clear();
      renderPins();
    }
    selectMode('custom');
    queue(220);
  }
  function start() {
    if (active) return;
    active = true;
    queue();
  }
  for (const b of buttons) b.onclick = () => choose(b.dataset.apiExample);
  for (const input of [before, after]) input.oninput = () => edit(input);
  selector.onchange = () => {
    if (selector.value) {
      pins.add(selector.value);
      renderPins();
      queue();
    }
  };
  el('run').onclick = () => queue(0, true);
  el('pin-demo').onclick = () => {
    if (pins.has('/total')) pins.delete('/total');
    else pins.add('/total');
    renderPins();
    queue(0, true);
  };
  el('own').onclick = () => {
    choose('custom');
    before.closest('.api-editors').scrollIntoView({block:'center'});
  };
  el('copy-pr').onclick = async () => {
    const id = revision;
    const copied = await copyText(el('pr-text').value);
    if (id !== revision) return;
    el('copy-pr').textContent = copied ? 'Copied ✓' : 'Select text';
    if (!copied) {
      el('pr-text').hidden = false;
      el('pr-text').select();
    }
    setTimeout(() => { if (id === revision) el('copy-pr').textContent = 'Copy for PR'; }, 1800);
  };
  el('fix').onclick = () => {
    fixed = !fixed;
    after.value = fixed ? examples[mode].fixed : examples[mode].after;
    queue(0, true);
  };
  for (const b of document.querySelectorAll('[data-open-api]')) {
    b.onclick = () => {
      fileSide = el(b.dataset.openApi);
      el('file').value = '';
      el('file').click();
    };
  }
  el('file').onchange = async () => {
    const file = el('file').files[0], target = fileSide;
    if (!file || !target) return;
    invalidate();
    status('ready', 'Reading', 'Opening JSON locally…');
    const id = revision;
    try {
      if (!file.size || file.size > maxBytes) throw Error();
      const value = new TextDecoder('utf-8', {fatal: true}).decode(await file.arrayBuffer());
      if (id !== revision) return;
      if (!value.trim()) throw Error();
      target.value = value;
      edit(target);
    } catch {
      if (id !== revision) return;
      status('warning', 'Check file', 'Choose a nonempty UTF-8 JSON file up to 1 MiB.', 'Your previous input is unchanged.');
      showReport();
    }
  };
  before.value = examples.checkout.before;
  after.value = examples.checkout.after;
  pins = new Set(examples.checkout.pins);
  renderPins();
  if ('IntersectionObserver' in window) {
    const observer = new IntersectionObserver(entries => {
      if (entries.some(e => e.isIntersecting)) { observer.disconnect(); start(); }
    });
    // The preceding simulator can reveal this section's heading as it
    // collapses. Wait for the actual editor before loading WebAssembly.
    observer.observe(before);
  } else start();
})();
