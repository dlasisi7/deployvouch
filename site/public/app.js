const $ = id => document.getElementById(id);
let ready = null;

function loadGate() {
  if (!ready) {
    ready = (async () => {
      const go = new Go();
      const res = await fetch('deployvouch.wasm');
      const { instance } = 'instantiateStreaming' in WebAssembly && res.headers.get('content-type') === 'application/wasm'
        ? await WebAssembly.instantiateStreaming(res, go.importObject)
        : await WebAssembly.instantiate(await res.arrayBuffer(), go.importObject);
      go.run(instance);
    })();
  }
  return ready;
}

const esc = s => String(s).replace(/[&<>"]/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));

const VERDICT = {
  deny: 'Blocked. This plan should not be applied.',
  review: 'Needs a human approval before apply.',
  allow: 'No blocking findings under this policy.',
};

function render(out) {
  if (out.error) {
    $('result').innerHTML = `<p class="error">${esc(out.error)}</p>`;
    return;
  }
  const r = out.result, c = r.changes;
  const findings = r.findings.filter(f => !f.waived && f.severity !== 'info');
  const notices = r.findings.filter(f => !f.waived && f.notice);
  $('result').innerHTML = `
    <div class="verdict ${r.decision}">${esc(VERDICT[r.decision])}</div>
    <p class="summary">${c.create} to create, ${c.update} to update, ${c.replace} to replace, ${c.delete} to destroy. Plan sha256 ${esc(r.plan_sha256.slice(0, 12))}</p>
    ${findings.map(f => `
      <div class="finding">
        <div class="head"><span class="sev ${f.severity}">${esc(f.severity)}</span><b>${esc(f.rule)}</b><span class="addr">${esc(f.address)}</span></div>
        <p>${esc(f.message)}</p>
      </div>`).join('')}
    ${notices.map(f => `
      <div class="finding">
        <div class="head"><span class="sev info">notice</span><b>${esc(f.rule)}</b><span class="addr">${esc(f.address)}</span></div>
        <p>${esc(f.message)}</p>
      </div>`).join('')}`;
}

const busy = on => { for (const b of document.querySelectorAll('#run, [data-plan]')) b.disabled = on; };

async function runGate() {
  if (!$('plan').value.trim()) {
    $('status').textContent = 'Paste a plan first.';
    return;
  }
  busy(true);
  $('status').textContent = 'Loading the gate…';
  try {
    await loadGate();
  } catch (e) {
    $('status').textContent = 'Could not load the gate. Refresh and try again.';
    busy(false);
    return;
  }
  try {
    $('status').textContent = '';
    render(JSON.parse(globalThis.deployvouchGate($('plan').value.trim(), '')));
  } catch (e) {
    $('result').innerHTML = `<p class="error">Something went wrong reading that plan: ${esc(e.message)}</p>`;
  } finally {
    busy(false);
  }
}

$('run').addEventListener('click', runGate);

for (const btn of document.querySelectorAll('[data-plan]')) {
  btn.addEventListener('click', async () => {
    busy(true);
    $('status').textContent = 'Loading the example…';
    try {
      const res = await fetch(btn.dataset.plan);
      if (!res.ok) throw new Error(res.status);
      $('plan').value = JSON.stringify(await res.json(), null, 2);
    } catch {
      $('status').textContent = 'Could not load the example. Refresh and try again.';
      $('result').innerHTML = '';
      busy(false);
      return;
    }
    await runGate();
  });
}

$('wl').addEventListener('submit', async e => {
  e.preventDefault();
  const data = Object.fromEntries(new FormData(e.target));
  const btn = e.target.querySelector('button');
  btn.disabled = true;
  $('wlstatus').textContent = 'Sending…';
  try {
    const res = await fetch('/api/waitlist', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(data) });
    const out = await res.json().catch(() => ({}));
    if (!res.ok) throw Error(out.error || 'Something went wrong.');
    e.target.outerHTML = '<p class="ok">Thanks. You\'re on the list, and I\'ll be in touch.</p>';
  } catch (err) {
    $('wlstatus').textContent = err.message;
    btn.disabled = false;
  }
});

const DEMO = [
  ['cmd', '$ deployvouch run --checks checks.yaml -- ./deploy.sh', 500],
  ['dim', 'deploy.sh: uploading assets...', 500],
  ['dim', 'deploy.sh: release published', 350],
  ['dim', 'deploy.sh: done (exit 0)', 700],
  ['', '', 150],
  ['ok', '  [PASS] the plan that was approved is what the state holds', 380],
  ['ok', '  [PASS] all 18 services run the new image', 380],
  ['bad', '  [FAIL] site serves this release: sha is "4e2497a5", expected "7a89b98c"', 520],
  ['', '', 150],
  ['warn', 'deployvouch: the command exited 0, but its expected outcomes did not happen', 450],
  ['dim', 'deployvouch: signed receipt run-20261209T191655Z.json', 300],
  ['bad', 'exit 4', 0],
];

let demoRun = 0;
async function playDemo() {
  const run = ++demoRun, el = $('demo');
  const still = matchMedia('(prefers-reduced-motion: reduce)').matches;
  el.textContent = '';
  for (const [cls, text, wait] of DEMO) {
    const line = document.createElement('span');
    if (cls) line.className = 't-' + cls;
    el.append(line, '\n');
    if (cls === 'cmd' && !still) {
      for (const ch of text) {
        if (run !== demoRun) return;
        line.textContent += ch;
        await new Promise(r => setTimeout(r, 22));
      }
    } else {
      line.textContent = text;
    }
    if (!still) await new Promise(r => setTimeout(r, wait));
    if (run !== demoRun) return;
  }
  const cur = document.createElement('span');
  cur.className = 'cursor';
  el.append(cur);
}
$('replay').addEventListener('click', playDemo);
playDemo();

async function copyText(text) {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch (e) {
    // In-app browsers often block the clipboard API.
    const ta = document.createElement('textarea');
    ta.value = text;
    ta.setAttribute('readonly', '');
    ta.style.cssText = 'position:fixed;top:0;left:0;opacity:0';
    document.body.append(ta);
    ta.select();
    ta.setSelectionRange(0, text.length);
    let ok = false;
    try { ok = document.execCommand('copy'); } catch (e2) {}
    ta.remove();
    return ok;
  }
}
for (const btn of document.querySelectorAll('.code .copy')) {
  btn.addEventListener('click', async () => {
    const ok = await copyText(btn.closest('.code').querySelector('pre').textContent);
    btn.textContent = ok ? 'Copied' : 'Select and copy';
    btn.classList.toggle('done', ok);
    clearTimeout(btn.resetTimer);
    btn.resetTimer = setTimeout(() => { btn.textContent = 'Copy'; btn.classList.remove('done'); }, 1800);
  });
}
