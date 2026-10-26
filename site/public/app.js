const $ = id => document.getElementById(id);
let ready = null;

function loadGate() {
  if (!ready) {
    ready = (async () => {
      const go = new Go();
      const res = await fetch('shipwitness.wasm');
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
  allow: 'Safe to apply. No risky changes found.',
};

function render(out) {
  if (out.error) {
    $('result').innerHTML = `<p class="error">${esc(out.error)}</p>`;
    return;
  }
  const r = out.result, c = r.changes;
  const findings = r.findings.filter(f => !f.waived && f.severity !== 'info');
  const notices = r.findings.filter(f => !f.waived && f.severity === 'info' && f.rule === 'SW008');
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

$('run').addEventListener('click', async () => {
  const plan = $('plan').value.trim();
  if (!plan) {
    $('status').textContent = 'Paste a plan first.';
    return;
  }
  $('run').disabled = true;
  $('status').textContent = 'Loading the gate…';
  try {
    await loadGate();
  } catch (e) {
    $('status').textContent = 'Could not load the gate. Refresh and try again.';
    $('run').disabled = false;
    return;
  }
  try {
    $('status').textContent = '';
    render(JSON.parse(globalThis.shipwitnessGate(plan, '')));
  } catch (e) {
    $('result').innerHTML = `<p class="error">Something went wrong reading that plan: ${esc(e.message)}</p>`;
  } finally {
    $('run').disabled = false;
  }
});

$('example').addEventListener('click', async () => {
  $('plan').value = JSON.stringify(await (await fetch('example-plan.json')).json(), null, 2);
  $('run').click();
});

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
