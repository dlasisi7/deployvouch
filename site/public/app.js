// iPhones zoom into a text box with text under 16px when it is tapped. A maximum scale stops that
// zoom; iOS still lets people pinch to zoom, so it is set there only.
if (/iP(hone|ad|od)/.test(navigator.userAgent) || (navigator.platform === 'MacIntel' && navigator.maxTouchPoints > 1)) {
  const vp = document.querySelector('meta[name=viewport]');
  if (vp && !/maximum-scale/.test(vp.content)) vp.setAttribute('content', vp.content + ', maximum-scale=1');
}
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
    })().catch(error => { ready = null; throw error; });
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
    const why = String(out.error).replace(/^your plan /, 'This ').replace(/^your text /, 'This text ');
    $('result').innerHTML = `<p class="error">${esc(why.charAt(0).toUpperCase() + why.slice(1))}</p>`;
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
      </div>`).join('')}
    ${(r.policy_overrides || []).length ? `<p class="summary unchecked">Policy overrides in effect: ${esc(r.policy_overrides.join('; '))}.</p>` : ''}
    ${(r.unchecked_types || []).length ? `<p class="summary unchecked">No rule of its own: <span class="addr">${esc(r.unchecked_types.join(', '))}</span>. On ${r.unchecked_types.length === 1 ? 'this type' : 'these types'} the gate only read settings with a common name, such as a public switch or an encryption flag.</p>` : ''}`;
}

// Counts what is in flight, so one load finishing does not re-enable the buttons under another.
let pending = 0;
const busy = on => {
  pending = Math.max(0, pending + (on ? 1 : -1));
  for (const b of document.querySelectorAll('#run, #own, #open, [data-plan]')) b.disabled = pending > 0;
};
// The latest thing the visitor asked for. An older load that finishes late gives way to it.
let turn = 0;

const EMPTY = $('result').innerHTML;
const mark = active => { for (const b of document.querySelectorAll('#run, #own, #open, [data-plan]')) b.classList.toggle('primary', b === active); };
// Draws the eye to the box that just changed.
const nudge = el => { el.classList.remove('nudge'); void el.offsetWidth; el.classList.add('nudge'); };
let touched = false;
// The example's running state is written to show the change, so the note about removals doesn't apply to it.
let exampleLive = false;
const where = () => matchMedia('(max-width:860px)').matches ? 'below' : 'on the right';
// A big file is kept here and not put in the box, which would freeze the page.
let held = null;
const HINT = $('plan').placeholder;
const BIG = 1500000;
const size = n => n < 1048576 ? `${Math.max(1, Math.round(n / 1024))} KB` : `${(n / 1048576).toFixed(1)} MB`;
function setPlan(text) {
  held = null;
  $('plan').placeholder = HINT;
  $('plan').value = text;
  $('plan').scrollTop = 0;
}
const planText = () => (held ? held.text : $('plan').value).trim();
function invalidateResult() {
  turn++;
  touched = true;
  exampleLive = false;
  $('result').replaceChildren();
  mark($('run'));
  $('status').textContent = 'The input changed. Run the check to see a new result.';
}
$('live').addEventListener('input', invalidateResult);
// Text that replaces the whole box is new YAML, so running state pasted for the old one no longer fits.
$('plan').addEventListener('paste', () => {
  const box = $('plan');
  if (box.selectionStart === 0 && box.selectionEnd === box.value.length) {
    $('live').value = '';
    $('livebox').open = false;
  }
});
$('plan').addEventListener('input', () => {
  invalidateResult();
  if (held) setPlan($('plan').value);
});

async function runGate(done) {
  const mine = ++turn;
  const text = planText();
  $('result').replaceChildren();
  if (!text) {
    $('status').textContent = 'The box above is empty. Paste your plan or YAML into it, or press an example button.';
    $('result').innerHTML = EMPTY;
    $('plan').focus();
    nudge($('plan'));
    return;
  }
  let doc = null;
  try { doc = JSON.parse(text); } catch {}
  const isPlan = doc && typeof doc === 'object' && !doc.kind && ('planned_values' in doc || 'resource_changes' in doc || 'format_version' in doc);
  const k8s = !isPlan && (doc ? Array.isArray(doc) || (typeof doc === 'object' && 'kind' in doc) : /^\s*-?\s*kind\s*:/m.test(text));
  if (!doc && !k8s) {
    $('status').textContent = '';
    $('result').innerHTML = '<p class="error">That is not a JSON plan or Kubernetes YAML. Paste the output of <code>terraform show -json tfplan</code>, or your Kubernetes YAML, or load an example.</p>';
    nudge($('result'));
    return;
  }
  const live = $('live').value.trim();
  busy(true);
  $('status').textContent = 'Loading the gate…';
  try {
    await loadGate();
  } catch (e) {
    if (mine === turn) $('status').textContent = 'Could not load the gate. Press Run the check to retry.';
    busy(false);
    return;
  }
  try {
    if (mine !== turn) return;
    const out = JSON.parse(k8s ? globalThis.deployvouchK8sGate(text, live) : globalThis.deployvouchGate(text, ''));
    render(out);
    const fresh = !k8s ? '' : !live ? ' Nothing was added for what is running now, so every object was judged as new.'
      : out.unmatched_live ? ' None of these objects matched what is running now, so every one was judged as new. Check the names and namespaces.'
      : out.unseen && !exampleLive ? ' Settings the YAML removes can\'t be seen here, only what it sets. The command line sees removals by asking the cluster.' : '';
    $('status').textContent = (typeof done === 'string' ? done : `Checked your ${k8s ? 'YAML' : 'plan'}. The result is ${where()}.`) + fresh;
    nudge($('result'));
  } catch (e) {
    $('status').textContent = '';
    $('result').innerHTML = `<p class="error">Something went wrong reading that input: ${esc(e.message)}</p>`;
  } finally {
    busy(false);
  }
}

$('run').addEventListener('click', () => runGate());

$('own').addEventListener('click', () => {
  turn++;
  exampleLive = false;
  touched = true;
  setPlan('');
  $('live').value = '';
  $('result').innerHTML = EMPTY;
  mark($('own'));
  $('status').textContent = 'Paste your plan or YAML into the box above, then press Run the check.';
  $('plan').focus();
  nudge($('plan'));
});

// auto is the load nobody asked for: it gives way to anything the visitor does meanwhile.
async function loadExample(btn, auto) {
  const mine = ++turn;
  const yielded = () => mine !== turn || (auto && (touched || held || $('plan').value));
  busy(true);
  if (!auto) $('status').textContent = `Loading the ${btn.dataset.name}…`;
  try {
    const get = async url => {
      const res = await fetch(url);
      if (!res.ok) throw new Error(res.status);
      return url.endsWith('.json') ? JSON.stringify(await res.json(), null, 2) : res.text();
    };
    const text = await get(btn.dataset.plan);
    const live = btn.dataset.live ? await get(btn.dataset.live) : '';
    if (yielded()) {
      busy(false);
      return;
    }
    setPlan(text);
    $('live').value = live;
    $('livebox').open = !!live;
    exampleLive = !!live;
    $('plan').scrollTop = 0;
    mark(btn);
  } catch {
    if (!auto && mine === turn) {
      $('status').textContent = 'Could not load the example. Refresh and try again.';
      $('result').innerHTML = EMPTY;
    }
    busy(false);
    return;
  }
  await runGate(`Showing the ${btn.dataset.name}. The result is ${where()}.`);
  busy(false);
  if (auto) relanding();
}

// The auto-loaded example grows the page while a link below it is still scrolling there.
let jump = null;
document.addEventListener('click', e => {
  const a = e.target.closest('a[href^="#"]');
  const t = a && document.getElementById(decodeURIComponent(a.getAttribute('href').slice(1)));
  if (t) jump = { t, at: Date.now() };
});
function relanding() {
  if (!jump || Date.now() - jump.at > 4000) return;
  if (!($('try').compareDocumentPosition(jump.t) & Node.DOCUMENT_POSITION_FOLLOWING)) return;
  jump.t.scrollIntoView({ behavior: 'auto' });
  jump = null;
}
for (const btn of document.querySelectorAll('[data-plan]')) {
  btn.addEventListener('click', () => { touched = true; loadExample(btn); });
}

async function openFile(file) {
  if (!file) return;
  const mine = ++turn;
  touched = true;
  busy(true);
  $('result').replaceChildren();
  $('status').textContent = `Reading ${file.name}…`;
  let text;
  try {
    text = await file.text();
  } catch {
    if (mine === turn) $('status').textContent = `Could not read ${file.name}.`;
    busy(false);
    return;
  }
  if (mine !== turn) {
    busy(false);
    return;
  }
  if (!text.trim()) {
    $('status').textContent = `${file.name} is empty.`;
    busy(false);
    return;
  }
  if (text.length > BIG) {
    setPlan('');
    held = { text };
    $('plan').placeholder = `${file.name} (${size(file.size)}) is loaded from your computer. It is too big to show in this box.\n\nPress Paste my own to clear it.`;
  } else {
    setPlan(text);
  }
  $('live').value = '';
  $('livebox').open = false;
  mark($('open'));
  await runGate(`Checked ${file.name} (${size(file.size)}). It was read in your browser and not uploaded. The result is ${where()}.`);
  busy(false);
}
$('open').addEventListener('click', () => $('file').click());
$('file').addEventListener('change', () => { openFile($('file').files[0]); $('file').value = ''; });
for (const ev of ['dragenter', 'dragover']) {
  $('plan').addEventListener(ev, e => { e.preventDefault(); $('plan').classList.add('drop'); });
}
$('plan').addEventListener('dragleave', () => $('plan').classList.remove('drop'));
$('plan').addEventListener('drop', e => {
  $('plan').classList.remove('drop');
  const file = e.dataTransfer && e.dataTransfer.files[0];
  if (!file) return;
  e.preventDefault();
  openFile(file);
});

// Fetches the gate once the page has loaded and the phone is idle, so the playground is ready by the
// time someone scrolls to it. Skipped when the visitor asked to save data.
addEventListener('load', () => {
  if (navigator.connection && navigator.connection.saveData) return;
  const idle = window.requestIdleCallback || (fn => setTimeout(fn, 1500));
  idle(() => loadGate().catch(() => { ready = null; }), { timeout: 4000 });
});

// Shows the first example once the section is on screen, so the box is never empty by default.
if ('IntersectionObserver' in window) {
  const first = new IntersectionObserver(entries => {
    if (!entries.some(e => e.isIntersecting)) return;
    first.disconnect();
    if (!touched && !$('plan').value) loadExample($('example'), true);
  }, { threshold: 0.25 });
  first.observe($('try'));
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
    if (!res.ok || out.ok !== true) throw Error(out.error || 'Could not confirm your signup. Please try again.');
    e.target.outerHTML = '<p class="ok">Thanks. You\'re on the list, and I\'ll be in touch.</p>';
  } catch (err) {
    $('wlstatus').textContent = err.message;
    btn.disabled = false;
  }
});

const DEMO = [
  ['cmd', '$ deployvouch run --checks checks.yaml -- kubectl set image deployment/shop web=nginx:1.29.9', 500],
  ['dim', 'deployment.apps/shop image updated', 900],
  ['', '', 150],
  ['bad', '  [FAIL] the rollout finished: deployment default/shop: 3 old replica(s) are still running', 450],
  ['bad', '  [FAIL] every shop pod is running: probe output: items[*].status.phase is "Pending", expected "Running"', 520],
  ['', '', 150],
  ['warn', 'deployvouch: the command exited 0, but its expected outcomes did not happen', 450],
  ['dim', 'deployvouch: receipt run-20261209T221254Z.json', 300],
  ['bad', 'exit 4', 0],
];

const WALK = [
  { tab: 'Gate the plan', say: 'The agent wrote a Terraform plan. Gate it before anything is applied.', lines: [
    ['cmd', '$ deployvouch gate --plan plan.json', 400],
    ['bad', 'deployvouch gate: DENY (create 11, update 0, replace 0, destroy 0)', 350],
    ['bad', '  [DENY] SW003 google_compute_firewall.ssh (create): Opens port 22 (SSH) to 0.0.0.0/0, which is the whole internet.', 300],
    ['bad', '  [DENY] SW004 google_project_iam_member.owner (create): Grants roles/owner on the whole project to user:someone@example.com, which is full control including who else has access.', 300],
    ['bad', '  [DENY] SW005 google_sql_database_instance.db (create): Authorizes 0.0.0.0/0, so the database accepts connections from the whole internet.', 300],
    ['bad', '  [DENY] SW005 google_storage_bucket_iam_member.public (create): Grants roles/storage.objectViewer to allUsers, so anyone on the internet gets that access.', 300],
    ['warn', '  [REVIEW] SW004 kubernetes_cluster_role_binding_v1.ci (create): Binds cluster-admin across the whole cluster to ci, which is full control of it.', 300],
    ['warn', '  [REVIEW] SW005 kubernetes_service_v1.public (create): This LoadBalancer Service has no source range limit and no internal annotation, so the cloud gives it a public address open to everyone.', 300],
    ['dim', '  … 2 more to review', 300],
    ['dim', 'deployvouch: receipt gate-20261209T221108Z.json', 300],
    ['bad', 'exit 2', 0],
  ] },
  { tab: 'Deploy', say: 'Next, a deploy. The agent ships a new image and the pipeline goes green.', lines: [
    ['cmd', '$ kubectl set image deployment/shop web=nginx:1.29.9', 500],
    ['dim', 'deployment.apps/shop image updated', 500],
    ['ok', 'exit 0', 0],
  ] },
  { tab: 'Catch it', say: 'Exit 0 is not proof. Ask the cluster what is really running.', lines: [
    ['cmd', '$ deployvouch verify --checks checks.yaml', 900],
    ['bad', '  [FAIL] the rollout finished: deployment default/shop: 3 old replica(s) are still running', 450],
    ['bad', '  [FAIL] every shop pod is running: probe output: items[*].status.phase is "Pending", expected "Running"', 450],
    ['dim', 'deployvouch: receipt verify-20261209T221138Z.json', 300],
    ['bad', 'exit 4', 0],
  ] },
  { tab: 'Fix it', say: 'Ship the fix with the check built in.', lines: [
    ['cmd', '$ deployvouch run --checks checks.yaml -- kubectl set image deployment/shop web=nginx:1.28', 500],
    ['dim', 'deployment.apps/shop image updated', 900],
    ['ok', '  [PASS] the rollout finished: deployment default/shop finished rolling out (3 of 3 replicas updated and available)', 450],
    ['ok', '  [PASS] every shop pod is running: probe output meets 1 expectation(s)', 450],
    ['dim', 'deployvouch: receipt run-20261209T221147Z.json', 300],
    ['ok', 'exit 0', 0],
  ] },
  { tab: 'Signed proof', say: 'Every step left a signed receipt that anyone can check.', lines: [
    ['cmd', '$ deployvouch receipt verify --public-key "$KEY" .deployvouch/receipts/*.json', 500],
    ['ok', 'OK  gate-20261209T221108Z.json: gate deny by agent:deploy-bot (signature valid)', 400],
    ['ok', 'OK  verify-20261209T221138Z.json: verify silent_failure by agent:deploy-bot (signature valid)', 400],
    ['ok', 'OK  run-20261209T221147Z.json: run verified by agent:deploy-bot (signature valid)', 0],
  ] },
];

const still = () => matchMedia('(prefers-reduced-motion: reduce)').matches;
const pause = ms => new Promise(r => setTimeout(r, ms));

// reserve gives a terminal the height of its tallest output before it types, so the page below
// never moves while someone is reading or using it.
function tallest(el, fill, items) {
  const probe = el.cloneNode(false);
  probe.removeAttribute('id');
  Object.assign(probe.style, { position: 'absolute', visibility: 'hidden', left: '-9999px', top: '0', minHeight: '0',
    height: 'auto', maxHeight: 'none', overflowY: 'visible', boxSizing: 'border-box', width: el.getBoundingClientRect().width + 'px' });
  el.parentNode.append(probe);
  let max = 0;
  for (const item of items) {
    fill(probe, item);
    max = Math.max(max, probe.offsetHeight);
  }
  probe.remove();
  return max;
}
function reserve(el, outputs) {
  const full = tallest(el, (p, lines) => { p.textContent = lines.map(l => l[1]).join('\n') + '\n'; }, outputs);
  // On a small screen the longest output would leave a tall empty box, so it scrolls inside instead.
  const h = Math.min(full, Math.max(320, Math.round(innerHeight * 0.55)));
  Object.assign(el.style, { minHeight: h + 'px', height: h + 'px', overflowY: h < full ? 'auto' : '' });
}
function reserveText(el, texts) {
  el.style.minHeight = tallest(el, (p, t) => { p.textContent = t; }, texts) + 'px';
}

// Types the lines into el. Resolves false if alive() turns false part way.
async function typeOut(el, lines, alive) {
  el.textContent = '';
  for (const [cls, text, wait] of lines) {
    const line = document.createElement('span');
    if (cls) line.className = 't-' + cls;
    el.append(line, '\n');
    el.scrollTop = el.scrollHeight;
    if (cls === 'cmd' && !still()) {
      for (const ch of text) {
        if (!alive()) return false;
        line.textContent += ch;
        el.scrollTop = el.scrollHeight;
        await pause(22);
      }
    } else {
      line.textContent = text;
      el.scrollTop = el.scrollHeight;
    }
    if (!still()) await pause(wait);
    if (!alive()) return false;
  }
  const cur = document.createElement('span');
  cur.className = 'cursor';
  el.append(cur);
  return true;
}

let demoRun = 0;
function playDemo() {
  const run = ++demoRun;
  typeOut($('demo'), DEMO, () => run === demoRun);
}
$('replay').addEventListener('click', playDemo);
playDemo();

let walkRun = 0;
const tabs = WALK.map((step, i) => {
  const b = document.createElement('button');
  b.type = 'button';
  b.textContent = `${i + 1}. ${step.tab}`;
  b.addEventListener('click', () => { seen?.disconnect(); playWalk(i, false); });
  $('steps').append(b);
  return b;
});

async function playWalk(i, auto) {
  const run = ++walkRun;
  for (; i < WALK.length; i++) {
    tabs.forEach((b, n) => b.setAttribute('aria-pressed', n === i));
    $('say').textContent = WALK[i].say;
    if (!await typeOut($('walk'), WALK[i].lines, () => run === walkRun)) return;
    if (!auto || still()) return;
    await pause(2600);
    if (run !== walkRun) return;
  }
}
$('walkreplay').addEventListener('click', () => { seen?.disconnect(); playWalk(0, true); });
function reserveAll() {
  reserve($('demo'), [DEMO]);
  reserve($('walk'), WALK.map(w => w.lines));
  reserveText($('say'), WALK.map(w => w.say));
}
reserveAll();
let resized;
addEventListener('resize', () => { clearTimeout(resized); resized = setTimeout(reserveAll, 150); });
playWalk(0, false);
let seen;
if ('IntersectionObserver' in window) {
  seen = new IntersectionObserver(entries => {
    if (!entries.some(e => e.isIntersecting)) return;
    seen.disconnect();
    playWalk(0, true);
  }, { threshold: 0.4 });
  seen.observe($('watch'));
}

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
const COPY_ICON = '<rect x="9" y="9" width="11" height="11" rx="2.5"/><path d="M5.5 15H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h8a2 2 0 0 1 2 2v.5"/>';
const DONE_ICON = '<path d="M5 12.5l4.5 4.5L19 7.5"/>';
for (const btn of document.querySelectorAll('.code .copy')) {
  btn.addEventListener('click', async () => {
    const ok = await copyText(btn.closest('.code').querySelector('pre').textContent);
    const icon = d => `<svg viewBox="0 0 24 24" aria-hidden="true">${d}</svg>`;
    if (ok) {
      btn.innerHTML = icon(DONE_ICON);
      btn.dispatchEvent(new Event('copied'));
    }
    else btn.textContent = 'Select and copy';
    btn.title = ok ? 'Copied' : 'Could not copy';
    btn.classList.toggle('done', ok);
    btn.classList.toggle('failed', !ok);
    clearTimeout(btn.resetTimer);
    btn.resetTimer = setTimeout(() => {
      btn.innerHTML = icon(COPY_ICON);
      btn.title = 'Copy';
      btn.classList.remove('done', 'failed');
    }, 1800);
  });
}
