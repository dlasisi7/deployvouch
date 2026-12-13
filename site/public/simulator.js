(() => {
  const byId = id => document.getElementById('sim-' + id);
  const scenarios = {
    stale: ['HTTP 200', '4b17fd2', 'Customers still get the old release.', 'Check the rollout, traffic split and cached responses. Switch the simulated endpoint to the intended build and check again.'],
    missing: ['HTTP 200', 'No SHA', 'The response has no release ID.', 'A healthy response alone cannot prove the version. Restore the sha field using metadata from the build.'],
    timeout: ['After 5 s', 'No response', 'The endpoint timed out.', 'Check routing and service logs. A timeout leaves the release unknown. Restore connectivity and repeat the check.']
  };
  const run = byId('run');
  const options = document.querySelectorAll('[data-case]');
  let scenario = 'stale';
  let phase = 'ready';
  function count(event) {
    try {
      if (navigator.doNotTrack === '1' || navigator.globalPrivacyControl || sessionStorage.getItem(event)) return;
      const body = new Blob([JSON.stringify({event})], {type: 'application/json'});
      if (navigator.sendBeacon('/api/activation', body)) sessionStorage.setItem(event, '1');
    } catch { /* Simulation works without storage or network. */ }
  }
  function render(next) {
    phase = next;
    const [status, sha, issue, tip] = scenarios[scenario];
    const done = next === 'pass';
    const failed = next === 'fail';
    options.forEach(b => b.setAttribute('aria-pressed', String(!done && b.dataset.case === scenario)));
    byId('response').textContent = done ? 'HTTP 200' : status;
    byId('sha').textContent = done ? '7a89b98' : sha;
    byId('status').parentElement.dataset.state = next;
    byId('status').textContent = done ? 'Verified · exit 0' : failed ? 'Verification failed · exit 4' : 'Awaiting verification';
    byId('result').textContent = done ? 'Checkout serves 7a89b98.' : failed ? issue : 'Is checkout up to date?';
    byId('tip').textContent = done ? 'The release matches the build. Open the project check below to run the same comparison in your pipeline.' : failed ? tip : 'Run the check to see whether this deployment delivered the intended change.';
    run.textContent = done ? 'Reset demo' : failed ? 'Simulate fix and recheck →' : 'Verify release →';
  }
  options.forEach(b => b.addEventListener('click', () => {
    scenario = b.dataset.case;
    render('ready');
  }));
  run.addEventListener('click', () => {
    if (phase === 'ready') { render('fail'); count('demo_checked'); }
    else if (phase === 'fail') { render('pass'); count('demo_recovered'); }
    else render('ready');
  });
  const yaml = byId('yaml').textContent + '\n';
  byId('download').href = URL.createObjectURL(new Blob([yaml], {type: 'application/octet-stream'}));
  byId('download').addEventListener('click', () => count('checks_exported'));
  byId('copy').addEventListener('click', async () => {
    const ok = await copyText(yaml);
    byId('copy').textContent = ok ? 'Copied' : 'Select the YAML above to copy';
    if (ok) count('checks_exported');
  });
})();
