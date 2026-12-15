(() => {
  const byId = id => document.getElementById('sim-' + id);
  const target = '7a89b98';
  const previous = '4b17fd2';
  const scenarios = {
    stale: {
      question: 'Which pool gets the traffic?',
      intro: 'Both pools are healthy. Check the build customers reach through the public route.',
      action: 'Check the public route',
      incident: 'Version mismatch',
      finding: 'The old pool still serves every request.',
      explanation: 'Green has the intended build. The public route sends 100% of traffic to blue.',
      choices: [
        ['Clear the cache', 'The origin itself returned the old build. Clearing cached copies leaves the traffic split unchanged.'],
        ['Route traffic to green', null]
      ],
      resolved: 'Traffic now reaches the new build.',
      proof: 'The public route served 7a89b98 with all traffic on green. The deployment needed a routing change.'
    },
    missing: {
      question: 'Can this response identify the build?',
      intro: 'The service responds successfully. Check whether its JSON proves which release is running.',
      action: 'Check release metadata',
      incident: 'Missing evidence',
      finding: 'The response has no sha field.',
      explanation: 'HTTP 200 proves the service replied. The current build remains unknown.',
      choices: [
        ['Expose the embedded build SHA', null],
        ['Accept HTTP 200 alone', 'Removing the version check would let any healthy release pass. Keep the assertion and supply independent build metadata.']
      ],
      resolved: 'The service now identifies its build.',
      proof: 'The endpoint reports the SHA embedded at build time. It matches the intended commit. No traffic switch was needed.'
    },
    timeout: {
      question: 'Can the verifier reach checkout?',
      intro: 'The pipeline finished, but the service may be unreachable. Test the route with a five-second timeout.',
      action: 'Test connectivity',
      incident: 'Timeout · version unknown',
      finding: 'No HTTP response arrived in five seconds.',
      explanation: 'The gateway has no reachable upstream. There is no version evidence yet.',
      choices: [
        ['Wait another 30 seconds', 'The gateway still has no upstream. Waiting longer cannot restore the route.'],
        ['Restore the upstream route', null]
      ],
      resolved: 'Connectivity and version both verified.',
      proof: 'The first reachable response exposed an old build. After the traffic switch, checkout returned 7a89b98 in 84 ms.'
    }
  };
  const run = byId('run');
  const options = document.querySelectorAll('[data-case]');
  let scenario = 'stale';
  let phase = 'ready';
  let connected = false;
  let repaired = false;
  let elapsed = 5;
  function count(event) {
    try {
      if (navigator.doNotTrack === '1' || navigator.globalPrivacyControl || sessionStorage.getItem(event)) return;
      const body = new Blob([JSON.stringify({event})], {type: 'application/json'});
      if (navigator.sendBeacon('/api/activation', body)) sessionStorage.setItem(event, '1');
    } catch { /* Simulation works without storage or network. */ }
  }
  function response() {
    if (!connected) return null;
    if (scenario === 'missing' && !repaired) return { healthy: true };
    return { sha: repaired ? target : previous };
  }

  function trace(body) {
    const lines = ['Pipeline       exit 0', 'Expected SHA   ' + target, ''];
    if (scenario === 'timeout') lines.push('Upstream       ' + (connected ? 'reachable' : 'unreachable'));
    if (scenario === 'stale' || (scenario === 'timeout' && connected)) {
      lines.push('Blue  ' + previous + '  ' + (repaired ? '  0%' : '100%'),
                 'Green ' + target + '  ' + (repaired ? '100%' : '  0%'));
    }
    if (scenario === 'missing') lines.push('Required field   sha');
    lines.push('', 'GET /release.json');
    if (body) lines.push('HTTP 200 · 84 ms', JSON.stringify(body));
    else lines.push('No response · ' + elapsed + ' s');
    byId('trace').textContent = lines.join('\n');
  }

  function render(feedback) {
    const current = scenarios[scenario];
    const body = response();
    const issue = !body ? 'timeout' : !body.sha ? 'missing' : body.sha !== target ? 'stale' : null;
    const finding = scenarios[issue];
    const ready = phase === 'ready';
    const complete = !issue;
    trace(body);
    options.forEach(b => b.setAttribute('aria-pressed', String(b.dataset.case === scenario)));
    const status = byId('status');
    const state = ready ? 'ready' : issue || 'pass';
    status.closest('.sim-out').dataset.state = state;
    byId('exit').textContent = ready ? 'Ready' : complete ? 'Exit 0' : 'Exit 4';
    status.textContent = ready ? 'Awaiting verification' : complete ? 'Verified' : finding.incident;
    const stop = { ready: 1, timeout: 1, missing: 2, stale: 3, pass: 4 }[state];
    Array.from(byId('path').children).forEach((node, i) => {
      const stage = i < stop ? 'passed' : i === stop && !ready ? 'failed' : 'pending';
      node.dataset.stage = stage;
      node.setAttribute('aria-label', node.textContent + ' ' + stage);
    });
    run.classList.toggle('primary', ready);
    byId('result').textContent = ready ? current.question : complete ? current.resolved : finding.finding;
    byId('tip').textContent = feedback || (ready ? current.intro : complete ? current.proof : finding.explanation);
    run.textContent = ready ? current.action + ' →' : 'Reset scenario';
    const actions = byId('actions');
    actions.replaceChildren();
    if (ready || complete) return;
    const label = document.createElement('strong');
    label.textContent = 'Choose a response to recheck';
    actions.append(label);
    for (const [text, wrong] of finding.choices) {
      const button = document.createElement('button');
      button.className = 'btn';
      button.type = 'button';
      button.textContent = text;
      button.addEventListener('click', () => {
        if (wrong) {
          if (issue === 'timeout') elapsed += 30;
          render(wrong);
        } else if (issue === 'timeout') {
          connected = true;
          render('The route is back, but the endpoint returned 4b17fd2. The intended build is on green. Which pool should receive traffic?');
        } else {
          repaired = true;
          render();
          count('demo_recovered');
        }
        showOutcome();
      });
      actions.append(button);
    }
  }

  // Keep the explanation and the next decision together on small screens.
  // Focusing a partially visible status alone can leave both off screen.
  function showOutcome() {
    const status = byId('status');
    const panel = status.closest('.sim-out');
    const actions = byId('actions');
    status.focus({preventScroll: true});
    const top = panel.getBoundingClientRect().top;
    const bottom = (actions.childElementCount ? actions : panel).getBoundingClientRect().bottom;
    if (top < 72 || bottom > window.innerHeight) {
      panel.scrollIntoView({block: 'start', behavior: 'instant'});
    }
  }

  function reset(name) {
    scenario = name;
    connected = name !== 'timeout';
    repaired = false;
    elapsed = 5;
    phase = 'ready';
    render();
  }
  options.forEach(b => b.addEventListener('click', () => reset(b.dataset.case)));
  run.addEventListener('click', () => {
    if (phase !== 'ready') return reset(scenario);
    phase = 'checking';
    render();
    showOutcome();
    count('demo_checked');
  });
  reset('stale');
  const yaml = byId('yaml').textContent + '\n';
  byId('download').href = URL.createObjectURL(new Blob([yaml], {type: 'application/octet-stream'}));
  byId('download').addEventListener('click', () => count('checks_exported'));
  byId('copy').addEventListener('copied', () => count('checks_exported'));
})();
