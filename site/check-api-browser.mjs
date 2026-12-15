// Run from the repository root after building site assets and bin/dv.
// Uses an existing Playwright installation. All browser requests are intercepted.
import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { once } from 'node:events';
import { existsSync } from 'node:fs';
import { readFile } from 'node:fs/promises';
import { createServer } from 'node:http';
import { resolve } from 'node:path';
import { promisify } from 'node:util';

const { chromium, webkit } = await import(process.env.PLAYWRIGHT_MODULE || 'playwright');
const dv = resolve(process.env.DV || 'bin/dv');
const good = '{"token":"private-browser-sample","total":90,"cart":[{"price":100}]}';
const bad = '{"token":"rotated","total":100,"cart":[{"price":"100"}]}';

async function verifyExport(path) {
  const config = await readFile(path, 'utf8');
  assert.doesNotMatch(config, /private-browser-sample|rotated/);
  assert.match(config, /pin_sha256/);
  let body = bad;
  const server = createServer((req, res) => res.end(body));
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  try {
    const run = () => promisify(execFile)(dv, ['verify', '--receipts', '-', '--checks', path], {
      env: { PATH: process.env.PATH, API_URL: 'http://127.0.0.1:' + server.address().port },
      timeout: 10000,
    });
    await assert.rejects(run(), e => e.code === 4 && /\/total/.test(e.stderr) && /\/cart\/0\/price/.test(e.stderr));
    body = good;
    assert.match((await run()).stderr, /PASS/);
  } finally {
    server.close();
  }
}

async function check(browser, width, engine) {
  const page = await browser.newPage({ viewport: { width, height: 850 }, acceptDownloads: true, reducedMotion: 'reduce' });
  page.setDefaultTimeout(14000);
  const errors = [], leaks = [], verifier = [], analytics = [];
  await page.addInitScript(() => {
    Object.defineProperty(navigator, 'globalPrivacyControl', { value: true });
  });
  page.on('pageerror', error => errors.push(error.message));
  await page.route('**/*', async route => {
    const req = route.request(), url = new URL(req.url());
    if ((req.url() + req.postData()).includes('private-browser-sample')) leaks.push('request');
    if (url.origin !== 'https://dv.test') return route.abort();
    if (url.pathname.endsWith('.wasm')) verifier.push(url.pathname);
    if (url.pathname === '/api/visit' || url.pathname === '/api/activation') analytics.push(url.pathname);
    if (url.pathname.startsWith('/api/')) return route.fulfill({ json: { ok: true } });
    const file = 'site/public/' + (url.pathname.slice(1) || 'index.html');
    return existsSync(file) ? route.fulfill({ path: file }) : route.abort();
  });
  const api = id => page.locator('#api-' + id);
  const state = s => page.locator('#api-report[data-state=' + s + ']').waitFor();
  const jumpTo = async (path, line, selection) => {
    const button = api('changes').getByRole('button', { name: line + ' in After for ' + path, exact:true });
    await button.click();
    assert.equal(await api('after').evaluate(t => t === document.activeElement), true);
    assert.equal(await api('after').evaluate(t => t.value.slice(t.selectionStart,t.selectionEnd)), selection);
    assert.match(await api('place').textContent(), new RegExp('line [0-9]+', 'i'));
    if (line === 'Line 45') assert.ok(await api('after').evaluate(t => t.scrollTop > t.clientHeight));
    if (process.env.API_SCREENSHOTS && path === '/items/0/price') {
      await api('after').locator('..').screenshot({path: resolve(process.env.API_SCREENSHOTS,engine+'-editor-'+width+'.png')});
    }
    await api('return').click();
    assert.equal(await button.evaluate(b => b === document.activeElement), true);
  };
  const widthOK = async () => assert.equal(await page.evaluate(() => document.documentElement.scrollWidth), width);
  try {
    await page.goto('https://dv.test/');
    await page.locator('.hero a[href="#simulate"]').click();
    const report = page.locator('.sim-out');
    for (const [scenario, choices] of [['stale', [0, 1]], ['missing', [1, 0]], ['timeout', [0, 1, 1]]]) {
      await page.locator('[data-case="' + scenario + '"]').click();
      await page.locator('#sim-run').click();
      assert.equal(await report.getAttribute('data-state'), scenario);
      assert.equal(await page.locator('#sim-exit').textContent(), 'Exit 4');
      assert.equal(await page.evaluate(() => document.activeElement.id), 'sim-status');
      const actions = page.locator('#sim-actions');
      if (width < 600) {
        const box = await actions.boundingBox();
        assert.ok(box.y > 0 && box.y + box.height <= 850, 'phone shows both choices');
      }
      for (const [i, choice] of choices.entries()) {
        await actions.locator('button').nth(choice).click();
        const expected = i === 0 ? scenario : i + 1 === choices.length ? 'pass' : 'stale';
        assert.equal(await report.getAttribute('data-state'), expected);
      }
      assert.equal(await page.locator('#sim-exit').textContent(), 'Exit 0');
      await page.locator('#sim-run').click();
      assert.equal(await report.getAttribute('data-state'), 'ready');
    }
    assert.deepEqual(analytics, [], 'privacy preference covers arrival and simulator events');
    assert.deepEqual(verifier, [], 'the simulator runs without fetching the verifier');
    await page.locator('nav a[href="#docs"]').click();
    await page.locator('#guide-body p').first().waitFor();
    assert.match(await page.locator('#guide-body').innerText(), /temporary local HTTP/);
    assert.equal(verifier.length, 1, 'the command guide now needs the verifier');
    const picker = page.locator('#guide-task');
    const topics = await picker.locator('option').evaluateAll(options => options.map(o => o.value));
    for (const value of topics) {
      await picker.selectOption(value);
      await page.waitForFunction(name => document.querySelector('#guide-label').textContent === 'dv help ' + name &&
        !!document.querySelector('#guide-body').textContent.trim(), value);
      assert.doesNotMatch(await page.locator('#guide-body').innerText(), /Could not load/);
      const more = page.locator('#guide-body summary');
      if (await more.count()) await more.click();
      if (value === 'verify') assert.match(await page.locator('#guide-body').innerText(), /--replay/);
      await widthOK();
    }
    await page.locator('.hero a[href="#api-check"]').click();
    await api('guide').locator('summary').click();
    assert.match(await api('guide').innerText(), /dv help api/);
    await api('guide').locator('summary').click();
    await state('fail');
    assert.equal(await api('changes').locator('li').count(), 2);
    await widthOK();
    if (process.env.API_SCREENSHOTS) await api('report').screenshot({path: resolve(process.env.API_SCREENSHOTS,engine+'-report-'+width+'.png')});
    await jumpTo('/items/0/price', 'Line 4', '"100"');
    await jumpTo('/total', 'Line 3', '100');
    await page.locator('#theme').click();
    await api('pin-demo').click();
    await state('fail');
    assert.equal(await api('changes').locator('li').count(), 1);
    assert.match(await api('tip').innerText(), /90 to 100/);
    await api('pin-demo').click();
    await state('fail');
    assert.equal(await api('changes').locator('li').count(), 2);
    await api('fix').click();
    await state('pass');
    await api('fix').click();
    await state('fail');
    await page.locator('[data-api-example="search"]').click();
    await state('fail');
    assert.match(await api('changes').innerText(), /\/results\/1\/title/);
    await jumpTo('/results/1/title', 'Parent on line 5', '{');
    await api('fix').click();
    await state('pass');
    assert.equal(await api('position').isVisible(),false);
    await api('own').click();
    assert.equal(await api('before').inputValue(), '');
    await api('before').fill(good);
    await api('after').fill(bad);
    await state('fail');
    assert.equal(await api('changes').locator('li').count(), 1);
    await api('select').selectOption('/total');
    await state('fail');
    assert.equal(await api('changes').locator('li').count(), 2);
    await page.evaluate(() => Object.defineProperty(navigator, 'clipboard', {
      value: { writeText: async text => { window.prSummary = text; } }
    }));
    await api('copy-pr').click();
    await page.waitForFunction(() => window.prSummary);
    const markdown = await page.evaluate(() => window.prSummary);
    assert.match(markdown, /\/cart\/0\/price/);
    assert.doesNotMatch(markdown, /private-browser-sample|rotated|100|90/);
    await api('save').locator('summary').click();
    await widthOK();
    const next = page.waitForEvent('download');
    await api('download').click();
    const download = await next;
    assert.equal(download.suggestedFilename(), 'deployvouch.checks.yaml');
    await verifyExport(await download.path());
    await api('after').fill(good.replace(':90', ':100'));
    await state('fail');
    await api('pins').locator('button').click();
    await state('pass');
    await api('after').fill('{"total":1,"total":2}');
    await state('warning');
    assert.equal(await api('save').isVisible(), false);
    assert.equal(await api('copy-pr').isVisible(), false);
    assert.match(await api('verdict').innerText(), /duplicate/);
    await api('after').fill('{"total":');
    await state('warning');
    await api('after').fill(good);
    await state('pass');
    const upload = page.waitForEvent('filechooser');
    await page.locator('[data-open-api="after"]').click();
    await (await upload).setFiles({ name: 'result.json', mimeType: 'application/json', buffer: Buffer.from(bad) });
    await state('fail');
    await page.locator('[data-api-example="search"]').click();
    await page.locator('[data-api-example="custom"]').click();
    assert.equal(await api('after').inputValue(), bad);
    await api('before').fill(JSON.stringify({ ['x'.repeat(200)]: 1 }));
    await state('fail');
    await widthOK();
    await api('select').selectOption('/' + 'x'.repeat(200));
    await state('fail');
    await widthOK();
    await api('before').fill('{}');
    await api('after').fill('{}');
    await state('warning');
    assert.match(await api('verdict').innerText(), /pin/);
    await api('pins').locator('button').click();
    await state('pass');
    await api('before').fill('{"a~/b":1}');
    await api('after').fill('{\n  "note":"🌎",\n' + '  "other": [0,' + '1,\n'.repeat(42) + '2], "a~/b":"🌐"}');
    await state('fail');
    await jumpTo('/a~0~1b', 'Line 45', '"🌐"');
    await api('after').fill('{"a~/b":2}');
    await state('pass');
    assert.equal(await api('position').isVisible(),false);
    for (const invalid of [Buffer.from([0xff]), Buffer.alloc(0)]) {
      const chooseFile = page.waitForEvent('filechooser');
      await page.locator('[data-open-api="after"]').click();
      await (await chooseFile).setFiles({name:'invalid.json',mimeType:'application/json',buffer:invalid});
      await state('warning');
      assert.match(await api('tip').innerText(), /unchanged/);
      assert.equal(await api('after').inputValue(),'{"a~/b":2}');
      assert.equal(await api('copy-pr').isVisible(),false);
      await api('run').click();
      await state('pass');
    }
    await api('after').evaluate(t=>{
      t.value=JSON.stringify({long:'日'.repeat(350000)});
      t.dispatchEvent(new Event('input',{bubbles:true}));
    });
    await api('run').click();
    await state('warning');
    assert.match(await api('verdict').innerText(),/After exceeds 1 MiB/);
    assert.equal(await page.evaluate(()=>document.activeElement.id),'api-verdict');
    await api('before').fill('');
    await api('after').fill('');
    await api('run').click();
    await page.waitForFunction(()=>document.getElementById('api-verdict').textContent.includes('known-good'));
    assert.equal(await page.evaluate(()=>document.activeElement.id),'api-verdict');
    await page.locator('#try').scrollIntoViewIfNeeded();
    await page.locator('#result .verdict.deny').waitFor();
    assert.deepEqual(errors, []);
    assert.deepEqual(leaks, []);
    assert.ok(!await page.evaluate(() => [localStorage, sessionStorage].some(s => JSON.stringify(s).includes('private-browser-sample'))));
    console.log('PASS', engine, width, topics.length, 'guide topics, three simulator recoveries, opt-out, deferred verifier, examples, editing, line selection, missing parents, UTF-8 limits, file recovery, pins, export to CLI, privacy, layout and infrastructure gate');
  } finally {
    await page.close();
  }
}

for (const engine of [chromium, webkit]) {
  const browser = await engine.launch({ headless: true });
  try {
    for (const width of [390, 1366]) await check(browser, width, engine.name());
  } finally {
    await browser.close();
  }
}
