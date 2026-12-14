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
  const errors = [], leaks = [];
  page.on('pageerror', error => errors.push(error.message));
  await page.route('**/*', async route => {
    const req = route.request(), url = new URL(req.url());
    if ((req.url() + req.postData()).includes('private-browser-sample')) leaks.push('request');
    if (url.origin !== 'https://dv.test') return route.abort();
    if (url.pathname.startsWith('/api/')) return route.fulfill({ json: { ok: true } });
    const file = 'site/public/' + (url.pathname.slice(1) || 'index.html');
    return existsSync(file) ? route.fulfill({ path: file }) : route.abort();
  });
  const api = id => page.locator('#api-' + id);
  const state = s => page.locator('#api-report[data-state=' + s + ']').waitFor();
  const widthOK = async () => assert.equal(await page.evaluate(() => document.documentElement.scrollWidth), width);
  try {
    await page.goto('https://dv.test/');
    await page.locator('a[href="#api-check"]').first().click();
    await state('fail');
    assert.equal(await api('changes').locator('li').count(), 2);
    await widthOK();
    await page.locator('#theme').click();
    await api('fix').click();
    await state('pass');
    await api('fix').click();
    await state('fail');
    await page.locator('[data-api-example="search"]').click();
    await state('fail');
    assert.match(await api('changes').innerText(), /\/results\/1\/title/);
    await api('fix').click();
    await state('pass');
    await page.locator('[data-api-example="custom"]').click();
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
    await page.locator('#try').scrollIntoViewIfNeeded();
    await page.locator('#result .verdict.deny').waitFor();
    assert.deepEqual(errors, []);
    assert.deepEqual(leaks, []);
    assert.ok(!await page.evaluate(() => [localStorage, sessionStorage].some(s => JSON.stringify(s).includes('private-browser-sample'))));
    console.log('PASS', engine, width, 'examples, editing, pins, export to CLI, uploaded file, privacy, layout and infrastructure gate');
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
