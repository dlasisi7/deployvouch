// Compare the website and self-contained practice file. All network requests are intercepted.
import assert from 'node:assert/strict';
import {existsSync,readFileSync} from 'node:fs';
import {resolve} from 'node:path';
import {pathToFileURL} from 'node:url';
const {chromium,webkit} = await import(process.env.PLAYWRIGHT_MODULE || 'playwright');
const catalog = JSON.parse(readFileSync('site/public/role-examples.json','utf8'));
const local = pathToFileURL(resolve(process.argv[2])).href;

async function check(browser, engine, width, offline) {
  const page = await browser.newPage({viewport:{width,height:880},reducedMotion:'reduce',acceptDownloads:true});
  const errors = [];
  page.on('pageerror',error=>errors.push(error.message));
  page.setDefaultTimeout(7500);
  await page.route(/^https?:/,route=>{
    const url = new URL(route.request().url());
    if (offline || url.origin !== 'https://dv.test') {
      errors.push('external request ' + url.href);
      return route.abort();
    }
    if (url.pathname.startsWith('/api/')) return route.fulfill({json:{ok:true}});
    const path = 'site/public/' + (url.pathname.slice(1) || 'index.html');
    return existsSync(path) ? route.fulfill({path}) : route.abort();
  });
  const el = key => page.locator('#practice-' + key);
  const checkWidth = async () => assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth),width);
  try {
    await page.goto(offline ? local : 'https://dv.test/#practice-gcp');
    if (offline) await page.context().setOffline(true);
    await el('case').waitFor();
    assert.equal(await el('role').inputValue(),offline?'devops':'gcp');
    assert.equal(await el('role').locator('option').count(),catalog.length);
    assert.equal(await el('permalink').isVisible(),!offline);
    await page.evaluate(()=>Object.defineProperty(navigator,'clipboard',{value:{writeText:async t=>window.copied=t}}));
    if (!offline) {
      await page.locator('.hero a[href="#practice"]').click();
      await el('next').click();
      assert.equal(await el('role').inputValue(),'kubernetes');
      await el('permalink').click();
      assert.match(await page.evaluate(()=>window.copied),/#practice-kubernetes$/);
    }
    await page.locator('#theme').click();
    for (const row of catalog) {
      await el('role').selectOption(row.id);
      assert.equal(await el('question').textContent(),row.title);
      assert.equal(await el('evidence').textContent(),row.evidence);
      assert.equal(await el('report').getAttribute('data-state'),'ready');
      await el('run').click();
      assert.equal(await el('detail').textContent(),row.first.detail);
      await page.getByRole('button',{name:row.other,exact:true}).click();
      assert.equal(await el('detail').textContent(),row.why);
      assert.equal(await el('evidence').textContent(),row.evidence);
      await checkWidth();
      await page.getByRole('button',{name:row.fix,exact:true}).click();
      assert.equal(await el('detail').textContent(),row.success);
      assert.ok(row.revised && row.revised !== row.evidence);
      assert.equal(await el('evidence').textContent(),row.revised);
      assert.equal(await el('report').getAttribute('data-state'),row.id==='audit'?'review':'passed');
      assert.ok(await el('choices').isHidden());
      await el('how').locator('summary').click();
      assert.equal(await el('second').textContent(),row.second.command);
      await el('how').getByRole('button',{name:'Copy first check'}).click();
      assert.equal(await page.evaluate(()=>window.copied),row.first.command);
      assert.ok(row.project);
      await el('own').locator('summary').click();
      assert.equal(await el('next-step').textContent(),row.next);
      await el('own').getByRole('button',{name:'Copy project command'}).click();
      assert.equal(await page.evaluate(()=>window.copied),row.project);
      await checkWidth();
      await el('own').locator('summary').click();
      await checkWidth();
      if (['audit','aws','devops'].includes(row.id)) {
        const next = page.waitForEvent('download');
        await el('download').click();
        const download = await next;
        assert.equal(download.suggestedFilename(),'deployvouch-'+row.id+'.zip');
        assert.deepEqual(readFileSync(await download.path()), Buffer.from(row.zip,'base64'));
      }
      if (row.id==='aws' && process.env.PROOF) {
        await el('how').locator('summary').click();
        await page.locator('#practice').evaluate(e=>e.scrollIntoView());
        await page.screenshot({path:resolve(process.env.PROOF,`practice-${engine}-${width}-${offline?'offline':'web'}.png`)});
      }
      await el('run').click();
      assert.equal(await el('report').getAttribute('data-state'),'ready');
      assert.ok(await el('lesson').isHidden());
      assert.equal(await el('evidence').textContent(),row.evidence);
    }
    assert.deepEqual(errors,[]);
    console.log('PASS',engine,width,offline?'offline':'web',catalog.length,'scenarios, retry, recovery, commands, ZIP and reset');
  } finally { await page.close(); }
}

for (const engine of [chromium,webkit]) {
  const browser = await engine.launch({headless:true});
  try {
    for (const width of [390,1366]) {
      for (const offline of [false,true]) await check(browser,engine.name(),width,offline);
    }
  } finally { await browser.close(); }
}
