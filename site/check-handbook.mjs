// Run against a generated offline handbook. Uses an existing Playwright installation.
import assert from 'node:assert/strict';
import { pathToFileURL } from 'node:url';
import { resolve } from 'node:path';
const { chromium, webkit } = await import(process.env.PLAYWRIGHT_MODULE || 'playwright');
const path = pathToFileURL(resolve(process.argv[2])).href;

for (const engine of [chromium, webkit]) {
  const browser = await engine.launch({headless:true});
  try {
    for (const width of [390, 1366]) {
      const page = await browser.newPage({viewport:{width, height:900}, reducedMotion:'reduce'});
      const errors = [];
      page.setDefaultTimeout(7000);
      page.on('pageerror', error => errors.push(error.message));
      await page.route(/^https?:/, route => {
        errors.push('Network request ' + route.request().url());
        return route.abort();
      });
      await page.goto(path);
      await page.context().setOffline(true);
      assert.equal(await page.locator('article:visible').count(), 1);
      await page.evaluate(() => Object.defineProperty(navigator, 'clipboard', {
        value: { writeText: text => { window.clip = text; } }
      }));
      const ids = await page.locator('article').evaluateAll(els => els.map(el => el.id));
      assert.equal(ids.length, 22);
      for (const id of ids) {
        if (width === 390) await page.locator('#menu').click();
        await page.locator('nav a[href="#' + id + '"]').click();
        await page.locator('article#' + id).waitFor();
        const w = await page.evaluate(() => document.documentElement.scrollWidth);
        assert.equal(w, width, 'overflow on ' + id);
      }
      const query = page.locator('#query');
      await query.fill('dv demo sre');
      await page.locator('#results a[href="#operations--reliability"]').click();
      await page.locator('#operations').waitFor();
      await page.locator('#operations a[href="#cloud"]').first().click();
      await page.locator('#cloud').waitFor();
      await page.locator('#cloud a[href="#roles"]').first().click();
      await page.locator('#roles').waitFor();
      await query.fill('dv diff');
      await query.press('Enter');
      await page.locator('#cli--dv-diff').waitFor();
      const heading = page.locator('#cli--dv-diff');
      assert.ok((await heading.boundingBox()).y < 250);
      await page.locator('#cli--dv-diff ~ .sample .copy').first().click();
      assert.match(await page.evaluate(() => window.clip), /dv diff --pin \/total/);
      await page.locator('#theme').click();
      await query.fill('newer_than_start');
      await page.locator('#results a[href="#checks--file"]').click();
      await page.locator('#checks').waitFor();
      await page.locator('a.brand').click();
      await page.locator('#home').waitFor();
      await page.locator('#home a[href="#quickstart"]').first().click();
      await page.locator('#quickstart').waitFor();
      await page.goBack();
      await page.locator('#home').waitFor();
      assert.deepEqual(errors, []);
      if (process.env.PROOF) await page.screenshot({path:resolve(process.env.PROOF,'handbook-' + engine.name() + '-' + width + '.png')});
      console.log('PASS',engine.name(),width,ids.length,'guides, search, copy, anchors, layout, offline use');
      await page.close();
    }
  } finally { await browser.close(); }
}
