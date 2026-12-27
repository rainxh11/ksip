import { chromium } from 'playwright';
import assert from 'node:assert/strict';
import { setTimeout as delay } from 'node:timers/promises';

// Default to the isolated Docker preview. Set the URL to verify a public deployment.
const baseURL = process.env.KSIP_WEBSITE_URL || 'http://127.0.0.1:4321';
const browser = await chromium.launch();
const page = await browser.newPage({
  baseURL, reducedMotion:'reduce',
  permissions:['clipboard-read', 'clipboard-write'],
});
page.setDefaultTimeout(6000);
const errors = [];
page.on('pageerror', error => errors.push(error.message));
page.on('response', response => {
  if (response.status() >= 400) errors.push(response.url() + ' ' + response.status());
});

async function visit(url) {
  await page.goto(url);
  await page.evaluate(() => document.fonts.ready);
}
async function width(px) {
  await page.setViewportSize({width:px, height:830});
  const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
  assert.equal(overflow, 0, page.url() + ' overflow at ' + px);
}
async function checkSdk(sdk) {
  assert.equal(await page.locator('[role=tab][aria-selected=true]').getAttribute('data-sdk'), sdk);
  assert.equal(await page.locator('[role=tabpanel]:visible').getAttribute('id'), 'code-' + sdk);
  assert.equal(await page.locator('#sdk').innerText(), await page.locator('#tab-' + sdk).innerText());
  assert.equal(await page.locator('[data-generator]:visible').getAttribute('data-generator'), sdk);
  assert.ok((await page.locator('[data-generator]:visible code').innerText()).includes('--sdk ' + sdk));
  assert.equal(new URL(page.url()).searchParams.get('sdk'), sdk);
}
async function copy(selector) {
  const block = page.locator(selector).first();
  await block.locator('.copy-button').click();
  await block.locator('[data-copied]').waitFor();
  assert.equal(await page.evaluate(() => navigator.clipboard.readText()), await block.locator('code').textContent());
}

try {
  // Docker can attach the probe before Astro has started listening.
  for (let attempt = 0; ; attempt++) {
    try {
      const response = await page.request.get('/', {timeout:2000});
      assert.equal(response.status(), 200);
      break;
    } catch (error) {
      if (attempt >= 40 || !error.message.includes('ECONNREFUSED')) throw error;
      await delay(250);
    }
  }
  const reader = await browser.newPage({baseURL, javaScriptEnabled:false});
  for (const path of ['/docs/', '/docs/writing-a-policy/', '/docs/routing-api/']) {
    const response = await reader.goto(path);
    assert.equal(response.status(), 200);
    assert.equal(await reader.locator('main article h1').count(), 1);
    assert.ok(await reader.locator('main article > p').first().isVisible());
    assert.ok(await reader.locator('main article #frequently-asked-questions').isVisible());
    const schema = JSON.parse(await reader.locator('script[type="application/ld+json"]').textContent());
    assert.ok(schema['@graph'].some(node => node['@type'] === 'FAQPage'));
    const copy = await reader.request.get(path + 'index.md');
    assert.equal(copy.status(), 200);
    assert.match(await copy.text(), /^# .+[\s\S]+## Frequently asked questions/);
  }
  assert.ok(await reader.locator('article table th[scope=col]').first().isVisible());
  await reader.close();
  console.log('Core guides, FAQs, metadata, Markdown and routing table work without JavaScript');

  await visit('/?sdk=go#examples');
  await checkSdk('go');
  for (const size of [320, 375, 768, 901, 1080, 1152, 1440]) {
    await width(size);
    const perspective = await page.locator('.editor').evaluate(el => getComputedStyle(el).transform);
    assert.ok(perspective.startsWith('matrix3d('));
    const headingLines = await page.locator('h1').evaluate(el => el.clientHeight / parseFloat(getComputedStyle(el).lineHeight));
    assert.equal(Math.round(headingLines), 2);
  }
  for (const size of [1440, 375]) {
    await width(size);
    const height = (await page.locator('.editor').boundingBox()).height;
    for (const sdk of ['rust','go','csharp','typescript','dart']) {
      await page.locator('#tab-' + sdk).click();
      await checkSdk(sdk);
      assert.ok(Math.abs((await page.locator('.editor').boundingBox()).height - height) < 1);
      await copy('[role=tabpanel]:visible');
      await page.locator('#sdk').click();
      await page.locator('#option-' + sdk).click();
      await copy('[data-generator]:visible');
    }
    await copy('.quick .shell');
  }
  await page.locator('#tab-dart').press('ArrowRight');
  await checkSdk('rust');
  await page.locator('#sdk').press('ArrowDown');
  await page.keyboard.press('Enter');
  await checkSdk('go');
  await page.locator('#sdk').click();
  await page.keyboard.press('End');
  await page.keyboard.press('Escape');
  assert.equal(await page.locator('#sdk').getAttribute('aria-expanded'), 'false');
  await checkSdk('go');
  await page.reload();
  await checkSdk('go');
  console.log('Five languages, synchronized commands, 22 clipboard reads, stable panels and keyboard selection passed');

  await page.locator('#menu').click();
  await page.locator('#links a[href="/docs/"]').click();
  await page.waitForURL('**/docs/');
  await page.locator('#guide-toggle').click();
  const search = page.locator('#guide-search');
  await search.fill('doesnotexist');
  await page.locator('#results p').filter({hasText:'No matches'}).waitFor();
  await page.locator('#clear-search').click();
  assert.ok(await page.locator('#chapters').isVisible());
  await search.fill('redis');
  await page.locator('#results a').first().waitFor();
  await search.press('ArrowDown');
  await page.keyboard.press('Enter');
  await page.waitForURL('**/docs/built-in-services/#redis-by-extension');
  await page.locator('#outline a[aria-current][href="#redis-by-extension"]').waitFor({state:'attached'});
  await width(375);
  await visit('/docs/writing-a-policy/');
  await page.locator('#outline-toggle').click();
  await page.locator('#outline a[href="#generate-a-project"]').click();
  await page.waitForURL('**/#generate-a-project');
  assert.ok(!await page.locator('#outline').isVisible());
  await copy('.prose .code-block');
  console.log('Mobile navigation, empty search, reset, keyboard results, section tracking and guide clipboard passed');

  for (const path of ['/docs/','/docs/routing-api/','/docs/benchmarks/','/docs/kamailio-comparison/','/docs/all/']) {
    await visit(path);
    for (const size of [320, 375, 768, 900, 1152, 1440]) await width(size);
  }
  await visit('/docs/routing-api/');
  await page.keyboard.press('/');
  assert.ok(await search.evaluate(el => el === document.activeElement));
  await search.fill('generate a project');
  await page.locator('#results a[href="/docs/writing-a-policy/#generate-a-project"]').waitFor();
  await page.keyboard.press('Escape');
  assert.equal(await search.inputValue(), '');
  await width(375);
  const table = page.locator('.table-scroll').first();
  await table.evaluate(el => { el.scrollLeft = el.scrollWidth; });
  await page.locator('.table-scroll[data-before]').first().waitFor();
  assert.equal(await table.locator('th').first().evaluate(el => getComputedStyle(el).position), 'sticky');
  assert.deepEqual(errors, []);
  console.log('Documentation widths, search shortcut and wide-table scrolling passed without page or HTTP errors');
} finally {
  await browser.close();
}
