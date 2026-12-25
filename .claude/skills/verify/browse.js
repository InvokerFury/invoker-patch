// Sign in to the throwaway server and open pages like a user would.
// usage: node browse.js PATH...            e.g. node browse.js / /hosts
//   USER_NAME=bob   sign in as the second administrator (default alice)
//   PHONE=1         use a 390 px wide window
// Saves a screenshot per page in /tmp/invoker-verify/shots and exits 1 when a
// page logs an error, gets a failed API answer or scrolls sideways.
// To test a flow, copy this file to /tmp/invoker-verify and add the clicks.
const fs = require('fs');
const { chromium } = require('playwright');

const RUN = '/tmp/invoker-verify';
const BASE = 'http://127.0.0.1:28080';
const user = process.env.USER_NAME || 'alice';
const phone = !!process.env.PHONE;

const title = async (page) => (await page.locator('main h1').allTextContents()).join(' / ');

(async () => {
  const paths = process.argv.slice(2);
  if (!paths.length) throw new Error('give at least one path');
  const browser = await chromium.launch();
  const page = await browser.newPage({ viewport: phone ? { width: 390, height: 844 } : { width: 1440, height: 900 } });
  let problems = [];
  page.on('pageerror', (e) => problems.push(`script error: ${e.message}`));
  page.on('console', (m) => m.type() === 'error' && problems.push(`console: ${m.text()}`));
  page.on('response', (r) => r.status() >= 400 && problems.push(`HTTP ${r.status()} ${r.url()}`));

  await page.goto(BASE);
  await page.fill('#username', user);
  await page.fill('#password', fs.readFileSync(`${RUN}/${user}.pw`, 'utf8').trim());
  await page.click('button[type=submit]');
  await page.waitForSelector('.topbar');
  problems = []; // Before the login the session check answers 401.

  let failed = false;
  for (const path of paths) {
    await page.goto(BASE + path);
    await page.waitForSelector('main h1', { timeout: 10000 }).catch(() => problems.push('no page title'));
    await page.waitForTimeout(1500); // The live stream stays open, so the network never goes idle.
    const wide = await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth);
    if (wide > 0) problems.push(`page is ${wide} px wider than the window`);
    const name = (path.replace(/[^a-z0-9]+/gi, '-').replace(/^-|-$/g, '') || 'dashboard') + (phone ? '-phone' : '');
    await page.screenshot({ path: `${RUN}/shots/${name}.png`, fullPage: true });
    console.log(`${problems.length ? 'FAIL' : 'ok'} ${path} "${await title(page)}" ${RUN}/shots/${name}.png`);
    for (const p of problems) console.log(`  ${p}`);
    failed ||= problems.length > 0;
    problems = [];
  }
  await browser.close();
  process.exit(failed ? 1 : 0);
})().catch((e) => { console.error(e); process.exit(1); });
