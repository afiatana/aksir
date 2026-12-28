// Optional smoke test. Run from repository root with Node 24+ and Playwright
// Chromium installed. PLAYWRIGHT_PATH may point to a local playwright-core.
import assert from 'node:assert/strict';
import { spawn, execFileSync } from 'node:child_process';
import { once } from 'node:events';
import { DatabaseSync } from "node:sqlite";
import { mkdtempSync, rmSync, readFileSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const { chromium } = createRequire(import.meta.url)(process.env.PLAYWRIGHT_PATH || 'playwright');
const dir = mkdtempSync(join(tmpdir(), 'aksir-ui-'));
let browser, server;
try {
  const putOnly = process.argv.includes('--put-only');
  const graph = join(dir, 'example.aks');
  const source = readFileSync('examples/shop-crud.aks', 'utf8').replace(
    'cost: money secret', 'cost: money secret, owner: str pii');
  writeFileSync(graph, putOnly ? source.replace(/^api .* PATCH .*$/m, '') : source);
  execFileSync(process.env.PYTHON || 'python', ['-m', 'aksir', 'build', graph, '--out', dir]);
  const token = 'smoke-test-only';
  // Let the OS choose an unused local port, without a bind/close/rebind race.
  server = spawn(process.execPath, ['--input-type=module', '-e', `
    import { Server } from 'node:http';
    const listen = Server.prototype.listen;
    Server.prototype.listen = function () {
      return listen.call(this, 0, '127.0.0.1', () => console.log(this.address().port));
    };
    await import('./server.ts');
  `], {
    cwd: dir, stdio: ['ignore', 'pipe', 'inherit'],
    env: { ...process.env, AKSIR_DB: join(dir, 'test.db'), AKSIR_TOKEN_ADMIN: token },
  });
  const [line] = await Promise.race([
    once(server.stdout, 'data'),
    once(server, 'exit').then(() => { throw Error('Server failed to start'); }),
  ]);
  const origin = 'http://127.0.0.1:' + Number(line);
  browser = await chromium.launch();
  const page = await browser.newPage();
  page.setDefaultTimeout(5000);
  const errors = [];
  page.on('pageerror', err => errors.push(err.message));
  page.on('console', msg => {
    if (msg.type() === 'error' && !/Failed to load resource.*(401|422)/.test(msg.text())) errors.push(msg.text());
  });
  page.on('request', req => {
    if (req.method() === 'GET' && req.headers().authorization) errors.push('Credential on public read');
  });
  await page.goto(origin);
  const button = name => page.getByRole('button', { name, exact: true });
  const fit = async width => {
    await page.setViewportSize({ width, height: 850 });
    assert(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
    assert(await page.locator('#search').evaluate(el => el.clientHeight < 50), 'Search label wraps');
    if (process.env.SCREENSHOTS)
      await page.screenshot({path: join(process.env.SCREENSHOTS, 'shop-' + width + '.png'), fullPage: true});
  };
  await page.getByText('No records yet').waitFor();
  for (const width of [1440, 768, 375]) await fit(width);
  const name = page.locator('[name=name]');
  const label = '<img src=x onerror=alert(1)>';
  await name.fill(label);
  await page.locator('[name=price]').fill('12.75');
  await page.locator('[name=active]').check();
  const save = page.locator('button[type=submit]');
  const credentials = page.locator('input[type=password]');
  await credentials.fill('wrong');
  await save.click();
  await page.getByText(/401/).waitFor();
  assert.equal(await name.inputValue(), label);
  await credentials.fill(token);
  // Simulate a server-side limit stricter than the local HTML constraint.
  await page.route('**/products', async route => {
    const payload = { ...route.request().postDataJSON(), name: '' };
    await route.continue({postData: JSON.stringify(payload)});
  }, { times: 1 });
  await save.click();
  await page.getByText(/422/).waitFor();
  assert.equal(await name.inputValue(), label);
  await save.click();
  await page.getByRole('cell', {name: label, exact: true}).waitFor();
  assert.equal(await name.inputValue(), '');
  assert.equal(await page.locator('img').count(), 0);
  const list = async () => (await (await page.request.get(origin + '/products')).json()).data;
  const [created] = await list();
  assert.equal(created.active, true);
  assert.equal(created.price, 12.75);
  assert.equal(created.name, label);
  await fit(320);
  await button('Details').click();
  await page.getByRole('dialog').waitFor();
  await page.keyboard.press('Escape');
  const db = new DatabaseSync(join(dir, 'test.db'));
  try {
    db.prepare('UPDATE product SET cost=?, owner=? WHERE id=?').run(8, 'private', created.id);
  } finally { db.close(); }
  const edited = page.waitForResponse(r => r.url().endsWith('/products/' + created.id)
    && r.request().method() === (putOnly ? 'PUT' : 'PATCH'));
  await button('Edit').click();
  await name.fill('Tea');
  await save.click();
  await page.getByRole('cell', {name: 'Tea', exact: true}).waitFor();
  assert.equal((await edited).status(), 200);
  assert.equal((await list())[0].name, 'Tea');
  const verify = new DatabaseSync(join(dir, 'test.db'), {readOnly:true});
  try {
    const row = verify.prepare('SELECT name, cost, owner FROM product WHERE id=?').get(created.id);
    assert.deepEqual({...row}, {name:'Tea', cost:8, owner:'private'});
  } finally { verify.close(); }
  await button('Delete').click();
  await page.getByRole('dialog').getByRole('button', {name: /Delete/}).click();
  await page.getByText('No records yet').waitFor();
  assert.equal((await list()).length, 0);
  for (let i = 0; i < 11; i++) {
    const res = await page.request.post(origin + '/products', {
      headers: {authorization: 'Bearer ' + token},
      data: {name: 'Sample ' + i, price: i, active: false},
    });
    assert.equal(res.status(), 201);
  }
  await button('Refresh').click();
  await button('Next').click();
  await page.waitForFunction(() => document.querySelectorAll('tbody tr').length === 1);
  await button('Previous').click();
  await page.waitForFunction(() => document.querySelectorAll('tbody tr').length === 10);
  await fit(1280);
  await page.getByRole('searchbox').fill('sAmPlE 10');
  await button('Search').click();
  await page.getByRole('cell', {name: 'Sample 10', exact: true}).waitFor();
  assert.equal(await page.locator('tbody tr').count(), 1);
  assert.deepEqual(errors, []);
  console.log('PASS: responsive CRUD, protected writes, 401/422, pagination, text rendering');
} finally {
  await browser?.close();
  if (server?.pid && server.exitCode === null) {
    const done = once(server, 'exit');
    server.kill();
    await done;
  }
  rmSync(dir, {recursive: true, force: true, maxRetries: 5});
}
